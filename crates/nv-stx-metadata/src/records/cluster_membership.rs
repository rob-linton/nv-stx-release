//! The infrastructure ClusterMembership `0x22` body (S6.23 membership slice M2, design rev 2 §3 M2 and M8): the one
//! authoritative member set of the cluster, one row per cluster (tuple none), advanced by an optimistic CAS on its
//! record revision (SEAM-11's `MembershipRevision`). TiKV is the infrastructure quorum, so a minority partition never
//! redefines the cluster.
//!
//! - **Seed.** On a bed, the first storage process to find no record writes it from the bed source's `holders[]` as
//!   [`MemberState::DeclaredSeeded`] members (CAS on absence; a loser re-reads). After that `holders[]` is only a seed.
//! - **Join.** Every process CASes its OWN entry to [`MemberState::Joining`], with its instance generation and its
//!   membership protocol, before its first one-sync ack (storage's `exec::membership`).
//! - **Who may write what** ([`check_own_change`], M8): a writer changes only its own entry, and creates the record
//!   only with every other member Declared-seeded. CP-019 runs the check inside the CAS transaction; a refusal is
//!   `MD_SCOPE_VIOLATION` with nothing written. A Fenced member writes its own entry again only to rejoin, Joining at
//!   a new generation (S6.23 M6a, after its release).
//! - **Release** ([`check_release`], S6.23 M6a, design rev 2 §3 M6 "Permanent failure"): the one non-own transition, run
//!   only by CP-019's release path (`release_member`): another member's entry becomes Fenced and the cluster epoch
//!   goes up by one, nothing else changes. Removed of another node comes later (the management API).
//! - **Declare** ([`declared_record`], [`check_admin_change`], S6.23 M9-2): a cluster administrator's
//!   `PUT /v1/system/membership/members/{node_id}`, run only by CP-019's `declare_cluster_member`, adds the node as
//!   [`MemberState::DeclaredApi`] (creating the record when there is none); no other entry and no cluster-wide field
//!   moves.
//! - **Drain and remove** ([`drained_record`], [`removed_record`], S6.23 M9-2b): the administrator's
//!   `POST .../members/{node_id}/drain` moves an Active or Joining entry to Draining with the cluster epoch + 1 (never
//!   the last Active member); `DELETE .../members/{node_id}` moves a Drained, Fenced or DeclaredApi entry to a Removed
//!   tombstone (kept: it counts toward [`MEMBERS_MAX`]), epoch unchanged. Removed is terminal for a NodeId. The node
//!   itself then moves Draining -> Drained ([`check_own_change`]).
//! - **Pending buckets** (q162 C, slice C1): a windowless member's entry may list the buckets in which it may hold
//!   windowless acks ([`Member::pending_buckets`], or [`Member::pending_all`] past [`PENDING_BUCKETS_MAX`]), under a
//!   floor of at least [`PENDING_LIST_PROTOCOL`]. Only the member's own [`with_pending_bucket`] grows it (CP-019's
//!   `add_pending_bucket`); a release keeps it on the Fenced entry; every other builder carries it unchanged; a
//!   Removed tombstone lists nothing. C2: storage lists a bucket before its first windowless ack in it; the own-entry
//!   rule keeps the own list insert-only (it may only be emptied, after a reconcile or with the flag), a member raises
//!   the floor only once every member that may hold an ack runs at least the new floor, and a Fenced entry that still
//!   lists is never removed ([`REMOVE_UNBLOCKS_LISTED_FENCED`]).
//! - **List expiry** ([`expired_list_record`], [`check_list_expiry`]; operator ruling q163 = B, 20 November 2026): the
//!   second non-own transition, run only by CP-019's `expire_fenced_list`. Once a Fenced member that still lists stays
//!   absent for storage's `membership.unblock_after_ms` (default 24 h), another, Active member clears that entry's
//!   `pending_buckets` and `pending_all` and nothing else, with one audit record naming every bucket: the listed buckets
//!   serve again with no operator step, and writes that reached only the dead disk read as their older version (the
//!   q90 single-copy risk the operator accepted). After it the entry lists nothing, so a remove is no longer refused.
//!
//! Access: CP-019's `cluster_membership` / `put_cluster_membership`. The body has no `Record` impl, so
//! no tenant or namespace scope reaches the family. Encoding and decoding go through [`encode_cluster_membership`] /
//! [`decode_cluster_membership`]: the §3.5 header (infrastructure domain, no owner stamp), then
//! [`super::publication::decode_body`] (wire decode, R4, [`Body::check`]).
//!
//! Pilot status: `0x033B` is this pilot's allocation in MD's `0x03xx` range and infrastructure `0x22` a tag, both
//! checked free against main and every `origin` branch (15 November 2026). The §3.4.5 and §3.6.11 rows follow in the
//! daily docs PR; until then `schemas/records/md/cluster-membership.v1.proto` and this file define the bytes.

use std::collections::BTreeMap;

use super::publication::{Body, bad, decode_body, encode_body, id};
use crate::error::MdCodecError;
use crate::key::{DomainClass, KeyBuf, KeyHeader, read_header};
use crate::value::{ValueHeader, ValueProtection, decode_value, encode_value};

/// The infrastructure family tag of ClusterMembership.
pub const FAMILY_CLUSTER_MEMBERSHIP: u8 = 0x22;
/// `schema_id` of [`ClusterMembership`] (pilot allocation, see the module note).
pub const CLUSTER_MEMBERSHIP_SCHEMA_ID: u16 = 0x033B;
/// `schema_version` of [`ClusterMembership`].
pub const CLUSTER_MEMBERSHIP_SCHEMA_VERSION: u16 = 1;
/// The most members one record holds.
pub const MEMBERS_MAX: usize = 256;
/// SKEW-STALE-READ: the least `protocol_floor` under which a member entry may carry [`Member::windowless_acks`]. A
/// binary below it does not know the field and would drop it on any re-encode, so such a binary must never write the
/// record (its own floor check, M7, refuses a record above its protocol).
pub const WINDOWLESS_PROTOCOL: u32 = 2;
/// q162 C (C1): the least `protocol_floor` under which a member entry may carry a pending bucket list
/// ([`Member::pending_buckets`], [`Member::pending_all`]). A binary below it does not know tags 7 and 8, so its decoder
/// refuses a record carrying them (R4) and it never re-encodes one without them.
pub const PENDING_LIST_PROTOCOL: u32 = 3;
/// S4.32 S5a (the SEAM-03 grant and the SEAM-11 conditions of 21 November 2026): the least `protocol_floor` under which
/// a RecordDirectory `0x22` row may carry `coverage` (field 16,
/// [`super::record_directory::coverage_writable`]). A binary below it does not know the field, so its decoder refuses
/// such a row (R4), failing closed; its M7 check refuses to join a record above its protocol, so once the floor is
/// raised (never lowered) no such binary joins or acks in the cluster. A one-way upgrade.
pub const COVERAGE_PROTOCOL: u32 = 4;
/// S4.32 S5e part 3 (the SEAM-03 owner's ruling of 24 November 2026; protocol 5: XO NUMBER REGISTER, 24 Nov 2026): the
/// least `protocol_floor` under which a RecordDirectory `0x22` row WITH a stripe may carry `coverage` (field 16,
/// [`super::record_directory::stripe_coverage_writable`]): protocol 5 decodes stripe-row coverage under the
/// stripe-member bound, where a protocol-4 decoder holds every row's `distinct_servers` to its placements and refuses
/// a stripe member naming the stripe's servers (R4, failing closed). Its M7 check refuses to join a record above its
/// protocol, so once the floor is raised (never lowered) no protocol-4 binary joins or acks in the cluster.
pub const STRIPE_COVERAGE_PROTOCOL: u32 = 5;
/// q162 C: the most buckets one entry lists; past it the entry sets [`Member::pending_all`] instead.
pub const PENDING_BUCKETS_MAX: usize = 256;
/// q162 C2 (C1 review M2): whether an administrator's remove of a Fenced entry that still lists pending buckets (or
/// `pending_all`) is allowed, which would clear the list and so unblock those buckets on every member. `false` (kept by
/// the operator's ruling q163 = B): refused ([`AdminStep::StillListed`]). The listed buckets stay read-refused
/// (retryable) until the member returns, reconciles and empties its list itself, or until the list expires
/// automatically, with its audit record, after storage's `membership.unblock_after_ms` ([`expired_list_record`]). A
/// Fenced entry with no list (an expired one too) is removed as before.
pub const REMOVE_UNBLOCKS_LISTED_FENCED: bool = false;

/// One member's state (design §3 M2 `InstanceMembership`). 0 is invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum MemberState {
    /// Invalid on the wire.
    Unspecified = 0,
    /// Declared from the bed seed (`holders[]`): may be a process from before the membership protocol (UNKNOWN).
    DeclaredSeeded = 1,
    /// Declared through the management API after the record existed: provably never ran (later slice).
    DeclaredApi = 2,
    /// Running the membership protocol, not yet Active.
    Joining = 3,
    /// Active (later slice).
    Active = 4,
    /// Draining (later slice).
    Draining = 5,
    /// Drained (later slice).
    Drained = 6,
    /// Fenced at `fenced_at_generation` (later slice, never by the member itself).
    Fenced = 7,
    /// Removed (later slice, never by the member itself).
    Removed = 8,
}

impl MemberState {
    /// A state a member may write on its own entry (M8): Joining, Active, Draining or Drained.
    #[must_use]
    pub fn own(self) -> bool {
        matches!(
            self,
            Self::Joining | Self::Active | Self::Draining | Self::Drained
        )
    }

    /// A declared state (seeded or API): the member has not written its own entry.
    #[must_use]
    pub fn declared(self) -> bool {
        matches!(self, Self::DeclaredSeeded | Self::DeclaredApi)
    }

    /// S6.29-P4b: Fenced, Removed, Drained or Declared-api, the states whose member holds no answered, unpublished
    /// one-sync write (released, a tombstone, drained to nothing, or provably never ran): exactly the set nv-stx-storage's
    /// `exec::membership::activate` (its `active_check`) lets pass without a live lease. Any other state (Joining,
    /// Active, Draining, Declared-seeded, an unknown value) may hold one, live or stale.
    #[must_use]
    pub fn holds_no_ack(self) -> bool {
        matches!(
            self,
            Self::Fenced | Self::Removed | Self::Drained | Self::DeclaredApi
        )
    }
}

/// S6.29-P4b: whether a cross-node fence (DeleteBucket, a writer-lock change) counts `node`'s NodeWindow row, given the
/// ClusterMembership record its transaction point-read (`None`: no record, membership off). Without a record every row
/// counts; with one, a row is ignored only when its node's entry [`MemberState::holds_no_ack`], so the row of a node the
/// record does not name, or of a may-hold-ack member whose lease is stale, still counts (fail closed).
#[must_use]
pub fn window_row_counts(record: Option<&ClusterMembership>, node: &[u8]) -> bool {
    let Some(rec) = record else {
        return true;
    };
    let Ok(node) = <&[u8; 16]>::try_from(node) else {
        return true;
    };
    rec.member(node)
        .is_none_or(|m| !m.member_state().holds_no_ack())
}

/// One member entry.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Member {
    /// The member's 16-byte NodeId (non-zero, unique in the record).
    #[prost(bytes = "vec", tag = "1")]
    pub node: Vec<u8>,
    /// Its state ([`MemberState`], never 0).
    #[prost(enumeration = "MemberState", tag = "2")]
    pub state: i32,
    /// The member process's instance generation: 0 while declared, ≥ 1 once the member wrote its entry.
    #[prost(uint64, tag = "3")]
    pub instance_generation: u64,
    /// The member binary's membership protocol: 0 while declared, ≥ 1 once the member wrote its entry.
    #[prost(uint32, tag = "4")]
    pub protocol: u32,
    /// The generation fenced (state Fenced only, never above `instance_generation`); 0 otherwise.
    #[prost(uint64, tag = "5")]
    pub fenced_at_generation: u64,
    /// SKEW-STALE-READ (SEAM-03 co-owners' conditions, 18 November 2026): the member may hold answered one-sync PUTs
    /// that no NodeWindow row lists (a lone product node's windowless one-sync). Only the member's own join writes it
    /// true, and only as the record's sole member that may hold an ack, under a `protocol_floor` of at least
    /// [`WINDOWLESS_PROTOCOL`]; after that only the member itself clears it, once every such ack is published. Never
    /// on a declared entry. proto3 omits `false`, so an entry without it is byte-identical to one written before it.
    #[prost(bool, tag = "6")]
    pub windowless_acks: bool,
    /// q162 C (C1): the 16-byte BucketIds in which the member may hold windowless acks no NodeWindow row lists, sorted
    /// ascending and unique, at most [`PENDING_BUCKETS_MAX`]. Only with `windowless_acks` (never on a Removed entry) or
    /// on a Fenced entry (a release keeps it), and only under a `protocol_floor` of at least [`PENDING_LIST_PROTOCOL`].
    /// Grown only by the member's own [`with_pending_bucket`] (insert only). Empty is omitted on the wire.
    #[prost(bytes = "vec", repeated, tag = "7")]
    pub pending_buckets: Vec<Vec<u8>>,
    /// q162 C (C1): the list overflowed: every bucket counts as listed. Never with a non-empty `pending_buckets`; the
    /// same entry and floor rules. `false` is omitted on the wire.
    #[prost(bool, tag = "8")]
    pub pending_all: bool,
}

impl Member {
    /// The decoded state (`Unspecified` for an unknown value; [`Body::check`] refuses both).
    #[must_use]
    pub fn member_state(&self) -> MemberState {
        MemberState::try_from(self.state).unwrap_or(MemberState::Unspecified)
    }

    /// A Declared-seeded entry for `node` (the bed seed's form).
    #[must_use]
    pub fn seeded(node: [u8; 16]) -> Self {
        Self {
            node: node.to_vec(),
            state: MemberState::DeclaredSeeded as i32,
            instance_generation: 0,
            protocol: 0,
            fenced_at_generation: 0,
            windowless_acks: false,
            pending_buckets: Vec::new(),
            pending_all: false,
        }
    }

    /// q162 C: whether the entry carries a pending bucket list (a listed bucket or `pending_all`).
    #[must_use]
    pub fn lists_pending(&self) -> bool {
        self.pending_all || !self.pending_buckets.is_empty()
    }
}

/// The ClusterMembership body v1 (pilot `0x033B`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ClusterMembership {
    /// SEAM-11 ClusterEpoch, ≥ 1 (1 at creation; later slices bump it on every allocation-eligibility change).
    #[prost(uint64, tag = "1")]
    pub cluster_epoch: u64,
    /// The least membership protocol a member must run, ≥ 1.
    #[prost(uint32, tag = "2")]
    pub protocol_floor: u32,
    /// The record was created on a cluster with no namespace allocation yet (design M7: only then may a seeded entry
    /// that never ran be fenced automatically, later slice).
    #[prost(bool, tag = "3")]
    pub created_on_empty: bool,
    /// The members, each node once, at most [`MEMBERS_MAX`].
    #[prost(message, repeated, tag = "4")]
    pub members: Vec<Member>,
}

impl ClusterMembership {
    /// The entry of `node`, if any.
    #[must_use]
    pub fn member(&self, node: &[u8; 16]) -> Option<&Member> {
        self.members.iter().find(|m| m.node.as_slice() == node)
    }

    /// q163 (C2 implements B instead of the q162 A default, 20 Nov 2026): whether `node`'s entry declares windowless
    /// acks that no pending bucket list covers, so q162 option A's release refusal still holds for it: flagged, and the
    /// record's `protocol_floor` or the entry's protocol is below [`PENDING_LIST_PROTOCOL`], or the entry lists
    /// nothing. A flagged entry that lists (a bucket list or `pending_all`) under floor 3 may be released: its list
    /// keeps the buckets refused on the other members. Floor-mixed: a member flagged while the floor was 2 lists
    /// nothing for the rest of that flag period, so a later floor raise alone never makes it releasable (its list stays
    /// empty). The same answer as the peer gate's "unprotected" member (storage `membership::peer_verdict`).
    #[must_use]
    pub fn windowless_unlisted(&self, node: &[u8; 16]) -> bool {
        self.member(node).is_some_and(|m| {
            m.windowless_acks
                && (self.protocol_floor < PENDING_LIST_PROTOCOL
                    || m.protocol < PENDING_LIST_PROTOCOL
                    || !m.lists_pending())
        })
    }
}

fn check_member(m: &Member) -> Result<(), MdCodecError> {
    id(&m.node, "member node is not a 16-byte non-zero id")?;
    let state = MemberState::try_from(m.state).map_err(|_| bad("member state is unknown"))?;
    match state {
        MemberState::Unspecified => return Err(bad("member state is 0")),
        MemberState::DeclaredSeeded | MemberState::DeclaredApi => {
            if m.instance_generation != 0 || m.protocol != 0 {
                return Err(bad("a declared member carries a generation or protocol"));
            }
            if m.windowless_acks {
                return Err(bad("a declared member carries windowless acks"));
            }
        }
        MemberState::Joining
        | MemberState::Active
        | MemberState::Draining
        | MemberState::Drained => {
            if m.instance_generation == 0 || m.protocol == 0 {
                return Err(bad("a running member without a generation or protocol"));
            }
        }
        MemberState::Fenced | MemberState::Removed => {}
    }
    // SEAM-11 INV-TOP-15: a fence names the member's generation or an earlier one, and only a Fenced entry names one
    if state != MemberState::Fenced && m.fenced_at_generation != 0 {
        return Err(bad("fenced_at_generation on an entry that is not Fenced"));
    }
    if m.fenced_at_generation > m.instance_generation {
        return Err(bad("fenced_at_generation above instance_generation"));
    }
    check_pending(m, state)
}

/// q162 C (C1): a pending bucket list only on a flagged entry that is not Removed, or on a Fenced one (a release keeps
/// it); each a non-zero 16-byte id, strictly ascending, at most [`PENDING_BUCKETS_MAX`]; `pending_all` never with a
/// non-empty list.
fn check_pending(m: &Member, state: MemberState) -> Result<(), MdCodecError> {
    if !m.lists_pending() {
        return Ok(());
    }
    let flagged = m.windowless_acks && state != MemberState::Removed;
    if !flagged && state != MemberState::Fenced {
        return Err(bad(
            "a pending bucket list on an entry neither flagged nor Fenced",
        ));
    }
    if m.pending_all && !m.pending_buckets.is_empty() {
        return Err(bad("pending_all with a non-empty pending bucket list"));
    }
    if m.pending_buckets.len() > PENDING_BUCKETS_MAX {
        return Err(MdCodecError::BoundExceeded("more than 256 pending buckets"));
    }
    for b in &m.pending_buckets {
        id(b, "a pending bucket is not a 16-byte non-zero id")?;
    }
    if !m.pending_buckets.is_sorted_by(|a, b| a < b) {
        return Err(bad("pending buckets not strictly ascending"));
    }
    Ok(())
}

impl Body for ClusterMembership {
    const SCHEMA_ID: u16 = CLUSTER_MEMBERSHIP_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        if self.cluster_epoch == 0 {
            return Err(bad("cluster_epoch is 0"));
        }
        if self.protocol_floor == 0 {
            return Err(bad("protocol_floor is 0"));
        }
        if self.members.len() > MEMBERS_MAX {
            return Err(MdCodecError::BoundExceeded("more than 256 members"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for m in &self.members {
            check_member(m)?;
            if !seen.insert(m.node.as_slice()) {
                return Err(bad("a node listed twice"));
            }
        }
        // SKEW-STALE-READ: windowless acks only under a floor every writer of the record knows the field at
        if self.protocol_floor < WINDOWLESS_PROTOCOL
            && self.members.iter().any(|m| m.windowless_acks)
        {
            return Err(bad("windowless acks under a protocol floor below 2"));
        }
        // q162 C: a pending bucket list only under a floor every writer of the record knows tags 7 and 8 at
        if self.protocol_floor < PENDING_LIST_PROTOCOL
            && self.members.iter().any(Member::lists_pending)
        {
            return Err(bad("a pending bucket list under a protocol floor below 3"));
        }
        Ok(())
    }
}

/// The ClusterMembership key `<infrastructure> 22` (tuple none).
///
/// # Errors
/// None in practice (the codec's own bound).
pub fn cluster_membership_key() -> Result<Vec<u8>, MdCodecError> {
    KeyBuf::infrastructure(FAMILY_CLUSTER_MEMBERSHIP).finish()
}

fn membership_header(key: &[u8]) -> Result<KeyHeader, MdCodecError> {
    let (kh, r) = read_header(key)?;
    if kh.domain != DomainClass::Infrastructure
        || kh.family != FAMILY_CLUSTER_MEMBERSHIP
        || !r.remaining().is_empty()
    {
        return Err(bad("a key outside the ClusterMembership family"));
    }
    Ok(kh)
}

/// The stored value of `body` at `key` with `record_revision` `revision`: the §3.5 header (infrastructure domain, no
/// owner stamp, no protection, no flags) and the checked body.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a key outside the family or a body that breaks a rule; `MD_BOUND_EXCEEDED` past
/// [`MEMBERS_MAX`].
pub fn encode_cluster_membership(
    key: &[u8],
    body: &ClusterMembership,
    revision: u64,
) -> Result<Vec<u8>, MdCodecError> {
    let kh = membership_header(key)?;
    let h = ValueHeader {
        domain: DomainClass::Infrastructure,
        family: FAMILY_CLUSTER_MEMBERSHIP,
        protection: ValueProtection::None,
        schema_id: CLUSTER_MEMBERSHIP_SCHEMA_ID,
        schema_version: CLUSTER_MEMBERSHIP_SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: revision,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    encode_value(&kh, &h, &encode_body(body)?)
}

/// The body and `record_revision` of the stored `bytes` at `key` (header, schema, version, protection and flags
/// checked, then the body rules).
///
/// # Errors
/// `MD_VALUE_MALFORMED` (or `MD_BOUND_EXCEEDED` past [`MEMBERS_MAX`]).
pub fn decode_cluster_membership(
    key: &[u8],
    bytes: &[u8],
) -> Result<(ClusterMembership, u64), MdCodecError> {
    let kh = membership_header(key)?;
    let v = decode_value(&kh, bytes, &[])?;
    if v.header.schema_id != CLUSTER_MEMBERSHIP_SCHEMA_ID
        || v.header.schema_version != CLUSTER_MEMBERSHIP_SCHEMA_VERSION
        || v.header.protection != ValueProtection::None
        || v.header.flags != 0
    {
        return Err(bad(
            "a cluster membership with another schema, protection or flags",
        ));
    }
    let body: ClusterMembership = decode_body(&v.body)?;
    Ok((body, v.header.record_revision))
}

fn by_node(r: &ClusterMembership) -> BTreeMap<&[u8], &Member> {
    r.members.iter().map(|m| (m.node.as_slice(), m)).collect()
}

/// M8, the own-entry write rule (security): whether `writer` may replace `old` (`None`: the record is created) with
/// `new`. CP-019's put runs it inside the CAS transaction, on the stored record it read.
///
/// - Creation: every member but the writer is Declared-seeded; the writer's own entry, if present, is Declared-seeded,
///   Joining or Active.
/// - Update: `cluster_epoch`, `protocol_floor` and `created_on_empty` are unchanged; every entry but the writer's is
///   present in both and byte-equal; the writer may add its entry or change it, to an own state only, never from
///   Removed, from Fenced only to Joining above the fenced entry's `instance_generation` (S6.23 M6a rejoin), never
///   removing it, and never lowering its `instance_generation`.
/// - S6.23 M9-2b (the SEAM-03 owner's condition 2): only an administrator drains. The writer writes Draining only over
///   its own Draining entry (a restart, at the same or a higher generation), Drained only over Draining or Drained,
///   and never Joining or Active over Draining or Drained.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` naming the rule broken (nothing is written).
pub fn check_own_change(
    old: Option<&ClusterMembership>,
    new: &ClusterMembership,
    writer: &[u8; 16],
) -> Result<(), MdCodecError> {
    let deny = MdCodecError::ScopeViolation;
    if writer.iter().all(|b| *b == 0) {
        return Err(deny("a zero writer"));
    }
    let own_ok = |m: &Member| m.member_state().own();
    let Some(old) = old else {
        for m in &new.members {
            if m.node.as_slice() == writer {
                if !matches!(
                    m.member_state(),
                    MemberState::DeclaredSeeded | MemberState::Joining | MemberState::Active
                ) {
                    return Err(deny("the creator's own entry in a state it may not write"));
                }
                // SKEW-STALE-READ: windowless acks are declared by a join (the creator's Joining entry) only
                if m.windowless_acks && m.member_state() != MemberState::Joining {
                    return Err(deny(
                        "the creator's own entry declares windowless acks other than as Joining",
                    ));
                }
            } else if m.member_state() != MemberState::DeclaredSeeded {
                return Err(deny(
                    "a record created with another member not Declared-seeded",
                ));
            }
        }
        return Ok(());
    };
    // M8: no member redefines the cluster's epoch or protocol floor through its own entry; q162 C2 (L2): except the floor
    // raise, once every member that may hold an ack runs at least the new floor
    if old.cluster_epoch != new.cluster_epoch
        || (old.protocol_floor != new.protocol_floor && !floor_raise_ok(old, new, writer))
        || old.created_on_empty != new.created_on_empty
    {
        return Err(deny("a cluster-wide field changed"));
    }
    let (before, after) = (by_node(old), by_node(new));
    for (node, m) in &before {
        if *node == writer.as_slice() {
            continue;
        }
        if after.get(node) != Some(m) {
            return Err(deny("another member's entry changed or removed"));
        }
    }
    for node in after.keys() {
        if *node != writer.as_slice() && !before.contains_key(node) {
            return Err(deny("another member's entry added"));
        }
    }
    let was = before.get(writer.as_slice());
    let Some(now) = after.get(writer.as_slice()) else {
        return match was {
            Some(_) => Err(deny("the writer removed its own entry")),
            None => Ok(()),
        };
    };
    if Some(now) == was {
        return Ok(());
    }
    if !own_ok(now) {
        return Err(deny("the writer's own entry in a state it may not write"));
    }
    if let Some(was) = was {
        if was.member_state() == MemberState::Removed {
            return Err(deny("a removed member rewrote its own entry"));
        }
        // SEAM-11 INV-TOP-15: a fenced generation never writes again; only a new process rejoins
        if was.member_state() == MemberState::Fenced
            && !(now.member_state() == MemberState::Joining
                && now.instance_generation > was.instance_generation)
        {
            return Err(deny(
                "a fenced member rewrote its own entry other than as Joining at a new generation",
            ));
        }
        if now.instance_generation < was.instance_generation {
            return Err(deny("the writer lowered its own generation"));
        }
    }
    // SKEW-STALE-READ (the SEAM-03 co-owners' condition 2): false -> true only by a join (Joining over no entry, a
    // declared one, a Fenced one, or a new generation); after that the member only clears its own flag
    if now.windowless_acks && !was.is_some_and(|w| w.windowless_acks) {
        let join = now.member_state() == MemberState::Joining
            && was.is_none_or(|w| {
                w.member_state().declared()
                    || w.member_state() == MemberState::Fenced
                    || now.instance_generation > w.instance_generation
            });
        if !join {
            return Err(deny(
                "the writer declared windowless acks other than by a join",
            ));
        }
    }
    // q162 C2 (C1 review L1): the own pending list is insert-only; it is only ever emptied whole (the post-reconcile
    // rewrite, or with the flag)
    if now.lists_pending() && !was.is_none_or(|w| list_grows(w, now)) {
        return Err(deny(
            "the writer shrank or replaced its own pending bucket list",
        ));
    }
    // SEAM-03 INV-MD-16: (S6.23 M9-2b) a drain is the administrator's, with its epoch bump; the node only keeps it
    // across a restart and finishes it, never starts or undoes it
    let was_state = was.map(|m| m.member_state());
    let draining = |s: Option<MemberState>| s == Some(MemberState::Draining);
    let drained_or_draining =
        |s: Option<MemberState>| matches!(s, Some(MemberState::Draining | MemberState::Drained));
    match now.member_state() {
        MemberState::Draining if !draining(was_state) => Err(deny(
            "the writer wrote Draining over an entry that is not Draining",
        )),
        MemberState::Drained if !drained_or_draining(was_state) => Err(deny(
            "the writer wrote Drained over an entry that is not Draining or Drained",
        )),
        MemberState::Joining | MemberState::Active if drained_or_draining(was_state) => Err(deny(
            "the writer wrote Joining or Active over its Draining or Drained entry",
        )),
        _ => Ok(()),
    }
}

/// q162 C2 (C1 review L1, pure): whether `now`'s pending list keeps every bucket `was` listed: `pending_all` kept, or
/// set (the overflow), or every listed bucket still listed.
fn list_grows(was: &Member, now: &Member) -> bool {
    if now.pending_all {
        return true;
    }
    !was.pending_all
        && was.pending_buckets.iter().all(|b| {
            now.pending_buckets
                .binary_search_by(|n| n.as_slice().cmp(b.as_slice()))
                .is_ok()
        })
}

/// q162 C2 (C1 review L2, the SEAM-11 co-owner's floor condition; pure): whether `writer`'s write of `new` over `old` may
/// raise the record's `protocol_floor`: only up, the writer's own entry in `new` at least at the new floor, and every
/// member of `new` that may hold an ack ([`releasable`]: Joining, Active, Draining, Declared-seeded) too, so no binary
/// that would drop a field the new floor allows is left to write the record (each refuses a floor above its protocol).
#[must_use]
pub fn floor_raise_ok(old: &ClusterMembership, new: &ClusterMembership, writer: &[u8; 16]) -> bool {
    let floor = new.protocol_floor;
    floor > old.protocol_floor
        && new.member(writer).is_some_and(|m| m.protocol >= floor)
        && new
            .members
            .iter()
            .filter(|m| releasable(m.member_state()))
            .all(|m| m.protocol >= floor)
}

/// A state whose member may hold a one-sync ack, and so may be released (S6.23 M6a): Joining, Active, Draining or
/// Declared-seeded.
#[must_use]
pub fn releasable(s: MemberState) -> bool {
    matches!(
        s,
        MemberState::Joining
            | MemberState::Active
            | MemberState::Draining
            | MemberState::DeclaredSeeded
    )
}

/// S6.23 M6a (pure): `old` with `victim`'s entry released: Fenced at `fenced_at` (the generation of its MemberLease
/// row, 0 when it has none), its `instance_generation` raised to `fenced_at` when lower (a body rule), node and protocol
/// kept; and the cluster epoch + 1 (M8: a fence changes allocation eligibility). `None` when `victim` has no entry or
/// one in a state that is not [`releasable`], or at epoch overflow. q162 C: the victim's `windowless_acks`,
/// `pending_buckets` and `pending_all` are kept (its listed buckets stay refused until it returns, or until the list
/// expires, [`expired_list_record`]).
#[must_use]
pub fn released_record(
    old: &ClusterMembership,
    victim: &[u8; 16],
    fenced_at: u64,
) -> Option<ClusterMembership> {
    let mut next = old.clone();
    next.cluster_epoch = old.cluster_epoch.checked_add(1)?;
    let m = next
        .members
        .iter_mut()
        .find(|m| m.node.as_slice() == victim)?;
    if !releasable(m.member_state()) {
        return None;
    }
    m.state = MemberState::Fenced as i32;
    m.instance_generation = m.instance_generation.max(fenced_at);
    m.fenced_at_generation = fenced_at;
    Some(next)
}

/// M8's one non-own transition (security; S6.23 M6a): whether `writer` may replace `old` with `new` as the release of
/// `victim`. Allowed only when the writer is another member whose own entry is Joining or Active, and `new` is exactly
/// [`released_record`] of `old` for `victim` (at the `fenced_at_generation` `new` names; CP-019 checks that value against
/// the victim's lease row in the same transaction): every other entry byte-equal, the cluster epoch + 1, the floor and
/// `created_on_empty` kept.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` naming the rule broken (nothing is written).
pub fn check_release(
    old: &ClusterMembership,
    new: &ClusterMembership,
    writer: &[u8; 16],
    victim: &[u8; 16],
) -> Result<(), MdCodecError> {
    let deny = MdCodecError::ScopeViolation;
    if writer.iter().all(|b| *b == 0) || writer == victim {
        return Err(deny("a release by a zero writer or by the victim itself"));
    }
    if !old
        .member(writer)
        .is_some_and(|m| matches!(m.member_state(), MemberState::Joining | MemberState::Active))
    {
        return Err(deny("a release by a writer that is not a joined member"));
    }
    let fenced_at = new
        .member(victim)
        .ok_or(deny("a release that drops the victim"))?
        .fenced_at_generation;
    if released_record(old, victim, fenced_at).as_ref() != Some(new) {
        return Err(deny(
            "a release changes only the victim's entry, to Fenced, and the cluster epoch by one",
        ));
    }
    Ok(())
}

/// q163 = B (pure): `old` with the pending bucket list of `victim`'s Fenced entry expired: its `pending_buckets` and
/// `pending_all` cleared, and nothing else (no other entry, not its state, generations, protocol or windowless flag,
/// and no cluster-wide field; the epoch is unchanged: a Fenced member already lost its allocation eligibility at its
/// release). `None` when `victim` has no entry, or one that is not Fenced or lists nothing: a list expires at most once
/// per listing, so a retry finds nothing to expire.
#[must_use]
pub fn expired_list_record(
    old: &ClusterMembership,
    victim: &[u8; 16],
) -> Option<ClusterMembership> {
    let mut next = old.clone();
    let m = next
        .members
        .iter_mut()
        .find(|m| m.node.as_slice() == victim)?;
    if m.member_state() != MemberState::Fenced || !m.lists_pending() {
        return None;
    }
    m.pending_buckets.clear();
    m.pending_all = false;
    Some(next)
}

/// q163 = B, M8's second non-own transition (security): whether `writer` may replace `old` with `new` as the expiry of
/// `victim`'s pending bucket list. Allowed only when the writer is another member whose own entry is Active (a joined
/// survivor that passed the Active check, never a Joining, Fenced or declared one), and `new` is exactly
/// [`expired_list_record`] of `old` for `victim`.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` naming the rule broken (nothing is written).
pub fn check_list_expiry(
    old: &ClusterMembership,
    new: &ClusterMembership,
    writer: &[u8; 16],
    victim: &[u8; 16],
) -> Result<(), MdCodecError> {
    let deny = MdCodecError::ScopeViolation;
    if writer.iter().all(|b| *b == 0) || writer == victim {
        return Err(deny(
            "a list expiry by a zero writer or by the victim itself",
        ));
    }
    if !old
        .member(writer)
        .is_some_and(|m| m.member_state() == MemberState::Active)
    {
        return Err(deny(
            "a list expiry by a writer that is not an Active member",
        ));
    }
    if expired_list_record(old, victim).as_ref() != Some(new) {
        return Err(deny(
            "a list expiry clears only a Fenced entry's pending bucket list",
        ));
    }
    Ok(())
}

/// S6.23 M9-2b: the management operation on one node's entry (the registry rows `system.membership.members.declare`,
/// `.drain` and `.remove`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AdminOp {
    /// Add the node as [`MemberState::DeclaredApi`] ([`declared_record`]).
    Declare,
    /// Move the node's Active or Joining entry to Draining ([`drained_record`]).
    Drain,
    /// Move the node's Drained, Fenced or DeclaredApi entry to a Removed tombstone ([`removed_record`]).
    Remove,
}

/// S6.23 M9-2 (M9-2b: every [`AdminOp`]): what a management operation on `node` does to `old` (`None`: no record yet).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminStep {
    /// The record to write ([`declared_record`], [`drained_record`], [`removed_record`]).
    Write(ClusterMembership),
    /// `node` is already in the operation's target state: nothing changes.
    Unchanged,
    /// `node` has an entry in this other state, from which the operation does not move it: refused.
    OtherState(MemberState),
    /// Drain and remove: there is no record, or no entry for `node` (a declare never answers it).
    Absent,
    /// Drain (the SEAM-11 guard, R28 (e)): `node` is the record's last Active member, so draining it would leave the
    /// cluster with none: refused.
    LastActive,
    /// Remove (q162 C2, [`REMOVE_UNBLOCKS_LISTED_FENCED`] off): `node`'s entry is Fenced and still lists pending
    /// buckets (or `pending_all`): refused, so its listed buckets stay read-refused until it returns or its list
    /// expires (q163 = B, [`expired_list_record`]); after either, the remove is allowed.
    StillListed,
}

impl Member {
    /// A DeclaredApi entry for `node` (the management API's form: never ran, no generation, no protocol).
    #[must_use]
    pub fn declared_api(node: [u8; 16]) -> Self {
        Self {
            state: MemberState::DeclaredApi as i32,
            ..Self::seeded(node)
        }
    }
}

/// S6.23 M9-2 (pure): the declare of `node` over `old` ([`AdminStep`]). The cluster epoch is unchanged: a
/// DeclaredApi member never ran, so it changes no allocation eligibility (M8). A Removed node is `OtherState`: a
/// NodeId is never declared again (SEAM-11 §3.19: a new card gets a new NodeId).
#[must_use]
pub fn declared_record(old: Option<&ClusterMembership>, node: &[u8; 16]) -> AdminStep {
    let Some(old) = old else {
        return AdminStep::Write(ClusterMembership {
            cluster_epoch: 1,
            // SKEW-STALE-READ: a declared lone product node may still join windowless (no regression to two-sync)
            protocol_floor: WINDOWLESS_PROTOCOL,
            created_on_empty: false,
            members: vec![Member::declared_api(*node)],
        });
    };
    match old.member(node).map(Member::member_state) {
        Some(MemberState::DeclaredApi) => AdminStep::Unchanged,
        Some(s) => AdminStep::OtherState(s),
        None => {
            let mut next = old.clone();
            next.members.push(Member::declared_api(*node));
            AdminStep::Write(next)
        }
    }
}

/// S6.23 M9-2b (pure): the drain of `node` over `old`. From Active or Joining (both may hold acks): `old` with the
/// node's entry Draining (generation and protocol kept) and the cluster epoch + 1 (M8: a drain changes allocation
/// eligibility). Draining is `Unchanged`; no record or no entry is `Absent`; the record's only Active member is
/// `LastActive`; any other state (DeclaredApi, DeclaredSeeded, Drained, Fenced, Removed), or an epoch at its maximum,
/// is `OtherState`.
#[must_use]
pub fn drained_record(old: Option<&ClusterMembership>, node: &[u8; 16]) -> AdminStep {
    let Some(old) = old else {
        return AdminStep::Absent;
    };
    let Some(state) = old.member(node).map(Member::member_state) else {
        return AdminStep::Absent;
    };
    match state {
        MemberState::Draining => return AdminStep::Unchanged,
        MemberState::Active | MemberState::Joining => {}
        s => return AdminStep::OtherState(s),
    }
    // SEAM-11 INV-TOP-15: (R28 (e)) the cluster keeps an Active member: its last one is never drained
    let other_active = old
        .members
        .iter()
        .any(|m| m.node.as_slice() != node.as_slice() && m.member_state() == MemberState::Active);
    if state == MemberState::Active && !other_active {
        return AdminStep::LastActive;
    }
    let Some(epoch) = old.cluster_epoch.checked_add(1) else {
        return AdminStep::OtherState(state);
    };
    let mut next = old.clone();
    next.cluster_epoch = epoch;
    if let Some(m) = next.members.iter_mut().find(|m| m.node.as_slice() == node) {
        m.state = MemberState::Draining as i32;
    }
    AdminStep::Write(next)
}

/// S6.23 M9-2b (pure): the remove of `node` over `old`. From Drained, Fenced or DeclaredApi: `old` with the node's
/// entry a Removed tombstone (generation and protocol kept, `fenced_at_generation` 0 and, q162 C, no pending bucket
/// list: the body rules), the cluster
/// epoch unchanged (eligibility already changed at Draining or Fenced; a DeclaredApi entry never had any). Removed is
/// `Unchanged`; no record or no entry is `Absent`; Active, Joining, Draining and DeclaredSeeded (UNKNOWN: it may be a
/// process from before the protocol) are `OtherState`. q162 C2: a Fenced entry that still lists pending buckets is
/// `StillListed` while [`REMOVE_UNBLOCKS_LISTED_FENCED`] is off (the default, kept by q163 = B: the list expires on its
/// own after `membership.unblock_after_ms`, audited, and the remove is allowed from then on).
#[must_use]
pub fn removed_record(old: Option<&ClusterMembership>, node: &[u8; 16]) -> AdminStep {
    let Some(old) = old else {
        return AdminStep::Absent;
    };
    let entry = old.member(node);
    // q162 C2 (C1 review M2): a released member's kept list is where its acked, unpublished writes are; removing it
    // would unblock those buckets on every member with no record of the loss (q163 = B: only the audited list expiry
    // unblocks them, after its timeout)
    if !REMOVE_UNBLOCKS_LISTED_FENCED
        && entry.is_some_and(|m| m.member_state() == MemberState::Fenced && m.lists_pending())
    {
        return AdminStep::StillListed;
    }
    match entry.map(Member::member_state) {
        None => AdminStep::Absent,
        Some(MemberState::Removed) => AdminStep::Unchanged,
        Some(MemberState::Drained | MemberState::Fenced | MemberState::DeclaredApi) => {
            let mut next = old.clone();
            if let Some(m) = next.members.iter_mut().find(|m| m.node.as_slice() == node) {
                m.state = MemberState::Removed as i32;
                m.fenced_at_generation = 0;
                // q162 C: a Removed tombstone lists nothing (a body rule)
                m.pending_buckets.clear();
                m.pending_all = false;
            }
            AdminStep::Write(next)
        }
        Some(s) => AdminStep::OtherState(s),
    }
}

/// S6.23 M9-2b: the step of `op` on `node` over `old` ([`declared_record`], [`drained_record`], [`removed_record`]).
#[must_use]
pub fn admin_record(op: AdminOp, old: Option<&ClusterMembership>, node: &[u8; 16]) -> AdminStep {
    match op {
        AdminOp::Declare => declared_record(old, node),
        AdminOp::Drain => drained_record(old, node),
        AdminOp::Remove => removed_record(old, node),
    }
}

/// S6.23 M9-2, M8's management rule (security; M9-2b: op-exact): whether a cluster administrator's `op` on `node` may
/// replace `old` (`None`: the record is created) with `new`. CP-019 runs it inside its pessimistic transaction, on the
/// stored record it read locked. `new` must be exactly, byte for byte, the record [`admin_record`] writes for `op` on
/// `node` over `old` (as [`check_release`] checks against [`released_record`]): no other entry, generation or
/// cluster-wide field moves, the epoch moves by exactly the operation's step, and nothing is written where the step is
/// not a write.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` naming the rule broken (nothing is written).
pub fn check_admin_change(
    old: Option<&ClusterMembership>,
    new: &ClusterMembership,
    op: AdminOp,
    node: &[u8; 16],
) -> Result<(), MdCodecError> {
    match admin_record(op, old, node) {
        AdminStep::Write(w) if w == *new => Ok(()),
        AdminStep::Write(_) => Err(MdCodecError::ScopeViolation(
            "a management change other than its operation's one step on its node",
        )),
        _ => Err(MdCodecError::ScopeViolation(
            "a management write where its operation changes nothing",
        )),
    }
}

/// q162 C (C1): what adding a bucket to a member's own pending list does ([`with_pending_bucket`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PendingStep {
    /// The record to write: the bucket inserted in order into the writer's own list.
    Added(ClusterMembership),
    /// The bucket is already listed, or the entry already has `pending_all`: nothing changes.
    Unchanged,
    /// The list is full ([`PENDING_BUCKETS_MAX`]): the record to write has the entry's `pending_all` set and its list
    /// cleared (every bucket counts as listed).
    Overflow(ClusterMembership),
    /// Not allowed: the record's floor is below [`PENDING_LIST_PROTOCOL`], the node has no entry, its entry declares no
    /// windowless acks or is not in an own state (Joining, Active, Draining, Drained), or the bucket is zero.
    Refused,
}

/// q162 C (C1, pure): `old` with `bucket` added to `node`'s OWN pending list ([`PendingStep`]): insert only, kept sorted
/// and unique, no other entry and no cluster-wide field touched. The only way a list grows; CP-019's
/// `add_pending_bucket` runs it inside its transaction over the record it read locked.
#[must_use]
pub fn with_pending_bucket(
    old: &ClusterMembership,
    node: &[u8; 16],
    bucket: &[u8; 16],
) -> PendingStep {
    if old.protocol_floor < PENDING_LIST_PROTOCOL || bucket.iter().all(|b| *b == 0) {
        return PendingStep::Refused;
    }
    let Some(m) = old.member(node) else {
        return PendingStep::Refused;
    };
    if !m.windowless_acks || !m.member_state().own() {
        return PendingStep::Refused;
    }
    if m.pending_all {
        return PendingStep::Unchanged;
    }
    let Err(at) = m
        .pending_buckets
        .binary_search_by(|b| b.as_slice().cmp(bucket.as_slice()))
    else {
        return PendingStep::Unchanged;
    };
    let full = m.pending_buckets.len() >= PENDING_BUCKETS_MAX;
    let mut next = old.clone();
    let Some(e) = next.members.iter_mut().find(|e| e.node.as_slice() == node) else {
        return PendingStep::Refused;
    };
    if full {
        e.pending_buckets.clear();
        e.pending_all = true;
        PendingStep::Overflow(next)
    } else {
        e.pending_buckets.insert(at, bucket.to_vec());
        PendingStep::Added(next)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
    use super::*;

    const X: [u8; 16] = [0x58; 16];
    const Y: [u8; 16] = [0x59; 16];
    const Z: [u8; 16] = [0x5A; 16];

    /// S6.23 M9-1, the SEAM-03 owner's D3-a condition 2 (ii): neither member family has a `Record` impl, so no
    /// MetadataScope transaction can build their keys.
    #[test]
    fn s623_m9_member_families_have_no_record_impl() {
        for (name, src) in [
            (
                "cluster_membership.rs",
                include_str!("cluster_membership.rs"),
            ),
            ("member_lease.rs", include_str!("member_lease.rs")),
            (
                "node_md_capabilities.rs",
                include_str!("node_md_capabilities.rs"),
            ),
        ] {
            let found = src.lines().any(|l| {
                let l = l.trim_start();
                l.starts_with("impl") && l.contains(" Record for ")
            });
            assert!(!found, "{name} gained a Record impl");
        }
    }

    fn joining(node: [u8; 16], generation: u64) -> Member {
        Member {
            node: node.to_vec(),
            state: MemberState::Joining as i32,
            instance_generation: generation,
            protocol: 1,
            fenced_at_generation: 0,
            windowless_acks: false,
            pending_buckets: Vec::new(),
            pending_all: false,
        }
    }

    fn record(members: Vec<Member>) -> ClusterMembership {
        ClusterMembership {
            cluster_epoch: 1,
            protocol_floor: 1,
            created_on_empty: true,
            members,
        }
    }

    /// Round trip through the key and value codec; DENY each body rule once (state 0, an unknown state, a duplicate
    /// node, a zero or short id, more than 256 members, an unknown field, zero epoch or floor, a declared entry with a
    /// generation, a running entry without one, a fence on a non-Fenced entry or above the generation), refused by the
    /// writer and by the reader of the same bytes.
    #[test]
    fn s623_m2_membership_round_trips_and_its_rules_are_refused() {
        let ok = record(vec![Member::seeded(Y), joining(X, 3)]);
        let key = cluster_membership_key().unwrap();
        assert_eq!(key, vec![0x01, 0x10, FAMILY_CLUSTER_MEMBERSHIP]);
        let v = encode_cluster_membership(&key, &ok, 5).unwrap();
        assert_eq!(
            decode_cluster_membership(&key, &v).unwrap(),
            (ok.clone(), 5)
        );
        let mut fenced = ok.clone();
        fenced.members[1].state = MemberState::Fenced as i32;
        fenced.members[1].fenced_at_generation = 3;
        assert!(encode_body(&fenced).is_ok());
        let mut bad_rows = Vec::new();
        for edit in [
            (|r: &mut ClusterMembership| r.members[0].state = 0) as fn(&mut ClusterMembership),
            |r| r.members[0].state = 9,
            |r| r.members[1].node = Y.to_vec(),
            |r| r.members[0].node = vec![0; 16],
            |r| r.members[0].node = vec![0x59; 15],
            |r| {
                r.members = (0..=MEMBERS_MAX)
                    .map(|i| {
                        let mut n = [1u8; 16];
                        n[..8].copy_from_slice(&(i as u64).to_be_bytes());
                        Member::seeded(n)
                    })
                    .collect();
            },
            |r| r.cluster_epoch = 0,
            |r| r.protocol_floor = 0,
            |r| r.members[0].instance_generation = 1,
            |r| r.members[1].protocol = 0,
            |r| r.members[1].instance_generation = 0,
            |r| r.members[1].fenced_at_generation = 1,
            |r| {
                r.members[1].state = MemberState::Fenced as i32;
                r.members[1].fenced_at_generation = 4;
            },
            // S6.23 M9-2b (the SEAM-03 owner's condition 1b): a Removed tombstone names no fence
            |r| {
                r.members[1].state = MemberState::Removed as i32;
                r.members[1].fenced_at_generation = 1;
            },
        ] {
            let mut r = ok.clone();
            edit(&mut r);
            bad_rows.push(r);
        }
        for r in bad_rows {
            assert!(encode_body(&r).is_err(), "{r:?}");
            assert!(decode_body::<ClusterMembership>(&prost::Message::encode_to_vec(&r)).is_err());
        }
        // exactly 256 members is allowed
        let mut full = ok.clone();
        full.members = (0..MEMBERS_MAX)
            .map(|i| {
                let mut n = [1u8; 16];
                n[..8].copy_from_slice(&(i as u64).to_be_bytes());
                Member::seeded(n)
            })
            .collect();
        assert!(encode_body(&full).is_ok());
        // S6.23 M9-2b, condition 1b on the stored value: a Removed tombstone with a fence is refused by the writer, and
        // the same bytes (built past the writer) by the reader, MD_VALUE_MALFORMED; with no fence it round-trips
        let mut tomb = ok.clone();
        tomb.members[1].state = MemberState::Removed as i32;
        let v = encode_cluster_membership(&key, &tomb, 6).unwrap();
        assert_eq!(
            decode_cluster_membership(&key, &v).unwrap(),
            (tomb.clone(), 6)
        );
        tomb.members[1].fenced_at_generation = 2;
        assert!(matches!(
            encode_cluster_membership(&key, &tomb, 6),
            Err(MdCodecError::ValueMalformed(_))
        ));
        let (kh, _) = read_header(&key).unwrap();
        let header = decode_value(&kh, &v, &[]).unwrap().header;
        let forged = encode_value(&kh, &header, &prost::Message::encode_to_vec(&tomb)).unwrap();
        assert!(matches!(
            decode_cluster_membership(&key, &forged),
            Err(MdCodecError::ValueMalformed(_))
        ));
        // DENY (R4): an unknown field is refused, never stripped
        let mut bytes = encode_body(&ok).unwrap();
        bytes.extend_from_slice(&[0x28, 0x01]);
        assert!(decode_body::<ClusterMembership>(&bytes).is_err());
        // DENY: another infrastructure family's key, and a key with a tuple
        let mut other = key.clone();
        other[2] = 0x21;
        assert!(encode_cluster_membership(&other, &ok, 1).is_err());
        assert!(decode_cluster_membership(&other, &v).is_err());
        let mut long = key.clone();
        long.push(0);
        assert!(decode_cluster_membership(&long, &v).is_err());
    }

    fn denied(old: Option<&ClusterMembership>, new: &ClusterMembership, writer: [u8; 16]) -> bool {
        matches!(
            check_own_change(old, new, &writer),
            Err(MdCodecError::ScopeViolation(_))
        )
    }

    /// M8 DENY (security): node X rewriting node Y's entry is refused whatever it changes (state, generation,
    /// protocol, a fence, the entry's removal), and so is adding a third node's entry, a change of a cluster-wide field,
    /// X removing its own entry, X writing a state it may not write on itself (Fenced, Removed, Declared), X leaving
    /// Fenced, X lowering its generation, and a record created with another member not Declared-seeded.
    #[test]
    fn s623_m8_deny_a_writer_changing_another_members_entry() {
        let old = record(vec![joining(X, 2), joining(Y, 4), Member::seeded(Z)]);
        let mut cases: Vec<(&str, ClusterMembership)> = Vec::new();
        let mut c = old.clone();
        c.members[1].state = MemberState::Active as i32;
        cases.push(("Y's state", c));
        let mut c = old.clone();
        c.members[1].instance_generation = 5;
        cases.push(("Y's generation", c));
        let mut c = old.clone();
        c.members[1].protocol = 2;
        cases.push(("Y's protocol", c));
        let mut c = old.clone();
        c.members[1].state = MemberState::Fenced as i32;
        c.members[1].fenced_at_generation = 4;
        cases.push(("Y fenced", c));
        let mut c = old.clone();
        c.members.remove(1);
        cases.push(("Y removed", c));
        let mut c = old.clone();
        c.members[2] = joining(Z, 1);
        cases.push(("Z's seeded entry joined by X", c));
        let mut c = old.clone();
        c.members.push(Member::seeded([0x77; 16]));
        cases.push(("a new member added by X", c));
        let mut c = old.clone();
        c.cluster_epoch = 2;
        cases.push(("cluster_epoch", c));
        let mut c = old.clone();
        c.protocol_floor = 2;
        cases.push(("protocol_floor", c));
        let mut c = old.clone();
        c.created_on_empty = false;
        cases.push(("created_on_empty", c));
        let mut c = old.clone();
        c.members.remove(0);
        cases.push(("X removed itself", c));
        let mut c = old.clone();
        c.members[0].state = MemberState::Removed as i32;
        cases.push(("X marked itself Removed", c));
        let mut c = old.clone();
        c.members[0] = Member::seeded(X);
        cases.push(("X back to Declared", c));
        let mut c = old.clone();
        c.members[0].instance_generation = 1;
        cases.push(("X lowered its generation", c));
        for (what, new) in &cases {
            assert!(denied(Some(&old), new, X), "{what}");
        }
        // DENY: a fenced member never rewrites itself back to Joining at its fenced generation, nor to Active or Draining
        // at a new one (S6.23 M6a: only Joining at a new generation, the ALLOW test)
        let mut fenced = old.clone();
        fenced.members[0].state = MemberState::Fenced as i32;
        fenced.members[0].fenced_at_generation = 2;
        for (state, generation) in [
            (MemberState::Joining, 2),
            (MemberState::Active, 3),
            (MemberState::Draining, 3),
        ] {
            let mut back = fenced.clone();
            back.members[0] = joining(X, generation);
            back.members[0].state = state as i32;
            assert!(denied(Some(&fenced), &back, X), "{state:?} {generation}");
        }
        // DENY: creation with another member already Joining, or with the creator's own entry Fenced
        assert!(denied(None, &record(vec![joining(X, 1), joining(Y, 1)]), X));
        let mut own_fenced = record(vec![Member::seeded(Y), joining(X, 1)]);
        own_fenced.members[1].state = MemberState::Fenced as i32;
        assert!(denied(None, &own_fenced, X));
        // DENY: a zero writer
        assert!(denied(Some(&old), &old, [0; 16]));
    }

    /// M8 ALLOW: X adds its own entry, moves it among its own states, bumps its generation and protocol, creates the
    /// record from the seed (every other member Declared-seeded, its own entry seeded or Joining); an unchanged record
    /// is allowed too (an idempotent retry).
    #[test]
    fn s623_m8_allow_a_writer_changing_its_own_entry() {
        let seed = record(vec![Member::seeded(X), Member::seeded(Y)]);
        assert!(check_own_change(None, &seed, &X).is_ok());
        let created = record(vec![joining(X, 1), Member::seeded(Y)]);
        assert!(check_own_change(None, &created, &X).is_ok());
        // X joins over its seeded entry
        assert!(check_own_change(Some(&seed), &created, &X).is_ok());
        // a node absent from the seed adds itself Joining
        let mut added = created.clone();
        added.members.push(joining(Z, 1));
        assert!(check_own_change(Some(&created), &added, &Z).is_ok());
        // X's restart: the next generation, a newer protocol, Active, Joining again
        let mut next = created.clone();
        next.members[0] = joining(X, 2);
        next.members[0].protocol = 2;
        assert!(check_own_change(Some(&created), &next, &X).is_ok());
        for s in [MemberState::Active, MemberState::Joining] {
            let mut moved = next.clone();
            moved.members[0].state = s as i32;
            assert!(check_own_change(Some(&next), &moved, &X).is_ok(), "{s:?}");
        }
        // S6.23 M9-2b: over an administrator's Draining, X keeps Draining across a restart (same or a higher
        // generation) and finishes it Drained; over Drained, it keeps Drained at a higher generation
        let mut draining = next.clone();
        draining.members[0].state = MemberState::Draining as i32;
        for (state, generation) in [
            (MemberState::Draining, 2),
            (MemberState::Draining, 3),
            (MemberState::Drained, 2),
            (MemberState::Drained, 4),
        ] {
            let mut moved = draining.clone();
            moved.members[0].state = state as i32;
            moved.members[0].instance_generation = generation;
            assert!(
                check_own_change(Some(&draining), &moved, &X).is_ok(),
                "{state:?} {generation}"
            );
        }
        let mut drained = draining.clone();
        drained.members[0].state = MemberState::Drained as i32;
        let mut restarted = drained.clone();
        restarted.members[0].instance_generation = 3;
        assert!(check_own_change(Some(&drained), &restarted, &X).is_ok());
        assert!(check_own_change(Some(&next), &next, &Y).is_ok());
        // S6.23 M6a: a released member rejoins Joining at a new generation (a never-booted seed's fence names 0)
        let mut fenced = next.clone();
        fenced.members[0] = released_entry_of(&next.members[0], 2);
        let mut back = fenced.clone();
        back.members[0] = joining(X, 3);
        assert!(check_own_change(Some(&fenced), &back, &X).is_ok());
        let seed = record(vec![Member::seeded(Y), joining(X, 1)]);
        let released = released_record(&seed, &Y, 0).unwrap();
        let mut rejoined = released.clone();
        rejoined.members[0] = joining(Y, 1);
        assert!(check_own_change(Some(&released), &rejoined, &Y).is_ok());
    }

    fn released_entry_of(m: &Member, fenced_at: u64) -> Member {
        let mut r = m.clone();
        r.state = MemberState::Fenced as i32;
        r.instance_generation = r.instance_generation.max(fenced_at);
        r.fenced_at_generation = fenced_at;
        r
    }

    /// S6.23 M6a, M8's release transition. ALLOW: a joined X (Joining or Active) fences Y (Joining, Active, Draining or
    /// Declared-seeded) at Y's lease generation, or at 0 with no lease row, with the epoch + 1; the result passes the body
    /// rules (a declared entry's generation raised to its lease's).
    #[test]
    fn s623_m6a_m8_allow_a_release_of_another_member() {
        for (x_state, y) in [
            (MemberState::Active, joining(Y, 4)),
            (MemberState::Joining, Member::seeded(Y)),
        ] {
            let mut old = record(vec![joining(X, 2), y.clone(), Member::seeded(Z)]);
            old.members[0].state = x_state as i32;
            for fenced_at in [0, 4, 6] {
                let new = released_record(&old, &Y, fenced_at).unwrap();
                assert!(check_release(&old, &new, &X, &Y).is_ok(), "{fenced_at}");
                assert_eq!(new.cluster_epoch, 2);
                assert_eq!(new.members[1], released_entry_of(&y, fenced_at));
                assert!(encode_body(&new).is_ok());
            }
        }
    }

    /// S6.23 M6a, M8 DENY (security): a release that changes anything but the victim's entry to Fenced and the epoch by
    /// one is refused: another field of the victim (protocol, node), a third member's entry, no epoch bump or a bump of
    /// two, the floor or `created_on_empty`, a Fenced victim with another state; and so is a release by the victim itself,
    /// by a writer not Joining or Active (Declared, Fenced), of an entry already Fenced, Removed or Drained, and the
    /// release form through the own-entry rule (another member's entry is never fenced there).
    #[test]
    fn s623_m6a_m8_deny_a_release_changing_anything_else() {
        let old = record(vec![joining(X, 2), joining(Y, 4), Member::seeded(Z)]);
        let ok = released_record(&old, &Y, 4).unwrap();
        let mut cases: Vec<(&str, ClusterMembership)> = Vec::new();
        let mut c = ok.clone();
        c.members[1].protocol = 2;
        cases.push(("victim protocol", c));
        let mut c = ok.clone();
        c.members[2] = joining(Z, 1);
        cases.push(("third member", c));
        let mut c = ok.clone();
        c.cluster_epoch = 1;
        cases.push(("no epoch bump", c));
        let mut c = ok.clone();
        c.cluster_epoch = 3;
        cases.push(("epoch + 2", c));
        let mut c = ok.clone();
        c.protocol_floor = 2;
        cases.push(("floor", c));
        let mut c = ok.clone();
        c.created_on_empty = false;
        cases.push(("created_on_empty", c));
        let mut c = ok.clone();
        c.members[1].state = MemberState::Removed as i32;
        cases.push(("Removed, not Fenced", c));
        let mut c = ok.clone();
        c.members.remove(1);
        cases.push(("victim dropped", c));
        for (what, new) in &cases {
            assert!(
                matches!(
                    check_release(&old, new, &X, &Y),
                    Err(MdCodecError::ScopeViolation(_))
                ),
                "{what}"
            );
        }
        // DENY: by the victim, by a zero writer, by a Declared or Fenced writer
        assert!(check_release(&old, &ok, &Y, &Y).is_err());
        assert!(check_release(&old, &ok, &[0; 16], &Y).is_err());
        let z_rel = released_record(&old, &X, 2).unwrap();
        assert!(check_release(&old, &z_rel, &Z, &X).is_err());
        let fenced_x = released_record(&old, &X, 2).unwrap();
        let y_by_fenced = released_record(&fenced_x, &Y, 4).unwrap();
        assert!(check_release(&fenced_x, &y_by_fenced, &X, &Y).is_err());
        // DENY: an entry already Fenced, or Removed or Drained, is not releasable
        for s in [
            MemberState::Fenced,
            MemberState::Removed,
            MemberState::Drained,
        ] {
            let mut o = old.clone();
            o.members[1].state = s as i32;
            assert!(released_record(&o, &Y, 4).is_none(), "{s:?}");
        }
        // DENY: the release form through the own-entry rule
        assert!(denied(Some(&old), &ok, X));
    }

    /// S6.23 M9-2 ALLOW: with no record, a declare creates one (epoch 1, floor [`WINDOWLESS_PROTOCOL`] since
    /// SKEW-STALE-READ, so a declared lone product node may still join windowless; not created on empty) holding only
    /// the node as DeclaredApi; over a record it appends the node and nothing else moves; a node already DeclaredApi is
    /// `Unchanged`; one in any other state is `OtherState`. Every `Write` passes [`check_admin_change`] and the body
    /// rules.
    #[test]
    fn s623_m9_2_a_declare_adds_one_declared_api_entry() {
        let AdminStep::Write(created) = declared_record(None, &Z) else {
            panic!("no record: a write")
        };
        assert_eq!(
            created,
            ClusterMembership {
                cluster_epoch: 1,
                protocol_floor: WINDOWLESS_PROTOCOL,
                created_on_empty: false,
                members: vec![Member::declared_api(Z)],
            }
        );
        check_admin_change(None, &created, AdminOp::Declare, &Z).unwrap();
        created.check().unwrap();
        let old = ClusterMembership {
            cluster_epoch: 3,
            protocol_floor: 1,
            created_on_empty: true,
            members: vec![joining(X, 1), Member::seeded(Y)],
        };
        let AdminStep::Write(next) = declared_record(Some(&old), &Z) else {
            panic!("an absent node: a write")
        };
        assert_eq!(next.members.len(), 3);
        assert_eq!(&next.members[..2], &old.members[..]);
        assert_eq!(next.members[2], Member::declared_api(Z));
        assert_eq!(
            (
                next.cluster_epoch,
                next.protocol_floor,
                next.created_on_empty
            ),
            (3, 1, true)
        );
        check_admin_change(Some(&old), &next, AdminOp::Declare, &Z).unwrap();
        assert_eq!(declared_record(Some(&next), &Z), AdminStep::Unchanged);
        assert_eq!(
            declared_record(Some(&old), &X),
            AdminStep::OtherState(MemberState::Joining)
        );
        assert_eq!(
            declared_record(Some(&old), &Y),
            AdminStep::OtherState(MemberState::DeclaredSeeded)
        );
    }

    /// S6.23 M9-2 DENY (security): the management rule refuses a change to another entry's state or generation, an
    /// entry's removal, a cluster-wide field's change, an added entry that is not DeclaredApi (or carries a generation),
    /// and a created record with other cluster-wide fields or a non-DeclaredApi member. A node writing DeclaredApi on its
    /// own entry is refused by the own-entry rule (DeclaredApi is not an own state, M8).
    #[test]
    fn s623_m9_2_the_admin_rule_adds_declared_api_entries_only() {
        let admin_denied = |old: Option<&ClusterMembership>, new: &ClusterMembership| {
            matches!(
                check_admin_change(old, new, AdminOp::Declare, &Z),
                Err(MdCodecError::ScopeViolation(_))
            )
        };
        let old = ClusterMembership {
            cluster_epoch: 3,
            protocol_floor: 1,
            created_on_empty: false,
            members: vec![joining(X, 2), joining(Y, 4)],
        };
        let mut other_state = old.clone();
        other_state.members[1].state = MemberState::Fenced as i32;
        let mut other_generation = old.clone();
        other_generation.members[0].instance_generation = 3;
        let mut removed = old.clone();
        removed.members.pop();
        let mut epoch = old.clone();
        epoch.cluster_epoch = 4;
        let mut floor = old.clone();
        floor.protocol_floor = 2;
        let mut empty = old.clone();
        empty.created_on_empty = true;
        let mut added_joining = old.clone();
        added_joining.members.push(joining(Z, 1));
        let mut added_seeded = old.clone();
        added_seeded.members.push(Member::seeded(Z));
        let mut added_with_generation = old.clone();
        added_with_generation.members.push(Member {
            instance_generation: 1,
            ..Member::declared_api(Z)
        });
        for (what, new) in [
            ("another entry's state", &other_state),
            ("another entry's generation", &other_generation),
            ("an entry removed", &removed),
            ("the cluster epoch", &epoch),
            ("the protocol floor", &floor),
            ("created_on_empty", &empty),
            ("an added Joining entry", &added_joining),
            ("an added Declared-seeded entry", &added_seeded),
            ("an added entry with a generation", &added_with_generation),
        ] {
            assert!(admin_denied(Some(&old), new), "{what}");
        }
        let created = |epoch: u64, floor: u32, on_empty: bool, m: Member| ClusterMembership {
            cluster_epoch: epoch,
            protocol_floor: floor,
            created_on_empty: on_empty,
            members: vec![m],
        };
        for (what, new) in [
            // SKEW-STALE-READ: a declare creates at floor 2 (WINDOWLESS_PROTOCOL), so floor 1 and floor 3 are the
            // off-by-one shapes now
            ("epoch 2", created(2, 2, false, Member::declared_api(Z))),
            ("floor 1", created(1, 1, false, Member::declared_api(Z))),
            ("floor 3", created(1, 3, false, Member::declared_api(Z))),
            (
                "created on empty",
                created(1, 2, true, Member::declared_api(Z)),
            ),
            ("a seeded member", created(1, 2, false, Member::seeded(Z))),
        ] {
            assert!(admin_denied(None, &new), "creation with {what}");
        }
        // PRESERVE: the one admitted shape
        let mut ok = old.clone();
        ok.members.push(Member::declared_api(Z));
        assert!(check_admin_change(Some(&old), &ok, AdminOp::Declare, &Z).is_ok());
        // DENY (M9-2b, op-exact): the same declare named as another node, or as a drain or remove
        assert!(admin_denied_as(Some(&old), &ok, AdminOp::Declare, X));
        assert!(admin_denied_as(Some(&old), &ok, AdminOp::Drain, Z));
        assert!(admin_denied_as(Some(&old), &ok, AdminOp::Remove, Z));
        // DENY: a node declaring itself DeclaredApi through its own-entry write (M8: not an own state)
        assert!(denied(Some(&old), &ok, Z));
        assert!(denied(
            None,
            &created(1, 1, false, Member::declared_api(Z)),
            Z
        ));
    }

    fn admin_denied_as(
        old: Option<&ClusterMembership>,
        new: &ClusterMembership,
        op: AdminOp,
        node: [u8; 16],
    ) -> bool {
        matches!(
            check_admin_change(old, new, op, &node),
            Err(MdCodecError::ScopeViolation(_))
        )
    }

    fn in_state(m: Member, s: MemberState) -> Member {
        Member {
            state: s as i32,
            ..m
        }
    }

    /// S6.23 M9-2b ALLOW (CT-MD-04 style): a drain moves an Active or Joining entry to Draining (generation and
    /// protocol kept) with the epoch + 1 and nothing else; a remove moves a Drained, Fenced (its fence zeroed) or
    /// DeclaredApi entry to Removed with the epoch unchanged; each write passes [`check_admin_change`] for its own op
    /// and node and the body rules. No-ops: Draining on drain and Removed on remove are `Unchanged`.
    #[test]
    fn s623_m9_2b_drain_and_remove_move_one_entry() {
        let active_x = in_state(joining(X, 2), MemberState::Active);
        for y in [in_state(joining(Y, 4), MemberState::Active), joining(Y, 4)] {
            let old = ClusterMembership {
                cluster_epoch: 5,
                protocol_floor: 1,
                created_on_empty: false,
                members: vec![active_x.clone(), y.clone(), Member::declared_api(Z)],
            };
            let AdminStep::Write(new) = drained_record(Some(&old), &Y) else {
                panic!("drain of {y:?}: a write")
            };
            assert_eq!(new.cluster_epoch, 6);
            assert_eq!(new.members[1], in_state(y.clone(), MemberState::Draining));
            assert_eq!(new.members[0], old.members[0]);
            assert_eq!(new.members[2], old.members[2]);
            check_admin_change(Some(&old), &new, AdminOp::Drain, &Y).unwrap();
            new.check().unwrap();
            assert_eq!(drained_record(Some(&new), &Y), AdminStep::Unchanged);
        }
        let mut fenced = in_state(joining(Y, 4), MemberState::Fenced);
        fenced.fenced_at_generation = 3;
        for y in [
            in_state(joining(Y, 4), MemberState::Drained),
            fenced,
            Member::declared_api(Y),
        ] {
            let old = record(vec![active_x.clone(), y.clone()]);
            let AdminStep::Write(new) = removed_record(Some(&old), &Y) else {
                panic!("remove of {y:?}: a write")
            };
            assert_eq!(new.cluster_epoch, old.cluster_epoch);
            let mut want = in_state(y.clone(), MemberState::Removed);
            want.fenced_at_generation = 0;
            assert_eq!(new.members[1], want);
            assert_eq!(new.members[0], old.members[0]);
            check_admin_change(Some(&old), &new, AdminOp::Remove, &Y).unwrap();
            new.check().unwrap();
            assert_eq!(removed_record(Some(&new), &Y), AdminStep::Unchanged);
        }
    }

    /// S6.23 M9-2b DENY: drain refuses DeclaredApi, DeclaredSeeded, Drained, Fenced and Removed (`OtherState`); remove
    /// refuses Active, Joining, Draining and DeclaredSeeded; both answer `Absent` for no record or no entry; and a
    /// declare of a Removed node is `OtherState` (Removed is terminal). Nothing is a write, so [`check_admin_change`]
    /// refuses any `new` for them.
    #[test]
    fn s623_m9_2b_drain_and_remove_refuse_the_other_states() {
        let base = |y: Member| {
            record(vec![
                in_state(joining(X, 2), MemberState::Active),
                y,
                in_state(joining(Z, 1), MemberState::Active),
            ])
        };
        let mut fenced = in_state(joining(Y, 4), MemberState::Fenced);
        fenced.fenced_at_generation = 4;
        for y in [
            Member::declared_api(Y),
            Member::seeded(Y),
            in_state(joining(Y, 4), MemberState::Drained),
            fenced,
            in_state(joining(Y, 4), MemberState::Removed),
        ] {
            let old = base(y.clone());
            assert_eq!(
                drained_record(Some(&old), &Y),
                AdminStep::OtherState(y.member_state()),
                "drain of {y:?}"
            );
            let mut forced = old.clone();
            forced.members[1].state = MemberState::Draining as i32;
            forced.cluster_epoch += 1;
            assert!(admin_denied_as(Some(&old), &forced, AdminOp::Drain, Y));
        }
        for y in [
            in_state(joining(Y, 4), MemberState::Active),
            joining(Y, 4),
            in_state(joining(Y, 4), MemberState::Draining),
            Member::seeded(Y),
        ] {
            let old = base(y.clone());
            assert_eq!(
                removed_record(Some(&old), &Y),
                AdminStep::OtherState(y.member_state()),
                "remove of {y:?}"
            );
            let mut forced = old.clone();
            forced.members[1].state = MemberState::Removed as i32;
            assert!(admin_denied_as(Some(&old), &forced, AdminOp::Remove, Y));
        }
        let old = base(joining(Y, 4));
        let other = [0x77; 16];
        for op in [AdminOp::Drain, AdminOp::Remove] {
            assert_eq!(admin_record(op, None, &Y), AdminStep::Absent, "{op:?}");
            assert_eq!(
                admin_record(op, Some(&old), &other),
                AdminStep::Absent,
                "{op:?}"
            );
        }
        let removed = base(in_state(joining(Y, 4), MemberState::Removed));
        assert_eq!(
            declared_record(Some(&removed), &Y),
            AdminStep::OtherState(MemberState::Removed)
        );
    }

    /// S6.23 M9-2b DENY (CT-MD-04 style, security): a hand-built `new` that is not the operation's one step is
    /// `MD_SCOPE_VIOLATION`: a drain that also moves another entry, moves the epoch by 2 or by 0, or changes the
    /// drained entry's generation; a remove that bumps the epoch, keeps a fence or moves another entry.
    #[test]
    fn s623_m9_2b_a_hand_built_change_beyond_the_step_is_refused() {
        let old = record(vec![
            in_state(joining(X, 2), MemberState::Active),
            in_state(joining(Y, 4), MemberState::Active),
            joining(Z, 1),
        ]);
        let AdminStep::Write(ok) = drained_record(Some(&old), &Y) else {
            panic!("a write")
        };
        let mut cases = Vec::new();
        let mut c = ok.clone();
        c.members[2].state = MemberState::Active as i32;
        cases.push(("another entry", c));
        let mut c = ok.clone();
        c.cluster_epoch += 1;
        cases.push(("epoch + 2", c));
        let mut c = ok.clone();
        c.cluster_epoch = old.cluster_epoch;
        cases.push(("epoch + 0", c));
        let mut c = ok.clone();
        c.members[1].instance_generation = 5;
        cases.push(("drained entry's generation", c));
        let mut c = ok.clone();
        c.members[0].state = MemberState::Draining as i32;
        cases.push(("a second drain", c));
        for (what, new) in &cases {
            assert!(
                admin_denied_as(Some(&old), new, AdminOp::Drain, Y),
                "{what}"
            );
        }
        let mut fenced = in_state(joining(Y, 4), MemberState::Fenced);
        fenced.fenced_at_generation = 4;
        let old = record(vec![in_state(joining(X, 2), MemberState::Active), fenced]);
        let AdminStep::Write(ok) = removed_record(Some(&old), &Y) else {
            panic!("a write")
        };
        let mut c = ok.clone();
        c.cluster_epoch += 1;
        assert!(admin_denied_as(Some(&old), &c, AdminOp::Remove, Y));
        let mut c = ok.clone();
        c.members[1].fenced_at_generation = 4;
        assert!(admin_denied_as(Some(&old), &c, AdminOp::Remove, Y));
        let mut c = ok.clone();
        c.members[0].state = MemberState::Removed as i32;
        assert!(admin_denied_as(Some(&old), &c, AdminOp::Remove, Y));
        // the exact steps pass
        assert!(check_admin_change(Some(&old), &ok, AdminOp::Remove, &Y).is_ok());
    }

    /// S6.23 M9-2b, the SEAM-11 guard (R28 (e)). DENY: draining the record's only Active member is `LastActive`
    /// (Joining members do not count). ALLOW: with another Active member it drains. The race at the pure level: two
    /// drains of the last two Active members, applied in either order over the record each read after the other
    /// committed (CP-019's pessimistic lock serialises them), pass exactly once; the second is `LastActive`.
    #[test]
    fn s623_m9_2b_the_last_active_member_is_never_drained() {
        let lone = record(vec![
            in_state(joining(X, 2), MemberState::Active),
            joining(Y, 1),
            Member::declared_api(Z),
        ]);
        assert_eq!(drained_record(Some(&lone), &X), AdminStep::LastActive);
        // a Joining member still drains while one Active member remains
        assert!(matches!(
            drained_record(Some(&lone), &Y),
            AdminStep::Write(_)
        ));
        let two = record(vec![
            in_state(joining(X, 2), MemberState::Active),
            in_state(joining(Y, 4), MemberState::Active),
        ]);
        for (first, second) in [(X, Y), (Y, X)] {
            let AdminStep::Write(after) = drained_record(Some(&two), &first) else {
                panic!("the first drain passes")
            };
            assert_eq!(drained_record(Some(&after), &second), AdminStep::LastActive);
        }
    }

    /// S6.23 M9-2b DENY (the SEAM-03 owner's condition 2, security): a member never starts or undoes a drain through
    /// its own entry: Draining over Active or Joining, Draining or Drained on creation or when adding itself, Drained
    /// over Active, Joining over Draining (a restart that would undo an administrator's drain) or Drained, Active over
    /// Draining, and Draining over Drained are each `MD_SCOPE_VIOLATION`.
    #[test]
    fn s623_m9_2b_a_member_never_drains_or_undrains_itself() {
        let at = |s: MemberState| record(vec![in_state(joining(X, 2), s), Member::seeded(Y)]);
        for (from, to, generation) in [
            (MemberState::Active, MemberState::Draining, 2),
            (MemberState::Joining, MemberState::Draining, 2),
            (MemberState::Active, MemberState::Drained, 2),
            (MemberState::Draining, MemberState::Joining, 3),
            (MemberState::Draining, MemberState::Active, 2),
            (MemberState::Drained, MemberState::Joining, 3),
            (MemberState::Drained, MemberState::Draining, 2),
        ] {
            let old = at(from);
            let mut new = old.clone();
            new.members[0].state = to as i32;
            new.members[0].instance_generation = generation;
            assert!(denied(Some(&old), &new, X), "{from:?} -> {to:?}");
        }
        for s in [MemberState::Draining, MemberState::Drained] {
            assert!(denied(None, &at(s), X), "created {s:?}");
            let old = record(vec![Member::seeded(Y)]);
            let mut added = old.clone();
            added.members.push(in_state(joining(X, 1), s));
            assert!(denied(Some(&old), &added, X), "added {s:?}");
        }
    }

    /// S6.29-P4b: a fence counts every row without a record (DENY: membership off ignores nothing); with one, it skips
    /// only a Fenced, Removed, Drained or Declared-api member's row (ALLOW), and counts a may-hold-ack member's
    /// (Joining, Active, Draining, Declared-seeded, Unspecified) and a node the record does not name (DENY, fail
    /// closed); a node that is not 16 bytes counts.
    #[test]
    fn p4b_a_fence_skips_only_the_rows_of_members_that_hold_no_ack() {
        assert!(window_row_counts(None, &X));
        let all = [
            MemberState::Unspecified,
            MemberState::DeclaredSeeded,
            MemberState::DeclaredApi,
            MemberState::Joining,
            MemberState::Active,
            MemberState::Draining,
            MemberState::Drained,
            MemberState::Fenced,
            MemberState::Removed,
        ];
        for s in all {
            let rec = record(vec![in_state(joining(X, 1), s)]);
            let skipped = matches!(
                s,
                MemberState::Fenced
                    | MemberState::Removed
                    | MemberState::Drained
                    | MemberState::DeclaredApi
            );
            assert_eq!(window_row_counts(Some(&rec), &X), !skipped, "{s:?}");
            assert_eq!(s.holds_no_ack(), skipped, "{s:?}");
            assert!(
                window_row_counts(Some(&rec), &Z),
                "{s:?}: an unnamed node counts"
            );
            assert!(
                window_row_counts(Some(&rec), &X[..15]),
                "{s:?}: a short node counts"
            );
        }
    }

    /// The Member entry as written before SKEW-STALE-READ (tags 1..5 only): the byte oracle for tag 6.
    #[derive(Clone, PartialEq, Eq, ::prost::Message)]
    struct LegacyMember {
        #[prost(bytes = "vec", tag = "1")]
        node: Vec<u8>,
        #[prost(int32, tag = "2")]
        state: i32,
        #[prost(uint64, tag = "3")]
        instance_generation: u64,
        #[prost(uint32, tag = "4")]
        protocol: u32,
        #[prost(uint64, tag = "5")]
        fenced_at_generation: u64,
    }

    fn windowless(m: Member) -> Member {
        Member {
            windowless_acks: true,
            ..m
        }
    }

    fn at_floor(floor: u32, members: Vec<Member>) -> ClusterMembership {
        ClusterMembership {
            protocol_floor: floor,
            ..record(members)
        }
    }

    /// SKEW-STALE-READ (the SEAM-03 co-owners' condition 3): an entry without the flag encodes byte for byte as the
    /// entry did before tag 6 existed (proto3 omits `false`), so every stored record and every earlier encoding is
    /// unchanged; the flag adds exactly `30 01`. A decoder without tag 6 drops it (the fail-open hazard the floor rule
    /// closes); this decoder round-trips it, through the value codec too, at floor 2.
    #[test]
    fn skew_the_windowless_flag_is_wire_additive_and_round_trips() {
        use prost::Message as _;
        let m = in_state(joining(X, 2), MemberState::Active);
        let legacy = LegacyMember {
            node: X.to_vec(),
            state: MemberState::Active as i32,
            instance_generation: 2,
            protocol: 1,
            fenced_at_generation: 0,
        };
        assert_eq!(
            m.encode_to_vec(),
            legacy.encode_to_vec(),
            "false is byte-identical"
        );
        let flagged = windowless(m.clone()).encode_to_vec();
        let mut expected = legacy.encode_to_vec();
        expected.extend_from_slice(&[0x30, 0x01]);
        assert_eq!(flagged, expected, "tag 6, varint, true");
        // a decoder without tag 6 loses the flag on a re-encode (why a record carrying it needs floor 2)
        let dropped = LegacyMember::decode(flagged.as_slice())
            .unwrap()
            .encode_to_vec();
        assert_eq!(Member::decode(dropped.as_slice()).unwrap(), m);
        assert_eq!(
            Member::decode(flagged.as_slice()).unwrap(),
            windowless(m.clone())
        );
        // the value codec, flag true at floor 2
        let key = cluster_membership_key().unwrap();
        let rec = at_floor(2, vec![windowless(joining(X, 2)), Member::seeded(Y)]);
        let bytes = encode_cluster_membership(&key, &rec, 9).unwrap();
        assert_eq!(decode_cluster_membership(&key, &bytes).unwrap(), (rec, 9));
        // and a flag-free record's value bytes do not depend on the field's existence
        let plain = at_floor(2, vec![joining(X, 2), Member::seeded(Y)]);
        let a = encode_cluster_membership(&key, &plain, 9).unwrap();
        assert!(!a.windows(2).any(|w| w == [0x30, 0x01]));
    }

    /// SKEW-STALE-READ DENY (body rules): the flag on a declared entry, and any flag under a protocol floor below
    /// [`WINDOWLESS_PROTOCOL`], are malformed (refused by the codec in both directions). ALLOW: the flag on a running
    /// or Fenced entry at floor 2.
    #[test]
    fn skew_the_windowless_flag_needs_floor_2_and_a_running_entry() {
        let key = cluster_membership_key().unwrap();
        for bad_rec in [
            at_floor(2, vec![windowless(Member::seeded(X))]),
            at_floor(2, vec![windowless(Member::declared_api(X))]),
            at_floor(1, vec![windowless(joining(X, 2))]),
        ] {
            assert!(bad_rec.check().is_err(), "{bad_rec:?}");
            assert!(encode_cluster_membership(&key, &bad_rec, 1).is_err());
        }
        for s in [
            MemberState::Joining,
            MemberState::Active,
            MemberState::Draining,
            MemberState::Drained,
        ] {
            at_floor(2, vec![windowless(in_state(joining(X, 2), s))])
                .check()
                .unwrap();
        }
        let fenced = Member {
            state: MemberState::Fenced as i32,
            fenced_at_generation: 2,
            ..windowless(joining(X, 2))
        };
        at_floor(2, vec![fenced]).check().unwrap();
    }

    /// SKEW-STALE-READ (the SEAM-03 co-owners' condition 2) DENY: a writer setting another member's flag or clearing
    /// it; setting its own flag other than by a join (over its own Joining entry at the same generation, over Active,
    /// as Active on creation or when adding itself as Active). ALLOW: the creator's Joining entry with the flag; a join
    /// with it over no entry, a declared entry, a Fenced entry, or at a new generation; Joining -> Active keeping it;
    /// the member clearing its own flag.
    #[test]
    fn skew_only_a_join_sets_the_windowless_flag_and_only_its_member_clears_it() {
        let x = |s: MemberState| in_state(joining(X, 2), s);
        // DENY: another member's flag, either way
        let old = at_floor(2, vec![x(MemberState::Active), joining(Y, 4)]);
        let mut set_other = old.clone();
        set_other.members[1].windowless_acks = true;
        assert!(denied(Some(&old), &set_other, X), "set another's flag");
        let old_flagged = at_floor(2, vec![x(MemberState::Active), windowless(joining(Y, 4))]);
        let mut clear_other = old_flagged.clone();
        clear_other.members[1].windowless_acks = false;
        assert!(
            denied(Some(&old_flagged), &clear_other, X),
            "clear another's flag"
        );
        // DENY: false -> true outside a join
        for (from, to) in [
            (MemberState::Joining, MemberState::Joining),
            (MemberState::Joining, MemberState::Active),
            (MemberState::Active, MemberState::Active),
        ] {
            let old = at_floor(2, vec![x(from), Member::seeded(Y)]);
            let mut new = old.clone();
            new.members[0] = windowless(x(to));
            assert!(
                denied(Some(&old), &new, X),
                "{from:?} -> {to:?} with the flag"
            );
        }
        assert!(
            denied(
                None,
                &at_floor(2, vec![windowless(x(MemberState::Active))]),
                X
            ),
            "created Active with the flag"
        );
        let base = at_floor(2, vec![Member::seeded(Y)]);
        let mut added_active = base.clone();
        added_active
            .members
            .push(windowless(x(MemberState::Active)));
        assert!(
            denied(Some(&base), &added_active, X),
            "added Active with the flag"
        );
        // ALLOW: the joins
        check_own_change(
            None,
            &at_floor(2, vec![windowless(joining(X, 1)), Member::seeded(Y)]),
            &X,
        )
        .unwrap();
        let mut added = base.clone();
        added.members.push(windowless(joining(X, 1)));
        check_own_change(Some(&base), &added, &X).unwrap();
        for was in [
            Member::seeded(X),
            Member::declared_api(X),
            Member {
                state: MemberState::Fenced as i32,
                fenced_at_generation: 2,
                ..joining(X, 2)
            },
            x(MemberState::Active),
        ] {
            let old = at_floor(2, vec![was.clone(), Member::seeded(Y)]);
            let mut new = old.clone();
            new.members[0] = windowless(joining(X, 3));
            check_own_change(Some(&old), &new, &X).unwrap_or_else(|e| panic!("{was:?}: {e:?}"));
        }
        // ALLOW: kept across Joining -> Active, and cleared by the member itself
        let old = at_floor(
            2,
            vec![windowless(x(MemberState::Joining)), Member::seeded(Y)],
        );
        let mut active = old.clone();
        active.members[0] = windowless(x(MemberState::Active));
        check_own_change(Some(&old), &active, &X).unwrap();
        let mut cleared = active.clone();
        cleared.members[0].windowless_acks = false;
        check_own_change(Some(&active), &cleared, &X).unwrap();
        // the release keeps the bit (it is not the releaser's to clear)
        let rel = released_record(&old_flagged, &Y, 4).unwrap();
        assert!(rel.member(&Y).unwrap().windowless_acks);
        check_release(&old_flagged, &rel, &X, &Y).unwrap();
    }

    fn bucket(n: u8) -> [u8; 16] {
        [n; 16]
    }

    fn listing(m: Member, buckets: &[u8]) -> Member {
        Member {
            pending_buckets: buckets.iter().map(|b| bucket(*b).to_vec()).collect(),
            ..windowless(m)
        }
    }

    /// The Member entry as written before q162 C (tags 1..6 only): an old binary's decoder, and the byte oracle for
    /// tags 7 and 8.
    #[derive(Clone, PartialEq, Eq, ::prost::Message)]
    struct PreListMember {
        #[prost(bytes = "vec", tag = "1")]
        node: Vec<u8>,
        #[prost(int32, tag = "2")]
        state: i32,
        #[prost(uint64, tag = "3")]
        instance_generation: u64,
        #[prost(uint32, tag = "4")]
        protocol: u32,
        #[prost(uint64, tag = "5")]
        fenced_at_generation: u64,
        #[prost(bool, tag = "6")]
        windowless_acks: bool,
    }

    /// The ClusterMembership body as an old binary decodes it (members of tags 1..6 only).
    #[derive(Clone, PartialEq, Eq, ::prost::Message)]
    struct PreListMembership {
        #[prost(uint64, tag = "1")]
        cluster_epoch: u64,
        #[prost(uint32, tag = "2")]
        protocol_floor: u32,
        #[prost(bool, tag = "3")]
        created_on_empty: bool,
        #[prost(message, repeated, tag = "4")]
        members: Vec<PreListMember>,
    }

    /// An old binary's `decode_body` of these bytes: the wire decode, then R4 (the body must re-encode to exactly the
    /// same bytes; an unknown field is refused, never stripped). Spelled out rather than through a second `Body` impl,
    /// which would claim the ClusterMembership schema_id a second time (`md_schema_id_unique`).
    fn old_decode(bytes: &[u8]) -> Result<PreListMembership, &'static str> {
        use prost::Message as _;
        let b = PreListMembership::decode(bytes).map_err(|_| "body does not decode")?;
        if b.encode_to_vec() != bytes {
            return Err("body is not in canonical form");
        }
        Ok(b)
    }

    /// q162 C1 (the SEAM-11 co-owner's mixed-version condition). ALLOW: an entry with no list encodes byte for byte as
    /// it did before tags 7 and 8 existed (every stored record decodes and re-encodes unchanged); a list round-trips
    /// through the value codec at floor 3. DENY: an old binary's decoder (tags 1..6) refuses a record carrying a list or
    /// `pending_all` (R4: the re-encode would drop it), so it can never write one back without them; the record
    /// without a list still decodes there.
    #[test]
    fn q162_c1_the_pending_list_is_wire_additive_and_an_old_decoder_refuses_it() {
        use prost::Message as _;
        let m = windowless(in_state(joining(X, 2), MemberState::Active));
        let pre = PreListMember {
            node: X.to_vec(),
            state: MemberState::Active as i32,
            instance_generation: 2,
            protocol: 1,
            fenced_at_generation: 0,
            windowless_acks: true,
        };
        assert_eq!(m.encode_to_vec(), pre.encode_to_vec(), "no list: unchanged");
        let key = cluster_membership_key().unwrap();
        let plain = at_floor(3, vec![m.clone(), Member::seeded(Y)]);
        let bytes = encode_body(&plain).unwrap();
        old_decode(&bytes).unwrap();
        for listed in [
            at_floor(3, vec![listing(m.clone(), &[1, 2]), Member::seeded(Y)]),
            at_floor(
                3,
                vec![
                    Member {
                        pending_all: true,
                        ..m.clone()
                    },
                    Member::seeded(Y),
                ],
            ),
        ] {
            let v = encode_cluster_membership(&key, &listed, 4).unwrap();
            assert_eq!(
                decode_cluster_membership(&key, &v).unwrap(),
                (listed.clone(), 4)
            );
            let body = encode_body(&listed).unwrap();
            assert!(
                old_decode(&body).is_err(),
                "an old decoder refuses {listed:?}"
            );
        }
    }

    /// q162 C1 DENY (body rules, both directions): a list on an entry neither flagged nor Fenced (running, declared,
    /// a flagged Removed tombstone), a zero or 15-byte id, an unsorted or duplicate list, more than 256 buckets,
    /// `pending_all` with a list, and any list or `pending_all` under a floor below 3. ALLOW: a flagged running entry's
    /// sorted list (256 included) or `pending_all` at floor 3; a Fenced entry's kept list.
    #[test]
    fn q162_c1_the_pending_list_body_rules() {
        let key = cluster_membership_key().unwrap();
        let x = |s: MemberState| in_state(joining(X, 2), s);
        let many = |n: usize| -> Vec<Vec<u8>> {
            (0..n)
                .map(|i| {
                    let mut b = [1u8; 16];
                    b[..8].copy_from_slice(&(i as u64).to_be_bytes());
                    b.to_vec()
                })
                .collect()
        };
        let fenced = Member {
            state: MemberState::Fenced as i32,
            fenced_at_generation: 2,
            ..x(MemberState::Active)
        };
        let bad_rows = [
            (
                "unflagged running",
                at_floor(
                    3,
                    vec![Member {
                        pending_buckets: vec![bucket(1).to_vec()],
                        ..x(MemberState::Active)
                    }],
                ),
            ),
            (
                "declared",
                at_floor(
                    3,
                    vec![Member {
                        pending_buckets: vec![bucket(1).to_vec()],
                        ..Member::seeded(X)
                    }],
                ),
            ),
            (
                "flagged Removed",
                at_floor(3, vec![listing(x(MemberState::Removed), &[1])]),
            ),
            (
                "zero id",
                at_floor(3, vec![listing(x(MemberState::Active), &[0])]),
            ),
            (
                "15 bytes",
                at_floor(
                    3,
                    vec![Member {
                        pending_buckets: vec![vec![1; 15]],
                        ..windowless(x(MemberState::Active))
                    }],
                ),
            ),
            (
                "unsorted",
                at_floor(3, vec![listing(x(MemberState::Active), &[2, 1])]),
            ),
            (
                "duplicate",
                at_floor(3, vec![listing(x(MemberState::Active), &[1, 1])]),
            ),
            (
                "257",
                at_floor(
                    3,
                    vec![Member {
                        pending_buckets: many(PENDING_BUCKETS_MAX + 1),
                        ..windowless(x(MemberState::Active))
                    }],
                ),
            ),
            (
                "pending_all with a list",
                at_floor(
                    3,
                    vec![Member {
                        pending_all: true,
                        ..listing(x(MemberState::Active), &[1])
                    }],
                ),
            ),
            (
                "list at floor 2",
                at_floor(2, vec![listing(x(MemberState::Active), &[1])]),
            ),
            (
                "pending_all at floor 2",
                at_floor(
                    2,
                    vec![Member {
                        pending_all: true,
                        ..windowless(x(MemberState::Active))
                    }],
                ),
            ),
            (
                "unflagged pending_all",
                at_floor(
                    3,
                    vec![Member {
                        pending_all: true,
                        ..x(MemberState::Active)
                    }],
                ),
            ),
        ];
        for (what, r) in bad_rows {
            assert!(r.check().is_err(), "{what}");
            assert!(encode_cluster_membership(&key, &r, 1).is_err(), "{what}");
            assert!(
                decode_body::<ClusterMembership>(&prost::Message::encode_to_vec(&r)).is_err(),
                "{what}"
            );
        }
        for (what, r) in [
            (
                "flagged Active",
                at_floor(3, vec![listing(x(MemberState::Active), &[1, 2, 9])]),
            ),
            (
                "flagged Draining",
                at_floor(3, vec![listing(x(MemberState::Draining), &[1])]),
            ),
            (
                "256",
                at_floor(
                    3,
                    vec![Member {
                        pending_buckets: many(PENDING_BUCKETS_MAX),
                        ..windowless(x(MemberState::Active))
                    }],
                ),
            ),
            (
                "pending_all",
                at_floor(
                    3,
                    vec![Member {
                        pending_all: true,
                        ..windowless(x(MemberState::Joining))
                    }],
                ),
            ),
            (
                "Fenced flagged",
                at_floor(3, vec![listing(fenced.clone(), &[1])]),
            ),
            (
                "Fenced unflagged",
                at_floor(
                    3,
                    vec![Member {
                        pending_buckets: vec![bucket(1).to_vec()],
                        ..fenced.clone()
                    }],
                ),
            ),
        ] {
            r.check().unwrap_or_else(|e| panic!("{what}: {e:?}"));
            let v = encode_cluster_membership(&key, &r, 2).unwrap();
            assert_eq!(
                decode_cluster_membership(&key, &v).unwrap(),
                (r, 2),
                "{what}"
            );
        }
    }

    /// q162 C1 `with_pending_bucket`. DENY (`Refused`): a floor below 3, no entry, an entry with no windowless flag, a
    /// Fenced (or declared) entry, a zero bucket. ALLOW: inserts keep the list sorted and unique and touch only the
    /// writer's entry (the result passes the own-entry rule and the body rules; the same change by another writer is
    /// refused); a listed bucket and a `pending_all` entry are `Unchanged`; the 257th bucket is `Overflow`:
    /// `pending_all` set, the list cleared.
    #[test]
    fn q162_c1_with_pending_bucket_is_own_entry_insert_only() {
        let x = |s: MemberState| windowless(in_state(joining(X, 2), s));
        let y = listing(in_state(joining(Y, 4), MemberState::Draining), &[7]);
        let base = at_floor(3, vec![x(MemberState::Active), y.clone()]);
        // DENY
        let mut unflagged = base.clone();
        unflagged.members[0].windowless_acks = false;
        let mut fenced = base.clone();
        fenced.members[0].state = MemberState::Fenced as i32;
        fenced.members[0].fenced_at_generation = 2;
        for (what, old, node, b) in [
            (
                "floor 2",
                at_floor(2, vec![x(MemberState::Active)]),
                X,
                bucket(1),
            ),
            ("no entry", base.clone(), Z, bucket(1)),
            ("not flagged", unflagged, X, bucket(1)),
            ("Fenced", fenced, X, bucket(1)),
            (
                "declared",
                at_floor(3, vec![Member::seeded(X)]),
                X,
                bucket(1),
            ),
            ("zero bucket", base.clone(), X, [0; 16]),
        ] {
            assert_eq!(
                with_pending_bucket(&old, &node, &b),
                PendingStep::Refused,
                "{what}"
            );
        }
        // ALLOW: sorted inserts, own entry only
        let mut cur = base.clone();
        for b in [5u8, 2, 9, 3] {
            let PendingStep::Added(next) = with_pending_bucket(&cur, &X, &bucket(b)) else {
                panic!("{b}: added")
            };
            check_own_change(Some(&cur), &next, &X).unwrap();
            assert!(denied(Some(&cur), &next, Y), "another writer's add");
            next.check().unwrap();
            assert_eq!(next.members[1], y, "the other entry untouched");
            assert_eq!(
                (next.cluster_epoch, next.protocol_floor),
                (cur.cluster_epoch, cur.protocol_floor)
            );
            cur = next;
        }
        assert_eq!(
            cur.members[0].pending_buckets,
            [2u8, 3, 5, 9].map(|b| bucket(b).to_vec()).to_vec()
        );
        assert_eq!(
            with_pending_bucket(&cur, &X, &bucket(3)),
            PendingStep::Unchanged
        );
        // the cap: 256 listed, the next one sets pending_all and clears the list
        let mut full = base.clone();
        full.members[0].pending_buckets = (0..PENDING_BUCKETS_MAX)
            .map(|i| {
                let mut b = [1u8; 16];
                b[..8].copy_from_slice(&(i as u64).to_be_bytes());
                b.to_vec()
            })
            .collect();
        full.check().unwrap();
        let PendingStep::Overflow(over) = with_pending_bucket(&full, &X, &[0xEE; 16]) else {
            panic!("the 257th bucket overflows")
        };
        assert!(over.members[0].pending_all && over.members[0].pending_buckets.is_empty());
        assert_eq!(over.members[1], y);
        over.check().unwrap();
        check_own_change(Some(&full), &over, &X).unwrap();
        assert_eq!(
            with_pending_bucket(&over, &X, &bucket(1)),
            PendingStep::Unchanged
        );
    }

    /// q162 C1: every other pure builder carries the lists forward. A release keeps the victim's list (and
    /// `pending_all`) on its Fenced entry and every other entry's; a declare and a drain keep every list; a remove of a
    /// Fenced listing member clears its own list only; the own-entry rule refuses a writer changing another member's
    /// list (shrinking or growing it).
    #[test]
    fn q162_c1_the_record_builders_carry_the_lists_forward() {
        let x = in_state(joining(X, 2), MemberState::Active);
        let y = listing(in_state(joining(Y, 4), MemberState::Active), &[1, 3]);
        let z_all = Member {
            pending_all: true,
            ..windowless(in_state(joining(Z, 5), MemberState::Joining))
        };
        let old = at_floor(3, vec![x.clone(), y.clone(), z_all.clone()]);
        old.check().unwrap();
        // release of Y: its list kept, Z's untouched
        let rel = released_record(&old, &Y, 4).unwrap();
        check_release(&old, &rel, &X, &Y).unwrap();
        rel.check().unwrap();
        assert_eq!(rel.members[1].pending_buckets, y.pending_buckets);
        assert_eq!(rel.members[1].member_state(), MemberState::Fenced);
        assert_eq!(rel.members[2], z_all);
        // release of Z: pending_all kept
        let rel_z = released_record(&old, &Z, 5).unwrap();
        assert!(rel_z.members[2].pending_all);
        rel_z.check().unwrap();
        // declare and drain: every list kept
        let AdminStep::Write(dec) = declared_record(Some(&old), &[0x77; 16]) else {
            panic!("a declare writes")
        };
        assert_eq!(&dec.members[..3], &old.members[..]);
        dec.check().unwrap();
        let AdminStep::Write(drn) = drained_record(Some(&old), &Y) else {
            panic!("a drain writes")
        };
        assert_eq!(drn.members[1].pending_buckets, y.pending_buckets);
        assert_eq!(drn.members[2], z_all);
        drn.check().unwrap();
        // q162 C2 (M2): the remove of the Fenced, still-listing Y is refused (the default policy); once its list is
        // empty (it returned and reconciled, then was released again with nothing listed) it is removed, Z's kept
        const { assert!(!REMOVE_UNBLOCKS_LISTED_FENCED) };
        assert_eq!(removed_record(Some(&rel), &Y), AdminStep::StillListed);
        assert!(check_admin_change(Some(&rel), &rel, AdminOp::Remove, &Y).is_err());
        let mut unlisted = rel.clone();
        unlisted.members[1].pending_buckets.clear();
        let AdminStep::Write(rem) = removed_record(Some(&unlisted), &Y) else {
            panic!("a remove writes")
        };
        assert!(!rem.members[1].lists_pending());
        assert_eq!(rem.members[2], z_all);
        rem.check().unwrap();
        check_admin_change(Some(&unlisted), &rem, AdminOp::Remove, &Y).unwrap();
        // DENY: X changing Y's list, either way
        for edit in [
            (|r: &mut ClusterMembership| r.members[1].pending_buckets.truncate(1))
                as fn(&mut ClusterMembership),
            |r| r.members[1].pending_buckets.push(bucket(9).to_vec()),
            |r| r.members[2].pending_all = false,
        ] {
            let mut new = old.clone();
            edit(&mut new);
            assert!(denied(Some(&old), &new, X));
        }
    }

    /// q162 C2 (C1 review L1), the own-entry rule on the writer's own list. DENY: shrinking it to a non-empty subset,
    /// replacing a bucket, dropping `pending_all` for a list. ALLOW: an insert, the overflow to `pending_all`, the
    /// clear to empty with the flag kept (the post-reconcile rewrite) and with the flag (the flag clear), a rejoin that
    /// carries the Fenced entry's list.
    #[test]
    fn q162_c2_the_own_list_is_insert_only_except_the_clear() {
        let x = |s: MemberState| windowless(in_state(joining(X, 2), s));
        let old = at_floor(
            3,
            vec![listing(x(MemberState::Active), &[2, 5]), Member::seeded(Y)],
        );
        let with = |f: fn(&mut Member)| {
            let mut r = old.clone();
            f(&mut r.members[0]);
            r
        };
        for (what, new) in [
            ("shrink", with(|m| m.pending_buckets.truncate(1))),
            (
                "replace",
                with(|m| m.pending_buckets[1] = bucket(6).to_vec()),
            ),
        ] {
            new.check().unwrap();
            assert!(denied(Some(&old), &new, X), "{what}");
        }
        let all = with(|m| {
            m.pending_buckets.clear();
            m.pending_all = true;
        });
        let mut down = all.clone();
        down.members[0].pending_all = false;
        down.members[0].pending_buckets = vec![bucket(2).to_vec()];
        assert!(
            denied(Some(&all), &down, X),
            "pending_all dropped for a list"
        );
        for (what, new) in [
            (
                "insert",
                with(|m| m.pending_buckets.insert(1, bucket(3).to_vec())),
            ),
            ("overflow", all.clone()),
            ("clear, flag kept", with(|m| m.pending_buckets.clear())),
            (
                "clear with the flag",
                with(|m| {
                    m.pending_buckets.clear();
                    m.windowless_acks = false;
                }),
            ),
        ] {
            new.check().unwrap();
            check_own_change(Some(&old), &new, &X).unwrap_or_else(|e| panic!("{what}: {e:?}"));
        }
        check_own_change(Some(&all), &all.clone(), &X).unwrap();
        // a rejoin over the Fenced entry carries its list
        let fenced = released_record(&old, &X, 2).unwrap();
        let mut rejoin = fenced.clone();
        rejoin.members[0] = listing(x(MemberState::Joining), &[2, 5]);
        rejoin.members[0].instance_generation = 3;
        check_own_change(Some(&fenced), &rejoin, &X).unwrap();
        rejoin.members[0].pending_buckets.truncate(1);
        assert!(
            denied(Some(&fenced), &rejoin, X),
            "a rejoin dropping a bucket"
        );
    }

    /// q162 C2 (C1 review L2), the floor raise. ALLOW: a writer raises the floor to its own protocol when every member
    /// that may hold an ack runs at least it (a Fenced, Drained, Removed or DeclaredApi member does not count). DENY: a
    /// Declared-seeded member (protocol 0), a Joining or Active member below the new floor, the writer below it, a
    /// lowered floor, and a raise by another member's entry change.
    #[test]
    fn q162_c2_the_floor_is_raised_only_when_every_ack_member_runs_it() {
        let at = |m: Member, p: u32| Member { protocol: p, ..m };
        let x = at(joining(X, 2), 3);
        let y = at(in_state(joining(Y, 4), MemberState::Active), 3);
        let raise = |members: Vec<Member>| (at_floor(2, members.clone()), at_floor(3, members));
        let (old, new) = raise(vec![x.clone(), y.clone()]);
        check_own_change(Some(&old), &new, &X).unwrap();
        let fenced_z = Member {
            state: MemberState::Fenced as i32,
            protocol: 2,
            fenced_at_generation: 1,
            instance_generation: 1,
            ..Member::seeded(Z)
        };
        let (old, new) = raise(vec![x.clone(), fenced_z, Member::declared_api([0x5B; 16])]);
        check_own_change(Some(&old), &new, &X).unwrap();
        for (what, members) in [
            ("a seeded member", vec![x.clone(), Member::seeded(Y)]),
            ("an Active member at 2", vec![x.clone(), at(y.clone(), 2)]),
            ("the writer at 2", vec![at(x.clone(), 2), y.clone()]),
        ] {
            let (old, new) = raise(members);
            assert!(denied(Some(&old), &new, X), "{what}");
        }
        let (high, low) = (at_floor(3, vec![x.clone()]), at_floor(2, vec![x.clone()]));
        assert!(denied(Some(&high), &low, X), "a lowered floor");
        assert!(!floor_raise_ok(&high, &low, &X));
        // the raise rides on the writer's own write only: X raising it while changing Y's entry stays refused
        let (old, mut new) = raise(vec![x, y]);
        new.members[1].instance_generation = 9;
        assert!(denied(Some(&old), &new, X));
    }

    /// q163 = B, the list expiry (M8's second non-own transition). ALLOW: an Active X expires the Fenced Y's list (and
    /// the Fenced Z's `pending_all`): only that entry's list and `pending_all` cleared, its flag, state, generations and
    /// every other entry and cluster-wide field kept, the body rules hold, and a remove of Y is then allowed. DENY: a
    /// second expiry finds nothing (`None`: once per listing), and so do an unlisted Fenced entry and a listing entry
    /// that is not Fenced; `check_list_expiry` refuses a writer that is Joining, Fenced, the victim itself or zero, a
    /// write that also changes another field, and the expiry of a running member's list.
    #[test]
    fn q163_b_a_fenced_list_expires_once_and_only_by_an_active_member() {
        let x = in_state(joining(X, 2), MemberState::Active);
        let y = listing(in_state(joining(Y, 4), MemberState::Active), &[1, 3]);
        let z = Member {
            pending_all: true,
            ..windowless(in_state(joining(Z, 5), MemberState::Joining))
        };
        let live = at_floor(3, vec![x.clone(), y.clone(), z.clone()]);
        let rel = released_record(&released_record(&live, &Y, 4).unwrap(), &Z, 5).unwrap();
        rel.check().unwrap();
        assert_eq!(removed_record(Some(&rel), &Y), AdminStep::StillListed);
        // ALLOW
        let exp = expired_list_record(&rel, &Y).unwrap();
        check_list_expiry(&rel, &exp, &X, &Y).unwrap();
        exp.check().unwrap();
        let (was, now) = (rel.member(&Y).unwrap(), exp.member(&Y).unwrap());
        assert!(!now.lists_pending());
        assert_eq!(
            Member {
                pending_buckets: Vec::new(),
                pending_all: false,
                ..was.clone()
            },
            *now,
            "only the list is cleared"
        );
        assert!(now.windowless_acks && now.member_state() == MemberState::Fenced);
        assert_eq!(
            (exp.cluster_epoch, exp.protocol_floor, exp.created_on_empty),
            (rel.cluster_epoch, rel.protocol_floor, rel.created_on_empty)
        );
        assert_eq!(
            (&exp.members[0], &exp.members[2]),
            (&rel.members[0], &rel.members[2])
        );
        assert!(matches!(
            removed_record(Some(&exp), &Y),
            AdminStep::Write(_)
        ));
        let exp_z = expired_list_record(&rel, &Z).unwrap();
        check_list_expiry(&rel, &exp_z, &X, &Z).unwrap();
        assert!(!exp_z.member(&Z).unwrap().pending_all);
        // DENY: once per listing; an unlisted Fenced entry; a listing running entry; an absent node
        assert_eq!(expired_list_record(&exp, &Y), None);
        assert_eq!(expired_list_record(&live, &Y), None);
        assert_eq!(expired_list_record(&rel, &[0x77; 16]), None);
        assert!(check_list_expiry(&exp, &exp, &X, &Y).is_err());
        // DENY: the writer is Joining, Fenced, the victim, zero, or absent
        let mut joining_x = rel.clone();
        joining_x.members[0].state = MemberState::Joining as i32;
        let exp_j = expired_list_record(&joining_x, &Y).unwrap();
        for (what, old, new, writer) in [
            ("a Joining writer", &joining_x, &exp_j, X),
            ("a Fenced writer", &rel, &exp, Z),
            ("the victim", &rel, &exp, Y),
            ("a zero writer", &rel, &exp, [0; 16]),
            ("an absent writer", &rel, &exp, [0x77; 16]),
        ] {
            assert!(
                matches!(
                    check_list_expiry(old, new, &writer, &Y),
                    Err(MdCodecError::ScopeViolation(_))
                ),
                "{what}"
            );
        }
        // DENY: anything more than the list
        for edit in [
            (|r: &mut ClusterMembership| r.cluster_epoch += 1) as fn(&mut ClusterMembership),
            |r| r.members[1].windowless_acks = false,
            |r| r.members[1].state = MemberState::Removed as i32,
            |r| r.members[2].pending_all = false,
            |r| r.members[0].instance_generation = 9,
        ] {
            let mut new = exp.clone();
            edit(&mut new);
            assert!(check_list_expiry(&rel, &new, &X, &Y).is_err());
        }
    }
}
