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
//!   `MD_SCOPE_VIOLATION` with nothing written. Fenced and Removed of another node come in later slices through a
//!   separate, explicit path (policy or the management API), never through this check.
//!
//! Access: CP-019's bed-only `bed_cluster_membership` / `bed_put_cluster_membership`. The body has no `Record` impl, so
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
        }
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
/// - Creation: every member but the writer is Declared-seeded; the writer's own entry, if present, is Declared-seeded
///   or one of its own states ([`MemberState::own`]).
/// - Update: `cluster_epoch`, `protocol_floor` and `created_on_empty` are unchanged; every entry but the writer's is
///   present in both and byte-equal; the writer may add its entry or change it, to an own state only, never from
///   Fenced or Removed, never removing it, and never lowering its `instance_generation`.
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
                if !(own_ok(m) || m.member_state() == MemberState::DeclaredSeeded) {
                    return Err(deny("the creator's own entry in a state it may not write"));
                }
            } else if m.member_state() != MemberState::DeclaredSeeded {
                return Err(deny(
                    "a record created with another member not Declared-seeded",
                ));
            }
        }
        return Ok(());
    };
    // M8: no member redefines the cluster's epoch or protocol floor through its own entry
    if old.cluster_epoch != new.cluster_epoch
        || old.protocol_floor != new.protocol_floor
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
        if matches!(
            was.member_state(),
            MemberState::Fenced | MemberState::Removed
        ) {
            return Err(deny("a fenced or removed member rewrote its own entry"));
        }
        if now.instance_generation < was.instance_generation {
            return Err(deny("the writer lowered its own generation"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
    use super::*;

    const X: [u8; 16] = [0x58; 16];
    const Y: [u8; 16] = [0x59; 16];
    const Z: [u8; 16] = [0x5A; 16];

    fn joining(node: [u8; 16], generation: u64) -> Member {
        Member {
            node: node.to_vec(),
            state: MemberState::Joining as i32,
            instance_generation: generation,
            protocol: 1,
            fenced_at_generation: 0,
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
        // DENY: a fenced member never rewrites itself back to Joining
        let mut fenced = old.clone();
        fenced.members[0].state = MemberState::Fenced as i32;
        fenced.members[0].fenced_at_generation = 2;
        let mut back = fenced.clone();
        back.members[0] = joining(X, 3);
        assert!(denied(Some(&fenced), &back, X));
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
        // X's restart: the next generation, a newer protocol, Active, Draining, Drained, Joining again
        let mut next = created.clone();
        next.members[0] = joining(X, 2);
        next.members[0].protocol = 2;
        assert!(check_own_change(Some(&created), &next, &X).is_ok());
        for s in [
            MemberState::Active,
            MemberState::Draining,
            MemberState::Drained,
            MemberState::Joining,
        ] {
            let mut moved = next.clone();
            moved.members[0].state = s as i32;
            assert!(check_own_change(Some(&next), &moved, &X).is_ok(), "{s:?}");
        }
        assert!(check_own_change(Some(&next), &next, &Y).is_ok());
    }
}
