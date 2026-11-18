//! The infrastructure NodeMdCapabilities `0x23` body (S6.23, the SEAM-03 owner's md.cleared_at gate): one row per
//! storage node, keyed `(node_id)`, naming the SEAM-02 §3.12 metadata capabilities (`compact_code`s) the node's binary
//! supports, so a writer can tell when every cluster member reads a record that requires one (an unversioned DELETE's
//! ObjectHead `cleared_at_tso` stamp requires `md.cleared_at`; an older binary refuses such a head).
//!
//! - **Written with the lease**: CP-019 writes the row in the SAME transaction as the node's MemberLease `0x21` acquire
//!   or rejoin, at the `(instance, generation)` that transaction writes into the lease row, `caps` the binary's
//!   supported set and `written_tso` the transaction's start TSO. A renewal never writes it.
//! - **Valid only at the current lease**: a row counts only while its `(instance, generation)` equal the node's current
//!   MemberLease row's. A downgraded binary's acquire bumps the lease generation and does not know this record, so its
//!   row goes stale and the node reads as not capable ([`capability_gate_of`]).
//! - **Capable since** (field 6, the SEAM-03 owner's ruling): the TSO since which the node has run a capable binary
//!   without a break, kept across its restarts while each acquire finds the previous row current and listing
//!   `md.cleared_at` ([`capable_since_of`]), so an ordinary restart of a member does not move the gate's
//!   `all_capable_since`, and a downgrade (a stale row) starts it afresh.
//! - **Held count** (field 8, S6.23 MAJOR-B, the SEAM-03 owner's yes of 18 November 2026 with conditions C1-C5): the
//!   number of answered one-sync PUTs the node holds unpublished at this `(instance, generation)` (a released node's
//!   held carriers: `late_published` + `held_unresolved`), written ONLY by the node itself: with its acquire, with its
//!   rejoin (the FINAL's counts), and by CP-019 `set_node_held` when its held set drains (fields 1-7 copied as stored).
//!   A row listing [`HELD_COUNT_CAP`] answers it; a current row without that capability is UNKNOWN (a reader answers a
//!   retryable 503, never a 404), and an absent or stale row is 0 (a pre-S6.23 core never holds). Readers:
//!   [`held_members_of`].
//! - **Read by no older binary**: a binary from before this record never reads the family; nothing it decodes changes.
//!
//! Access: CP-019's member lease acquire and rejoin and the node's own `set_node_held` (write), `md_capability_gate`
//! and `md_held_members` (read). The body has no `Record`
//! impl, so no tenant or namespace scope reaches the family. Encoding and decoding go through
//! [`encode_node_md_capabilities`] / [`decode_node_md_capabilities`]: the §3.5 header (infrastructure domain, no owner
//! stamp), the key's node equal to the body's (R9's rule), then [`super::publication::decode_body`] (wire decode, R4,
//! [`Body::check`]).
//!
//! Pilot status: `0x0346` is this pilot's allocation in MD's `0x03xx` range and infrastructure `0x23` a tag, both
//! checked free against main and every open `origin/PR/*` branch (18 November 2026; 0x0341-0x0345 are claimed by open
//! branches). The §3.4.5 and §3.6.11 rows follow in the daily docs PR; until then
//! `schemas/records/md/node-md-capabilities.v1.proto` and this file define the bytes.

use super::cluster_membership::{ClusterMembership, MemberState};
use super::member_lease::MemberLease;
use super::publication::{Body, bad, decode_body, encode_body, id};
use crate::error::MdCodecError;
use crate::key::{DomainClass, KeyBuf, KeyHeader, read_header};
use crate::value::{ValueHeader, ValueProtection, decode_value, encode_value};

/// The infrastructure family tag of NodeMdCapabilities.
pub const FAMILY_NODE_MD_CAPABILITIES: u8 = 0x23;
/// `schema_id` of [`NodeMdCapabilities`] (pilot allocation, see the module note).
pub const NODE_MD_CAPABILITIES_SCHEMA_ID: u16 = 0x0346;
/// `schema_version` of [`NodeMdCapabilities`].
pub const NODE_MD_CAPABILITIES_SCHEMA_VERSION: u16 = 1;
/// The most capability codes one row lists.
pub const CAPS_MAX: usize = 64;

/// The NodeMdCapabilities body v1 (pilot `0x0346`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct NodeMdCapabilities {
    /// The 16-byte NodeId the row is stored under.
    #[prost(bytes = "vec", tag = "1")]
    pub node: Vec<u8>,
    /// The writing process's 16-byte instance ID (its MemberLease `instance`, non-zero).
    #[prost(bytes = "vec", tag = "2")]
    pub instance: Vec<u8>,
    /// The MemberLease generation the writing acquire or rejoin wrote, ≥ 1.
    #[prost(uint64, tag = "3")]
    pub generation: u64,
    /// The SEAM-02 §3.12 compact codes the binary supports: each `1..=0xFFFF`, strictly ascending, at most
    /// [`CAPS_MAX`].
    #[prost(uint32, repeated, tag = "4")]
    pub caps: Vec<u32>,
    /// The PD TSO (start timestamp) of the writing transaction, non-zero.
    #[prost(uint64, tag = "5")]
    pub written_tso: u64,
    /// The PD TSO since which this node has run, without a break, a binary listing `md.cleared_at` (the SEAM-03 owner's
    /// field 6): an acquire or rejoin keeps the stored row's value when that row was current for the pre-acquire lease
    /// and listed the capability, and sets its own `written_tso` otherwise ([`capable_since_of`]). Non-zero, at most
    /// `written_tso`.
    #[prost(uint64, tag = "6")]
    pub capable_since: u64,
    /// S6.23 MAJOR-B (field 8): how many answered one-sync PUTs this node holds unpublished at this `(instance,
    /// generation)`; 0 none (and every row written before field 8). Any value; meaningful only on a row listing
    /// [`HELD_COUNT_CAP`] ([`held_members_of`]).
    #[prost(uint32, tag = "8")]
    pub held_count: u32,
}

impl NodeMdCapabilities {
    /// Whether the row lists `cap`.
    #[must_use]
    pub fn lists(&self, cap: u16) -> bool {
        self.caps.contains(&u32::from(cap))
    }

    /// Whether the row was written at `lease`'s current `(instance, generation)` for the same node (the only state in
    /// which it counts).
    #[must_use]
    pub fn current_for(&self, lease: &MemberLease) -> bool {
        // a generation-0 row (advertised with no lease) is never current: no lease row has generation 0
        self.generation != 0
            && self.node == lease.node
            && self.instance == lease.instance
            && self.generation == lease.generation
    }
}

impl Body for NodeMdCapabilities {
    const SCHEMA_ID: u16 = NODE_MD_CAPABILITIES_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(&self.node, "node is not a 16-byte non-zero id")?;
        id(&self.instance, "instance is not a 16-byte non-zero id")?;
        if self.generation == 0 {
            return Err(bad("generation is 0"));
        }
        if self.written_tso == 0 {
            return Err(bad("written_tso is 0"));
        }
        if self.capable_since == 0 || self.capable_since > self.written_tso {
            return Err(bad("capable_since is 0 or above written_tso"));
        }
        if self.caps.len() > CAPS_MAX {
            return Err(bad("more than 64 caps"));
        }
        // 0 is never a capability, and a compact code is a u16 (SEAM-02 §3.12)
        if self.caps.iter().any(|c| *c == 0 || *c > 0xFFFF) {
            return Err(bad("a cap outside 1..=0xFFFF"));
        }
        if !self.caps.is_sorted_by(|a, b| a < b) {
            return Err(bad("caps not strictly ascending"));
        }
        Ok(())
    }
}

/// The NodeMdCapabilities key `<infrastructure> 23 <node_id>`.
///
/// # Errors
/// `MD_KEY_MALFORMED` for an all-zero `node`.
pub fn node_md_capabilities_key(node: &[u8; 16]) -> Result<Vec<u8>, MdCodecError> {
    let mut k = KeyBuf::infrastructure(FAMILY_NODE_MD_CAPABILITIES);
    k.id(node)?;
    k.finish()
}

/// The key's header, checked against the family and, when given, the body's node (R9's rule).
fn caps_header(key: &[u8], body: Option<&NodeMdCapabilities>) -> Result<KeyHeader, MdCodecError> {
    let (kh, mut r) = read_header(key)?;
    if kh.domain != DomainClass::Infrastructure || kh.family != FAMILY_NODE_MD_CAPABILITIES {
        return Err(bad("a key outside the NodeMdCapabilities family"));
    }
    let node = r.id()?;
    if !r.remaining().is_empty() {
        return Err(bad("a key outside the NodeMdCapabilities family"));
    }
    // SEAM-03 INV-MD-05: a node's capabilities live only under its own node's key
    if body.is_some_and(|b| b.node.as_slice() != node.as_slice()) {
        return Err(bad("a node's capabilities under another node's key"));
    }
    Ok(kh)
}

/// The stored value of `body` at `key` with `record_revision` `revision`: the §3.5 header (infrastructure domain, no
/// owner stamp, no protection, no flags) and the checked body.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a key outside the family, a body under another node's key, or a body that breaks a rule.
pub fn encode_node_md_capabilities(
    key: &[u8],
    body: &NodeMdCapabilities,
    revision: u64,
) -> Result<Vec<u8>, MdCodecError> {
    let kh = caps_header(key, Some(body))?;
    let h = ValueHeader {
        domain: DomainClass::Infrastructure,
        family: FAMILY_NODE_MD_CAPABILITIES,
        protection: ValueProtection::None,
        schema_id: NODE_MD_CAPABILITIES_SCHEMA_ID,
        schema_version: NODE_MD_CAPABILITIES_SCHEMA_VERSION,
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
/// checked, then the body rules and the key's node).
///
/// # Errors
/// `MD_VALUE_MALFORMED`.
pub fn decode_node_md_capabilities(
    key: &[u8],
    bytes: &[u8],
) -> Result<(NodeMdCapabilities, u64), MdCodecError> {
    let kh = caps_header(key, None)?;
    let v = decode_value(&kh, bytes, &[])?;
    if v.header.schema_id != NODE_MD_CAPABILITIES_SCHEMA_ID
        || v.header.schema_version != NODE_MD_CAPABILITIES_SCHEMA_VERSION
        || v.header.protection != ValueProtection::None
        || v.header.flags != 0
    {
        return Err(bad(
            "a node capabilities row with another schema, protection or flags",
        ));
    }
    let body: NodeMdCapabilities = decode_body(&v.body)?;
    caps_header(key, Some(&body))?;
    Ok((body, v.header.record_revision))
}

/// The capability this record's `capable_since` follows: `md.cleared_at` (SEAM-02 §3.12 0x0006).
pub const CAPABLE_SINCE_CAP: u16 = super::binding_settings::CLEARED_AT_CAP;

/// The `capable_since` an acquire or rejoin at TSO `tso` writes (the SEAM-03 owner's field 6 rule): the stored row's
/// value when that row was current for `prior` (the lease row as it was before this acquire: same node, instance and
/// generation) and listed [`CAPABLE_SINCE_CAP`], and this acquire's binary lists it too (`lists_now`); otherwise `tso`
/// (a new row, a stale one, as after a downgraded binary's acquire, or a row without the capability starts afresh).
#[must_use]
pub fn capable_since_of(
    prior: Option<&MemberLease>,
    stored: Option<&NodeMdCapabilities>,
    lists_now: bool,
    tso: u64,
) -> u64 {
    match (prior, stored) {
        (Some(l), Some(c))
            if lists_now
                && c.current_for(l)
                && c.lists(CAPABLE_SINCE_CAP)
                && c.capable_since != 0
                && c.capable_since <= tso =>
        {
            c.capable_since
        }
        _ => tso,
    }
}

/// The row an acquire or rejoin writes beside `lease` (the lease row its transaction writes): the same node, instance
/// and generation, `caps` the binary's supported set (sorted and deduplicated here), `written_tso` the transaction's
/// start TSO, `capable_since` as [`capable_since_of`] decides over `prior` (the lease row before this acquire) and
/// `stored` (the capabilities row before it), and `held_count` (field 8) the writer's own held count.
///
/// # Errors
/// `MD_VALUE_MALFORMED` when the row breaks a rule (a zero TSO, more than [`CAPS_MAX`] codes, a zero code).
pub fn row_for(
    lease: &MemberLease,
    caps: &[u16],
    written_tso: u64,
    prior: Option<&MemberLease>,
    stored: Option<&NodeMdCapabilities>,
    held_count: u32,
) -> Result<NodeMdCapabilities, MdCodecError> {
    let mut caps: Vec<u32> = caps.iter().map(|c| u32::from(*c)).collect();
    caps.sort_unstable();
    caps.dedup();
    let lists_now = caps.contains(&u32::from(CAPABLE_SINCE_CAP));
    let row = NodeMdCapabilities {
        node: lease.node.clone(),
        instance: lease.instance.clone(),
        generation: lease.generation,
        caps,
        written_tso,
        capable_since: capable_since_of(prior, stored, lists_now, written_tso),
        held_count,
    };
    row.check()?;
    Ok(row)
}

/// S6.23 MAJOR-B (field 8, the SEAM-03 owner's C2/C3): the row `set_node_held` writes over `stored` for the holder of
/// `lease` (the node's current MemberLease row, read in the same transaction): `stored` with only `held_count` set to
/// `held` (every other field as stored), or `None` when nothing may be written: the lease row is fenced, `stored` is
/// not current for `lease` (another instance or generation, a generation-0 row), `lease` is not at the writer's own
/// `(instance, generation)`, or the count is already `held`.
#[must_use]
pub fn held_row(
    stored: &NodeMdCapabilities,
    lease: &MemberLease,
    instance: &[u8; 16],
    generation: u64,
    held: u32,
) -> Option<NodeMdCapabilities> {
    let own = lease.instance.as_slice() == instance.as_slice() && lease.generation == generation;
    let fenced = lease.fenced_at_generation != 0 && lease.fenced_at_generation == lease.generation;
    if !own || fenced || !stored.current_for(lease) || stored.held_count == held {
        return None;
    }
    Some(NodeMdCapabilities {
        held_count: held,
        ..stored.clone()
    })
}

/// What [`held_members_of`] decided over the cluster's members (the S6.23 MAJOR-B readers' view).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeldMembers {
    /// Members whose current row lists [`HELD_COUNT_CAP`] with `held_count` above 0.
    pub held: Vec<[u8; 16]>,
    /// Members whose held state is unknown: a current row that does not list [`HELD_COUNT_CAP`] (the SEAM-03 owner's
    /// C4), or every member when the rows do not match the member set (fail closed).
    pub unknown: Vec<[u8; 16]>,
    /// The ClusterMembership record revision it was decided at (0: no record).
    pub membership_revision: u64,
}

/// S6.23 MAJOR-B (pure; CP-019's `md_held_members` reads its inputs at one snapshot): the members, `own` left out,
/// that may hold an answered PUT a read must not call absent. `record` and `rows` as [`capability_gate_of`]'s.
///
/// Per member: Removed, or Fenced (its entry, or its lease row fenced at its generation: released, so a 404 elsewhere
/// is what the release allows), is ignored. No lease row, no capabilities row, or a row not current for the lease
/// (stale, or generation 0) is 0: a core that does not write this record never holds. A current row listing
/// [`HELD_COUNT_CAP`] is held when its `held_count` is above 0; a current row without the capability is unknown.
#[must_use]
pub fn held_members_of(
    record: Option<(&ClusterMembership, u64)>,
    rows: &[(Option<MemberLease>, Option<NodeMdCapabilities>)],
    own: Option<&[u8; 16]>,
) -> HeldMembers {
    let Some((record, revision)) = record else {
        return HeldMembers::default();
    };
    let mut out = HeldMembers {
        membership_revision: revision,
        ..HeldMembers::default()
    };
    let others = record.members.iter().filter_map(|m| {
        let node: [u8; 16] = m.node.as_slice().try_into().ok()?;
        own.is_none_or(|o| *o != node).then_some(node)
    });
    if rows.len() != record.members.len() {
        out.unknown = others.collect();
        return out;
    }
    for (m, (lease, caps)) in record.members.iter().zip(rows) {
        let Ok(node) = <[u8; 16]>::try_from(m.node.as_slice()) else {
            continue;
        };
        if own.is_some_and(|o| *o == node)
            || matches!(m.member_state(), MemberState::Removed | MemberState::Fenced)
        {
            continue;
        }
        let (Some(l), Some(c)) = (lease, caps) else {
            continue;
        };
        let fenced = l.fenced_at_generation != 0 && l.fenced_at_generation == l.generation;
        if fenced || l.node != m.node || !c.current_for(l) {
            continue;
        }
        if !c.lists(super::binding_settings::HELD_COUNT_CAP) {
            out.unknown.push(node);
        } else if c.held_count > 0 {
            out.held.push(node);
        }
    }
    out
}

/// What [`capability_gate_of`] decided for one capability over the cluster's members.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapabilityGate {
    /// Every member that is not Removed has a valid row listing the capability.
    pub all_capable: bool,
    /// `all_capable_since`: the latest `capable_since` over the rows the gate counted (the own node's excluded when one
    /// was named, [`capability_gate_of`]); 0 when not `all_capable` (or no other member counted).
    pub since_tso: u64,
    /// The ClusterMembership record revision the gate was decided at (0: no record).
    pub membership_revision: u64,
}

impl CapabilityGate {
    /// The fail-safe gate: not capable (no record, or a read that did not decide).
    #[must_use]
    pub fn not_capable(membership_revision: u64) -> Self {
        Self {
            all_capable: false,
            since_tso: 0,
            membership_revision,
        }
    }
}

/// The capability gate for `cap` (pure; CP-019's `md_capability_gate` reads its inputs at one snapshot): `record` is
/// the ClusterMembership `0x22` record and its revision (`None`: no record, so not capable), and `rows` gives, for
/// each of `record`'s members in order, its MemberLease `0x21` row and its NodeMdCapabilities `0x23` row (`None` where
/// absent).
///
/// A member counts as capable only when its capabilities row exists, was written at its CURRENT lease's
/// `(instance, generation)` ([`NodeMdCapabilities::current_for`]; no lease row is not capable) and lists `cap`. A
/// Removed member is ignored; every other one (Declared, Joining, Active, Draining, Drained, and Fenced or released,
/// judged by its last generation, which its lease row keeps) must be capable. An empty member set is not capable.
/// `rows` of another length than the member set is not capable (fail closed).
///
/// `since_tso` is the latest `capable_since` over the counted rows. With `own` (the SEAM-03 owner's ruling for a
/// released node X's own carriers: X's own DELETE of a key whose one-sync ack is unsettled waits for it, INV-IO-45, and
/// X admits no write before its second pass ends), X's row must still be valid and list `cap` but its `capable_since`
/// is left out of the maximum; carriers written by another node keep the full rule (`own` `None`).
#[must_use]
pub fn capability_gate_of(
    record: Option<(&ClusterMembership, u64)>,
    rows: &[(Option<MemberLease>, Option<NodeMdCapabilities>)],
    cap: u16,
    own: Option<&[u8; 16]>,
) -> CapabilityGate {
    let Some((record, revision)) = record else {
        return CapabilityGate::not_capable(0);
    };
    if rows.len() != record.members.len() {
        return CapabilityGate::not_capable(revision);
    }
    let mut since = 0u64;
    let mut counted = 0usize;
    for (m, (lease, caps)) in record.members.iter().zip(rows) {
        if m.member_state() == MemberState::Removed {
            continue;
        }
        let ok = match (lease, caps) {
            (Some(l), Some(c)) => l.node == m.node && c.current_for(l) && c.lists(cap),
            _ => false,
        };
        if !ok {
            return CapabilityGate::not_capable(revision);
        }
        if own.is_none_or(|o| m.node.as_slice() != o.as_slice()) {
            since = since.max(caps.as_ref().map_or(0, |c| c.capable_since));
        }
        counted = counted.saturating_add(1);
    }
    if counted == 0 {
        return CapabilityGate::not_capable(revision);
    }
    CapabilityGate {
        all_capable: true,
        since_tso: since,
        membership_revision: revision,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
    use super::super::cluster_membership::Member;
    use super::*;

    const NODE: [u8; 16] = [7; 16];
    const A: [u8; 16] = [0xA1; 16];
    const CAP: u16 = 0x0006;

    fn row() -> NodeMdCapabilities {
        NodeMdCapabilities {
            node: NODE.to_vec(),
            instance: A.to_vec(),
            generation: 3,
            caps: vec![4, 5, 6],
            written_tso: 1 << 20,
            capable_since: 1 << 19,
            held_count: 0,
        }
    }

    fn lease(node: [u8; 16], generation: u64) -> MemberLease {
        MemberLease {
            node: node.to_vec(),
            instance: A.to_vec(),
            generation,
            renew_seq: 0,
            ttl_ms: 20_000,
            renew_ms: 5_000,
            fenced_at_generation: 0,
        }
    }

    fn member(node: [u8; 16], state: MemberState, generation: u64) -> Member {
        Member {
            node: node.to_vec(),
            state: state as i32,
            instance_generation: generation,
            protocol: 1,
            fenced_at_generation: if state == MemberState::Fenced {
                generation
            } else {
                0
            },
        }
    }

    fn caps_at(node: [u8; 16], generation: u64, caps: Vec<u32>, tso: u64) -> NodeMdCapabilities {
        NodeMdCapabilities {
            node: node.to_vec(),
            instance: A.to_vec(),
            generation,
            caps,
            written_tso: tso,
            capable_since: tso,
            held_count: 0,
        }
    }

    #[test]
    fn a_row_round_trips_and_its_rules_are_refused() {
        let ok = row();
        assert_eq!(
            decode_body::<NodeMdCapabilities>(&encode_body(&ok).unwrap()).unwrap(),
            ok
        );
        let empty = NodeMdCapabilities {
            caps: Vec::new(),
            ..row()
        };
        assert!(encode_body(&empty).is_ok(), "an empty set is a valid row");
        let mut bad_rows = Vec::new();
        for edit in [
            (|r: &mut NodeMdCapabilities| r.node = vec![0; 16]) as fn(&mut NodeMdCapabilities),
            |r| r.node = vec![7; 15],
            |r| r.instance = vec![0; 16],
            |r| r.generation = 0,
            |r| r.written_tso = 0,
            |r| r.capable_since = 0,
            |r| r.capable_since = r.written_tso + 1,
            |r| r.caps = vec![0, 4],
            |r| r.caps = vec![4, 0x1_0000],
            |r| r.caps = vec![5, 4],
            |r| r.caps = vec![4, 4],
            |r| r.caps = (1..=65).collect(),
        ] {
            let mut r = ok.clone();
            edit(&mut r);
            bad_rows.push(r);
        }
        for r in bad_rows {
            assert!(encode_body(&r).is_err(), "{r:?}");
            assert!(decode_body::<NodeMdCapabilities>(&prost::Message::encode_to_vec(&r)).is_err());
        }
    }

    #[test]
    fn the_record_lives_only_under_its_own_node_key() {
        let key = node_md_capabilities_key(&NODE).unwrap();
        assert_eq!(&key[..3], &[0x01, 0x10, FAMILY_NODE_MD_CAPABILITIES]);
        let v = encode_node_md_capabilities(&key, &row(), 2).unwrap();
        assert_eq!(decode_node_md_capabilities(&key, &v).unwrap(), (row(), 2));
        let other = node_md_capabilities_key(&[9; 16]).unwrap();
        assert!(encode_node_md_capabilities(&other, &row(), 2).is_err());
        assert!(decode_node_md_capabilities(&other, &v).is_err());
        // DENY: the MemberLease family's key (same tuple)
        let mut lease_key = key.clone();
        lease_key[2] = 0x21;
        assert!(encode_node_md_capabilities(&lease_key, &row(), 2).is_err());
        assert!(node_md_capabilities_key(&[0; 16]).is_err());
    }

    #[test]
    fn row_for_copies_the_lease_and_sorts_the_caps() {
        let l = lease(NODE, 5);
        let r = row_for(&l, &[6, 4, 5, 4], 99, None, None, 3).unwrap();
        assert_eq!(
            (
                r.node,
                r.instance,
                r.generation,
                r.caps,
                r.written_tso,
                r.capable_since,
                r.held_count
            ),
            (NODE.to_vec(), A.to_vec(), 5, vec![4, 5, 6], 99, 99, 3)
        );
        assert!(row_for(&l, &[4], 0, None, None, 0).is_err(), "a zero TSO");
        assert!(row_for(&l, &[0], 9, None, None, 0).is_err(), "a zero cap");
    }

    /// The SEAM-03 owner's field 6 rule (test (b) of the ruling): an acquire keeps the stored `capable_since` only when
    /// the stored row was current for the pre-acquire lease and listed md.cleared_at, and this binary lists it too;
    /// a restart of a capable node keeps it; a re-acquire after a downgrade (the stored row stale: the downgraded
    /// binary's acquire bumped the lease and wrote no row) resets it to the new TSO; so do a new row, a stored row
    /// without the capability, and a binary that no longer lists it.
    #[test]
    fn s623_capable_since_is_kept_across_capable_restarts_and_reset_after_a_downgrade() {
        // generation 3, capable since 100, written at 150
        let stored = NodeMdCapabilities {
            capable_since: 100,
            ..caps_at(NODE, 3, vec![4, 5, 6], 150)
        };
        // ALLOW: an ordinary restart over the current row keeps it
        let next = row_for(
            &lease(NODE, 4),
            &[4, 5, 6],
            400,
            Some(&lease(NODE, 3)),
            Some(&stored),
            0,
        )
        .unwrap();
        assert_eq!((next.written_tso, next.capable_since), (400, 100));
        // the restart after it keeps it again
        let again = row_for(
            &lease(NODE, 5),
            &[4, 5, 6],
            500,
            Some(&lease(NODE, 4)),
            Some(&next),
            0,
        )
        .unwrap();
        assert_eq!(again.capable_since, 100);
        // (b) DENY: a downgrade then an upgrade: the downgraded binary's acquire left the lease at generation 4 with
        // the row still at 3 (stale): the upgraded acquire starts afresh
        let up = row_for(
            &lease(NODE, 5),
            &[4, 5, 6],
            600,
            Some(&lease(NODE, 4)),
            Some(&stored),
            0,
        )
        .unwrap();
        assert_eq!(up.capable_since, 600);
        // DENY: no prior lease or row; a stored row without the capability; this binary without it
        assert_eq!(capable_since_of(None, Some(&stored), true, 700), 700);
        assert_eq!(
            capable_since_of(Some(&lease(NODE, 3)), None, true, 700),
            700
        );
        let without = caps_at(NODE, 3, vec![4, 5], 150);
        assert_eq!(
            capable_since_of(Some(&lease(NODE, 3)), Some(&without), true, 700),
            700
        );
        assert_eq!(
            capable_since_of(Some(&lease(NODE, 3)), Some(&stored), false, 700),
            700
        );
        assert_eq!(
            capable_since_of(Some(&lease(NODE, 3)), Some(&stored), true, 700),
            100
        );
    }

    /// m4 (and the gate's rules): all capable => since = the latest capable_since (the own node's left out for its own
    /// carriers, its row still required current); one stale row (generation mismatch, e.g. a downgraded binary's
    /// acquire) => not capable; one missing row or lease => not capable; a Removed member is ignored; a Fenced
    /// (released) member is judged by its last generation; no record => not capable; C2 (ii) an all-Removed membership
    /// => not capable.
    #[test]
    fn s623_the_gate_counts_only_rows_at_each_members_current_lease() {
        let (x, y, z) = ([0x58; 16], [0x59; 16], [0x5A; 16]);
        let full = vec![4, 5, 6];
        let record = |members: Vec<Member>| ClusterMembership {
            cluster_epoch: 2,
            protocol_floor: 1,
            created_on_empty: false,
            members,
        };
        let two = record(vec![
            member(x, MemberState::Active, 3),
            member(y, MemberState::Active, 4),
        ]);
        let ok_rows = vec![
            (Some(lease(x, 3)), Some(caps_at(x, 3, full.clone(), 100))),
            (Some(lease(y, 4)), Some(caps_at(y, 4, full.clone(), 250))),
        ];
        // ALLOW: every member capable; since = max capable_since
        assert_eq!(
            capability_gate_of(Some((&two, 7)), &ok_rows, CAP, None),
            CapabilityGate {
                all_capable: true,
                since_tso: 250,
                membership_revision: 7
            }
        );
        // the own node's capable_since is left out for its own carriers (the SEAM-03 owner's ruling), its row still
        // required valid: Y's own carriers count only X's row (100), X's own carriers only Y's (250)
        assert_eq!(
            capability_gate_of(Some((&two, 7)), &ok_rows, CAP, Some(&y)).since_tso,
            100
        );
        assert_eq!(
            capability_gate_of(Some((&two, 7)), &ok_rows, CAP, Some(&x)).since_tso,
            250
        );
        let mut own_stale = ok_rows.clone();
        own_stale[0].0 = Some(lease(x, 4));
        assert!(
            !capability_gate_of(Some((&two, 7)), &own_stale, CAP, Some(&x)).all_capable,
            "the own row must still be current"
        );
        // capable_since, not written_tso: a restarted capable member keeps the gate's since
        let mut restarted = ok_rows.clone();
        restarted[1].1 = Some(NodeMdCapabilities {
            capable_since: 90,
            ..caps_at(y, 4, full.clone(), 900)
        });
        assert_eq!(
            capability_gate_of(Some((&two, 7)), &restarted, CAP, Some(&x)).since_tso,
            90
        );
        // DENY (m4): a stale row, written at an earlier generation than the current lease's
        let mut stale = ok_rows.clone();
        stale[1].0 = Some(lease(y, 5));
        assert!(!capability_gate_of(Some((&two, 7)), &stale, CAP, None).all_capable);
        // DENY: another instance at the same generation
        let mut other_instance = ok_rows.clone();
        if let Some(c) = other_instance[1].1.as_mut() {
            c.instance = vec![0xB2; 16];
        }
        assert!(!capability_gate_of(Some((&two, 7)), &other_instance, CAP, None).all_capable);
        // DENY: a row without the capability (an older capability set)
        let mut old_set = ok_rows.clone();
        old_set[0].1 = Some(caps_at(x, 3, vec![4, 5], 100));
        assert!(!capability_gate_of(Some((&two, 7)), &old_set, CAP, None).all_capable);
        // DENY: a missing caps row (an old binary never writes one) and a missing lease row
        let mut no_caps = ok_rows.clone();
        no_caps[0].1 = None;
        assert!(!capability_gate_of(Some((&two, 7)), &no_caps, CAP, None).all_capable);
        let mut no_lease = ok_rows.clone();
        no_lease[0].0 = None;
        assert!(!capability_gate_of(Some((&two, 7)), &no_lease, CAP, None).all_capable);
        // a Removed member is ignored, whatever its rows
        let with_removed = record(vec![
            member(x, MemberState::Active, 3),
            member(y, MemberState::Active, 4),
            member(z, MemberState::Removed, 2),
        ]);
        let mut rows3 = ok_rows.clone();
        rows3.push((None, None));
        assert!(capability_gate_of(Some((&with_removed, 8)), &rows3, CAP, None).all_capable);
        // a Fenced (released) member is judged by its last generation: its lease row keeps it
        let with_fenced = record(vec![
            member(x, MemberState::Active, 3),
            member(y, MemberState::Fenced, 4),
        ]);
        let mut fenced_lease = lease(y, 4);
        fenced_lease.fenced_at_generation = 4;
        let fenced_rows = vec![
            ok_rows[0].clone(),
            (
                Some(fenced_lease.clone()),
                Some(caps_at(y, 4, full.clone(), 250)),
            ),
        ];
        assert!(capability_gate_of(Some((&with_fenced, 9)), &fenced_rows, CAP, None).all_capable);
        let fenced_no_caps = vec![ok_rows[0].clone(), (Some(fenced_lease), None)];
        assert!(
            !capability_gate_of(Some((&with_fenced, 9)), &fenced_no_caps, CAP, None).all_capable
        );
        // a declared member that never ran (no lease) holds the gate shut
        let declared = record(vec![member(x, MemberState::Active, 3), Member::seeded(y)]);
        let declared_rows = vec![ok_rows[0].clone(), (None, None)];
        assert!(!capability_gate_of(Some((&declared, 3)), &declared_rows, CAP, None).all_capable);
        // no record, a rows/members length mismatch and an all-Removed set: not capable
        assert_eq!(
            capability_gate_of(None, &[], CAP, None),
            CapabilityGate::not_capable(0)
        );
        assert!(!capability_gate_of(Some((&two, 7)), &ok_rows[..1], CAP, None).all_capable);
        let none = record(vec![member(z, MemberState::Removed, 2)]);
        assert!(!capability_gate_of(Some((&none, 1)), &[(None, None)], CAP, None).all_capable);
    }

    /// S6.23 MAJOR-B field 8: a row with `held_count` round-trips, and a row of 0 encodes exactly as one written
    /// before field 8 (an older reader decodes it unchanged).
    #[test]
    fn s623_held_count_round_trips_and_zero_is_the_pre_field_8_encoding() {
        let held = NodeMdCapabilities {
            held_count: 3,
            ..row()
        };
        let bytes = encode_body(&held).unwrap();
        assert_eq!(decode_body::<NodeMdCapabilities>(&bytes).unwrap(), held);
        let zero = encode_body(&row()).unwrap();
        // proto3 omits a 0: the field-8 row is the old bytes plus exactly tag 0x40 and the varint 3
        assert_eq!(bytes, [zero.clone(), vec![8 << 3, 3]].concat());
    }

    /// S6.23 MAJOR-B (the SEAM-03 owner's C2/C3): `held_row` changes only field 8, and only for the holder of the
    /// current lease. DENY: another instance or generation, a fenced lease, a stale or generation-0 row, an unchanged
    /// count.
    #[test]
    fn s623_held_row_sets_only_field_8_for_the_current_holder() {
        let stored = NodeMdCapabilities {
            caps: vec![4, 5, 6, 8],
            ..caps_at(NODE, 3, vec![], 150)
        };
        let l = lease(NODE, 3);
        let w = held_row(&stored, &l, &A, 3, 2).unwrap();
        assert_eq!(
            w,
            NodeMdCapabilities {
                held_count: 2,
                ..stored.clone()
            }
        );
        let back = held_row(&w, &l, &A, 3, 0).unwrap();
        assert_eq!(back, stored, "a drain restores every other field as stored");
        assert_eq!(held_row(&stored, &l, &A, 3, 0), None, "unchanged");
        assert_eq!(
            held_row(&stored, &l, &[9; 16], 3, 2),
            None,
            "another instance"
        );
        assert_eq!(held_row(&stored, &l, &A, 4, 2), None, "another generation");
        let fenced = MemberLease {
            fenced_at_generation: 3,
            ..l.clone()
        };
        assert_eq!(held_row(&stored, &fenced, &A, 3, 2), None, "a fenced lease");
        assert_eq!(
            held_row(&stored, &lease(NODE, 4), &A, 4, 2),
            None,
            "a stale row"
        );
        let gen0 = NodeMdCapabilities {
            generation: 0,
            ..stored.clone()
        };
        let l0 = MemberLease {
            generation: 0,
            ..l.clone()
        };
        assert!(
            !gen0.current_for(&l0),
            "a generation-0 row is never current"
        );
        assert_eq!(held_row(&gen0, &l0, &A, 0, 2), None);
    }

    /// S6.23 MAJOR-B readers (test (d) half, the SEAM-03 owner's C4): held only on a current row listing md.held-count
    /// with a count above 0; a current row without the cap is unknown; an absent or stale row, a fenced or Removed
    /// member and the own node count as nothing; a rows/members mismatch makes every other member unknown.
    #[test]
    fn s623_held_members_count_only_current_rows_and_unknown_without_the_cap() {
        let (x, y, z, w) = ([0x58; 16], [0x59; 16], [0x5A; 16], [0x5B; 16]);
        let record = ClusterMembership {
            cluster_epoch: 2,
            protocol_floor: 1,
            created_on_empty: false,
            members: vec![
                member(x, MemberState::Active, 3),
                member(y, MemberState::Joining, 4),
                member(z, MemberState::Active, 2),
                member(w, MemberState::Active, 5),
            ],
        };
        let with = |n, g, held| NodeMdCapabilities {
            held_count: held,
            ..caps_at(n, g, vec![6, 8], 100)
        };
        let rows = vec![
            (Some(lease(x, 3)), Some(with(x, 3, 0))),
            (Some(lease(y, 4)), Some(with(y, 4, 2))),
            (Some(lease(z, 2)), Some(caps_at(z, 2, vec![6], 100))),
            (Some(lease(w, 5)), None),
        ];
        let v = held_members_of(Some((&record, 7)), &rows, None);
        assert_eq!(
            v,
            HeldMembers {
                held: vec![y],
                unknown: vec![z],
                membership_revision: 7,
            }
        );
        // the own node is left out (its own held set is exact)
        let own = held_members_of(Some((&record, 7)), &rows, Some(&y));
        assert!(own.held.is_empty());
        // DENY: a stale row (y's lease moved on), a fenced lease, a Fenced or Removed entry: nothing
        let mut stale = rows.clone();
        stale[1].0 = Some(lease(y, 5));
        stale[2].1 = Some(caps_at(z, 1, vec![6], 100));
        assert_eq!(
            held_members_of(Some((&record, 7)), &stale, None),
            HeldMembers {
                membership_revision: 7,
                ..HeldMembers::default()
            }
        );
        let mut fenced = rows.clone();
        fenced[1].0 = Some(MemberLease {
            fenced_at_generation: 4,
            ..lease(y, 4)
        });
        assert!(
            held_members_of(Some((&record, 7)), &fenced, None)
                .held
                .is_empty()
        );
        let mut released = record.clone();
        released.members[1] = member(y, MemberState::Fenced, 4);
        released.members[2] = member(z, MemberState::Removed, 2);
        assert_eq!(
            held_members_of(Some((&released, 8)), &rows, None),
            HeldMembers {
                membership_revision: 8,
                ..HeldMembers::default()
            }
        );
        // no record: nothing; a mismatch: every other member unknown (fail closed)
        assert_eq!(held_members_of(None, &rows, None), HeldMembers::default());
        assert_eq!(
            held_members_of(Some((&record, 7)), &rows[..2], Some(&x)).unknown,
            vec![y, z, w]
        );
    }
}
