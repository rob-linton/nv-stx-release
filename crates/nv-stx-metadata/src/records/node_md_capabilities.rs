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
//! - **Read by no older binary**: a binary from before this record never reads the family; nothing it decodes changes.
//!
//! Access: CP-019's member lease acquire and rejoin (write) and `md_capability_gate` (read). The body has no `Record`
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
    /// The MemberLease generation the writing acquire or rejoin wrote, ≥ 1; S6.23 (b2): 0 for a row a (b2) core writes
    /// at its start while the node has no MemberLease row ("advertised, no lease", [`advertised_row`]), which no gate
    /// counts (no lease has generation 0) and which only a join under the floor reads.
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
    /// S6.23 (b2), the SEAM-03 owner's field 7: the PD TSO (start timestamp) of the CP-019 transaction that added the
    /// node's ClusterMembership `0x22` entry under the S6.23 floor (`super::delete_mark::DeleteMarkFloor`); 0: never
    /// added under the floor (added before it, or not added). Kept by every later acquire or rejoin of the node
    /// ([`row_for`]); a released node's absent-head bound leaves out a member with `added_tso` above the answer's time
    /// and at or above the floor.
    #[prost(uint64, tag = "7")]
    pub added_tso: u64,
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
        self.node == lease.node
            && self.instance == lease.instance
            && self.generation == lease.generation
    }
}

impl Body for NodeMdCapabilities {
    const SCHEMA_ID: u16 = NODE_MD_CAPABILITIES_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(&self.node, "node is not a 16-byte non-zero id")?;
        id(&self.instance, "instance is not a 16-byte non-zero id")?;
        // S6.23 (b2): generation 0 is the advertised row of a node with no lease ([`advertised_row`]); its validity
        // against the lease row is the reader's (`super::delete_mark::joiner_admitted`)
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
/// `stored` (the capabilities row before it).
///
/// # Errors
/// `MD_VALUE_MALFORMED` when the row breaks a rule (a zero TSO, more than [`CAPS_MAX`] codes, a zero code).
pub fn row_for(
    lease: &MemberLease,
    caps: &[u16],
    written_tso: u64,
    prior: Option<&MemberLease>,
    stored: Option<&NodeMdCapabilities>,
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
        // S6.23 (b2): the node's add under the floor stays recorded across its acquires and rejoins
        added_tso: stored.map_or(0, |c| c.added_tso),
    };
    row.check()?;
    Ok(row)
}

/// S6.23 (b2), the SEAM-03 owner's join declaration: the row a (b2) core writes at its start, before (and whether or
/// not) it is a member, while its node has NO MemberLease row: generation 0 ("advertised, no lease"), `instance` the
/// process's lease instance, `caps` the binary's supported set (sorted and deduplicated here), `written_tso` and
/// `capable_since` the writing transaction's start TSO, and `added_tso` kept from `stored` (a node added under the floor
/// whose core restarted before its first acquire). Its first acquire overwrites it at generation ≥ 1 ([`row_for`]).
///
/// # Errors
/// `MD_VALUE_MALFORMED` when the row breaks a rule (a zero ID or TSO, more than [`CAPS_MAX`] codes, a zero code).
pub fn advertised_row(
    node: &[u8; 16],
    instance: &[u8; 16],
    caps: &[u16],
    written_tso: u64,
    stored: Option<&NodeMdCapabilities>,
) -> Result<NodeMdCapabilities, MdCodecError> {
    let mut caps: Vec<u32> = caps.iter().map(|c| u32::from(*c)).collect();
    caps.sort_unstable();
    caps.dedup();
    let row = NodeMdCapabilities {
        node: node.to_vec(),
        instance: instance.to_vec(),
        generation: 0,
        caps,
        written_tso,
        capable_since: written_tso,
        added_tso: stored.map_or(0, |c| c.added_tso),
    };
    row.check()?;
    Ok(row)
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

/// S6.23 (b2): one member a released node's absent-head bound may leave out: added under the S6.23 floor (its row's
/// `added_tso` non-zero and at or above `floor_tso`), so it ran a (b2) core from its add, and every DELETE it made
/// without an order stamp wrote an UnstampedDeleteMark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LateMember {
    /// Its row's `added_tso`.
    pub added_tso: u64,
    /// Its `capable_since` when its row is valid at its current lease and lists the capability; `None` otherwise (an
    /// answer it is not left out for is then held).
    pub capable_since: Option<u64>,
}

/// S6.23 (b2), the SEAM-03 owner's bound for a released node's late publication over an absent head: the gate over the
/// members that always count (`base`: every member not added under the floor, the own node's row required but its
/// `capable_since` left out, as [`capability_gate_of`]) and the members added under the floor (`late`), each left out
/// only for an answer older than its add ([`Self::since_for`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbsentBound {
    /// The gate over every member but the late ones.
    pub base: CapabilityGate,
    /// The members added under the floor (never the own node).
    pub late: Vec<LateMember>,
}

impl AbsentBound {
    /// The fail-safe bound: nothing trusted (a read that did not decide).
    #[must_use]
    pub fn closed() -> Self {
        Self {
            base: CapabilityGate::not_capable(0),
            late: Vec::new(),
        }
    }

    /// `all_capable_since` for one answer: `None` (held) when the base gate is closed or a late member that is not
    /// left out (`left_out(added_tso)` false: added at or before the answer) is not capable; otherwise the latest
    /// `capable_since` over the base and the late members that are not left out.
    #[must_use]
    pub fn since_for(&self, left_out: impl Fn(u64) -> bool) -> Option<u64> {
        if !self.base.all_capable {
            return None;
        }
        let mut since = self.base.since_tso;
        for m in &self.late {
            // SEAM-03 INV-MD-38: a member present at the answer's time stays in the (a) bound (the owner's MINOR line)
            if left_out(m.added_tso) {
                continue;
            }
            since = since.max(m.capable_since?);
        }
        Some(since)
    }
}

/// S6.23 (b2): the [`AbsentBound`] for `cap` over one snapshot's `record` and `rows` (as [`capability_gate_of`]) and the
/// DeleteMarkFloor's `floor_tso` (`None`: no floor, so no member is late). A member other than `own` that is not Removed
/// is late when its NodeMdCapabilities row (current or not) carries `added_tso` non-zero and at or above the floor; any
/// other member, and a member with no row, counts as before. `rows` of another length than the member set is closed.
#[must_use]
pub fn absent_bound_of(
    record: Option<(&ClusterMembership, u64)>,
    rows: &[(Option<MemberLease>, Option<NodeMdCapabilities>)],
    cap: u16,
    own: Option<&[u8; 16]>,
    floor_tso: Option<u64>,
) -> AbsentBound {
    let Some((rec, revision)) = record else {
        return AbsentBound::closed();
    };
    if rows.len() != rec.members.len() {
        return AbsentBound {
            base: CapabilityGate::not_capable(revision),
            late: Vec::new(),
        };
    }
    let mut base_rec = ClusterMembership {
        members: Vec::with_capacity(rec.members.len()),
        ..rec.clone()
    };
    let mut base_rows = Vec::with_capacity(rows.len());
    let mut late = Vec::new();
    for (m, (lease, caps)) in rec.members.iter().zip(rows) {
        let is_own = own.is_some_and(|o| m.node.as_slice() == o.as_slice());
        let added = caps.as_ref().map_or(0, |c| c.added_tso);
        let under_floor = floor_tso.is_some_and(|f| added != 0 && added >= f);
        if m.member_state() != MemberState::Removed && !is_own && under_floor {
            let capable = match (lease, caps) {
                (Some(l), Some(c)) => l.node == m.node && c.current_for(l) && c.lists(cap),
                _ => false,
            };
            late.push(LateMember {
                added_tso: added,
                capable_since: capable.then(|| caps.as_ref().map_or(0, |c| c.capable_since)),
            });
            continue;
        }
        base_rec.members.push(m.clone());
        base_rows.push((lease.clone(), caps.clone()));
    }
    AbsentBound {
        base: capability_gate_of(Some((&base_rec, revision)), &base_rows, cap, own),
        late,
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
            added_tso: 0,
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
            windowless_acks: false,
            pending_buckets: Vec::new(),
            pending_all: false,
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
            added_tso: 0,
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
        // S6.23 (b2): generation 0 is the advertised row of a node with no lease, and field 7 round-trips
        let advertised = NodeMdCapabilities {
            generation: 0,
            added_tso: 1 << 21,
            ..row()
        };
        assert_eq!(
            decode_body::<NodeMdCapabilities>(&encode_body(&advertised).unwrap()).unwrap(),
            advertised
        );
        let mut bad_rows = Vec::new();
        for edit in [
            (|r: &mut NodeMdCapabilities| r.node = vec![0; 16]) as fn(&mut NodeMdCapabilities),
            |r| r.node = vec![7; 15],
            |r| r.instance = vec![0; 16],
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
        let r = row_for(&l, &[6, 4, 5, 4], 99, None, None).unwrap();
        assert_eq!(
            (
                r.node,
                r.instance,
                r.generation,
                r.caps,
                r.written_tso,
                r.capable_since
            ),
            (NODE.to_vec(), A.to_vec(), 5, vec![4, 5, 6], 99, 99)
        );
        assert!(row_for(&l, &[4], 0, None, None).is_err(), "a zero TSO");
        assert!(row_for(&l, &[0], 9, None, None).is_err(), "a zero cap");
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

    /// S6.23 (b2), X's bound: a member added under the floor (`added_tso` ≥ floor) is left out for an answer older than
    /// its add, and counts (capable_since, or held when not capable) for one at or after it; a member added before the
    /// floor, one with no `added_tso`, and every member with no floor count as (a); the own row is never late.
    #[test]
    fn s623_b2_the_absent_bound_leaves_out_only_members_added_under_the_floor_after_the_answer() {
        let (x, y, z) = ([0x58; 16], [0x59; 16], [0x5A; 16]);
        let full = vec![4, 5, 6, 7];
        let rec = ClusterMembership {
            cluster_epoch: 2,
            protocol_floor: 1,
            created_on_empty: false,
            members: vec![
                member(x, MemberState::Active, 1),
                member(y, MemberState::Active, 1),
                member(z, MemberState::Active, 1),
            ],
        };
        let z_row = |added: u64| NodeMdCapabilities {
            added_tso: added,
            ..caps_at(z, 1, full.clone(), 600)
        };
        let rows = |z_caps: NodeMdCapabilities, z_lease: Option<MemberLease>| {
            vec![
                (Some(lease(x, 1)), Some(caps_at(x, 1, full.clone(), 50))),
                (Some(lease(y, 1)), Some(caps_at(y, 1, full.clone(), 100))),
                (z_lease, Some(z_caps)),
            ]
        };
        let late = rows(z_row(500), Some(lease(z, 1)));
        let b = absent_bound_of(Some((&rec, 9)), &late, CAP, Some(&x), Some(400));
        assert_eq!(b.late.len(), 1);
        // an answer at 300: Z added after it, left out; Y's 100 bounds (X's own 50 left out)
        assert_eq!(b.since_for(|added| added > 300), Some(100));
        // an answer at 500: Z present, its capable_since counts
        assert_eq!(b.since_for(|added| added > 500), Some(600));
        // no floor: Z counts as (a) for every answer
        let nf = absent_bound_of(Some((&rec, 9)), &late, CAP, Some(&x), None);
        assert!(nf.late.is_empty());
        assert_eq!(nf.since_for(|added| added > 300), Some(600));
        // added before the floor, or no added_tso: (a)
        for added in [300, 0] {
            let a = absent_bound_of(
                Some((&rec, 9)),
                &rows(z_row(added), Some(lease(z, 1))),
                CAP,
                Some(&x),
                Some(400),
            );
            assert!(a.late.is_empty(), "{added}");
            assert_eq!(a.since_for(|t| t > 300), Some(600));
        }
        // a late member not capable yet (advertised, no lease): left out before its add, held after it
        let adv = NodeMdCapabilities {
            generation: 0,
            ..z_row(500)
        };
        let nc = absent_bound_of(Some((&rec, 9)), &rows(adv, None), CAP, Some(&x), Some(400));
        assert_eq!(nc.since_for(|added| added > 300), Some(100));
        assert_eq!(nc.since_for(|added| added > 500), None);
        // DENY: the base gate closed (Y not capable) holds every answer, late members or not
        let mut y_out = late.clone();
        y_out[1].1 = None;
        let c = absent_bound_of(Some((&rec, 9)), &y_out, CAP, Some(&x), Some(400));
        assert_eq!(c.since_for(|_| true), None);
        // the own row is never late, whatever it carries
        let mut own_added = late.clone();
        own_added[0].1 = Some(NodeMdCapabilities {
            added_tso: 900,
            ..caps_at(x, 1, full.clone(), 50)
        });
        let o = absent_bound_of(Some((&rec, 9)), &own_added, CAP, Some(&x), Some(400));
        assert_eq!(o.late.len(), 1);
        assert_eq!(AbsentBound::closed().since_for(|_| true), None);
    }
}
