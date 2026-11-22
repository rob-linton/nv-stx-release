#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use nv_stx_errors::md;
use nv_stx_metadata::records::cluster_membership::{ClusterMembership, Member, MemberState};
use nv_stx_metadata::records::delete_mark::{
    DeleteMarkFloor, decode_delete_mark_floor, delete_mark_floor_key, encode_delete_mark_floor,
};
use nv_stx_metadata::records::member_lease::{
    MemberLease, acquire_step, encode_member_lease, member_lease_key,
};
use nv_stx_metadata::records::node_md_capabilities::{
    NodeMdCapabilities, decode_node_md_capabilities, encode_node_md_capabilities,
    node_md_capabilities_key,
};

use super::*;
use crate::authority::membership_declare::membership_detail;
use crate::authority::{caps_row_apply, member_lease_apply};

const Z: [u8; 16] = [0x5A; 16];
const Y: [u8; 16] = [0x59; 16];
const INST: [u8; 16] = [0xA1; 16];
/// The caps an S6.23 core without (b2) advertises: no md.delete-mark.
const PRE_B2: &[u16] = &[0x0004, 0x0005, 0x0006];

fn lease(node: [u8; 16], generation: u64) -> MemberLease {
    MemberLease {
        node: node.to_vec(),
        instance: INST.to_vec(),
        generation,
        renew_seq: 0,
        ttl_ms: 20_000,
        renew_ms: 5_000,
        fenced_at_generation: 0,
    }
}

fn lease_bytes(node: [u8; 16], generation: u64) -> Vec<u8> {
    encode_member_lease(
        &member_lease_key(&node).unwrap(),
        &lease(node, generation),
        1,
    )
    .unwrap()
}

fn caps_row(node: [u8; 16], generation: u64, caps: &[u16]) -> NodeMdCapabilities {
    NodeMdCapabilities {
        node: node.to_vec(),
        instance: INST.to_vec(),
        generation,
        caps: caps.iter().map(|c| u32::from(*c)).collect(),
        written_tso: 100 << 18,
        capable_since: 100 << 18,
        added_tso: 0,
    }
}

fn caps_bytes(node: [u8; 16], generation: u64, caps: &[u16]) -> Vec<u8> {
    let key = node_md_capabilities_key(&node).unwrap();
    encode_node_md_capabilities(&key, &caps_row(node, generation, caps), 3).unwrap()
}

fn floor_bytes(tso: u64) -> Vec<u8> {
    encode_delete_mark_floor(
        &delete_mark_floor_key().unwrap(),
        &DeleteMarkFloor { floor_tso: tso },
    )
    .unwrap()
}

fn member(node: [u8; 16], state: MemberState) -> Member {
    Member {
        node: node.to_vec(),
        state: state as i32,
        instance_generation: 1,
        protocol: 1,
        fenced_at_generation: 0,
        windowless_acks: false,
        pending_buckets: Vec::new(),
        pending_all: false,
    }
}

fn refused_under_floor(r: Result<Vec<KeyValue>, MdError>) {
    let e = r.expect_err("refused");
    assert_eq!(e.code(), md::MD_UNKNOWN_REQUIRED_CAPABILITY);
    assert_eq!(membership_detail(&e), Some(JOINER_REFUSED));
}

/// S6.23 (b2), the XO's deny and allow pair and nv-stx5's floor-set add: with the floor written, a pre-(b2) joiner (no
/// NodeMdCapabilities row; a row without md.delete-mark; an advertised generation-0 row while a lease row exists; a row
/// at a stale lease) is refused `MD_UNKNOWN_REQUIRED_CAPABILITY` with the detail and NO write; a (b2)-capable joiner
/// (advertised with no lease, or at its current lease) is admitted, and its row is rewritten with `added_tso` the add's
/// TSO at the next revision. With no floor nothing is checked or written.
#[test]
fn s623_b2_a_pre_b2_joiner_is_refused_at_add_with_nothing_written_and_a_b2_joiner_is_admitted() {
    let floor = floor_bytes(50 << 18);
    let tso = 200 << 18;
    // DENY: no 0x23 row at all (a binary from before S6.23)
    refused_under_floor(join_floor_apply(Some(&floor), &[(&Z, None, None)], tso));
    // DENY: an S6.23 core without (b2): md.cleared_at but no md.delete-mark, advertised or at its current lease
    let pre = caps_bytes(Z, 0, PRE_B2);
    refused_under_floor(join_floor_apply(
        Some(&floor),
        &[(&Z, None, Some(&pre))],
        tso,
    ));
    let (l1, pre1) = (lease_bytes(Z, 1), caps_bytes(Z, 1, PRE_B2));
    refused_under_floor(join_floor_apply(
        Some(&floor),
        &[(&Z, Some(&l1), Some(&pre1))],
        tso,
    ));
    // DENY: generation 0 is valid only while no lease row exists; a row at an earlier lease is stale
    let adv = caps_bytes(Z, 0, KNOWN_CAPS);
    refused_under_floor(join_floor_apply(
        Some(&floor),
        &[(&Z, Some(&l1), Some(&adv))],
        tso,
    ));
    let l2 = lease_bytes(Z, 2);
    let at1 = caps_bytes(Z, 1, KNOWN_CAPS);
    refused_under_floor(join_floor_apply(
        Some(&floor),
        &[(&Z, Some(&l2), Some(&at1))],
        tso,
    ));
    // DENY: one refused joiner refuses the whole add, the admitted one included
    refused_under_floor(join_floor_apply(
        Some(&floor),
        &[
            (&Y, None, Some(&caps_bytes(Y, 0, KNOWN_CAPS))),
            (&Z, None, None),
        ],
        tso,
    ));
    // ALLOW: a (b2) core advertised with no lease
    let ckey = node_md_capabilities_key(&Z).unwrap();
    let w = join_floor_apply(Some(&floor), &[(&Z, None, Some(&adv))], tso).unwrap();
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].0, ckey);
    let (row, rev) = decode_node_md_capabilities(&ckey, &w[0].1).unwrap();
    assert_eq!((row.added_tso, row.generation, rev), (tso, 0, 4));
    assert_eq!(
        NodeMdCapabilities {
            added_tso: 0,
            ..row
        },
        caps_row(Z, 0, KNOWN_CAPS),
        "only added_tso changes"
    );
    // ALLOW: a (b2) core at its current lease
    let w = join_floor_apply(Some(&floor), &[(&Z, Some(&l1), Some(&at1))], tso).unwrap();
    assert_eq!(
        decode_node_md_capabilities(&ckey, &w[0].1)
            .unwrap()
            .0
            .added_tso,
        tso
    );
    // no floor: nothing checked, nothing written (a pre-(b2) joiner is added as before)
    assert!(
        join_floor_apply(None, &[(&Z, None, None)], tso)
            .unwrap()
            .is_empty()
    );
    // a floor that does not decode refuses the add, never read as "no floor"
    assert_eq!(
        join_floor_apply(Some(b"junk"), &[(&Z, None, Some(&adv))], tso)
            .unwrap_err()
            .code(),
        md::MD_VALUE_MALFORMED
    );
}

/// S6.23 (b2), nv-stx5's "floor cannot be written while any member lacks 0x0007": the floor is inserted only over a
/// snapshot where every member advertises md.cleared_at AND md.delete-mark at its current lease; a stored floor is
/// answered and never rewritten; a Removed member is ignored; no record is no floor.
#[test]
fn s623_b2_the_floor_is_written_only_while_every_member_lists_md_delete_mark() {
    let rec = ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: 1,
        created_on_empty: false,
        members: vec![
            member(Y, MemberState::Active),
            member(Z, MemberState::Active),
        ],
    };
    let full = |n| (Some(lease(n, 1)), Some(caps_row(n, 1, KNOWN_CAPS)));
    let tso = 300 << 18;
    // DENY: Z lacks md.delete-mark (an S6.23 core without (b2))
    let rows = vec![full(Y), (Some(lease(Z, 1)), Some(caps_row(Z, 1, PRE_B2)))];
    assert_eq!(
        floor_apply(None, Some((&rec, 4)), &rows, tso).unwrap(),
        (None, None)
    );
    // DENY: Z's row stale (an older binary's acquire bumped its lease), or advertised with no lease yet
    let rows = vec![
        full(Y),
        (Some(lease(Z, 2)), Some(caps_row(Z, 1, KNOWN_CAPS))),
    ];
    assert_eq!(
        floor_apply(None, Some((&rec, 4)), &rows, tso).unwrap(),
        (None, None)
    );
    let rows = vec![full(Y), (None, Some(caps_row(Z, 0, KNOWN_CAPS)))];
    assert_eq!(
        floor_apply(None, Some((&rec, 4)), &rows, tso).unwrap(),
        (None, None)
    );
    // no record: no floor
    assert_eq!(floor_apply(None, None, &[], tso).unwrap(), (None, None));
    // ALLOW: every member lists both
    let rows = vec![full(Y), full(Z)];
    let (f, w) = floor_apply(None, Some((&rec, 4)), &rows, tso).unwrap();
    assert_eq!(f, Some(tso));
    let (k, v) = w.unwrap();
    assert_eq!(k, delete_mark_floor_key().unwrap());
    assert_eq!(decode_delete_mark_floor(&k, &v).unwrap().floor_tso, tso);
    // a Removed member that lacks it is ignored
    let gone = ClusterMembership {
        members: vec![
            member(Y, MemberState::Active),
            member(Z, MemberState::Removed),
        ],
        ..rec.clone()
    };
    let rows = vec![full(Y), (None, None)];
    assert_eq!(
        floor_apply(None, Some((&gone, 5)), &rows, tso).unwrap().0,
        Some(tso)
    );
    // insert-only: a stored floor is answered, never rewritten, whatever the members now advertise
    let stored = floor_bytes(40 << 18);
    let rows = vec![full(Y), (Some(lease(Z, 1)), Some(caps_row(Z, 1, PRE_B2)))];
    assert_eq!(
        floor_apply(Some(&stored), Some((&rec, 4)), &rows, tso).unwrap(),
        (Some(40 << 18), None)
    );
    assert_eq!(
        floor_apply(Some(b"junk"), Some((&rec, 4)), &rows, tso)
            .unwrap_err()
            .code(),
        md::MD_VALUE_MALFORMED
    );
}

/// S6.23 (b2), the join declaration: a (b2) core advertises at generation 0 only while its node has no lease row; its
/// first acquire overwrites the row at generation 1 and keeps `added_tso` (and every later acquire keeps it); a stored
/// row that does not decode is refused.
#[test]
fn s623_b2_a_core_advertises_at_generation_0_without_a_lease_and_its_acquire_keeps_added_tso() {
    let ckey = node_md_capabilities_key(&Z).unwrap();
    let lkey = member_lease_key(&Z).unwrap();
    // a node with a lease row advertises with its acquire, never at generation 0
    let l1 = lease_bytes(Z, 1);
    assert_eq!(
        advertise_apply(&Z, &INST, Some(&l1), None, KNOWN_CAPS, 10 << 18).unwrap(),
        None
    );
    let (k, v) = advertise_apply(&Z, &INST, None, None, KNOWN_CAPS, 10 << 18)
        .unwrap()
        .unwrap();
    assert_eq!(k, ckey);
    let (row, rev) = decode_node_md_capabilities(&ckey, &v).unwrap();
    assert_eq!(
        (row.generation, row.written_tso, row.added_tso, rev),
        (0, 10 << 18, 0, 1)
    );
    let known: Vec<u32> = KNOWN_CAPS.iter().map(|c| u32::from(*c)).collect();
    assert_eq!(row.caps, known);
    assert!(
        known.contains(&0x0007),
        "this binary advertises md.delete-mark"
    );
    // added under the floor while advertised
    let floor = floor_bytes(5 << 18);
    let added = join_floor_apply(Some(&floor), &[(&Z, None, Some(&v))], 20 << 18).unwrap();
    let v = added[0].1.clone();
    // a restart before the first acquire re-advertises and keeps added_tso
    let (_, again) = advertise_apply(&Z, &INST, None, Some(&v), KNOWN_CAPS, 30 << 18)
        .unwrap()
        .unwrap();
    let (row, rev) = decode_node_md_capabilities(&ckey, &again).unwrap();
    assert_eq!(
        (row.added_tso, row.written_tso, rev),
        (20 << 18, 30 << 18, 3)
    );
    // the first acquire writes generation 1 and keeps added_tso
    let (cas, lease_value) =
        member_lease_apply(&lkey, None, |s| acquire_step(s, &Z, &INST, 20_000, 5_000)).unwrap();
    assert!(lease_value.is_some());
    let (_, acquired) = caps_row_apply(&cas, None, Some(&again), KNOWN_CAPS, 40 << 18)
        .unwrap()
        .unwrap();
    let (row, _) = decode_node_md_capabilities(&ckey, &acquired).unwrap();
    assert_eq!((row.generation, row.added_tso), (1, 20 << 18));
    assert_eq!(
        advertise_apply(&Z, &INST, None, Some(b"junk"), KNOWN_CAPS, 50 << 18)
            .unwrap_err()
            .code(),
        md::MD_VALUE_MALFORMED
    );
}

#[test]
fn s623_b2_added_nodes_are_the_new_entries_only() {
    let old = ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: 1,
        created_on_empty: false,
        members: vec![member(Y, MemberState::Active)],
    };
    let new = ClusterMembership {
        members: vec![
            member(Y, MemberState::Draining),
            member(Z, MemberState::DeclaredApi),
        ],
        ..old.clone()
    };
    assert_eq!(added_nodes(Some(&old), &new), vec![Z.to_vec()]);
    assert_eq!(added_nodes(Some(&new), &new), Vec::<Vec<u8>>::new());
    assert_eq!(added_nodes(None, &new), vec![Y.to_vec(), Z.to_vec()]);
}

/// SKEW-STALE-READ + S6.23 (b2) (XO, 18 Nov 2026): a product node's own self-add is an add under the S6.23 floor
/// exactly as `put_cluster_membership`'s. `membership_added` names the joiner, and the product write's plan
/// (`product_membership_floor_apply`, what `put_cluster_membership_product` writes) applies `join_floor_apply` to it.
/// DENY: under the floor a joiner with no capabilities row, or one without md.delete-mark, refuses the whole product
/// write `MD_UNKNOWN_REQUIRED_CAPABILITY` (no record, no audit row). ALLOW: an advertised (b2) joiner is admitted: the
/// record, its SELF_ADDED audit rows and its capabilities row with `added_tso`, the same row `join_floor_apply` gives
/// the declare path. No floor: the record and the audit rows only.
#[test]
fn skew_a_product_self_add_under_the_s623_floor_is_checked_as_put_cluster_membership() {
    use crate::authority::{FloorRead, HeadRead, membership_added, product_membership_floor_apply};
    use crate::membership_audit::ReleaseAuditIds;
    use nv_stx_metadata::records::cluster_membership::{
        cluster_membership_key, encode_cluster_membership,
    };
    use nv_stx_metadata::records::infra_audit::{INFRA_AUDIT_PARTITION, infra_audit_head_key};
    let ids = ReleaseAuditIds {
        event_id: nv_stx_types::id::AuditEventId::from_bytes([0xAC; 16]).unwrap(),
        occurred_ns: 1_793_000_000_000_000_000,
    };
    let rkey = cluster_membership_key().unwrap();
    let hkey = infra_audit_head_key(INFRA_AUDIT_PARTITION).unwrap();
    let base = ClusterMembership {
        cluster_epoch: 3,
        protocol_floor: 1,
        created_on_empty: false,
        members: vec![member(Y, MemberState::Active)],
    };
    let stored = encode_cluster_membership(&rkey, &base, 4).unwrap();
    let mut new = base.clone();
    new.members.push(member(Z, MemberState::Joining));
    // the self-add adds exactly the writer, as put_cluster_membership computes it
    assert_eq!(
        membership_added(&rkey, Some(&stored), &new).unwrap(),
        vec![Z.to_vec()]
    );
    let floor = floor_bytes(50 << 18);
    let tso = 200 << 18;
    let plan = |joiners: &[Joiner<'_>], floor: Option<&[u8]>| {
        product_membership_floor_apply(
            &rkey,
            Some(&stored),
            &Z,
            Some(4),
            &new,
            (
                HeadRead {
                    key: &hkey,
                    value: None,
                    row_at_next: false,
                    sealed_through: 0,
                },
                &ids,
            ),
            FloorRead {
                floor,
                joiners,
                tso,
            },
        )
    };
    // DENY: no capabilities row (a binary from before S6.23), nothing written
    assert_eq!(
        plan(&[(&Z, None, None)], Some(&floor))
            .map(drop)
            .map_err(|e| e.code()),
        Err(md::MD_UNKNOWN_REQUIRED_CAPABILITY)
    );
    // DENY: md.cleared_at without md.delete-mark
    let pre = caps_bytes(Z, 0, PRE_B2);
    assert_eq!(
        plan(&[(&Z, None, Some(&pre))], Some(&floor))
            .map(drop)
            .map_err(|e| e.code()),
        Err(md::MD_UNKNOWN_REQUIRED_CAPABILITY)
    );
    // ALLOW: an advertised (b2) joiner: the record, the audit rows and the capabilities row with added_tso
    let adv = caps_bytes(Z, 0, KNOWN_CAPS);
    let (rev, writes) = plan(&[(&Z, None, Some(&adv))], Some(&floor)).unwrap();
    assert_eq!(rev, 5);
    assert!(writes.iter().any(|(k, _)| *k == rkey), "the record");
    let ckey = node_md_capabilities_key(&Z).unwrap();
    let (_, row) = writes
        .iter()
        .find(|(k, _)| *k == ckey)
        .expect("the joiner's capabilities row");
    assert_eq!(
        decode_node_md_capabilities(&ckey, row).unwrap().0.added_tso,
        tso
    );
    // the declare path's rule gives the same row
    let direct = join_floor_apply(Some(&floor), &[(&Z, None, Some(&adv))], tso).unwrap();
    assert!(direct.iter().all(|kv| writes.contains(kv)));
    // no floor: no capabilities write
    let (_, writes) = plan(&[], None).unwrap();
    assert!(writes.iter().all(|(k, _)| *k != ckey));
    assert!(writes.len() >= 2, "the record and its SELF_ADDED rows");
}
