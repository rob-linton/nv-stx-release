//! S4.32 S6r part 2: the pass's pure rules (M1 target room, M2 absence, M3 states), its throttle and its grant check.
//! The pass end to end (a C3 PUT, a lost holder, one pass on the owner, real C4 stages to real targets, the real
//! ScopeGate) is `exec::put_tests::s432_copier`'s `s432_s6r_*`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use nv_stx_errors::Deadline;
use nv_stx_metadata::records::cluster_membership::{ClusterMembership, Member, MemberState};
use nv_stx_metadata::records::record_directory::{
    Placement, ProtectionState, RecordDirectoryEntry, StripeRef,
};
use nv_stx_topology::placement::{
    NodeLifecycle, NodeView, OpaquePoolRef, PoolCapacityView, PoolState, TopologySnapshot,
};
use nv_stx_types::generation::{ClusterEpoch, NodePlacementEpoch, TopologyGeneration};
use nv_stx_types::id::{NodeId, ServerId};

use super::{
    Absence, Facts, Throttle, copies_row, nodes_with_room, still_a_target, target_with_room,
};

// M1 of the #4088 review: a stripe is one unit, read whole and guarded whole at commit
mod s6r_stripe;
// #4097 review M3: the facts read never blocks a runtime worker (MdMembership answers through Handle::block_on)
mod s6r_m3;

fn node(b: u8) -> NodeId {
    NodeId::from_bytes([b; 16]).unwrap()
}

fn server(b: u8) -> ServerId {
    ServerId::from_bytes([0x50, b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).unwrap()
}

/// Nodes 1..=n, node b on server b, each with one pool of `free(b)` free bytes in `state(b)`; all live and eligible.
fn facts(n: u8, free: impl Fn(u8) -> u64, state: impl Fn(u8) -> PoolState) -> Facts {
    let all: Vec<u8> = (1..=n).collect();
    Facts {
        snapshot: TopologySnapshot {
            generation: TopologyGeneration::new(9).unwrap(),
            cluster_epoch: ClusterEpoch::FIRST,
            nodes: all
                .iter()
                .map(|&b| NodeView {
                    node: node(b),
                    lifecycle: NodeLifecycle::Member,
                    instance_ready: true,
                    placement_epoch: NodePlacementEpoch::FIRST,
                    server: Some(server(b)),
                })
                .collect(),
            pools: all
                .iter()
                .map(|&b| PoolCapacityView {
                    pool: OpaquePoolRef::new([0x90 + b; 16]),
                    node: node(b),
                    state: state(b),
                    usable_bytes: 1 << 40,
                    free_bytes: free(b),
                })
                .collect(),
        },
        live: all.iter().map(|&b| node(b)).collect(),
        absent: BTreeSet::new(),
        eligible: all.iter().map(|&b| node(b)).collect(),
        multi_member: n > 1,
    }
}

fn row(on: &[u8], state: ProtectionState) -> RecordDirectoryEntry {
    RecordDirectoryEntry {
        record_id: vec![0x77; 16],
        stored_length: 4096,
        placements: on
            .iter()
            .map(|&b| Placement {
                node_id: vec![b; 16],
                pool_id: vec![0x90 + b; 16],
                ..Placement::default()
            })
            .collect(),
        protection_state: state as i32,
        ..RecordDirectoryEntry::default()
    }
}

fn view_of(f: &Facts) -> super::ReprotectView<'_> {
    f.view(Deadline::after(Instant::now(), Duration::from_secs(10)))
}

/// M1 DENY: a node whose only pool is not Active, or has fewer free bytes than the record, is never a target; with
/// no such node there is no target. ALLOW: a node with an Active pool and room is.
#[test]
fn s432_s6r_m1_the_target_needs_an_active_pool_with_room() {
    let lose = |mut f: Facts, b: u8| {
        f.live.remove(&node(b));
        f.absent.insert(node(b));
        f.eligible.retain(|n| *n != node(b));
        f
    };
    // nodes 1-4; the row on 1, 2, 3; 3 is lost: only node 4 is free
    let r = row(&[1, 2, 3], ProtectionState::Protected);
    let ok = lose(facts(4, |_| 1 << 30, |_| PoolState::Active), 3);
    assert_eq!(
        target_with_room(&r, &view_of(&ok), 4096).map(|t| t.node),
        Some(node(4))
    );
    assert!(still_a_target(&r, &view_of(&ok), node(4), 4096));
    let full = lose(
        facts(
            4,
            |b| if b == 4 { 4095 } else { 1 << 30 },
            |_| PoolState::Active,
        ),
        3,
    );
    assert!(!nodes_with_room(&view_of(&full), 4096).contains(&node(4)));
    assert_eq!(target_with_room(&r, &view_of(&full), 4096), None, "no room");
    assert!(!still_a_target(&r, &view_of(&full), node(4), 4096));
    let draining = lose(
        facts(
            4,
            |_| 1 << 30,
            |b| {
                if b == 4 {
                    PoolState::Draining
                } else {
                    PoolState::Active
                }
            },
        ),
        3,
    );
    assert_eq!(
        target_with_room(&r, &view_of(&draining), 4096),
        None,
        "no Active pool"
    );
    // a holder or a node on a live holder's server is never a target, even with room
    assert!(!still_a_target(&r, &view_of(&ok), node(2), 4096));
}

fn membership(entries: &[(u8, MemberState)]) -> ClusterMembership {
    ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: 1,
        created_on_empty: false,
        members: entries
            .iter()
            .map(|(b, s)| Member {
                node: vec![*b; 16],
                state: *s as i32,
                instance_generation: 1,
                protocol: 1,
                ..Member::default()
            })
            .collect(),
    }
}

/// M2: a released (Fenced) or Removed member is absent at once whatever its lease; a holder the record no longer lists
/// (forgotten) is absent; a member with no live lease is absent only once `absent_after` has passed since this node
/// first saw it so, and its clock restarts when its lease is live again. This node is never absent and always live.
#[test]
fn s432_s6r_m2_released_and_forgotten_holders_are_absent() {
    let own = node(1);
    let after = Duration::from_secs(60);
    let rec = membership(&[
        (1, MemberState::Active),
        (2, MemberState::Active),
        (3, MemberState::Fenced),
        (4, MemberState::Removed),
        (5, MemberState::Active),
    ]);
    let all_leases: BTreeSet<[u8; 16]> = [2u8, 3, 4, 5].iter().map(|b| [*b; 16]).collect();
    let forgotten: BTreeSet<NodeId> = [node(9)].into();
    let mut a = Absence::default();
    let (live, absent) = a.judge(own, &rec, &all_leases, &forgotten, Duration::ZERO, after);
    assert_eq!(
        absent,
        [node(3), node(4), node(9)].into(),
        "released, removed, forgotten"
    );
    assert_eq!(live, [node(1), node(2), node(5)].into());
    // node 5 goes silent: not absent before `after`, absent at it, back when its lease is live again
    let no5: BTreeSet<[u8; 16]> = [2u8].iter().map(|b| [*b; 16]).collect();
    let t0 = Duration::from_secs(100);
    let (live, absent) = a.judge(own, &rec, &no5, &BTreeSet::new(), t0, after);
    assert!(
        !absent.contains(&node(5)) && !live.contains(&node(5)),
        "silent, not yet absent"
    );
    let (_, absent) = a.judge(
        own,
        &rec,
        &no5,
        &BTreeSet::new(),
        t0 + after - Duration::from_millis(1),
        after,
    );
    assert!(!absent.contains(&node(5)));
    let (_, absent) = a.judge(own, &rec, &no5, &BTreeSet::new(), t0 + after, after);
    assert!(absent.contains(&node(5)), "absent after absent_after_ms");
    let (live, absent) = a.judge(
        own,
        &rec,
        &all_leases,
        &BTreeSet::new(),
        t0 + after * 2,
        after,
    );
    assert!(
        live.contains(&node(5)) && !absent.contains(&node(5)),
        "back"
    );
    let (_, absent) = a.judge(own, &rec, &no5, &BTreeSet::new(), t0 + after * 2, after);
    assert!(!absent.contains(&node(5)), "its clock restarted");
    // this node: never absent, even listed Fenced or forgotten
    let me_fenced = membership(&[(1, MemberState::Fenced)]);
    let (live, absent) =
        Absence::default().judge(own, &me_fenced, &BTreeSet::new(), &[own].into(), t0, after);
    assert!(live.contains(&own) && !absent.contains(&own));
}

/// M3: only Protected and UnderProtected copies rows are acted on; Retiring, Retired, Staged, an undecodable state and
/// an EC member row (a stripe) are not.
#[test]
fn s432_s6r_m3_retiring_and_retired_rows_are_skipped() {
    assert!(copies_row(&row(&[1], ProtectionState::Protected)));
    assert!(copies_row(&row(&[1], ProtectionState::UnderProtected)));
    for s in [
        ProtectionState::Retiring,
        ProtectionState::Retired,
        ProtectionState::Staged,
        ProtectionState::Unspecified,
    ] {
        assert!(!copies_row(&row(&[1], s)), "{s:?}");
    }
    let mut bad = row(&[1], ProtectionState::Protected);
    bad.protection_state = 99;
    assert!(!copies_row(&bad), "a state that does not decode");
    let mut member = row(&[1], ProtectionState::Protected);
    member.stripe = Some(StripeRef {
        stripe_id: vec![0x5E; 16],
        member_index: 0,
    });
    assert!(!copies_row(&member), "an EC member is S6e's");
}

/// The throttle (DESIGN §3.7 "Throttle", per source): the first unit goes at once; each later one waits until the bytes
/// before it took their time at the rate; the pass's cap stops the pass (a fresh pass always admits one unit).
#[test]
fn s432_s6r_throttle_paces_units_to_the_rate_and_caps_a_pass() {
    let mut t = Throttle::new(1_000, 3);
    let start = Instant::now();
    assert_eq!(t.admit(1_000, start), Some(Duration::ZERO));
    let w = t.admit(1_000, start).unwrap();
    assert!(
        w > Duration::from_millis(900) && w <= Duration::from_secs(1),
        "{w:?}"
    );
    let w = t.admit(1_000, start).unwrap();
    assert!(w > Duration::from_millis(1_900), "{w:?}");
    assert_eq!(
        t.admit(1, start),
        None,
        "the pass's cap (3 s at the rate) is spent"
    );
    let mut fresh = Throttle::new(1_000, 1);
    assert!(
        fresh.admit(1 << 30, start).is_some(),
        "one unit always fits a fresh pass"
    );
    assert_eq!(super::REPAIR_MAX_MIB_S, 100);
}
