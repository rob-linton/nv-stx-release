//! CT-TEL-29: assignment planner (SEAM-18 §3.19, INV-TEL-19, INV-TEL-22). Disjoint and complete assignment,
//! explicit empty shards, missing producers listed, stability under member add/remove, no cross-rack assignment,
//! and the single-node development profile without a successor. The multi-card half of CT-TEL-29 is DEV-4
//! release-gate evidence and is not claimed here.
//!
//! The hash is a test stand-in (SplitMix64 over the input bytes): the properties do not depend on which hash is
//! used, and CP-020 supplies SHA-256 through aws-lc-rs (`sha2` is tool-only in this workspace).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::collections::BTreeSet;

use nv_stx_telemetry::live::planner::{
    Member, PlanProfile, RackInput, RendezvousHash, neg_log2_q32, plan_rack,
};

struct SplitMixHash;

impl RendezvousHash for SplitMixHash {
    fn hash64(&self, domain: &[u8], a: &[u8; 16], b: &[u8; 16]) -> u64 {
        let mut h: u64 = 0xCBF2_9CE4_8422_2325;
        for byte in domain.iter().chain(a).chain(b) {
            h = (h ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01B3);
        }
        h = h.wrapping_add(0x9E37_79B9_7F4A_7C15);
        h = (h ^ (h >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        h = (h ^ (h >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        h ^ (h >> 31)
    }
}

fn id(prefix: u8, n: u32) -> [u8; 16] {
    let mut b = [prefix; 16];
    b[12..].copy_from_slice(&n.to_be_bytes());
    b
}

fn member(n: u32, weight: u32) -> Member {
    Member {
        node_id: id(0x4E, n),
        shard_id: id(0x5A, n),
        weight,
    }
}

fn rack(members: Vec<Member>, producers: u32) -> RackInput {
    RackInput {
        rack_ix: 0,
        members,
        producers: (0..producers).map(|i| id(0x70, i)).collect(),
    }
}

fn owners(
    plan: &nv_stx_telemetry::live::planner::RackPlan,
) -> std::collections::BTreeMap<[u8; 16], [u8; 16]> {
    plan.shards
        .iter()
        .flat_map(|s| s.producers.iter().map(move |p| (*p, s.owner)))
        .collect()
}

#[test]
fn ct_tel_29_assignment_is_disjoint_and_complete() {
    let input = rack((0..5).map(|i| member(i, 1)).collect(), 500);
    let plan = plan_rack(&SplitMixHash, &input, PlanProfile::Production);
    let all: Vec<[u8; 16]> = plan
        .shards
        .iter()
        .flat_map(|s| s.producers.clone())
        .collect();
    let unique: BTreeSet<[u8; 16]> = all.iter().copied().collect();
    assert_eq!(all.len(), 500, "every producer assigned once");
    assert_eq!(unique.len(), 500, "no producer assigned twice");
    assert!(plan.missing_expected.is_empty());
    assert_eq!(plan.shards.len(), 5, "one shard per member");
    // Rough balance with equal weights (rendezvous hashing spreads producers).
    for s in &plan.shards {
        assert!(
            (50..=150).contains(&s.producers.len()),
            "unbalanced: {}",
            s.producers.len()
        );
    }
    // Deterministic: the same input gives the same plan.
    assert_eq!(
        plan,
        plan_rack(&SplitMixHash, &input, PlanProfile::Production)
    );
}

#[test]
fn ct_tel_29_empty_shards_are_explicit_and_missing_producers_listed() {
    // More members than producers: some shards are empty but still listed.
    let plan = plan_rack(
        &SplitMixHash,
        &rack((0..6).map(|i| member(i, 1)).collect(), 2),
        PlanProfile::Production,
    );
    assert_eq!(plan.shards.len(), 6);
    assert!(plan.shards.iter().any(|s| s.producers.is_empty()));
    // No eligible member (only zero weight): nothing improvised, every producer listed as missing.
    let plan = plan_rack(
        &SplitMixHash,
        &rack(vec![member(0, 0)], 7),
        PlanProfile::Production,
    );
    assert!(plan.shards.is_empty());
    assert_eq!(plan.missing_expected.len(), 7);
    // Paired positive: one eligible member takes all seven.
    let plan = plan_rack(
        &SplitMixHash,
        &rack(vec![member(0, 0), member(1, 1)], 7),
        PlanProfile::Production,
    );
    assert_eq!(plan.shards.len(), 1);
    assert_eq!(plan.shards[0].producers.len(), 7);
}

#[test]
fn ct_tel_29_removing_a_member_moves_only_its_producers() {
    let full = plan_rack(
        &SplitMixHash,
        &rack((0..5).map(|i| member(i, 1)).collect(), 400),
        PlanProfile::Production,
    );
    let removed = member(2, 1).node_id;
    let less = plan_rack(
        &SplitMixHash,
        &rack(
            (0..5).filter(|i| *i != 2).map(|i| member(i, 1)).collect(),
            400,
        ),
        PlanProfile::Production,
    );
    let (a, b) = (owners(&full), owners(&less));
    let mut moved = 0;
    for (p, owner) in &a {
        if *owner == removed {
            moved += 1;
            assert_ne!(b[p], removed);
        } else {
            assert_eq!(b[p], *owner, "a producer of a remaining member moved");
        }
    }
    assert!(
        moved > 0,
        "the removed member owned nothing: the test cannot tell"
    );
}

#[test]
fn ct_tel_29_adding_a_member_moves_producers_only_to_it() {
    let before = plan_rack(
        &SplitMixHash,
        &rack((0..4).map(|i| member(i, 1)).collect(), 400),
        PlanProfile::Production,
    );
    let after = plan_rack(
        &SplitMixHash,
        &rack((0..5).map(|i| member(i, 1)).collect(), 400),
        PlanProfile::Production,
    );
    let added = member(4, 1).node_id;
    let (a, b) = (owners(&before), owners(&after));
    let mut moved = 0;
    for (p, owner) in &a {
        if b[p] != *owner {
            moved += 1;
            assert_eq!(b[p], added, "a producer moved between existing members");
        }
    }
    assert!(
        moved > 0,
        "nothing moved to the new member: the test cannot tell"
    );
}

#[test]
fn ct_tel_29_weights_shift_share_towards_capacity() {
    let plan = plan_rack(
        &SplitMixHash,
        &rack(vec![member(0, 1), member(1, 3)], 2_000),
        PlanProfile::Production,
    );
    let light = plan
        .shards
        .iter()
        .find(|s| s.owner == member(0, 1).node_id)
        .unwrap();
    let heavy = plan
        .shards
        .iter()
        .find(|s| s.owner == member(1, 3).node_id)
        .unwrap();
    assert!(
        heavy.producers.len() > 2 * light.producers.len(),
        "weight 3 should take about three quarters: {} vs {}",
        heavy.producers.len(),
        light.producers.len()
    );
}

#[test]
fn ct_tel_29_no_cross_rack_assignment() {
    // Each rack is planned from its own members and producers only: rack B's members never own rack A's producers.
    let a = RackInput {
        rack_ix: 0,
        members: (0..3).map(|i| member(i, 1)).collect(),
        producers: (0..50).map(|i| id(0x70, i)).collect(),
    };
    let b = RackInput {
        rack_ix: 1,
        members: (10..13).map(|i| member(i, 1)).collect(),
        producers: (100..150).map(|i| id(0x70, i)).collect(),
    };
    let pa = plan_rack(&SplitMixHash, &a, PlanProfile::Production);
    let pb = plan_rack(&SplitMixHash, &b, PlanProfile::Production);
    let a_members: BTreeSet<[u8; 16]> = a.members.iter().map(|m| m.node_id).collect();
    let b_producers: BTreeSet<[u8; 16]> = b.producers.iter().copied().collect();
    for s in &pa.shards {
        assert!(a_members.contains(&s.owner));
        assert!(s.producers.iter().all(|p| !b_producers.contains(p)));
        assert!(
            s.successor.is_none_or(|x| a_members.contains(&x)),
            "successor outside the rack"
        );
    }
    assert!(pb.shards.iter().all(|s| !a_members.contains(&s.owner)));
    // A rack with no members leaves its producers missing rather than borrowing another rack's publisher.
    let empty = RackInput {
        rack_ix: 2,
        members: vec![],
        producers: (200..210).map(|i| id(0x70, i)).collect(),
    };
    assert_eq!(
        plan_rack(&SplitMixHash, &empty, PlanProfile::Production)
            .missing_expected
            .len(),
        10
    );
}

#[test]
fn ct_tel_29_successors_differ_from_owner_and_single_node_has_none() {
    let input = rack((0..3).map(|i| member(i, 1)).collect(), 30);
    let prod = plan_rack(&SplitMixHash, &input, PlanProfile::Production);
    for s in &prod.shards {
        let succ = s
            .successor
            .expect("production shard with other members has a successor");
        assert_ne!(succ, s.owner);
    }
    let dev = plan_rack(
        &SplitMixHash,
        &rack(vec![member(0, 1)], 30),
        PlanProfile::SingleNodeDevelopment,
    );
    assert_eq!(dev.shards.len(), 1);
    assert!(dev.shards[0].successor.is_none());
    assert_eq!(dev.shards[0].producers.len(), 30);
    // A production rack with a single member has no possible successor either.
    let lone = plan_rack(
        &SplitMixHash,
        &rack(vec![member(0, 1)], 3),
        PlanProfile::Production,
    );
    assert!(lone.shards[0].successor.is_none());
}

#[test]
fn ct_tel_29_fixed_point_log_is_monotonic_and_bounded() {
    // -log2(h / 2^64) decreases as h grows; h = 0 is read as 1; the top value is 64 in Q32.
    assert_eq!(neg_log2_q32(0), neg_log2_q32(1));
    assert_eq!(neg_log2_q32(1), 64u64 << 32);
    assert_eq!(neg_log2_q32(1 << 32), 32u64 << 32);
    assert!(neg_log2_q32(u64::MAX) > 0);
    let mut prev = u64::MAX;
    let mut h: u64 = 1;
    while h < u64::MAX / 3 {
        let v = neg_log2_q32(h);
        assert!(v <= prev, "not monotonic at {h}");
        prev = v;
        h = h * 3 + 1;
    }
    // Precision: log2(3) = 1.5849625007..., so -log2(3 / 2^64) = 62.4150374993 in Q32.
    let expect = (62.415_037_499_278_84_f64 * 4_294_967_296.0) as u64;
    assert!(
        neg_log2_q32(3).abs_diff(expect) < 4,
        "{} vs {expect}",
        neg_log2_q32(3)
    );
}
