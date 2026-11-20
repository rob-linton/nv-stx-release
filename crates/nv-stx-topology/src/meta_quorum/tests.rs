//! The verdict on the topologies the OQ-D0-17 (B) design note names: 1+1, 3+3 healthy, 3+3 with a store down, 3 PD
//! with a member unhealthy, degraded regions, the local member or store not found or found twice, and no member.
#![allow(clippy::indexing_slicing, clippy::unwrap_used)]

use super::*;

/// `n` PD members and `n` stores, all healthy and Up, the first of each local; `max-replicas` `r`.
fn cluster(n: usize, r: u64) -> MetaQuorumView {
    MetaQuorumView {
        members: (0..n)
            .map(|i| MemberHealth {
                local: i == 0,
                healthy: true,
            })
            .collect(),
        stores: (0..n)
            .map(|i| StoreHealth {
                local: i == 0,
                up: true,
            })
            .collect(),
        max_replicas: r,
        down_peer_regions: 0,
        miss_peer_regions: 0,
        other_rolls: 0,
    }
}

fn is_unsafe(v: &Verdict) -> bool {
    matches!(v, Verdict::Unsafe(_))
}

fn is_unknown(v: &Verdict) -> bool {
    matches!(v, Verdict::Unknown(_))
}

/// DENY: the development card, the bed and the real 1+1 harness. Restarting either member loses its quorum.
#[test]
fn one_pd_and_one_tikv_with_one_replica_is_unsafe_for_both_members() {
    let v = cluster(1, 1);
    let pd = meta_roll_verdict(MetaRollTarget::Pd, &v);
    assert!(is_unsafe(&pd), "{pd:?}");
    let kv = meta_roll_verdict(MetaRollTarget::Tikv, &v);
    assert!(is_unsafe(&kv), "{kv:?}");
    assert!(!pd.is_safe() && !kv.is_safe());
}

/// ALLOW: 3 PD + 3 TiKV, all healthy and Up, `max-replicas` 3: each member may be restarted on its own.
#[test]
fn three_and_three_all_healthy_is_safe_for_each_member() {
    for local in 0..3 {
        let mut v = cluster(3, 3);
        for (i, m) in v.members.iter_mut().enumerate() {
            m.local = i == local;
        }
        for (i, s) in v.stores.iter_mut().enumerate() {
            s.local = i == local;
        }
        assert_eq!(meta_roll_verdict(MetaRollTarget::Pd, &v), Verdict::Safe);
        assert_eq!(meta_roll_verdict(MetaRollTarget::Tikv, &v), Verdict::Safe);
        assert!(meta_roll_verdict(MetaRollTarget::Pd, &v).is_safe());
    }
    // five members: two may be away, so one away still leaves the rest a majority
    let mut five = cluster(5, 3);
    five.members[4].healthy = false;
    assert_eq!(meta_roll_verdict(MetaRollTarget::Pd, &five), Verdict::Safe);
}

/// DENY: 3+3 with another store already down. PRESERVE: a PD roll does not depend on TiKV's stores, and the local
/// store's own state does not count against it.
#[test]
fn another_store_down_is_unsafe_for_tikv() {
    let mut v = cluster(3, 3);
    v.stores[2].up = false;
    let kv = meta_roll_verdict(MetaRollTarget::Tikv, &v);
    assert!(is_unsafe(&kv), "{kv:?}");
    assert_eq!(meta_roll_verdict(MetaRollTarget::Pd, &v), Verdict::Safe);
    let mut v = cluster(3, 3);
    v.stores[0].up = false;
    assert_eq!(meta_roll_verdict(MetaRollTarget::Tikv, &v), Verdict::Safe);
}

#[test]
fn another_pd_member_unhealthy_is_unsafe_for_pd() {
    let mut v = cluster(3, 3);
    v.members[1].healthy = false;
    let pd = meta_roll_verdict(MetaRollTarget::Pd, &v);
    assert!(is_unsafe(&pd), "{pd:?}");
    // two of three healthy is still PD's quorum, so a TiKV roll is judged on its stores
    assert_eq!(meta_roll_verdict(MetaRollTarget::Tikv, &v), Verdict::Safe);
    // PD without a healthy majority refuses a TiKV roll too
    v.members[2].healthy = false;
    let kv = meta_roll_verdict(MetaRollTarget::Tikv, &v);
    assert!(is_unsafe(&kv), "{kv:?}");
}

#[test]
fn degraded_regions_are_unsafe_for_tikv() {
    for (down, miss) in [(1, 0), (0, 1), (4, 2)] {
        let mut v = cluster(3, 3);
        v.down_peer_regions = down;
        v.miss_peer_regions = miss;
        let kv = meta_roll_verdict(MetaRollTarget::Tikv, &v);
        assert!(
            matches!(&kv, Verdict::Unsafe(why) if why.contains("degraded")),
            "{down}/{miss}: {kv:?}"
        );
    }
}

/// Unknown counts as unsafe: no member, `max-replicas` 0, or not exactly one local member or store.
#[test]
fn no_single_local_member_or_no_member_is_unknown() {
    for t in [MetaRollTarget::Pd, MetaRollTarget::Tikv] {
        let r = meta_roll_verdict(t, &MetaQuorumView::default());
        assert!(is_unknown(&r) && !r.is_safe(), "{r:?}");
    }
    let mut none = cluster(3, 3);
    none.members[0].local = false;
    assert!(is_unknown(&meta_roll_verdict(MetaRollTarget::Pd, &none)));
    let mut two = cluster(3, 3);
    two.members[1].local = true;
    assert!(is_unknown(&meta_roll_verdict(MetaRollTarget::Pd, &two)));
    let mut none = cluster(3, 3);
    none.stores[0].local = false;
    assert!(is_unknown(&meta_roll_verdict(MetaRollTarget::Tikv, &none)));
    let mut two = cluster(3, 3);
    two.stores[2].local = true;
    assert!(is_unknown(&meta_roll_verdict(MetaRollTarget::Tikv, &two)));
    let mut zero = cluster(3, 3);
    zero.max_replicas = 0;
    assert!(is_unknown(&meta_roll_verdict(MetaRollTarget::Tikv, &zero)));
}

/// DENY (pilot review HIGH-1): three Up stores but `max-replicas` 1 or 2. A region with a replica on this store keeps 0
/// of 1 or 1 of 2 while it restarts, so no quorum, however many other stores are Up. ALLOW beside it: the same three
/// stores at `max-replicas` 3 are safe (each region keeps 2 of 3).
#[test]
fn fewer_than_three_replicas_is_unsafe_for_tikv_whatever_the_store_count() {
    for r in [1, 2] {
        let verdict = meta_roll_verdict(MetaRollTarget::Tikv, &cluster(3, r));
        assert!(
            is_unsafe(&verdict) && !verdict.is_safe(),
            "r={r}: {verdict:?}"
        );
    }
    assert!(meta_roll_verdict(MetaRollTarget::Tikv, &cluster(3, 3)).is_safe());
}

/// DENY (pilot review HIGH-1): four stores at `max-replicas` 3, one other store not `Up` and no down peer reported yet
/// (PD reports one only after `max-peer-down-duration`). A region on {this store, that store, a third} would keep 1 of
/// 3, so the roll is unsafe even though two Up stores remain elsewhere. ALLOW: all four Up is safe.
#[test]
fn any_other_store_not_up_is_unsafe_for_tikv_before_pd_reports_a_down_peer() {
    let mut v = cluster(4, 3);
    v.stores[3].up = false;
    assert_eq!((v.down_peer_regions, v.miss_peer_regions), (0, 0));
    let verdict = meta_roll_verdict(MetaRollTarget::Tikv, &v);
    assert!(is_unsafe(&verdict) && !verdict.is_safe(), "{verdict:?}");
    assert!(meta_roll_verdict(MetaRollTarget::Tikv, &cluster(4, 3)).is_safe());
}

/// DENY (pilot review HIGH-2): a whole, healthy 3+3 cluster with another roll's evidence (another store under PD's
/// evict-leader scheduler, or another roll's lease) is unsafe for a TiKV and a PD member alike: PD's health fields lag
/// a member another roll is restarting. ALLOW: the same view with no other roll is safe.
#[test]
fn another_roll_in_progress_is_unsafe_for_both_members() {
    let mut v = cluster(3, 3);
    v.other_rolls = 1;
    for target in [MetaRollTarget::Tikv, MetaRollTarget::Pd] {
        let verdict = meta_roll_verdict(target, &v);
        assert!(is_unsafe(&verdict), "{target:?}: {verdict:?}");
    }
    v.other_rolls = 0;
    assert!(meta_roll_verdict(MetaRollTarget::Tikv, &v).is_safe());
    assert!(meta_roll_verdict(MetaRollTarget::Pd, &v).is_safe());
}
