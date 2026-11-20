//! S6.23 M5a: the routing view, both halves of each of nv-stx's conditions C1-C3.
#![allow(clippy::expect_used, clippy::panic, reason = "test harness")]

use super::*;
use nv_stx_metadata::records::cluster_membership::Member;

const A: [u8; 16] = [0xA1; 16];
const B: [u8; 16] = [0xB2; 16];
const C: [u8; 16] = [0xC3; 16];

fn member(node: [u8; 16], state: MemberState, generation: u64) -> Member {
    let declared = state.declared();
    Member {
        node: node.to_vec(),
        state: state as i32,
        instance_generation: if declared { 0 } else { generation },
        protocol: u32::from(!declared),
        windowless_acks: false,
        pending_buckets: Vec::new(),
        pending_all: false,
        fenced_at_generation: if state == MemberState::Fenced {
            generation
        } else {
            0
        },
    }
}

fn record(members: Vec<Member>) -> Option<ClusterMembership> {
    Some(ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: 1,
        created_on_empty: false,
        members,
    })
}

/// C1: never read, and read absent, route every node (none is filtered), PUT and GET alike; only a present record
/// filters, and then a node it does not name is not routed (logged once).
#[test]
fn s623_m5a_c1_an_absent_record_routes_every_target_and_only_a_present_one_filters() {
    let v = MembershipView::default();
    assert_eq!(v.route(&A), Route::All, "never read");
    assert_eq!(v.age(Instant::now()), None);
    v.apply(Ok(None), Instant::now());
    for n in [A, B, C] {
        assert_eq!(v.route(&n), Route::All, "absent record: every target");
    }
    assert_eq!(v.reads_absent.load(Ordering::Relaxed), 1);
    // DENY: a present record names A only; B is not in it
    v.apply(
        Ok(record(vec![member(A, MemberState::Active, 3)])),
        Instant::now(),
    );
    assert_eq!(v.route(&A), Route::All);
    assert_eq!(v.route(&B), Route::Nothing, "not in the record");
    assert_eq!(v.route(&B), Route::Nothing, "and again (logged once)");
}

/// By state: Active all; Joining all at the lower tier; Draining and Drained everything but new writes (C2); Declared
/// nothing.
#[test]
fn s623_m5a_routes_by_member_state() {
    let v = MembershipView::default();
    let d: [u8; 16] = [0xD4; 16];
    let e: [u8; 16] = [0xE5; 16];
    v.apply(
        Ok(record(vec![
            member(A, MemberState::Active, 2),
            member(B, MemberState::Draining, 2),
            member(C, MemberState::Joining, 2),
            member(d, MemberState::DeclaredSeeded, 0),
            member(e, MemberState::Drained, 2),
        ])),
        Instant::now(),
    );
    assert_eq!(v.route(&A), Route::All);
    assert_eq!(v.route(&B), Route::NoNewWrites);
    assert_eq!(v.route(&e), Route::NoNewWrites);
    assert_eq!(v.route(&C), Route::Joining);
    assert_eq!(v.route(&d), Route::Nothing);
    assert_eq!(v.reads_present.load(Ordering::Relaxed), 1);
}

/// C3: a node seen Fenced (or Removed) is not routed again by any later read (a stale map showing it Active at the
/// same generation, or no record at all) until its entry shows a higher instance generation.
#[test]
fn s623_m5a_c3_a_fenced_node_is_not_revived_until_a_new_instance_generation() {
    let v = MembershipView::default();
    let t = Instant::now();
    v.apply(Ok(record(vec![member(A, MemberState::Active, 5)])), t);
    assert_eq!(v.route(&A), Route::All);
    v.apply(Ok(record(vec![member(A, MemberState::Fenced, 5)])), t);
    assert_eq!(v.route(&A), Route::Nothing, "fenced");
    // DENY: a stale map (Active at the fenced generation), and an absent record, never revive it
    v.apply(Ok(record(vec![member(A, MemberState::Active, 5)])), t);
    assert_eq!(v.route(&A), Route::Nothing, "stale map");
    v.apply(Ok(None), t);
    assert_eq!(v.route(&A), Route::Nothing, "absent record");
    v.apply(Err("timeout"), t);
    assert_eq!(v.route(&A), Route::Nothing, "a failed read");
    // a new instance generation: the rejoining instance is routed (Joining tier), then Active
    v.apply(Ok(record(vec![member(A, MemberState::Joining, 6)])), t);
    assert_eq!(v.route(&A), Route::Joining, "rejoining");
    v.apply(Ok(record(vec![member(A, MemberState::Active, 6)])), t);
    assert_eq!(v.route(&A), Route::All, "the new instance is routed");
    // Removed bars the same way
    v.apply(Ok(record(vec![member(A, MemberState::Removed, 6)])), t);
    v.apply(Ok(record(vec![member(A, MemberState::Active, 6)])), t);
    assert_eq!(v.route(&A), Route::Nothing, "removed, same generation");
}

/// C3 fail static: an unreadable record keeps the last map (never-read stays "every target"), and counts the failures
/// and the last answer's age.
#[test]
fn s623_m5a_an_unreadable_record_keeps_the_last_map_and_counts_its_age() {
    let v = MembershipView::default();
    let t0 = Instant::now();
    v.apply(Err("lost"), t0);
    assert_eq!(v.route(&A), Route::All, "never read: every target");
    assert_eq!(v.age(t0), None);
    v.apply(
        Ok(record(vec![
            member(A, MemberState::Active, 1),
            member(B, MemberState::Draining, 1),
        ])),
        t0,
    );
    let later = t0 + Duration::from_secs(7);
    v.apply(Err("timeout"), later);
    v.apply(Err("peer"), later);
    assert_eq!(v.route(&A), Route::All, "the last map is kept");
    assert_eq!(v.route(&B), Route::NoNewWrites);
    assert_eq!(v.route(&C), Route::Nothing);
    assert_eq!(v.reads_failed.load(Ordering::Relaxed), 3);
    assert_eq!(v.age(later), Some(Duration::from_secs(7)));
}

/// The poller applies each read and reads again at once on a wake (a session loss), well inside POLL_EVERY.
#[tokio::test]
async fn s623_m5a_the_poller_reads_at_once_on_a_session_loss() {
    let v = std::sync::Arc::new(MembershipView::default());
    let reads = std::sync::Arc::new(AtomicU64::new(0));
    let r = std::sync::Arc::clone(&reads);
    let task = tokio::spawn(poll(std::sync::Arc::clone(&v), move || {
        let r = std::sync::Arc::clone(&r);
        async move {
            r.fetch_add(1, Ordering::Relaxed);
            Ok(None)
        }
    }));
    let until = |n: u64| {
        let reads = std::sync::Arc::clone(&reads);
        async move {
            while reads.load(Ordering::Relaxed) < n {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    };
    let bound = POLL_EVERY / 4;
    tokio::time::timeout(bound, until(1))
        .await
        .expect("the first read at start");
    v.wake();
    tokio::time::timeout(bound, until(2))
        .await
        .expect("a wake reads at once, not after POLL_EVERY");
    assert!(v.reads_absent.load(Ordering::Relaxed) >= 2);
    task.abort();
}

/// S6.23 L1, the XO's ruling Q1 (18 November 2026): a product view. ALLOW: never read, an absent record, Declared-seeded,
/// Declared-api, a node the record does not name, Joining and Active route everything (as a product lb routed before it
/// read the record). DENY: Fenced and Removed route nothing; Draining and Drained take no new writes.
#[test]
fn s623_l1_a_product_view_bars_only_fenced_and_removed() {
    let v = MembershipView::product();
    let d: [u8; 16] = [0xD4; 16];
    let e: [u8; 16] = [0xE5; 16];
    let f: [u8; 16] = [0xF6; 16];
    let g: [u8; 16] = [0x07; 16];
    let h: [u8; 16] = [0x18; 16];
    let unnamed: [u8; 16] = [0x29; 16];
    assert_eq!(v.route(&A), Route::All, "never read");
    v.apply(Ok(None), Instant::now());
    assert_eq!(v.route(&A), Route::All, "absent record");
    v.apply(
        Ok(record(vec![
            member(A, MemberState::Active, 2),
            member(B, MemberState::DeclaredSeeded, 0),
            member(C, MemberState::DeclaredApi, 0),
            member(d, MemberState::Joining, 2),
            member(e, MemberState::Draining, 2),
            member(f, MemberState::Drained, 2),
            member(g, MemberState::Fenced, 2),
            member(h, MemberState::Removed, 2),
        ])),
        Instant::now(),
    );
    // ALLOW
    for (n, what) in [
        (A, "Active"),
        (B, "Declared-seeded"),
        (C, "Declared-api"),
        (d, "Joining"),
        (unnamed, "not in the record"),
    ] {
        assert_eq!(v.route(&n), Route::All, "{what}");
    }
    // DENY
    assert_eq!(v.route(&e), Route::NoNewWrites, "Draining");
    assert_eq!(v.route(&f), Route::NoNewWrites, "Drained");
    assert_eq!(v.route(&g), Route::Nothing, "Fenced");
    assert_eq!(v.route(&h), Route::Nothing, "Removed");
    // PRESERVE: the bed's view keeps its rule over the same record
    let bed = MembershipView::default();
    bed.apply(
        Ok(record(vec![
            member(A, MemberState::Active, 2),
            member(B, MemberState::DeclaredSeeded, 0),
            member(d, MemberState::Joining, 2),
        ])),
        Instant::now(),
    );
    assert_eq!(bed.route(&A), Route::All);
    assert_eq!(bed.route(&B), Route::Nothing, "bed: Declared");
    assert_eq!(bed.route(&d), Route::Joining, "bed: Joining tier");
    assert_eq!(
        bed.route(&unnamed),
        Route::Nothing,
        "bed: not in the record"
    );
}

/// S6.23 L1 (C3 in a product view), DENY: a node seen Fenced at generation g stays barred at g whatever a later read
/// says (Joining or Active at g, Declared, an absent record, not in the record, a failed read), and Removed alike.
/// ALLOW: its entry at g + 1 routes it again.
#[test]
fn s623_l1_a_product_view_keeps_a_fenced_node_barred_at_its_generation() {
    let v = MembershipView::product();
    let t = Instant::now();
    v.apply(Ok(record(vec![member(A, MemberState::Active, 5)])), t);
    assert_eq!(v.route(&A), Route::All);
    v.apply(Ok(record(vec![member(A, MemberState::Fenced, 5)])), t);
    assert_eq!(v.route(&A), Route::Nothing, "fenced");
    for (later, what) in [
        (
            record(vec![member(A, MemberState::Joining, 5)]),
            "Joining at g",
        ),
        (
            record(vec![member(A, MemberState::Active, 5)]),
            "Active at g",
        ),
        (
            record(vec![member(A, MemberState::DeclaredSeeded, 0)]),
            "Declared",
        ),
        (
            record(vec![member(B, MemberState::Active, 1)]),
            "not in the record",
        ),
        (None, "absent record"),
    ] {
        v.apply(Ok(later), t);
        assert_eq!(v.route(&A), Route::Nothing, "{what}");
    }
    v.apply(Err("timeout"), t);
    assert_eq!(v.route(&A), Route::Nothing, "a failed read");
    // ALLOW: the next instance generation is routed, Joining as Active (the product rule)
    v.apply(Ok(record(vec![member(A, MemberState::Joining, 6)])), t);
    assert_eq!(v.route(&A), Route::All, "g + 1 Joining");
    v.apply(Ok(record(vec![member(A, MemberState::Active, 6)])), t);
    assert_eq!(v.route(&A), Route::All, "g + 1 Active");
    // Removed bars the same way
    v.apply(Ok(record(vec![member(A, MemberState::Removed, 6)])), t);
    v.apply(Ok(record(vec![member(A, MemberState::Active, 6)])), t);
    assert_eq!(v.route(&A), Route::Nothing, "removed, same generation");
    v.apply(Ok(record(vec![member(A, MemberState::Active, 7)])), t);
    assert_eq!(v.route(&A), Route::All, "removed, then g + 1");
}
