//! The write placement gate (WP-D0-15 task 5): CP-013's `local-dev` proposal and the kernel guard, the stored
//! refusal and its log line, the retryable capacity code and the rate-limited capacity re-check.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use nv_stx_errors::map::s3::{S3Resource, to_s3};
use nv_stx_errors::{NvStxError, err, pf};

use super::*;

pub(in crate::exec::serve) const GIB: u64 = 1 << 30;
const POOL: OpaquePoolRef = OpaquePoolRef::new([0x0b; 16]);
const TENANT: [u8; 16] = [0x70; 16];

pub(in crate::exec::serve) fn node() -> NodeId {
    NodeId::from_bytes([1; 16]).unwrap()
}

/// A 100 GiB disk whose free bytes the test sets, counting every capacity read.
pub(in crate::exec::serve) struct Disk {
    pub(in crate::exec::serve) free: Arc<AtomicU64>,
    pub(in crate::exec::serve) reads: Arc<AtomicUsize>,
}

impl Capacity for Disk {
    fn sizes(&self) -> Option<(u64, u64)> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Some((100 * GIB, self.free.load(Ordering::SeqCst)))
    }
}

/// The bed's one pool on a [`Disk`] with `free` bytes free: the placement, the free-bytes knob and the read count.
fn pool(free: u64) -> (PoolPlacement, Arc<AtomicU64>, Arc<AtomicUsize>) {
    let free = Arc::new(AtomicU64::new(free));
    let reads = Arc::new(AtomicUsize::new(0));
    let disk = Disk {
        free: Arc::clone(&free),
        reads: Arc::clone(&reads),
    };
    (
        PoolPlacement::new(node(), POOL, Box::new(disk)),
        free,
        reads,
    )
}

/// An allocation as `scan_allocations` returns it: not placed yet.
fn allocation(b: u8) -> Allocation {
    Allocation {
        tenant: TENANT,
        namespace: [b; 16],
        id: [b.wrapping_add(0x40); 16],
        generation: 1,
        gate: Arc::new(WriteGate::not_placed(Instant::now())),
    }
}

fn write(
    all: &[Allocation],
    p: &PoolPlacement,
    b: u8,
    now: Instant,
) -> Result<[u8; 16], WriteRefusal> {
    write_allocation(all, Some(p), TENANT, [b; 16], now).map(|a| a.id)
}

/// `f`'s result and every line it logged at INFO or above, one event per line: `exec::tests::captured` (a process-wide
/// subscriber, each test reading its own thread's events), filtered to the same levels. Harness, in every build: a
/// scoped `with_default` subscriber lost the flip's `warn!` 1 run in 3 under `bed-config-source` while the refusal itself
/// was returned, as the global callsite-interest race documented at `exec::tests::Capture` predicts.
fn logged<T>(f: impl FnOnce() -> T) -> (T, String) {
    let (out, text) = crate::exec::tests::captured(f);
    let text = text
        .lines()
        .filter(|l| !l.starts_with("DEBUG ") && !l.starts_with("TRACE "))
        .collect::<Vec<_>>()
        .join("\n");
    (out, text)
}

/// 100 GiB with 20 GiB free is exactly at the 80% high-water, so one more record passes it.
pub(in crate::exec::serve) const AT_HIGH_WATER: u64 = 20 * GIB;

#[test]
fn the_local_dev_pool_takes_writes_and_reports_no_ha() {
    let (p, _, _) = pool(50 * GIB);
    let all = place_pool(&p, vec![allocation(1), allocation(2)], Instant::now());
    let now = Instant::now();
    assert_eq!(write(&all, &p, 1, now), Ok(all[0].id));
    assert_eq!(write(&all, &p, 2, now), Ok(all[1].id));
    assert_eq!(all[0].gate.current(), Ok(()));
    assert_eq!(
        ha_claim(&local_snapshot(node(), POOL, 1, 1)).as_str(),
        "none"
    );
    // a namespace with no allocation on the pool is refused, as before
    assert_eq!(write(&all, &p, 3, now), Err(WriteRefusal::NoAllocation));
}

#[test]
fn a_write_past_high_water_answers_the_retryable_capacity_code_and_logs_why() {
    let (p, _, _) = pool(AT_HIGH_WATER);
    let t0 = Instant::now();
    let all = place_pool(&p, vec![allocation(1)], t0);
    let (r, log) = logged(|| write(&all, &p, 1, t0));
    let Err(WriteRefusal::Refused(refused)) = r else {
        panic!("a write past high-water was not refused: {r:?}");
    };
    assert_eq!(refused.by, Refuser::Cp013(PlacementError::OverHighWater));
    assert!(refused.is_capacity());
    assert_eq!(
        (
            refused.usable_bytes,
            refused.free_bytes,
            refused.needed_bytes
        ),
        (100 * GIB, AT_HIGH_WATER, SLOT_BYTES)
    );
    // the retryable code, never ERR_NOT_AVAILABLE's 501
    let code = WriteRefusal::Refused(refused).code();
    assert_eq!(code, pf::PF_NO_CAPACITY);
    let s3 = to_s3(&NvStxError::builder(code).build(), S3Resource::Object);
    assert_eq!((s3.code, s3.http), ("ServiceUnavailable", 503));
    let not_impl = to_s3(
        &NvStxError::builder(err::ERR_NOT_AVAILABLE).build(),
        S3Resource::Object,
    );
    assert_ne!(s3.http, not_impl.http);
    // the refused write's log line carries the stored reason and the bytes
    for field in [
        "by=\"cp-013\"",
        "reject=\"over-high-water\"",
        "capacity=true",
        &format!("usable_bytes={}", 100 * GIB),
        &format!("free_bytes={AT_HIGH_WATER}"),
        &format!("needed_bytes={SLOT_BYTES}"),
        "PF_NO_CAPACITY",
    ] {
        assert!(log.contains(field), "{field} missing from: {log}");
    }
    // the reads of what the allocation holds are not gated
    assert!(super::super::allocation_of(&all, TENANT, [1; 16]).is_some());
}

#[test]
fn a_write_after_space_is_freed_succeeds_without_a_restart() {
    let (p, free, reads) = pool(AT_HIGH_WATER);
    let t0 = Instant::now();
    let all = place_pool(&p, vec![allocation(1)], t0);
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert!(matches!(
        write(&all, &p, 1, t0),
        Err(WriteRefusal::Refused(_))
    ));
    // space is freed: within the interval the stored refusal answers and the disk is not read again
    free.store(50 * GIB, Ordering::SeqCst);
    let soon = t0 + RECHECK_INTERVAL / 2;
    assert!(matches!(
        write(&all, &p, 1, soon),
        Err(WriteRefusal::Refused(_))
    ));
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    // once the interval has passed, the next write re-reads the capacity, re-places and goes through
    let later = t0 + RECHECK_INTERVAL;
    let (r, log) = logged(|| write(&all, &p, 1, later));
    assert_eq!(r, Ok(all[0].id));
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    assert!(log.contains("capacity refusal cleared"), "{log}");
    // placed again: later writes neither re-read nor refuse
    assert_eq!(
        write(&all, &p, 1, later + RECHECK_INTERVAL * 5),
        Ok(all[0].id)
    );
    assert_eq!(reads.load(Ordering::SeqCst), 2);
}

#[test]
fn a_still_full_pool_is_re_read_at_most_once_per_interval() {
    let (p, _, reads) = pool(AT_HIGH_WATER);
    let t0 = Instant::now();
    let all = place_pool(&p, vec![allocation(1)], t0);
    for i in 1..=4u32 {
        let at = t0 + RECHECK_INTERVAL * i;
        assert!(matches!(
            write(&all, &p, 1, at),
            Err(WriteRefusal::Refused(_))
        ));
        // a burst of writes inside the same interval reads nothing more
        for _ in 0..10 {
            assert!(matches!(
                write(&all, &p, 1, at + RECHECK_INTERVAL / 4),
                Err(WriteRefusal::Refused(_))
            ));
        }
        assert_eq!(reads.load(Ordering::SeqCst), 1 + i as usize);
    }
}

#[test]
fn a_non_capacity_refusal_stays_refused_and_is_never_re_checked() {
    let (p, _, reads) = pool(50 * GIB);
    let t0 = Instant::now();
    // an allocation no placement ran for, and one the kernel refused on a stale epoch
    let unplaced = allocation(1);
    let mut stale = allocation(2);
    stale.gate = Arc::new(WriteGate::new(
        Err(Refused {
            by: Refuser::Kernel(PlacementReject::StaleClusterEpoch),
            usable_bytes: 100 * GIB,
            free_bytes: 50 * GIB,
            needed_bytes: SLOT_BYTES,
        }),
        t0,
    ));
    let all = vec![unplaced, stale];
    let later = t0 + RECHECK_INTERVAL * 10;
    for b in [1, 2] {
        let r = write(&all, &p, b, later);
        let Err(WriteRefusal::Refused(refused)) = r else {
            panic!("a sticky refusal let a write through: {r:?}");
        };
        assert!(!refused.is_capacity());
        assert_eq!(refused.code(), err::ERR_NOT_AVAILABLE);
    }
    assert_eq!(reads.load(Ordering::SeqCst), 0);
}

#[test]
fn an_unreadable_capacity_is_refused_as_capacity_and_re_checked() {
    struct Unreadable;
    impl Capacity for Unreadable {
        fn sizes(&self) -> Option<(u64, u64)> {
            None
        }
    }
    let p = PoolPlacement::new(node(), POOL, Box::new(Unreadable));
    let all = place_pool(&p, vec![allocation(1)], Instant::now());
    let Err(refused) = all[0].gate.current() else {
        panic!("an unreadable capacity placed the allocation");
    };
    assert_eq!(refused.by, Refuser::CapacityUnreadable);
    assert_eq!(refused.code(), pf::PF_NO_CAPACITY);
    // the real statvfs of a path that does not exist reads as unreadable too
    assert_eq!(
        PoolRoot(PathBuf::from("/nonexistent/nv-stx-placement-test/nv-stx")).sizes(),
        None
    );
}

/// CT-RPC-40 (unit part, one source): the placement snapshot's topology generation is the worker's one current
/// generation, the one its HELLO names (asserted on the wire in `acceptor::product_tests::lb_handshake_then`) and its
/// Dispatch topology pin check compares with.
#[test]
fn ct_rpc_40_the_placement_snapshot_reads_the_one_topology_generation() {
    assert_eq!(
        local_snapshot(node(), POOL, 100 * GIB, 50 * GIB).generation,
        crate::exec::topology_generation()
    );
}

#[test]
fn the_guard_refuses_a_stale_epoch_or_a_pool_no_longer_active() {
    // the cluster epoch advanced, or the pool started draining, between CP-013's proposal and the kernel's
    // validation (checks 1 and 2)
    let seen = local_snapshot(node(), POOL, 100 * GIB, 50 * GIB);
    let mut now = seen.clone();
    now.cluster_epoch = now.cluster_epoch.next().unwrap();
    assert_eq!(
        place_one(&seen, &now, POOL, [1; 16], WriteClass::Segment),
        Err(Refuser::Kernel(PlacementReject::StaleClusterEpoch))
    );
    let mut now = seen.clone();
    now.pools[0].state = PoolState::Draining;
    assert_eq!(
        place_one(&seen, &now, POOL, [1; 16], WriteClass::Segment),
        Err(Refuser::Kernel(PlacementReject::PoolNotActive))
    );
    // the pool filled after CP-013 looked: the kernel's own high-water check refuses it
    let full = local_snapshot(node(), POOL, 100 * GIB, AT_HIGH_WATER);
    assert_eq!(
        place_one(&seen, &full, POOL, [1; 16], WriteClass::Segment),
        Err(Refuser::Kernel(PlacementReject::OverHighWater))
    );
    // and both see the same current snapshot accepted
    assert_eq!(
        place_one(&seen, &seen, POOL, [1; 16], WriteClass::Segment),
        Ok(())
    );
}

/// WP-D3-05 slice 1: two open pools, `free_a` and `free_b` bytes free, as the data path's pools and write scopes.
fn two_pools(free_a: u64, free_b: u64) -> Vec<super::super::PoolData> {
    [(free_a, 0xA0u8), (free_b, 0xB0u8)]
        .into_iter()
        .map(|(free, id)| super::super::PoolData {
            id: [id; 16],
            allocations: Vec::new(),
            placement: Some(pool(free).0),
        })
        .collect()
}

fn scopes_of(pools: &[super::super::PoolData]) -> Vec<(super::super::DriveId, ())> {
    pools.iter().map(|p| (p.id, ())).collect()
}

/// WP-D3-05 slice 1: once read, the emptier pool is the home of every PUT, whatever the rotation cursor.
#[test]
fn the_home_of_two_pools_with_unequal_free_space_is_the_emptier_one() {
    let pools = two_pools(30 * GIB, 90 * GIB);
    for p in &pools {
        p.placement.as_ref().unwrap().refresh();
    }
    let scopes = scopes_of(&pools);
    let now = Instant::now();
    for cursor in 0..8 {
        let pick = home_of(&pools, &scopes, now, cursor);
        assert_eq!(pick.index, 1, "cursor {cursor}: the pool with 90 GiB free");
        assert!(!is_round_robin(&pick));
    }
}

/// WP-D3-05 slice 1: with no reading (or a stale one) the home is main's plain rotation, never a guess at room.
#[test]
fn without_a_fresh_reading_the_home_is_the_plain_rotation() {
    let pools = two_pools(30 * GIB, 90 * GIB);
    let scopes = scopes_of(&pools);
    let now = Instant::now();
    for cursor in 0..4 {
        let pick = home_of(&pools, &scopes, now, cursor);
        assert_eq!(pick.index, cursor % 2, "never read: rotation");
        assert!(is_round_robin(&pick));
    }
    for p in &pools {
        p.placement.as_ref().unwrap().refresh();
    }
    let later = now + CAPACITY_STALE + Duration::from_secs(1);
    let pick = home_of(&pools, &scopes, later, 1);
    assert_eq!(pick.index, 1);
    assert!(
        is_round_robin(&pick),
        "a reading older than CAPACITY_STALE is unknown"
    );
}

/// WP-D3-05 slice 1: equal pools rotate exactly as main did.
#[test]
fn equal_pools_rotate_as_before() {
    let pools = two_pools(50 * GIB, 50 * GIB);
    for p in &pools {
        p.placement.as_ref().unwrap().refresh();
    }
    let scopes = scopes_of(&pools);
    let now = Instant::now();
    for cursor in 0..4 {
        let pick = home_of(&pools, &scopes, now, cursor);
        assert_eq!(pick.index, cursor % 2);
        assert!(!is_round_robin(&pick));
    }
}

/// S4.5 slice 2 DENY then ALLOW: a placed allocation whose pool fills past high-water is refused for capacity on the
/// first write one interval after its last check, once the capacity thread's reading shows it, and clears on the
/// re-check after space frees.
#[test]
fn a_placed_allocation_is_refused_for_capacity_once_its_pool_fills_and_clears_when_space_frees() {
    let (p, free, reads) = pool(50 * GIB);
    let t0 = Instant::now();
    let all = place_pool(&p, vec![allocation(1)], t0);
    assert_eq!(write(&all, &p, 1, t0), Ok(all[0].id));
    // the pool fills past high-water and the capacity thread reads it
    free.store(10 * GIB, Ordering::SeqCst);
    p.refresh();
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    // within the interval of the placement the stored verdict answers and nothing is re-placed
    assert_eq!(write(&all, &p, 1, t0 + RECHECK_INTERVAL / 2), Ok(all[0].id));
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    // one interval on, the write re-places: the capacity refusal, logged once at the flip
    let t1 = t0 + RECHECK_INTERVAL;
    let (r, log) = logged(|| write(&all, &p, 1, t1));
    let Err(WriteRefusal::Refused(refused)) = r else {
        panic!("a write into a pool past high-water went through: {r:?}");
    };
    assert_eq!(refused.by, Refuser::Cp013(PlacementError::OverHighWater));
    assert_eq!(refused.code(), pf::PF_NO_CAPACITY);
    assert_eq!(reads.load(Ordering::SeqCst), 3);
    assert_eq!(
        log.matches("refused as its pool filled").count(),
        1,
        "{log}"
    );
    for field in [
        "by=\"cp-013\"",
        "reject=\"over-high-water\"",
        "capacity=true",
        &format!("free_bytes={}", 10 * GIB),
        "PF_NO_CAPACITY",
    ] {
        assert!(log.contains(field), "{field} missing from: {log}");
    }
    let (r, log) = logged(|| write(&all, &p, 1, t1 + RECHECK_INTERVAL / 2));
    assert!(matches!(r, Err(WriteRefusal::Refused(_))));
    assert!(!log.contains("refused as its pool filled"), "{log}");
    assert_eq!(
        reads.load(Ordering::SeqCst),
        3,
        "no re-check inside the interval"
    );
    // space frees: the next re-check after the interval clears it
    free.store(50 * GIB, Ordering::SeqCst);
    let (r, log) = logged(|| write(&all, &p, 1, t1 + RECHECK_INTERVAL));
    assert_eq!(r, Ok(all[0].id));
    assert_eq!(reads.load(Ordering::SeqCst), 4);
    assert!(log.contains("capacity refusal cleared"), "{log}");
}

/// S4.5 slice 2 PRESERVE: below high-water a placed allocation is never re-placed; a stale or missing reading keeps
/// it placed; a non-capacity refusal stays as it was on a full pool.
#[test]
fn a_placed_allocation_is_kept_below_high_water_and_on_a_stale_or_missing_reading() {
    // below high-water: the capacity thread's readings and writes over many intervals never re-place
    let (p, _, reads) = pool(50 * GIB);
    let t0 = Instant::now();
    let all = place_pool(&p, vec![allocation(1)], t0);
    for i in 1..=4u32 {
        p.refresh();
        assert_eq!(write(&all, &p, 1, t0 + RECHECK_INTERVAL * i), Ok(all[0].id));
    }
    assert_eq!(
        reads.load(Ordering::SeqCst),
        1 + 4,
        "the placement and the refreshes only"
    );
    // a full pool never read: unknown, so the placed allocation keeps taking writes and nothing is read
    let (p, _, reads) = pool(AT_HIGH_WATER);
    let mut placed = allocation(1);
    placed.gate = Arc::new(WriteGate::new(Ok(()), t0));
    let mut stale = allocation(2);
    stale.gate = Arc::new(WriteGate::new(
        Err(Refused {
            by: Refuser::Kernel(PlacementReject::StaleClusterEpoch),
            usable_bytes: 100 * GIB,
            free_bytes: 50 * GIB,
            needed_bytes: SLOT_BYTES,
        }),
        t0,
    ));
    let all = vec![placed, stale];
    assert_eq!(write(&all, &p, 1, t0 + RECHECK_INTERVAL * 2), Ok(all[0].id));
    assert_eq!(reads.load(Ordering::SeqCst), 0);
    // read once, then stale: still kept, and not re-placed
    p.refresh();
    let read_at = Instant::now();
    let past_stale = read_at + CAPACITY_STALE + RECHECK_INTERVAL;
    assert_eq!(write(&all, &p, 1, past_stale), Ok(all[0].id));
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    // the same reading while fresh does refuse it: the staleness alone kept it
    assert!(matches!(
        write(&all, &p, 1, read_at + RECHECK_INTERVAL),
        Err(WriteRefusal::Refused(r)) if r.is_capacity()
    ));
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    // the sticky refusal on the same full, freshly read pool is unchanged and never re-placed
    let r = write(&all, &p, 2, read_at + RECHECK_INTERVAL * 3);
    let Err(WriteRefusal::Refused(refused)) = r else {
        panic!("a sticky refusal let a write through: {r:?}");
    };
    assert_eq!(
        refused.by,
        Refuser::Kernel(PlacementReject::StaleClusterEpoch)
    );
    assert_eq!(refused.code(), err::ERR_NOT_AVAILABLE);
    assert_eq!(reads.load(Ordering::SeqCst), 2);
}

/// S4.5 slice 2, through `write_scopes` (what `DataPath::write_scope` takes a PUT's WRITE scope from): once its pool's
/// reading is past high-water a placed namespace gets no WRITE scope, so no PUT session begins and nothing is written,
/// and the answer is the retryable capacity 503. Its data stays readable and its reclaim keeps compaction (the way
/// the pool drops below the mark again, XO 16 November 2026). S4.5 slice 3 (XO ruling 17 November 2026) deliberately
/// reverses slice 2's "never placed: no compaction": an allocation refused for high-water at its first placement
/// compacts too, and repairs under a scrub context, because the kernel validates its relocation in the repair
/// reserve; a pool without room for one more record in usable, or a refusal for another reason, reclaims without
/// compaction.
#[test]
fn a_put_into_a_pool_past_high_water_gets_no_write_scope_and_the_retryable_503() {
    use nv_stx_encoded_store::store::StoreOps;
    const CAP: [u8; 16] = [0x5C; 16];
    let ctx = crate::exec::audit_sealer::run_tests::ctx();
    let s = ctx.scope();
    let mut a = allocation(1);
    (a.tenant, a.namespace) = (*s.tenant.as_bytes(), *s.namespace.as_bytes());
    let (p, free, _) = pool(50 * GIB);
    // placed one interval ago, as a running data path's allocation
    let placed_at = Instant::now().checked_sub(RECHECK_INTERVAL).unwrap();
    let pools = vec![super::super::PoolData {
        id: [0xA0; 16],
        allocations: place_pool(&p, vec![a], placed_at),
        placement: Some(p),
    }];
    let scopes = |pools: &[super::super::PoolData]| {
        super::super::write_scopes(pools, &ctx, CAP).map(|v| v.len())
    };
    assert_eq!(scopes(&pools), Ok(1));
    free.store(10 * GIB, Ordering::SeqCst);
    pools[0].placement.as_ref().unwrap().refresh();
    let r = scopes(&pools);
    let Err(refusal) = r else {
        panic!("a pool past high-water gave a WRITE scope: {r:?}");
    };
    assert_eq!(refusal.code(), pf::PF_NO_CAPACITY);
    let e = NvStxError::builder(refusal.code()).build();
    assert_ne!(e.retry(), nv_stx_errors::RetryClass::No);
    let s3 = to_s3(&e, S3Resource::Object);
    assert_eq!((s3.code, s3.http), ("ServiceUnavailable", 503));
    assert!(super::super::read_scopes(&pools, &ctx, CAP).is_some());
    let reclaim = super::super::reclaim_scope(&pools[0].allocations, &ctx, CAP).unwrap();
    assert_eq!(
        reclaim.ops,
        nv_stx_object_io::pipeline::reclaim::COMPACTION_OPS
    );
    // S4.5 slice 3 reverses slice 2 here (XO-approved): refused for capacity at its first placement, the allocation
    // still compacts, and repairs under a scrub context, inside the repair reserve; its write stays refused
    let mut never = allocation(2);
    (never.tenant, never.namespace) = (*s.tenant.as_bytes(), *s.namespace.as_bytes());
    let (full, _, _) = pool(10 * GIB);
    let never = place_pool(&full, vec![never], placed_at);
    assert!(never[0].gate.current().is_err_and(|r| r.is_capacity()));
    let reclaim = super::super::reclaim_scope(&never, &ctx, CAP).unwrap();
    assert_eq!(
        reclaim.ops,
        nv_stx_object_io::pipeline::reclaim::COMPACTION_OPS
    );
    let scrub = super::super::drive_tests::ec_tests::scrub_ctx();
    let repair = super::super::reclaim_scope(&never, &scrub, CAP).unwrap();
    assert_eq!(repair.ops, nv_stx_object_io::pipeline::reclaim::REPAIR_OPS);
    // less than one record free: the reserve is spent, so no compaction (plain RECLAIM) and no repair (READ only)
    let mut spent = allocation(4);
    (spent.tenant, spent.namespace) = (*s.tenant.as_bytes(), *s.namespace.as_bytes());
    let (no_room, _, _) = pool(SLOT_BYTES - 1);
    let spent = place_pool(&no_room, vec![spent], placed_at);
    assert!(spent[0].gate.current().is_err_and(|r| r.is_capacity()));
    let reclaim = super::super::reclaim_scope(&spent, &ctx, CAP).unwrap();
    assert_eq!(reclaim.ops, StoreOps::RECLAIM);
    let repair = super::super::reclaim_scope(&spent, &scrub, CAP).unwrap();
    assert_eq!(repair.ops, StoreOps::READ);
    // a sticky refusal: no compaction
    let mut sticky = allocation(3);
    (sticky.tenant, sticky.namespace) = (*s.tenant.as_bytes(), *s.namespace.as_bytes());
    sticky.gate = Arc::new(WriteGate::not_placed(placed_at));
    let reclaim = super::super::reclaim_scope(&[sticky], &ctx, CAP).unwrap();
    assert_eq!(reclaim.ops, StoreOps::RECLAIM);
}

/// S4.5 slice 3 DENY (XO ruling 17 November 2026): an ordinary write is never let into the repair reserve. At the 80 %
/// high-water (100 GiB, 20 GiB free) a `Segment` placement is refused by CP-013 and by the kernel alone, and a PUT
/// through `write_scopes` gets no WRITE scope and the retryable `PF_NO_CAPACITY` (S3 `ServiceUnavailable`, 503), also
/// for an allocation whose relocation the kernel validated in the reserve.
#[test]
fn s45_deny_a_segment_write_at_high_water_gets_pf_no_capacity_503() {
    let ctx = crate::exec::audit_sealer::run_tests::ctx();
    let s = ctx.scope();
    let below = local_snapshot(node(), POOL, 100 * GIB, 50 * GIB);
    let full = local_snapshot(node(), POOL, 100 * GIB, AT_HIGH_WATER);
    assert_eq!(
        place_one(&full, &full, POOL, [1; 16], WriteClass::Segment),
        Err(Refuser::Cp013(PlacementError::OverHighWater))
    );
    assert_eq!(
        place_one(&below, &full, POOL, [1; 16], WriteClass::Segment),
        Err(Refuser::Kernel(PlacementReject::OverHighWater))
    );
    let mut a = allocation(1);
    (a.tenant, a.namespace) = (*s.tenant.as_bytes(), *s.namespace.as_bytes());
    let (p, _, _) = pool(AT_HIGH_WATER);
    let t0 = Instant::now();
    let pools = vec![super::super::PoolData {
        id: [0xA0; 16],
        allocations: place_pool(&p, vec![a], t0),
        placement: Some(p),
    }];
    assert!(
        pools[0].allocations[0].gate.compacts(),
        "harness: the reserve placement is validated"
    );
    let r = super::super::write_scopes(&pools, &ctx, [0x5C; 16]).map(|v| v.len());
    let Err(refusal) = r else {
        panic!("a write at high-water got a WRITE scope: {r:?}");
    };
    assert_eq!(refusal.code(), pf::PF_NO_CAPACITY);
    let s3 = to_s3(
        &NvStxError::builder(refusal.code()).build(),
        S3Resource::Object,
    );
    assert_eq!((s3.code, s3.http), ("ServiceUnavailable", 503));
}

/// S4.5 slice 3 ALLOW (XO ruling 17 November 2026): a `Repair` or `Migration` placement fills the repair reserve up to
/// usable, through CP-013 and the kernel: at the 80 % high-water, and with exactly one record free; one byte less and
/// the kernel refuses it `ReserveExhausted` (check 5, still a capacity refusal). The storage gate of such an
/// allocation takes compaction and repair writes.
#[test]
fn s45_allow_a_repair_or_migration_write_places_up_to_usable() {
    for class in [WriteClass::Repair, WriteClass::Migration] {
        for free in [AT_HIGH_WATER, SLOT_BYTES] {
            let at = local_snapshot(node(), POOL, 100 * GIB, free);
            assert_eq!(
                place_one(&at, &at, POOL, [1; 16], class),
                Ok(()),
                "{class:?} with {free} bytes free"
            );
        }
        let room = local_snapshot(node(), POOL, 100 * GIB, SLOT_BYTES);
        let spent = local_snapshot(node(), POOL, 100 * GIB, SLOT_BYTES - 1);
        let reject = place_one(&room, &spent, POOL, [1; 16], class);
        assert_eq!(
            reject,
            Err(Refuser::Kernel(PlacementReject::ReserveExhausted)),
            "{class:?}"
        );
        let refused = Refused {
            by: reject.unwrap_err(),
            usable_bytes: 100 * GIB,
            free_bytes: SLOT_BYTES - 1,
            needed_bytes: SLOT_BYTES,
        };
        // a reserve refusal never reaches a client as anything but the retryable capacity 503
        assert!(refused.is_capacity());
        assert_eq!(refused.code(), pf::PF_NO_CAPACITY);
        let write = WriteRefusal::Refused(refused).code();
        let s3 = to_s3(&NvStxError::builder(write).build(), S3Resource::Object);
        assert_eq!((s3.code, s3.http), ("ServiceUnavailable", 503));
        assert_eq!(
            place_one(&spent, &spent, POOL, [1; 16], class),
            Err(Refuser::Cp013(PlacementError::OverHighWater)),
            "CP-013 proposes no slot past usable"
        );
    }
    for free in [AT_HIGH_WATER, SLOT_BYTES] {
        let (p, _, _) = pool(free);
        let placed = p.place([1; 16]);
        assert!(placed.verdict.is_err_and(|r| r.is_capacity()));
        assert!(
            placed.reserve,
            "{free} bytes free: the reserve is validated"
        );
        assert!(WriteGate::placed(placed, Instant::now()).compacts());
    }
}

/// WP-D3-05 slice 5: a pool `[id; 16]` on a [`Disk`] with `free` bytes free, and its free-bytes knob.
fn pool_on(id: u8, free: u64) -> (PoolPlacement, Arc<AtomicU64>) {
    let free = Arc::new(AtomicU64::new(free));
    let disk = Disk {
        free: Arc::clone(&free),
        reads: Arc::new(AtomicUsize::new(0)),
    };
    (
        PoolPlacement::new(node(), OpaquePoolRef::new([id; 16]), Box::new(disk)),
        free,
    )
}

/// WP-D3-05 slice 5 (S11:1160, OD-TOP-11) DENY then ALLOW: pool A filled its own repair reserve (98 % used) and pool B,
/// which holds the namespace's allocation, is at 70 %. B's own high-water line would take one more record, but the
/// pools' summed free capacity (32 of 200 GiB) is below the 20 % cluster reserve, so the PUT gets no WRITE scope and
/// the retryable `PF_NO_CAPACITY` (S3 `ServiceUnavailable`, 503). Once B frees to 50 % (52 of 200 GiB) it writes. While
/// any open pool's capacity is unknown (here a third pool with no placement) the sum is partial and the per-allocation
/// verdict stays the authority, as before this slice.
#[test]
fn s45_5_a_put_is_refused_while_the_pools_summed_free_space_is_below_the_cluster_reserve() {
    const CAP: [u8; 16] = [0x5C; 16];
    let ctx = crate::exec::audit_sealer::run_tests::ctx();
    let s = ctx.scope();
    let mut mine = allocation(1);
    (mine.tenant, mine.namespace) = (*s.tenant.as_bytes(), *s.namespace.as_bytes());
    let placed_at = Instant::now().checked_sub(RECHECK_INTERVAL).unwrap();
    let (a, _) = pool_on(0xA0, 2 * GIB);
    let (b, free_b) = pool_on(0xB0, 30 * GIB);
    let mut pools = vec![
        super::super::PoolData {
            id: [0xA0; 16],
            allocations: place_pool(&a, vec![allocation(2)], placed_at),
            placement: Some(a),
        },
        super::super::PoolData {
            id: [0xB0; 16],
            allocations: place_pool(&b, vec![mine], placed_at),
            placement: Some(b),
        },
    ];
    let scopes = |pools: &[super::super::PoolData]| {
        super::super::write_scopes(pools, &ctx, CAP).map(|v| v.len())
    };
    let (r, log) = logged(|| scopes(&pools));
    let Err(refusal) = r else {
        panic!("the shared repair reserve was spent and a PUT got a WRITE scope: {r:?}");
    };
    assert_eq!(refusal.code(), pf::PF_NO_CAPACITY);
    let e = NvStxError::builder(refusal.code()).build();
    let s3 = to_s3(&e, S3Resource::Object);
    assert_eq!((s3.code, s3.http), ("ServiceUnavailable", 503));
    assert!(log.contains("cluster-repair-reserve"), "{log}");
    // a third open pool of unknown capacity: the sum is partial, so B's own verdict decides
    pools.push(super::super::PoolData {
        id: [0xC0; 16],
        allocations: Vec::new(),
        placement: None,
    });
    assert_eq!(scopes(&pools), Ok(1), "a partial sum refuses nothing");
    pools.pop();
    assert!(scopes(&pools).is_err());
    free_b.store(50 * GIB, Ordering::SeqCst);
    pools[1].placement.as_ref().unwrap().refresh();
    assert_eq!(scopes(&pools), Ok(1));
}

/// WP-D3-05 slice 5 (S11 §3.29): the relocation destination of a past-high-water pool's data is the other pool holding
/// the same namespace's allocation, CP-013's proposal validated by the kernel guard, never a pool of another
/// namespace (even the emptiest) and never a pool whose capacity is unknown.
#[test]
fn s45_5_a_relocation_goes_to_the_namespaces_other_pool_validated_by_the_kernel() {
    let now = Instant::now();
    let (a, _) = pool_on(0xA0, 5 * GIB);
    let (b, _) = pool_on(0xB0, 60 * GIB);
    let (c, _) = pool_on(0xC0, 95 * GIB);
    let pools: Vec<super::super::PoolData> = [(a, 1u8, 0xA0u8), (b, 1, 0xB0), (c, 2, 0xC0)]
        .into_iter()
        .map(|(p, ns, id)| super::super::PoolData {
            id: [id; 16],
            allocations: place_pool(&p, vec![allocation(ns)], now),
            placement: Some(p),
        })
        .collect();
    let mine = (TENANT, [1; 16]);
    assert_eq!(relocation_target(&pools, 0, mine, SLOT_BYTES, now), Ok(1));
    // every reading stale: B's capacity is unknown, so it is no destination
    let later = now + CAPACITY_STALE + Duration::from_secs(1);
    assert_eq!(
        relocation_target(&pools, 0, mine, SLOT_BYTES, later),
        Err(Refuser::Cp013(PlacementError::NoEligiblePool))
    );
    // the other namespace's data on C: no other pool holds that namespace
    assert_eq!(
        relocation_target(&pools, 2, (TENANT, [2; 16]), SLOT_BYTES, now),
        Err(Refuser::Cp013(PlacementError::NoEligiblePool))
    );
    // more than B can take even into its reserve: refused, never a weaker destination
    assert_eq!(
        relocation_target(&pools, 0, mine, 61 * GIB, now),
        Err(Refuser::Cp013(PlacementError::OverHighWater))
    );
    assert_eq!(
        relocation_target(&pools, 9, mine, SLOT_BYTES, now),
        Err(Refuser::NotPlaced)
    );
}

/// S4.4 task 5b (XO L2: a rebalance never fills another pool's repair reserve) DENY then ALLOW: pool B (100 GiB, 40 used)
/// takes 40 GiB of pool A's data (80 %, its high-water line) but not one byte more, though its usable bytes would hold
/// 60 GiB; and only pool A, past high-water, is a rebalance source.
#[test]
fn s44_5b_a_rebalance_destination_stops_at_its_high_water_line() {
    let now = Instant::now();
    let (a, _) = pool_on(0xA0, 5 * GIB);
    let (b, _) = pool_on(0xB0, 60 * GIB);
    // the namespace's allocation on each pool: one pool each, so two IDs (as on a node)
    let pools: Vec<super::super::PoolData> = [(a, 0xA0u8), (b, 0xB0)]
        .into_iter()
        .map(|(p, id)| {
            let mut mine = allocation(1);
            mine.id = [id ^ 0x0F; 16];
            super::super::PoolData {
                id: [id; 16],
                allocations: place_pool(&p, vec![mine], now),
                placement: Some(p),
            }
        })
        .collect();
    let mine = (TENANT, [1; 16]);
    let a_alloc = pools[0].allocations[0].id;
    let b_alloc = pools[1].allocations[0].id;
    assert_eq!(
        relocation_target(&pools, 0, mine, 40 * GIB + 1, now),
        Err(Refuser::Cp013(PlacementError::OverHighWater)),
        "into B's repair reserve: refused"
    );
    assert_eq!(
        rebalance_destination(&pools, a_alloc, mine, 40 * GIB + 1, now),
        None
    );
    assert_eq!(relocation_target(&pools, 0, mine, 40 * GIB, now), Ok(1));
    assert_eq!(
        rebalance_destination(&pools, a_alloc, mine, 40 * GIB, now),
        Some((b_alloc, [0xB0; 16]))
    );
    assert!(
        rebalance_source(&pools, a_alloc, 0, now),
        "A, 95 % used, is past high-water"
    );
    assert!(
        !rebalance_source(&pools, b_alloc, 0, now),
        "B is below high-water"
    );
    assert!(
        !rebalance_source(&pools, a_alloc, 16 * GIB, now),
        "A with 16 GiB moved off and not yet reclaimed is below it"
    );
    let later = now + CAPACITY_STALE + Duration::from_secs(1);
    assert!(
        !rebalance_source(&pools, a_alloc, 0, later),
        "a stale reading is no source"
    );
    assert_eq!(pool_of(&pools, b_alloc), Some([0xB0; 16]));
}
