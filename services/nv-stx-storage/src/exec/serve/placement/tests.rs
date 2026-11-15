//! The write placement gate (WP-D0-15 task 5): CP-013's `local-dev` proposal and the kernel guard, the stored
//! refusal and its log line, the retryable capacity code and the rate-limited capacity re-check.

#[cfg(feature = "bed-config-source")]
use std::io::Write;
use std::sync::Arc;
#[cfg(feature = "bed-config-source")]
use std::sync::Mutex;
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

/// A writer the test reads back.
#[cfg(feature = "bed-config-source")]
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

#[cfg(feature = "bed-config-source")]
impl Write for Log {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `f`'s result and every line it logged, as plain text: colour is off, because a workspace build with
/// `--all-features` unifies tracing-subscriber's `ansi` feature on and the escape codes would split `by="cp-013"`.
#[cfg(feature = "bed-config-source")]
fn logged<T>(f: impl FnOnce() -> T) -> (T, String) {
    let log = Log::default();
    let w = log.clone();
    let sub = tracing_subscriber::fmt()
        .with_writer(move || w.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    let out = tracing::subscriber::with_default(sub, f);
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    (out, text)
}

/// `f`'s result and every line it logged at INFO or above, one event per line, in a build with no fmt subscriber
/// (tracing-subscriber is the bed's): `exec::tests::captured`, filtered to the same levels.
#[cfg(not(feature = "bed-config-source"))]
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

#[test]
fn the_guard_refuses_a_stale_epoch_or_a_pool_no_longer_active() {
    // the cluster epoch advanced, or the pool started draining, between CP-013's proposal and the kernel's
    // validation (checks 1 and 2)
    let seen = local_snapshot(node(), POOL, 100 * GIB, 50 * GIB);
    let mut now = seen.clone();
    now.cluster_epoch = now.cluster_epoch.next().unwrap();
    assert_eq!(
        place_one(&seen, &now, POOL, [1; 16]),
        Err(Refuser::Kernel(PlacementReject::StaleClusterEpoch))
    );
    let mut now = seen.clone();
    now.pools[0].state = PoolState::Draining;
    assert_eq!(
        place_one(&seen, &now, POOL, [1; 16]),
        Err(Refuser::Kernel(PlacementReject::PoolNotActive))
    );
    // the pool filled after CP-013 looked: the kernel's own high-water check refuses it
    let full = local_snapshot(node(), POOL, 100 * GIB, AT_HIGH_WATER);
    assert_eq!(
        place_one(&seen, &full, POOL, [1; 16]),
        Err(Refuser::Kernel(PlacementReject::OverHighWater))
    );
    // and both see the same current snapshot accepted
    assert_eq!(place_one(&seen, &seen, POOL, [1; 16]), Ok(()));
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
