//! SEAM-21 slice 2 W1: the process's cache of buckets last read as unlimited (no finite `logical_total_bytes`
//! ceiling), so a PUT into an unlimited bucket skips W1's CP-019 read while the entry is fresh.
//!
//! Only "unlimited" is ever served from here. A bucket read as limited, a stale entry or a missing one is probed again,
//! and a limited bucket's decision is always the reserve's own transaction, which re-reads the authoritative ceiling:
//! the cached number never decides anything. A failed probe is never stored. Correctness never depends on the cache:
//! when it is full it is cleared, and an empty cache only costs a probe per PUT.
//!
//! SEAM-21 R2: a limit set on another storage process, or racing this process's own probe, may not count a PUT that
//! starts less than [`QUOTA_CEILING_TTL`] after it, as R2 already accepts for a limit set between W1 and E8. This
//! process's own PutBucketLimits removes the bucket's entry at once ([`QuotaCeilingCache::invalidate`]).

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use nv_stx_types::id::BucketId;
use nv_stx_types::scope::NamespaceScope;

/// How long an "unlimited" reading is served without a new probe.
pub(crate) const QUOTA_CEILING_TTL: Duration = Duration::from_secs(1);

/// The most entries the cache holds; storing a new key into a full cache clears it first.
pub(crate) const QUOTA_CEILING_CACHE_MAX: usize = 4096;

/// A bucket in its namespace, as `PutExec::read_scope` names it.
pub(crate) type CeilingKey = (NamespaceScope, BucketId);

/// The per-process ceiling readings (module doc). The lock is taken only inside each method, never across an await.
#[derive(Debug, Default)]
pub(crate) struct QuotaCeilingCache {
    entries: Mutex<HashMap<CeilingKey, (Option<u64>, Instant)>>,
}

impl QuotaCeilingCache {
    /// Whether `key` was read as unlimited less than [`QUOTA_CEILING_TTL`] before `now`: the one answer the cache
    /// serves. A limited, stale or absent entry answers `false` (probe again).
    pub(crate) fn fresh_unlimited(&self, key: CeilingKey, now: Instant) -> bool {
        matches!(
            self.lock().get(&key),
            Some(&(None, read_at)) if now.saturating_duration_since(read_at) < QUOTA_CEILING_TTL
        )
    }

    /// Records a successful probe of `key`: `ceiling` (`None`: unlimited) as read at `read_at` (taken before the probe,
    /// so the entry never outlives the TTL from the read). Never called for a failed probe.
    pub(crate) fn store(&self, key: CeilingKey, ceiling: Option<u64>, read_at: Instant) {
        let mut entries = self.lock();
        if entries.len() >= QUOTA_CEILING_CACHE_MAX && !entries.contains_key(&key) {
            entries.clear();
        }
        entries.insert(key, (ceiling, read_at));
    }

    /// Forgets `key` (this process wrote the bucket's limits): its next PUT probes.
    pub(crate) fn invalidate(&self, key: CeilingKey) {
        self.lock().remove(&key);
    }

    /// The entries held.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.lock().len()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<CeilingKey, (Option<u64>, Instant)>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use nv_stx_types::id::{NamespaceId, TenantId};

    fn key(n: u16) -> CeilingKey {
        let mut b = [0x11; 16];
        b[..2].copy_from_slice(&n.to_be_bytes());
        (
            NamespaceScope {
                tenant: TenantId::from_bytes([0x01; 16]).unwrap(),
                namespace: NamespaceId::from_bytes([0x0A; 16]).unwrap(),
            },
            BucketId::from_bytes(b).unwrap(),
        )
    }

    #[test]
    fn an_unlimited_reading_is_served_only_inside_the_ttl() {
        let c = QuotaCeilingCache::default();
        let t0 = Instant::now();
        assert!(!c.fresh_unlimited(key(1), t0), "absent: probe");
        c.store(key(1), None, t0);
        assert!(c.fresh_unlimited(key(1), t0));
        assert!(c.fresh_unlimited(key(1), t0 + QUOTA_CEILING_TTL - Duration::from_millis(1)));
        assert!(
            !c.fresh_unlimited(key(1), t0 + QUOTA_CEILING_TTL),
            "stale: probe"
        );
        assert!(
            !c.fresh_unlimited(key(2), t0),
            "another bucket is not served"
        );
    }

    #[test]
    fn a_limited_reading_is_never_served() {
        let c = QuotaCeilingCache::default();
        let t0 = Instant::now();
        c.store(key(1), None, t0);
        c.store(key(1), Some(100), t0);
        assert!(!c.fresh_unlimited(key(1), t0), "limited: probe every time");
    }

    #[test]
    fn invalidate_removes_the_entry() {
        let c = QuotaCeilingCache::default();
        let t0 = Instant::now();
        c.store(key(1), None, t0);
        c.store(key(2), None, t0);
        c.invalidate(key(1));
        assert!(!c.fresh_unlimited(key(1), t0));
        assert!(c.fresh_unlimited(key(2), t0), "only that bucket");
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn inserting_past_the_bound_never_grows_beyond_it() {
        let c = QuotaCeilingCache::default();
        let t0 = Instant::now();
        let over = u16::try_from(QUOTA_CEILING_CACHE_MAX + 10).unwrap();
        for n in 0..over {
            c.store(key(n), None, t0);
            assert!(c.len() <= QUOTA_CEILING_CACHE_MAX);
        }
        // a key already held is replaced in place: a full cache is not cleared for it
        let full = QuotaCeilingCache::default();
        let max = u16::try_from(QUOTA_CEILING_CACHE_MAX).unwrap();
        for n in 0..max {
            full.store(key(n), None, t0);
        }
        full.store(key(0), Some(5), t0);
        assert_eq!(full.len(), QUOTA_CEILING_CACHE_MAX);
        assert!(full.fresh_unlimited(key(1), t0));
    }
}
