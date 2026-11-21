//! S6.29-AIS-L1 option C: PUT placement on a multi-target pool, in two independent parts
//! ([`super::ExecPool::place_put`], [`super::ExecPool::pick_put`]).
//!
//! **Namespace eligibility (always on).** Storage declines a Write reservation on a worker with no allocation of the
//! namespace at reserve time (`DECLINED_INELIGIBLE`, `RPC_DECLINED_INELIGIBLE`; the SEAM-08 owner's ruling of
//! 13 November 2026). The lb learns which (namespace, node) pairs hold an allocation from those answers: a granted probe
//! caches the pair eligible, a declined one ineligible, each for [`PAIR_TTL`] in a cache bounded at [`PAIR_MAX`] pairs.
//! A PUT's session is probed with an explicit `ReserveCredits` before the relay mints the PUT's capability only when
//! its pair is in neither cache, so the decline comes before any capability, `Dispatch`, early window or body byte, and
//! a steady-state PUT costs no extra round trip. A granted probe's PUT reserves explicitly again at the same (request,
//! attempt), which storage answers with the same grant (SEAM-08 §3.9), so no second credit is held. A declined probe
//! runs the PUT exactly once on the least-loaded session of another node not cached ineligible, at `route_attempt` 2
//! ([`RouteTry::ALTERNATE`]); a decline there is a retryable overload (503), never a client 4xx and never a third
//! worker. Known limit: a pair cached eligible whose node loses the namespace's allocation within [`PAIR_TTL`] is not
//! probed, and its PUTs get main's behaviour before this change until the pair lapses or a session is re-established:
//! storage refuses the PUT before `Accepted` and the client gets HTTP 501 `ERR_NOT_AVAILABLE` (SEAM-20 retry class
//! `after_change`), not a retryable 503 (S6.29 lp5 bench run, 12 Nov 2026).
//!
//! **Locality (`put_local_preference`, default off: unmeasured, so off until measured).** When on, a single-shot
//! PutObject prefers the least-loaded session whose storage worker is on the lb's own node (the session's verified
//! storage `node_id` equals the lb's own admission's node), unless that node is cached ineligible for the namespace or
//! saturated (SEAM-11 §3.21 "Rack-local PUT preference" at node grain; MVP §12 L906-L916). When off, the least-loaded
//! session of any node not cached ineligible. Neither changes eligibility, authorization or a GET's holder routing:
//! storage still places the bytes only where the namespace's allocation is (SEAM-11 INV-TOP-28).
//!
//! **Topology (CT-RPC-40, SEAM-08 INV-RPC-24).** Each session carries the topology generation of storage's verified
//! HELLO_ACK, which its Dispatches pin; the pool's current generation is the highest a session named
//! ([`super::ExecPool::with_topology`]). A session whose generation is unknown or not current is never scored local
//! (it counts as another node's). A session of a higher generation ([`super::ExecPool::note_topology`]) and a
//! `DM_STALE_GENERATION` answer ([`super::ExecPool::note_answer`]) drop both caches. The lb has no placement generation
//! signal (no SEAM-11 TOP record source, `nv-stx-storage` `exec/serve/placement.rs`), and storage's topology generation
//! does not move yet (SEAM-11 OD-TOP-04), so both caches are also dropped whenever a storage session is re-established
//! ([`super::ExecPool::replace`]).
//!
//! The selection reasons are counted from the process start and written every [`SUMMARY_EVERY`] as one `nvstx.log.v1`
//! line ([`MESSAGE`]) once the lb serves, and once more at its exit.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

/// How long a cached (namespace, node) pair, eligible or ineligible, stands.
pub(crate) const PAIR_TTL: Duration = Duration::from_secs(10);

/// The most (namespace, node) pairs each cache holds; a pair that does not fit is not cached (its next PUT probes the
/// node again, one reservation more), and the overflow is flagged.
pub(crate) const PAIR_MAX: usize = 1_024;

/// How long a declined (namespace, node) pair is passed over (the tests' name for [`PAIR_TTL`]).
#[cfg(test)]
pub(crate) const INELIGIBLE_TTL: Duration = PAIR_TTL;

/// The most pairs the ineligible cache holds (the tests' name for [`PAIR_MAX`]).
#[cfg(test)]
pub(crate) const INELIGIBLE_MAX: usize = PAIR_MAX;

/// `SelectionReason::SameRackPut` (SEAM-08 §3.11): the local try, at node grain.
pub(crate) const REASON_SAME_RACK_PUT: u32 = 4;

/// `SelectionReason::AlternateAfterDecline` (SEAM-08 §3.11): the single alternate.
pub(crate) const REASON_ALTERNATE_AFTER_DECLINE: u32 = 7;

/// How one PutObject was placed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PutReason {
    /// On a session of the lb's own node.
    Local,
    /// The pool has no live session on the lb's own node.
    RemoteNoLocal,
    /// The own node declined the probe (no allocation of the namespace): the single alternate runs it.
    RemoteDeclined,
    /// The own node is cached ineligible for the namespace.
    RemoteCachedIneligible,
    /// Every own-node session has a relay in flight while another node has an idle one.
    RemoteSaturated,
    /// One storage target: nothing to prefer.
    SingleTarget,
    /// The preference is off (`put_local_preference = false`) and the pick's (namespace, node) pair is cached eligible:
    /// routed as before, no probe.
    Off,
    /// The preference is off and the pick's pair was in neither cache: probed (granted, or answered otherwise).
    OffProbed,
    /// The preference is off and the pick's node declined the probe ineligible: the single alternate runs it.
    OffDeclinedAlternate,
    /// The preference is off and every live session's node is cached ineligible for the namespace: any session, as
    /// before, no probe (its decline is main's HTTP 501 `ERR_NOT_AVAILABLE`, retry class `after_change`).
    OffAllIneligible,
}

/// What a probe reservation came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Probe {
    /// Storage granted it: the PUT runs there.
    Granted,
    /// Storage declined it `DECLINED_INELIGIBLE` (no allocation of the namespace there).
    Ineligible,
    /// Any other answer (an overload decline, a lost session, a deadline): the PUT runs there as before and gets its
    /// own answer.
    Other,
}

/// How one attempt of an operation is routed (SEAM-08 §3.11 `RouteDecisionRecord`, §3.19 row 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RouteTry {
    /// SEAM-08 `route_attempt`: 1, or 2 for the single alternate after a decline.
    pub(crate) attempt: u32,
    /// The `SelectionReason` code the `Dispatch` records.
    pub(crate) reason: u32,
    /// Reserve with an explicit `ReserveCredits` even when bit 12 is negotiated (a probe's grant is redeemed, never a
    /// second credit taken inline), and answer its `DECLINED_INELIGIBLE` as a retryable overload.
    pub(crate) explicit: bool,
}

impl RouteTry {
    /// Every operation's route but a placed PUT's (unchanged): attempt 1, reason 1, the session's reservation form.
    pub(crate) const FIRST: RouteTry = RouteTry {
        attempt: 1,
        reason: 1,
        explicit: false,
    };

    /// A placed PUT on its own node, after a granted probe.
    pub(crate) const LOCAL: RouteTry = RouteTry {
        attempt: 1,
        reason: REASON_SAME_RACK_PUT,
        explicit: true,
    };

    /// A placed PUT with the preference off, after a granted probe: the first route's reason, reserved explicitly so
    /// the probe's grant is redeemed.
    pub(crate) const PROBED: RouteTry = RouteTry {
        explicit: true,
        ..RouteTry::FIRST
    };

    /// The single alternate after the own node declined the probe.
    pub(crate) const ALTERNATE: RouteTry = RouteTry {
        attempt: 2,
        reason: REASON_ALTERNATE_AFTER_DECLINE,
        explicit: true,
    };
}

/// One cached (namespace, node) pair.
type Pair = ([u8; 16], [u8; 16]);

/// A set of (namespace, node) pairs, each for [`PAIR_TTL`], at most [`PAIR_MAX`] at once: the pairs whose node declined
/// a PUT reservation of the namespace as ineligible ([`IneligibleCache`]), or granted one ([`EligibleCache`]).
#[derive(Debug, Default)]
pub(crate) struct PairCache {
    entries: Mutex<HashMap<Pair, Instant>>,
    overflowed: AtomicBool,
}

/// The pairs a PUT reservation was declined `DECLINED_INELIGIBLE` on.
pub(crate) type IneligibleCache = PairCache;

/// The pairs a PUT probe reservation was granted on.
pub(crate) type EligibleCache = PairCache;

impl PairCache {
    /// Whether the pair (`namespace`, `node`) is cached at `now` (an expired pair is dropped).
    pub(crate) fn hit(&self, namespace: [u8; 16], node: [u8; 16], now: Instant) -> bool {
        let mut m = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match m.get(&(namespace, node)) {
            Some(at) if now.saturating_duration_since(*at) < PAIR_TTL => true,
            Some(_) => {
                m.remove(&(namespace, node));
                false
            }
            None => false,
        }
    }

    /// Caches the pair (`namespace`, `node`) from `now`. A full cache drops its expired pairs first; a pair that still
    /// does not fit is not cached, and the overflow is flagged (warned once per cache).
    pub(crate) fn insert(&self, namespace: [u8; 16], node: [u8; 16], now: Instant) {
        let mut m = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if m.len() >= PAIR_MAX && !m.contains_key(&(namespace, node)) {
            m.retain(|_, at| now.saturating_duration_since(*at) < PAIR_TTL);
            if m.len() >= PAIR_MAX {
                if !self.overflowed.swap(true, Relaxed) {
                    tracing::warn!(
                        max = PAIR_MAX,
                        "lb: a PUT placement (namespace, node) cache is full; a pair is not cached"
                    );
                }
                return;
            }
        }
        m.insert((namespace, node), now);
    }

    /// Drops the pair (`namespace`, `node`), if held.
    pub(crate) fn remove(&self, namespace: [u8; 16], node: [u8; 16]) {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&(namespace, node));
    }

    /// Drops every pair (a storage session was re-established: its worker's pools may have changed).
    pub(crate) fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// How many pairs are held (expired ones included until they are dropped).
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Whether a pair was ever refused for want of room.
    #[cfg(test)]
    pub(crate) fn overflowed(&self) -> bool {
        self.overflowed.load(Relaxed)
    }
}

/// How often the summary line is written.
pub(crate) const SUMMARY_EVERY: Duration = Duration::from_secs(10);

/// The summary line's tracing target.
pub(crate) const TARGET: &str = "nvstx.lb.placement";

/// The summary line's message.
pub(crate) const MESSAGE: &str = "lb PUT placement counts since start";

/// The placement counts, one atomic per [`PutReason`].
#[derive(Debug)]
pub(crate) struct PlacementCounts {
    local: AtomicU64,
    remote_no_local: AtomicU64,
    remote_declined: AtomicU64,
    remote_cached_ineligible: AtomicU64,
    remote_saturated: AtomicU64,
    single_target: AtomicU64,
    off: AtomicU64,
    off_probed: AtomicU64,
    off_declined_alternate: AtomicU64,
    off_all_ineligible: AtomicU64,
}

/// One read of [`PlacementCounts`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Snapshot {
    pub(crate) local: u64,
    pub(crate) remote_no_local: u64,
    pub(crate) remote_declined: u64,
    pub(crate) remote_cached_ineligible: u64,
    pub(crate) remote_saturated: u64,
    pub(crate) single_target: u64,
    pub(crate) off: u64,
    pub(crate) off_probed: u64,
    pub(crate) off_declined_alternate: u64,
    pub(crate) off_all_ineligible: u64,
}

impl PlacementCounts {
    pub(crate) const fn new() -> Self {
        Self {
            local: AtomicU64::new(0),
            remote_no_local: AtomicU64::new(0),
            remote_declined: AtomicU64::new(0),
            remote_cached_ineligible: AtomicU64::new(0),
            remote_saturated: AtomicU64::new(0),
            single_target: AtomicU64::new(0),
            off: AtomicU64::new(0),
            off_probed: AtomicU64::new(0),
            off_declined_alternate: AtomicU64::new(0),
            off_all_ineligible: AtomicU64::new(0),
        }
    }

    /// Counts one PutObject placed for `reason`.
    pub(crate) fn note(&self, reason: PutReason) {
        let c = match reason {
            PutReason::Local => &self.local,
            PutReason::RemoteNoLocal => &self.remote_no_local,
            PutReason::RemoteDeclined => &self.remote_declined,
            PutReason::RemoteCachedIneligible => &self.remote_cached_ineligible,
            PutReason::RemoteSaturated => &self.remote_saturated,
            PutReason::SingleTarget => &self.single_target,
            PutReason::Off => &self.off,
            PutReason::OffProbed => &self.off_probed,
            PutReason::OffDeclinedAlternate => &self.off_declined_alternate,
            PutReason::OffAllIneligible => &self.off_all_ineligible,
        };
        c.fetch_add(1, Relaxed);
    }

    pub(crate) fn snapshot(&self) -> Snapshot {
        Snapshot {
            local: self.local.load(Relaxed),
            remote_no_local: self.remote_no_local.load(Relaxed),
            remote_declined: self.remote_declined.load(Relaxed),
            remote_cached_ineligible: self.remote_cached_ineligible.load(Relaxed),
            remote_saturated: self.remote_saturated.load(Relaxed),
            single_target: self.single_target.load(Relaxed),
            off: self.off.load(Relaxed),
            off_probed: self.off_probed.load(Relaxed),
            off_declined_alternate: self.off_declined_alternate.load(Relaxed),
            off_all_ineligible: self.off_all_ineligible.load(Relaxed),
        }
    }
}

/// The process's counts.
pub(crate) static COUNTS: PlacementCounts = PlacementCounts::new();

/// Writes `s` as the summary line; `last` marks the exit's line.
pub(crate) fn log_summary(s: Snapshot, last: bool) {
    tracing::info!(
        target: TARGET,
        local = s.local,
        remote_no_local = s.remote_no_local,
        remote_declined = s.remote_declined,
        remote_cached_ineligible = s.remote_cached_ineligible,
        remote_saturated = s.remote_saturated,
        single_target = s.single_target,
        off = s.off,
        off_probed = s.off_probed,
        off_declined_alternate = s.off_declined_alternate,
        off_all_ineligible = s.off_all_ineligible,
        last,
        "{MESSAGE}"
    );
}

/// Set once the lb serves (READY): from then on the counts are written, and the exit writes the last line.
static SERVING: AtomicBool = AtomicBool::new(false);

/// Starts the thread that writes [`COUNTS`] every [`SUMMARY_EVERY`] for the life of the process, once (a second call
/// starts nothing). A thread that cannot be started is logged and the lb serves on.
pub(crate) fn spawn_summary() {
    if SERVING.swap(true, Relaxed) {
        return;
    }
    let started = std::thread::Builder::new()
        .name("lb-put-placement".to_owned())
        .spawn(|| {
            loop {
                std::thread::sleep(SUMMARY_EVERY);
                log_summary(COUNTS.snapshot(), false);
            }
        });
    if let Err(e) = started {
        tracing::warn!(error = %e, "the PUT placement summary thread cannot be started");
    }
}

/// Writes [`COUNTS`] once more as the process exits, if it served ([`spawn_summary`] ran).
pub(crate) fn log_final() {
    if SERVING.load(Relaxed) {
        log_summary(COUNTS.snapshot(), true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NS: [u8; 16] = [0x4E; 16];
    const NODE: [u8; 16] = [0x0D; 16];

    /// A cached pair is a hit for [`INELIGIBLE_TTL`] and then lapses (and is dropped); another namespace or node is
    /// never a hit; `clear` (a re-established session) drops every pair.
    #[test]
    fn a_declined_pair_is_cached_for_ten_seconds_then_lapses() {
        let c = IneligibleCache::default();
        let t0 = Instant::now();
        assert!(!c.hit(NS, NODE, t0));
        c.insert(NS, NODE, t0);
        assert!(c.hit(NS, NODE, t0 + Duration::from_millis(9_999)));
        assert!(!c.hit([0x4F; 16], NODE, t0), "another namespace");
        assert!(!c.hit(NS, [0x0E; 16], t0), "another node");
        assert!(!c.hit(NS, NODE, t0 + INELIGIBLE_TTL), "lapsed at 10 s");
        assert_eq!(c.len(), 0, "the lapsed pair was dropped");
        c.insert(NS, NODE, t0);
        c.clear();
        assert!(!c.hit(NS, NODE, t0));
    }

    /// The cache is bounded: at [`INELIGIBLE_MAX`] live pairs a new pair is not cached and the overflow is flagged; a
    /// pair already held is refreshed in place, and lapsed pairs make room.
    #[test]
    fn the_ineligible_cache_is_bounded() {
        let c = IneligibleCache::default();
        let t0 = Instant::now();
        for i in 0..INELIGIBLE_MAX {
            let mut ns = [0u8; 16];
            ns[..8].copy_from_slice(&(i as u64).to_be_bytes());
            c.insert(ns, NODE, t0);
        }
        assert_eq!(c.len(), INELIGIBLE_MAX);
        assert!(!c.overflowed());
        c.insert(NS, NODE, t0 + Duration::from_secs(1));
        assert_eq!(c.len(), INELIGIBLE_MAX, "never past the bound");
        assert!(c.overflowed());
        assert!(!c.hit(NS, NODE, t0 + Duration::from_secs(1)), "not cached");
        c.insert([0u8; 16], NODE, t0 + Duration::from_secs(2));
        assert_eq!(c.len(), INELIGIBLE_MAX, "a held pair refreshes in place");
        let later = t0 + INELIGIBLE_TTL + Duration::from_secs(1);
        c.insert(NS, NODE, later);
        assert!(c.hit(NS, NODE, later), "lapsed pairs made room");
        assert!(c.len() <= INELIGIBLE_MAX);
    }

    /// The counts follow the reasons noted, one field each.
    #[test]
    fn the_counts_follow_the_reasons() {
        let c = PlacementCounts::new();
        for r in [
            PutReason::Local,
            PutReason::Local,
            PutReason::RemoteNoLocal,
            PutReason::RemoteDeclined,
            PutReason::RemoteCachedIneligible,
            PutReason::RemoteSaturated,
            PutReason::SingleTarget,
            PutReason::Off,
            PutReason::OffProbed,
            PutReason::OffProbed,
            PutReason::OffProbed,
            PutReason::OffDeclinedAlternate,
            PutReason::OffAllIneligible,
            PutReason::OffAllIneligible,
        ] {
            c.note(r);
        }
        assert_eq!(
            c.snapshot(),
            Snapshot {
                local: 2,
                remote_no_local: 1,
                remote_declined: 1,
                remote_cached_ineligible: 1,
                remote_saturated: 1,
                single_target: 1,
                off: 1,
                off_probed: 3,
                off_declined_alternate: 1,
                off_all_ineligible: 2,
            }
        );
    }

    /// The eligible cache keeps the same TTL and bound as the ineligible one, and `remove` drops one pair only.
    #[test]
    fn the_eligible_cache_lapses_at_ten_seconds_and_a_pair_can_be_removed() {
        let c = EligibleCache::default();
        let t0 = Instant::now();
        c.insert(NS, NODE, t0);
        c.insert(NS, [0x0E; 16], t0);
        assert!(c.hit(NS, NODE, t0 + Duration::from_millis(9_999)));
        c.remove(NS, NODE);
        assert!(!c.hit(NS, NODE, t0), "removed");
        assert!(c.hit(NS, [0x0E; 16], t0), "the other pair stays");
        assert!(!c.hit(NS, [0x0E; 16], t0 + PAIR_TTL), "lapsed at 10 s");
        assert_eq!(PAIR_TTL, Duration::from_secs(10));
        assert_eq!(PAIR_MAX, 1_024);
    }
}
