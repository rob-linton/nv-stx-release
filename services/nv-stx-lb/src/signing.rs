//! The nv-stx-lb `SigningKeyProvider` (SEAM-07 §3.6.4; SEAM-14 §3.8, :693; D36 D7): CP-021 asks for the SigV4
//! `kSigning` of (endpoint, access key, date, region), and this adapter answers from a bounded, namespace-keyed grant
//! cache or from C2 `LookupCredential` (SEAM-03 §3.16, method 4), building each `SigningKeyGrant` field for field from
//! the `CredentialAnswer`. The lb never holds a client secret, only date-scoped keys (INV-AUZ-19).
//!
//! - **Cache.** At most [`MAX_ENTRIES`] (65 536) entries, LRU, keyed by the endpoint binding with its namespace scope
//!   plus the access key, date and region (SEAM-14 :683, MVP §6 L440). An entry is served for at most
//!   [`MAX_STALENESS_NS`] (5 s) on the node's monotonic clock: a revocation or rotation reaches new requests within the
//!   SEAM-14 §3.18 deadline. A stale entry is never served, even when the fresh lookup fails (fail closed).
//! - **No negative caching** on the signing path. A lookup error is returned unchanged and never cached;
//!   pre-authentication budgets (SEAM-21) bound abusive retries. A lookup that finds the credential unknown or revoked
//!   evicts any entry for the key at once.
//! - **Generation-checked insert.** A grant never replaces a cached grant of the same credential with a higher
//!   `CredentialGeneration`, so a stale answer never outlives a newer one.
//! - **No recency oracle (SEAM-14 §3.8, "No recency oracle during a ring outage", INV-AUZ-41).** A signature failure on
//!   a cached grant is never answered from the cache: CP-021's mismatch branch calls
//!   [`LbSigningKeyProvider::refetch_after_mismatch`] (wired by WP-D0-16 P5-3) and answers from the refetch. The
//!   refetch is single-flight and its outcome is reused for at most [`REFETCH_REUSE_NS`] (1 s), both keyed by the
//!   full grant-cache key, so a probe on one namespace's endpoint never joins or reuses another namespace's refetch. A
//!   successful refetch replaces the cached grant (generation-checked); an unknown or revoked answer evicts it. Waiters
//!   past the request's head budget get `AUZ_DEPENDENCY_UNAVAILABLE`, the same 503 as the uncached path in an outage.
//!   The seam's two named residuals (first-probe timing, the 1 s reuse window) are not claimed closed.
//! - **Asynchronous front (WP-D0-16 P5-3d-1).** The lb's META client is asynchronous, CP-021's provider call is not:
//!   [`LbSigningKeyProvider::grant_for`] awaits one C2 read through a [`CredentialFetch`] on a miss and admits the
//!   answer through the same checks and cache update as the synchronous path, so `signing_key` then answers from the
//!   cache. A signature failure's refetch has its asynchronous front too, [`LbSigningKeyProvider::refetch_with`]: the
//!   same flight table, reuse, budget and guard (`flight_step`, `finish_flight`), with its waiters woken by a runtime
//!   `Notify` (bed builds, where the META client exists).
//! - **Lock scope.** The cache and flight locks are held only to read or update, never across the C2 lookup, so one
//!   slow lookup delays no other key. Two concurrent misses for one key on the signing path may both look up; both
//!   grants are valid.
//! - **Answer integrity (namespace).** The lookup runs under the endpoint's namespace, so an answer naming another
//!   namespace is the peer breaking the `LookupCredential` contract (SEAM-03 INV-MD-34). It is refused before anything
//!   is taken from it or cached, and answered **exactly as an unknown key**: `AUZ_CREDENTIAL_UNKNOWN` (403
//!   `InvalidAccessKeyId`), with the unknown key's cache effect (the key is evicted; nothing is cached, positively or
//!   negatively, so a repaired peer serves the next request). Any other answer than a miss's would tell a client that
//!   the key exists in another tenant's namespace (SEAM-14 INV-AUZ-41; fix round 3e, the SEAM-14 owner's revised ruling
//!   on G2, with the SEAM-03 owner). It is classified by its cause, never by a count: no number of faults turns it into
//!   a 503. Both paths reach it here: the grant cache's own check (`path` "cache") and the live META client, whose
//!   SEAM-03 decoder refuses the answer first ([`FetchError::ForeignNamespace`], `path` "meta"). Each occurrence is
//!   counted, and the error-level "peer contract violation" alarm is rate-limited to one line per (endpoint namespace,
//!   path) per [`PEER_ALARM_WINDOW_NS`] ([`PeerAlarm`]); each line carries `suppressed`, the occurrences of that key
//!   suppressed since its last line (SEAM-18 §3.4; fix round 3f). An occurrence that finds the limiter's map held logs
//!   no line and is counted only in the per-path counter, never in a key's `suppressed` (fix round 3g). SEAM-14
//!   binding check 2 stays CP-021's, after the signature.
//!   The third part of INV-S3-03, the serving member's namespace assignment, is the lb pipeline's (WP-D0-16 P5-3).
//! - **Expiry (P5-3d-2).** `not_after_ms` is wall-clock time. The asynchronous front takes the request's
//!   `QualifiedNow` and never serves a cached grant at or past it (`grant_for`; SEAM-14 §3.8, INV-AUZ-41): the grant is
//!   evicted and looked up afresh. The synchronous path has only the monotonic clock; the lb pipeline never answers
//!   CP-021 from it (it hands `verify` the grant `grant_for` returned), and CP-021 checks the request time against
//!   `not_after_ms` under SEAM-06 `TrustedTime` in any case.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, TryLockError};
use std::time::{Duration, Instant};

use nv_stx_errors::{ErrorCode, NvStxError, auz};
use nv_stx_locks::time::{MonotonicClock, QualifiedNow};
use nv_stx_metadata::lb_adapter::{CredentialAnswer, LookupCredential, MembershipFact};
use nv_stx_s3::sigv4::{
    AccessKeyId, CredentialRestrictionView, EndpointBindingRef, SigV4Date, SigningKeyError,
    SigningKeyGrant, SigningKeyProvider, SigningRegion,
};
use nv_stx_types::id::{NamespaceId, PrincipalId};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};
use nv_stx_types::{CredentialRef, NamespaceScope};
use zeroize::Zeroizing;

/// SEAM-14 :683: signing-key grant cache entries per lb member.
pub(crate) const MAX_ENTRIES: usize = 65_536;
/// SEAM-14 §3.18: an entry is served for at most 5 s without a fresh lookup.
pub(crate) const MAX_STALENESS_NS: u64 = 5_000_000_000;
/// SEAM-14 §3.8 "No recency oracle": a refetch's outcome is reused for at most 1 s per grant-cache key.
pub(crate) const REFETCH_REUSE_NS: u64 = 1_000_000_000;
/// Bound on the refetch flight table: in-flight and recently completed refetches (one per grant-cache key).
pub(crate) const MAX_FLIGHTS: usize = MAX_ENTRIES;
/// (Fix round 3e) The foreign-namespace alarm logs at most one line per (endpoint namespace, path) per 60 s on the
/// provider's boottime clock; every occurrence is still counted, and the next line of a key carries the number
/// suppressed since its last one (fix round 3f; [`PeerAlarm`]). A contended occurrence is not in that number: it is
/// counted only in the per-path counter (fix round 3g).
pub(crate) const PEER_ALARM_WINDOW_NS: u64 = 60_000_000_000;
/// Bound on the alarm's (endpoint namespace, path) map: when it is full, a new key first drops the keys whose window has
/// passed, then evicts the key logged longest ago. A dropped or evicted key's next event logs, with `suppressed` 0: its
/// earlier suppressed count stays only in the per-path counter.
pub(crate) const PEER_ALARM_MAX_KEYS: usize = 1_024;
/// The alarm's `path` field for the grant cache's own check ([`LbSigningKeyProvider`]'s `admit`).
pub(crate) const PATH_CACHE: &str = "cache";
/// The alarm's `path` field for the live META client's SEAM-03 decode refusal ([`FetchError::ForeignNamespace`]).
pub(crate) const PATH_META: &str = "meta";

/// Where a foreign-namespace `CredentialAnswer` was refused: the alarm's dedupe key is (endpoint namespace, path).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum AlarmPath {
    /// The grant cache's admit check ([`PATH_CACHE`]).
    Cache,
    /// The live META decode refusal ([`PATH_META`]).
    Meta,
}

impl AlarmPath {
    /// The `path` field of the alarm's log line.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            AlarmPath::Cache => PATH_CACHE,
            AlarmPath::Meta => PATH_META,
        }
    }
}

/// (Fix round 3e) The rate limiter of the "peer contract violation" alarm, and its occurrence counts.
///
/// [`PeerAlarm::should_log`] counts every occurrence on its path, then answers whether this one is logged: the first
/// event of a (namespace, path) key logs, a repeat within [`PEER_ALARM_WINDOW_NS`] of the last logged one is
/// suppressed and counted against the key, and the first after the window logs again, carrying that count as its
/// `suppressed` field (SEAM-18 §3.4: WARN and above are rate-limited with an explicit `suppressed` count; fix round 3f).
/// It decides only whether a line is written, never the request's answer (SEAM-18 INV-TEL-36). The map is bounded by
/// [`PEER_ALARM_MAX_KEYS`]; a key dropped from it loses its suppressed count, which the per-path counter still holds, as
/// it holds a count no later event of the key reports (nothing is flushed on stop). The limiter never waits: it takes its
/// map without blocking (fix round 3f, F8), and on contention it answers `None`: no line is logged, and the occurrence
/// is counted only in the per-path counter, never in a key's suppressed count, because the map is untouched. That is a
/// counted rate-limit outcome, not sampling, so a key logs at most one line per window (fix round 3g, the SEAM-18
/// owner's ruling). No metric is exported: the counts are the lb's own, until SEAM-18 registers the kind and its rows.
pub(crate) struct PeerAlarm {
    /// Per (endpoint namespace, path): the boottime of the key's last logged line, and the occurrences suppressed since.
    last_logged: Mutex<HashMap<(NamespaceId, AlarmPath), (u64, u64)>>,
    cache_occurrences: AtomicU64,
    meta_occurrences: AtomicU64,
}

impl PeerAlarm {
    /// An alarm that has seen nothing.
    pub(crate) fn new() -> Self {
        Self {
            last_logged: Mutex::new(HashMap::new()),
            cache_occurrences: AtomicU64::new(0),
            meta_occurrences: AtomicU64::new(0),
        }
    }

    fn counter(&self, path: AlarmPath) -> &AtomicU64 {
        match path {
            AlarmPath::Cache => &self.cache_occurrences,
            AlarmPath::Meta => &self.meta_occurrences,
        }
    }

    /// Counts one occurrence on `path` for the endpoint namespace `ns` at `clock`'s now. `Some(n)` when it is to be
    /// logged, n being the key's occurrences suppressed since its last logged line (0 on the key's first line, and on its
    /// first line after it left the map); `None` when it is suppressed, the key's count then incremented (saturating).
    /// It never waits for its map: while another caller holds it, the answer is `None`, no line logged; the occurrence
    /// is counted only in the per-path counter, and no key's entry or suppressed count changes (fix round 3g).
    pub(crate) fn should_log<C: MonotonicClock>(
        &self,
        clock: &C,
        ns: NamespaceId,
        path: AlarmPath,
    ) -> Option<u64> {
        // every occurrence is counted, the suppressed ones too: classified by cause, the count only observes
        self.counter(path).fetch_add(1, Ordering::Relaxed);
        let now = clock.boottime_ns();
        // the answer comes first and the limiter never waits (the answer-first rule of SEAM-14 0.28; fix round 3f, F8): a
        // short in-memory critical section (one map lookup, at most one bounded sweep) with no I/O under it, entered only
        // when the map is free. On contention no line is logged (fix round 3g, the SEAM-18 owner's ruling): this
        // occurrence is already counted above, in the per-path counter only, and the key's entry and suppressed count are
        // not touched. A poisoned map is still recovered. The caller logs, if at all, after the lock is released.
        let mut last = match self.last_logged.try_lock() {
            Ok(last) => last,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => return None,
        };
        let key = (ns, path);
        if let Some((at, suppressed)) = last.get_mut(&key) {
            if now.saturating_sub(*at) < PEER_ALARM_WINDOW_NS {
                *suppressed = suppressed.saturating_add(1);
                return None;
            }
            // a resident key whose window has passed reports what it suppressed, and starts a new window and count
            let n = *suppressed;
            *at = now;
            *suppressed = 0;
            return Some(n);
        }
        if last.len() >= PEER_ALARM_MAX_KEYS {
            // a dropped or evicted key's count leaves with it; the per-path counter above still holds every occurrence
            last.retain(|_, (at, _)| now.saturating_sub(*at) < PEER_ALARM_WINDOW_NS);
            if last.len() >= PEER_ALARM_MAX_KEYS {
                let oldest = last.iter().min_by_key(|(_, (at, _))| *at).map(|(k, _)| *k);
                if let Some(oldest) = oldest {
                    last.remove(&oldest);
                }
            }
        }
        last.insert(key, (now, 0));
        Some(0)
    }

    /// Every occurrence counted on `path`, logged or suppressed (tests only).
    #[cfg(test)]
    pub(crate) fn occurrences(&self, path: AlarmPath) -> u64 {
        self.counter(path).load(Ordering::Relaxed)
    }

    /// How many (namespace, path) keys the map holds (tests only).
    #[cfg(test)]
    pub(crate) fn tracked(&self) -> usize {
        self.last_logged
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }
}

/// The C2 `LookupCredential` call (SEAM-03 §3.16, method 4). The lb's META client implements it (WP-D0-16 P5-3).
pub(crate) trait CredentialLookup: Send + Sync {
    /// The date- and region-scoped signing key for one access key at one endpoint generation, or the registered
    /// SEAM-20 error the adapter received (`AUZ_CREDENTIAL_UNKNOWN`, `AUZ_CREDENTIAL_REVOKED`, an availability code).
    ///
    /// # Errors
    /// The error the C2 answer carried; the provider returns it unchanged.
    fn lookup(&self, req: &LookupCredential) -> Result<CredentialAnswer, NvStxError>;
}

impl<T: CredentialLookup + ?Sized> CredentialLookup for &T {
    fn lookup(&self, req: &LookupCredential) -> Result<CredentialAnswer, NvStxError> {
        (**self).lookup(req)
    }
}

/// The asynchronous C2 `LookupCredential` (WP-D0-16 P5-3d-1): the lb's META client over the storage session
/// (`crate::meta`). [`LbSigningKeyProvider::grant_for`] awaits it on a miss and fills the cache, so CP-021's
/// synchronous [`SigningKeyProvider::signing_key`] then answers from the cache (the lb fetches the grant before
/// `verify`, plan C2).
pub(crate) trait CredentialFetch {
    /// As [`CredentialLookup::lookup`], awaited; `endpoint` is the endpoint's tenant and namespace: the call binds both,
    /// and the answer must carry that namespace.
    ///
    /// # Errors
    /// [`FetchError::Status`]: the error the C2 answer carried, unchanged, or the lb's own code for a call that got no
    /// answer; [`FetchError::ForeignNamespace`]: an answer that named another namespace than `endpoint`'s.
    fn fetch(
        &self,
        req: &LookupCredential,
        endpoint: &NamespaceScope,
    ) -> impl Future<Output = Result<CredentialAnswer, FetchError>> + Send;
}

/// Why an asynchronous C2 read gave the provider no answer it may use.
#[derive(Debug)]
pub(crate) enum FetchError {
    /// The error the C2 answer carried, unchanged, or the lb's own code for a call that got no answer.
    Status(NvStxError),
    /// (Fix round 3e) The answer named another namespace than the endpoint's: SEAM-03's decoder refused it with `rule`
    /// and handed nothing of it back. The provider answers it as an unknown key and raises the alarm ([`PATH_META`]).
    ForeignNamespace {
        /// The decoder's rule.
        rule: &'static str,
    },
}

impl From<NvStxError> for FetchError {
    fn from(e: NvStxError) -> Self {
        FetchError::Status(e)
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Key {
    endpoint: EndpointBindingRef,
    akid: Box<str>,
    date: [u8; 8],
    region: Box<str>,
}

/// (SEAM-03 0.32 §3.16; SEAM-14 §3.8, 0.29) The principal's facts the `CredentialAnswer` carried, from the endpoint's
/// namespace mirror at that answer's read: kept beside the grant, which itself is unchanged (SEAM-07 §3.6.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PrincipalFacts {
    /// SEAM-02 §3.6 `PrincipalKind` (wire field 7).
    pub(crate) kind: PrincipalKind,
    /// SEAM-02 §3.6 `PrincipalHome` (wire field 8).
    pub(crate) home: PrincipalHome,
    /// SEAM-14 §3.8 check 4's input (wire field 9).
    pub(crate) membership: MembershipFact,
    /// The `PrincipalMirror(p)` generation the facts were read at (wire field 10), the generation the decision binds.
    pub(crate) mirror_generation: core::num::NonZeroU64,
}

/// One grant and the facts of the same answer, as the S3 front end's fetches return them.
pub(crate) struct FactGrant {
    /// The SEAM-07 grant CP-021's `verify` takes.
    pub(crate) grant: SigningKeyGrant,
    /// The principal's facts from the same `CredentialAnswer`.
    pub(crate) facts: PrincipalFacts,
}

struct Entry {
    k_signing: Zeroizing<[u8; 32]>,
    credential: CredentialRef,
    principal: PrincipalId,
    namespace_id: NamespaceId,
    restriction: Option<CredentialRestrictionView>,
    not_after_ms: u64,
    // (SEAM-03 0.32) The facts travel with the cached grant, so a cache hit and a shared refetch keep them
    facts: PrincipalFacts,
    fetched_at_ns: u64,
    tick: u64,
}

impl Entry {
    fn fact_grant(&self) -> FactGrant {
        FactGrant {
            grant: self.grant(),
            facts: self.facts,
        }
    }

    fn grant(&self) -> SigningKeyGrant {
        SigningKeyGrant {
            k_signing: Zeroizing::new(*self.k_signing),
            credential: self.credential,
            principal: self.principal,
            namespace_id: self.namespace_id,
            restriction: self.restriction.clone(),
            not_after_ms: self.not_after_ms,
        }
    }

    /// A second owned copy (the key copied into its own `Zeroizing`), for a refetch outcome shared with waiters.
    fn duplicate(&self) -> Self {
        Self {
            k_signing: Zeroizing::new(*self.k_signing),
            credential: self.credential,
            principal: self.principal,
            namespace_id: self.namespace_id,
            restriction: self.restriction.clone(),
            not_after_ms: self.not_after_ms,
            facts: self.facts,
            fetched_at_ns: self.fetched_at_ns,
            tick: 0,
        }
    }
}

/// One refetch for one grant-cache key: running, or finished with an outcome reusable for 1 s.
enum Flight {
    Running,
    Done {
        at_ns: u64,
        outcome: Result<Entry, ErrorCode>,
    },
}

/// The SEAM-20 codes after which a refetch or lookup evicts the cached grant at once (SEAM-14 §3.8).
fn evicts(code: ErrorCode) -> bool {
    code == auz::AUZ_CREDENTIAL_UNKNOWN || code == auz::AUZ_CREDENTIAL_REVOKED
}

#[derive(Default)]
struct GrantCache {
    entries: HashMap<Key, Entry>,
    /// LRU order: tick -> key.
    order: BTreeMap<u64, Key>,
    next_tick: u64,
    hits: u64,
    misses: u64,
    evictions: u64,
}

impl GrantCache {
    fn touch(&mut self, key: &Key) {
        let tick = self.next_tick;
        self.next_tick = self.next_tick.wrapping_add(1);
        if let Some(e) = self.entries.get_mut(key) {
            self.order.remove(&e.tick);
            e.tick = tick;
            self.order.insert(tick, key.clone());
        }
    }

    fn insert(&mut self, key: Key, mut entry: Entry) {
        // SEAM-14 INV-AUZ-30: a stale answer never replaces a newer grant of the same credential (generation-checked)
        let newer_cached = self.entries.get(&key).is_some_and(|old| {
            old.credential.id == entry.credential.id
                && old.credential.generation > entry.credential.generation
        });
        if newer_cached {
            return;
        }
        if let Some(old) = self.entries.remove(&key) {
            self.order.remove(&old.tick);
        }
        while self.entries.len() >= MAX_ENTRIES {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&oldest);
            self.evictions = self.evictions.saturating_add(1);
        }
        let tick = self.next_tick;
        self.next_tick = self.next_tick.wrapping_add(1);
        entry.tick = tick;
        self.order.insert(tick, key.clone());
        self.entries.insert(key, entry);
    }

    fn evict(&mut self, key: &Key) {
        if let Some(old) = self.entries.remove(key) {
            self.order.remove(&old.tick);
            self.evictions = self.evictions.saturating_add(1);
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }
}

/// The lb's `SigningKeyProvider`: a namespace-keyed grant cache over C2 `LookupCredential`.
pub(crate) struct LbSigningKeyProvider<L, C> {
    lookup: L,
    clock: C,
    cache: Mutex<GrantCache>,
    flights: Mutex<HashMap<Key, Flight>>,
    flight_done: Condvar,
    /// (P5-3d-1) Wakes the asynchronous refetch's waiters, as `flight_done` wakes the synchronous ones.
    refetch_done: tokio::sync::Notify,
    /// (Fix round 3e) The foreign-namespace alarm of both paths, on this provider's clock.
    alarm: PeerAlarm,
}

/// Clears a `Running` flight that ends without an outcome (an unwinding lookup, or a cancelled asynchronous one), so
/// its key is never wedged.
struct FlightGuard<'a> {
    flights: &'a Mutex<HashMap<Key, Flight>>,
    done: &'a Condvar,
    async_done: &'a tokio::sync::Notify,
    key: Option<Key>,
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let mut f = self.flights.lock().unwrap_or_else(|p| p.into_inner());
            if matches!(f.get(&key), Some(Flight::Running)) {
                f.remove(&key);
            }
            drop(f);
            self.done.notify_all();
            self.async_done.notify_waiters();
        }
    }
}

/// What one look at the flight table decided (both refetch fronts).
enum Step {
    /// A refetch of this key finished within [`REFETCH_REUSE_NS`]: its outcome.
    Reuse(Result<FactGrant, SigningKeyError>),
    /// A refetch of this key is running: wait for it.
    Wait,
    /// This caller runs the refetch (the key is now `Running`).
    Lead,
}

/// The flight-table rule for one key at `now_ns`, shared by both refetch fronts (SEAM-14 §3.8 "No recency oracle").
///
/// # Errors
/// `AUZ_DEPENDENCY_UNAVAILABLE` when the table is full of live refetches.
fn flight_step(
    flights: &mut HashMap<Key, Flight>,
    key: &Key,
    now_ns: u64,
) -> Result<Step, SigningKeyError> {
    match flights.get(key) {
        Some(Flight::Done { at_ns, outcome })
            if now_ns.saturating_sub(*at_ns) <= REFETCH_REUSE_NS =>
        {
            Ok(Step::Reuse(match outcome {
                Ok(entry) => Ok(entry.fact_grant()),
                Err(code) => Err(refuse(*code)),
            }))
        }
        Some(Flight::Running) => Ok(Step::Wait),
        _ => {
            flights.retain(|_, f| match f {
                Flight::Running => true,
                Flight::Done { at_ns, .. } => now_ns.saturating_sub(*at_ns) <= REFETCH_REUSE_NS,
            });
            if flights.len() >= MAX_FLIGHTS && !flights.contains_key(key) {
                // fail closed: a full table never evicts a live refetch or skips the refetch rule
                return Err(refuse(auz::AUZ_DEPENDENCY_UNAVAILABLE));
            }
            flights.insert(key.clone(), Flight::Running);
            Ok(Step::Lead)
        }
    }
}

impl<L, C> core::fmt::Debug for LbSigningKeyProvider<L, C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-14 INV-AUZ-42: no key material in diagnostics; sizes and counters only
        let (len, hits, misses, evictions) = self
            .cache
            .lock()
            .map(|c| (c.entries.len(), c.hits, c.misses, c.evictions))
            .unwrap_or_default();
        f.debug_struct("LbSigningKeyProvider")
            .field("entries", &len)
            .field("hits", &hits)
            .field("misses", &misses)
            .field("evictions", &evictions)
            .finish_non_exhaustive()
    }
}

fn refuse(code: ErrorCode) -> SigningKeyError {
    SigningKeyError(NvStxError::builder(code).build())
}

impl<L: CredentialLookup, C: MonotonicClock> LbSigningKeyProvider<L, C> {
    /// A provider with an empty cache.
    pub(crate) fn new(lookup: L, clock: C) -> Self {
        Self {
            lookup,
            clock,
            cache: Mutex::new(GrantCache::default()),
            flights: Mutex::new(HashMap::new()),
            flight_done: Condvar::new(),
            refetch_done: tokio::sync::Notify::new(),
            alarm: PeerAlarm::new(),
        }
    }

    /// Every foreign-namespace answer counted on `path`, logged or suppressed (tests only).
    #[cfg(test)]
    pub(crate) fn alarm_occurrences(&self, path: AlarmPath) -> u64 {
        self.alarm.occurrences(path)
    }

    /// Arms the guard of a flight this caller leads.
    fn guard(&self, key: Key) -> FlightGuard<'_> {
        FlightGuard {
            flights: &self.flights,
            done: &self.flight_done,
            async_done: &self.refetch_done,
            key: Some(key),
        }
    }

    /// Records a led refetch's outcome for reuse and wakes every waiter (both fronts).
    fn finish_flight(&self, key: Key, result: &Result<Entry, NvStxError>) {
        let shared = match result {
            Ok(entry) => Ok(entry.duplicate()),
            Err(e) => Err(e.code()),
        };
        let mut flights = self.flights.lock().unwrap_or_else(|p| p.into_inner());
        flights.insert(
            key,
            Flight::Done {
                at_ns: self.clock.boottime_ns(),
                outcome: shared,
            },
        );
        drop(flights);
        self.flight_done.notify_all();
        self.refetch_done.notify_waiters();
    }

    /// (entries, hits, misses, evictions), for the lb's telemetry (no labels; SEAM-18 rows are P5-3's).
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "read by the lb's metrics with the SEAM-18 rows (P5-3d); unit-tested here"
        )
    )]
    pub(crate) fn counters(&self) -> (usize, u64, u64, u64) {
        self.cache
            .lock()
            .map(|c| (c.entries.len(), c.hits, c.misses, c.evictions))
            .unwrap_or_default()
    }

    /// Whether the cache holds an entry for (endpoint, access key, date, region), fresh or not (tests only).
    #[cfg(test)]
    pub(crate) fn holds(
        &self,
        endpoint: &EndpointBindingRef,
        akid: &AccessKeyId,
        date: SigV4Date,
        region: &SigningRegion,
    ) -> bool {
        let key = key_of(endpoint, akid, date, region);
        self.with_cache(|c| c.entries.contains_key(&key))
    }

    fn cached(&self, key: &Key, now_ns: u64) -> Option<FactGrant> {
        let mut c = match self.cache.lock() {
            Ok(c) => c,
            Err(poisoned) => {
                // a poisoned map is never served: drop it, start empty, and look up afresh
                let mut c = poisoned.into_inner();
                c.clear();
                self.cache.clear_poison();
                return None;
            }
        };
        let fresh = c
            .entries
            .get(key)
            // SEAM-14 INV-AUZ-30: a revocation reaches new requests within 5 s; a stale entry is never served
            .filter(|e| now_ns.saturating_sub(e.fetched_at_ns) <= MAX_STALENESS_NS)
            .map(Entry::fact_grant);
        if fresh.is_some() {
            c.hits = c.hits.saturating_add(1);
            c.touch(key);
        } else {
            c.misses = c.misses.saturating_add(1);
        }
        fresh
    }

    fn with_cache<R>(&self, f: impl FnOnce(&mut GrantCache) -> R) -> R {
        let mut c = match self.cache.lock() {
            Ok(c) => c,
            Err(poisoned) => {
                let mut c = poisoned.into_inner();
                c.clear();
                self.cache.clear_poison();
                c
            }
        };
        f(&mut c)
    }

    /// One C2 read and its checks, then the cache update: a valid grant is stored (generation-checked), and an
    /// unknown or revoked credential evicts the key at once. Never called with a lock held.
    fn fetch(
        &self,
        endpoint: &EndpointBindingRef,
        key: &Key,
        asked_at_ns: u64,
    ) -> Result<Entry, NvStxError> {
        let answer = self
            .lookup
            .lookup(&request_of(endpoint, key))
            .map_err(FetchError::Status);
        self.admit(endpoint, key, asked_at_ns, answer)
    }

    /// The asynchronous front (WP-D0-16 P5-3d-1): a fresh cached grant, else one awaited C2 read through `f`, checked
    /// and cached exactly as the synchronous path does ([`Self::admit`]). Called before CP-021's `verify`, so the
    /// synchronous `signing_key` answers from the cache. No lock is held across the await.
    ///
    /// # Errors
    /// As [`SigningKeyProvider::signing_key`]: the C2 answer's error unchanged, the shape refusal, or a foreign-namespace
    /// answer as `AUZ_CREDENTIAL_UNKNOWN`.
    ///
    /// (P5-3d-2, #673 review nv-stx7 LOW-2; SEAM-14 §3.8 "No recency oracle during a ring outage") `now` is the
    /// request's qualified time: a cached grant whose `not_after_ms` is at or before `now.upper()` is never served. It
    /// is evicted and looked up afresh, so in a ring outage a probe on a cached expired key gets the same 503 as an
    /// uncached key, never the 403 the cached grant would have earned.
    pub(crate) async fn grant_for<F: CredentialFetch>(
        &self,
        f: &F,
        endpoint: &EndpointBindingRef,
        akid: &AccessKeyId,
        date: SigV4Date,
        region: &SigningRegion,
        now: &QualifiedNow,
    ) -> Result<FactGrant, SigningKeyError> {
        let key = key_of(endpoint, akid, date, region);
        // R4 (bed_spans): whether the grant came from the cache, as the child class `lb.grant.cached` or
        // `lb.grant.fetched`; outside a request's collector the timer reads no clock
        let timer = crate::spans::Timer::start();
        // SEAM-14 INV-AUZ-30: the age runs from before the C2 read, as on the synchronous path
        let asked_at_ns = self.clock.boottime_ns();
        if let Some(cached) = self.cached(&key, asked_at_ns) {
            // SEAM-14 INV-AUZ-41: an expired grant is never answered from the cache (measured on the protective side)
            if !expired(&cached.grant, now) {
                timer.end("lb.grant.cached", true);
                return Ok(cached);
            }
            self.with_cache(|c| c.evict(&key));
        }
        let answer = f.fetch(&request_of(endpoint, &key), &endpoint.scope).await;
        let fetched = self
            .admit(endpoint, &key, asked_at_ns, answer)
            .map(|entry| entry.fact_grant())
            .map_err(SigningKeyError);
        timer.end("lb.grant.fetched", fetched.is_ok());
        fetched
    }

    /// The checks of one C2 answer, then the cache update (both fronts).
    fn admit(
        &self,
        endpoint: &EndpointBindingRef,
        key: &Key,
        asked_at_ns: u64,
        answer: Result<CredentialAnswer, FetchError>,
    ) -> Result<Entry, NvStxError> {
        let endpoint_namespace = endpoint.scope.namespace;
        let answer = match answer {
            Ok(a) => a,
            Err(FetchError::Status(e)) => {
                if evicts(e.code()) {
                    // SEAM-14 INV-AUZ-30: an unknown or revoked credential is evicted at once (§3.8), never served again
                    self.with_cache(|c| c.evict(key));
                }
                return Err(e);
            }
            Err(FetchError::ForeignNamespace { rule }) => {
                // SEAM-03 INV-MD-34: the live META path; SEAM-03's decoder refused an answer naming another namespace
                if let Some(suppressed) =
                    self.alarm
                        .should_log(&self.clock, endpoint_namespace, AlarmPath::Meta)
                {
                    // SEAM-18 INV-TEL-07: the path, the endpoint's namespace ID, the decoder's rule and the suppressed
                    // count only; never the access key ID or any key material
                    tracing::error!(
                        path = AlarmPath::Meta.label(),
                        endpoint_namespace = %endpoint_namespace,
                        rule,
                        suppressed,
                        "peer contract violation: a LookupCredential answer names another namespace than the endpoint's; answered as an unknown key"
                    );
                }
                return Err(self.as_unknown(key));
            }
        };
        let fail = |code| NvStxError::builder(code).build();
        // SEAM-03 INV-MD-34: an answer outside its fixed shape is a failed read, and the request fails closed; CP-019
        // failed, so AUZ_DEPENDENCY_UNAVAILABLE (AUZ_PROVIDER_UNAVAILABLE is SEAM-14 §6's external authentication
        // provider; fix round 3, SEAM-14 owner review LOW-1)
        answer
            .check_shape()
            .map_err(|_| fail(auz::AUZ_DEPENDENCY_UNAVAILABLE))?;
        // SEAM-03 INV-MD-34: answer integrity, checked before anything is taken from the answer or cached. The lookup
        // ran under the endpoint's namespace, so an answer naming another one is the peer breaking the LookupCredential
        // contract: it is never cached or used, and it is answered as an unknown key (`as_unknown`). This is not SEAM-14
        // binding check 2, which CP-021 still runs after the signature (fix round 3e, the SEAM-14 owner's revised ruling
        // on G2).
        if answer.namespace_id != endpoint_namespace {
            if let Some(suppressed) =
                self.alarm
                    .should_log(&self.clock, endpoint_namespace, AlarmPath::Cache)
            {
                // SEAM-18 INV-TEL-07: the path, the two namespace IDs and the suppressed count only; never the access
                // key ID or any key material
                tracing::error!(
                    path = AlarmPath::Cache.label(),
                    endpoint_namespace = %endpoint_namespace,
                    answer_namespace = %answer.namespace_id,
                    suppressed,
                    "peer contract violation: a LookupCredential answer names another namespace than the endpoint's; answered as an unknown key"
                );
            }
            return Err(self.as_unknown(key));
        }
        let restriction = match &answer.restriction {
            None => None,
            Some((buckets, actions)) => Some(
                CredentialRestrictionView::new(
                    buckets.clone(),
                    actions.iter().map(|a| a.as_str().into()).collect(),
                )
                .ok_or_else(|| fail(auz::AUZ_DEPENDENCY_UNAVAILABLE))?,
            ),
        };
        let entry = Entry {
            // SEAM-14 INV-AUZ-19: only the date-scoped key is held, zeroized on drop
            k_signing: Zeroizing::new(*answer.k_signing.expose()),
            credential: answer.credential,
            principal: answer.principal,
            namespace_id: answer.namespace_id,
            restriction,
            not_after_ms: answer.not_after_ms,
            // (SEAM-03 0.32) All four from the same answer, never defaulted (the decoder refused a missing one)
            facts: PrincipalFacts {
                kind: answer.principal_kind,
                home: answer.principal_home,
                membership: answer.membership,
                mirror_generation: answer.principal_mirror_generation,
            },
            fetched_at_ns: asked_at_ns,
            tick: 0,
        };
        let stored = entry.duplicate();
        self.with_cache(|c| c.insert(key.clone(), stored));
        Ok(entry)
    }

    /// (Fix round 3e) A foreign-namespace answer, on either path, as a miss: the key's entry evicted, as an unknown
    /// credential's, nothing cached, and `AUZ_CREDENTIAL_UNKNOWN`, built exactly as the code of a C2 answer that found
    /// no key.
    fn as_unknown(&self, key: &Key) -> NvStxError {
        // SEAM-14 INV-AUZ-41: the answer of a key that exists nowhere, so no response tells another tenant's key from a
        // miss; classified by its cause, never by a count (no number of faults makes it a 503)
        self.with_cache(|c| c.evict(key));
        // SEAM-07 INV-S3-14: the error body says nothing about another namespace
        NvStxError::builder(auz::AUZ_CREDENTIAL_UNKNOWN).build()
    }

    /// SEAM-14 §3.8 "No recency oracle during a ring outage": CP-021's answer to a signature mismatch on a cached
    /// grant. The grant is refetched over C2 and the request is answered from the refetch, never from the cache.
    ///
    /// - Single-flight per full grant-cache key: concurrent callers join one lookup.
    /// - A finished refetch's outcome (grant or error) is reused for at most [`REFETCH_REUSE_NS`] for the same key.
    /// - A caller still waiting when `budget` (what is left of the request's head deadline) runs out gets
    ///   `AUZ_DEPENDENCY_UNAVAILABLE`, the uncached path's 503 in an outage.
    /// - The flight table is bounded ([`MAX_FLIGHTS`]); when it is full of live refetches the call fails closed with
    ///   the same 503.
    ///
    /// # Errors
    /// The refetch's own error (`AUZ_CREDENTIAL_UNKNOWN`, also for a foreign-namespace answer; `AUZ_CREDENTIAL_REVOKED`;
    /// an availability code; the shape refusal), or `AUZ_DEPENDENCY_UNAVAILABLE` as above.
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "the synchronous front; the S3 front end refetches through `refetch_with` (P5-3d-2)"
        )
    )]
    pub(crate) fn refetch_after_mismatch(
        &self,
        endpoint: &EndpointBindingRef,
        akid: &AccessKeyId,
        date: SigV4Date,
        region: &SigningRegion,
        budget: Duration,
    ) -> Result<SigningKeyGrant, SigningKeyError> {
        let key = key_of(endpoint, akid, date, region);
        let deadline = Instant::now().checked_add(budget);
        let mut flights = self.flights.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            match flight_step(&mut flights, &key, self.clock.boottime_ns())? {
                Step::Reuse(outcome) => return outcome.map(|g| g.grant),
                Step::Lead => break,
                Step::Wait => {
                    let left = deadline
                        .map(|d| d.saturating_duration_since(Instant::now()))
                        .unwrap_or(Duration::ZERO);
                    if left.is_zero() {
                        return Err(refuse(auz::AUZ_DEPENDENCY_UNAVAILABLE));
                    }
                    flights = self
                        .flight_done
                        .wait_timeout(flights, left)
                        .map(|(g, _)| g)
                        .unwrap_or_else(|p| p.into_inner().0);
                }
            }
        }
        drop(flights);
        let mut guard = self.guard(key.clone());
        // the flight lock is released: the C2 lookup never runs under it
        let asked_at_ns = self.clock.boottime_ns();
        let result = self.fetch(endpoint, &key, asked_at_ns);
        self.finish_flight(key, &result);
        guard.key = None;
        match result {
            Ok(entry) => Ok(entry.grant()),
            Err(e) => Err(SigningKeyError(e)),
        }
    }

    /// (WP-D0-16 P5-3d-1) [`Self::refetch_after_mismatch`] over the asynchronous C2 read: the same rule (SEAM-14 §3.8
    /// "No recency oracle during a ring outage"), the same flight table and outcome reuse, and the same checks and cache
    /// update ([`Self::admit`]); waiters sleep on the runtime, never on a thread. A caller still waiting when `budget`
    /// runs out gets `AUZ_DEPENDENCY_UNAVAILABLE`; a leader whose future is dropped mid-read clears its flight (the
    /// guard), so the key is never wedged. Bed builds only, as the META client it serves.
    ///
    /// # Errors
    /// As [`Self::refetch_after_mismatch`].
    pub(crate) async fn refetch_with<F: CredentialFetch>(
        &self,
        f: &F,
        endpoint: &EndpointBindingRef,
        akid: &AccessKeyId,
        date: SigV4Date,
        region: &SigningRegion,
        budget: Duration,
    ) -> Result<FactGrant, SigningKeyError> {
        let key = key_of(endpoint, akid, date, region);
        let deadline = tokio::time::Instant::now().checked_add(budget);
        loop {
            // registered before the table is read, so a refetch that finishes between the read and the wait still
            // wakes this caller
            let notified = self.refetch_done.notified();
            let mut notified = std::pin::pin!(notified);
            notified.as_mut().enable();
            let step = {
                let mut flights = self.flights.lock().unwrap_or_else(|p| p.into_inner());
                flight_step(&mut flights, &key, self.clock.boottime_ns())?
            };
            match step {
                Step::Reuse(outcome) => return outcome,
                Step::Lead => break,
                Step::Wait => {
                    let Some(d) = deadline else {
                        return Err(refuse(auz::AUZ_DEPENDENCY_UNAVAILABLE));
                    };
                    if tokio::time::timeout_at(d, notified).await.is_err() {
                        return Err(refuse(auz::AUZ_DEPENDENCY_UNAVAILABLE));
                    }
                }
            }
        }
        let mut guard = self.guard(key.clone());
        // no lock is held across the C2 read
        let asked_at_ns = self.clock.boottime_ns();
        let answer = f.fetch(&request_of(endpoint, &key), &endpoint.scope).await;
        let result = self.admit(endpoint, &key, asked_at_ns, answer);
        self.finish_flight(key, &result);
        guard.key = None;
        result
            .map(|entry| entry.fact_grant())
            .map_err(SigningKeyError)
    }
}

/// Whether `grant` is past its `not_after_ms` at `now`, on the protective side (`QualifiedNow.upper`), as CP-021's
/// `verify` measures it (SEAM-14 INV-AUZ-29).
fn expired(grant: &SigningKeyGrant, now: &QualifiedNow) -> bool {
    u64::try_from(now.upper().as_millis()).map_or(true, |upper| grant.not_after_ms <= upper)
}

/// The C2 request for one grant-cache key (SEAM-03 §3.16: all five fields, always present).
fn request_of(endpoint: &EndpointBindingRef, key: &Key) -> LookupCredential {
    LookupCredential {
        endpoint: endpoint.binding.endpoint,
        endpoint_generation: endpoint.binding.generation,
        access_key_id: key.akid.as_bytes().to_vec(),
        date: key.date,
        region: key.region.to_string(),
    }
}

fn key_of(
    endpoint: &EndpointBindingRef,
    akid: &AccessKeyId,
    date: SigV4Date,
    region: &SigningRegion,
) -> Key {
    Key {
        endpoint: *endpoint,
        akid: akid.as_str().into(),
        date: *date.as_bytes(),
        region: region.as_str().into(),
    }
}

impl<L: CredentialLookup, C: MonotonicClock> SigningKeyProvider for LbSigningKeyProvider<L, C> {
    fn signing_key(
        &self,
        endpoint: &EndpointBindingRef,
        akid: &AccessKeyId,
        date: SigV4Date,
        region: &SigningRegion,
    ) -> Result<SigningKeyGrant, SigningKeyError> {
        let key = key_of(endpoint, akid, date, region);
        // SEAM-14 INV-AUZ-30: the age runs from before the C2 read, so a slow lookup cannot stretch the 5 s window
        let asked_at_ns = self.clock.boottime_ns();
        if let Some(cached) = self.cached(&key, asked_at_ns) {
            return Ok(cached.grant);
        }
        // the lock is released here: the C2 lookup never runs under it
        self.fetch(endpoint, &key, asked_at_ns)
            .map(|entry| entry.grant())
            .map_err(SigningKeyError)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};

    use nv_stx_metadata::lb_adapter::{MembershipFact, SigningKey};
    use nv_stx_types::NamespaceScope;
    use nv_stx_types::context::EndpointBinding;
    use nv_stx_types::generation::{CredentialGeneration, EndpointGeneration};
    use nv_stx_types::id::{BucketId, TypedId};
    use nv_stx_types::principal::{PrincipalHome, PrincipalKind};

    use super::*;

    fn tid<K: nv_stx_types::id::IdKind>(n: u8) -> TypedId<K> {
        let mut b = [0u8; 16];
        b[15] = n;
        TypedId::from_bytes(b).unwrap()
    }

    fn endpoint(ns: u8) -> EndpointBindingRef {
        EndpointBindingRef {
            binding: EndpointBinding {
                endpoint: tid::<_>(ns.wrapping_add(100)),
                generation: EndpointGeneration::new(1).unwrap(),
            },
            scope: NamespaceScope {
                tenant: tid::<_>(1),
                namespace: tid::<_>(ns),
            },
        }
    }

    #[derive(Clone, Copy)]
    enum Reply {
        Ok {
            ns: u8,
            restricted: bool,
            oversize: bool,
        },
        Unknown,
        Revoked,
        Down,
        Panic,
    }

    struct Double {
        reply: Mutex<Reply>,
        calls: AtomicUsize,
        gate: Option<Arc<Barrier>>,
        generation: AtomicU64,
    }

    impl Double {
        fn new(reply: Reply) -> Self {
            Self {
                reply: Mutex::new(reply),
                calls: AtomicUsize::new(0),
                gate: None,
                generation: AtomicU64::new(4),
            }
        }
        fn gated(reply: Reply, gate: Arc<Barrier>) -> Self {
            Self {
                gate: Some(gate),
                ..Self::new(reply)
            }
        }
        fn set(&self, r: Reply) {
            *self.reply.lock().unwrap() = r;
        }
    }

    impl CredentialLookup for Double {
        fn lookup(&self, req: &LookupCredential) -> Result<CredentialAnswer, NvStxError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let (true, Some(g)) = (req.access_key_id == b"SLOW", &self.gate) {
                g.wait();
                g.wait();
            }
            let reply = *self.reply.lock().unwrap();
            match reply {
                Reply::Unknown => Err(NvStxError::builder(auz::AUZ_CREDENTIAL_UNKNOWN).build()),
                Reply::Revoked => Err(NvStxError::builder(auz::AUZ_CREDENTIAL_REVOKED).build()),
                Reply::Down => Err(NvStxError::builder(auz::AUZ_DEPENDENCY_UNAVAILABLE).build()),
                Reply::Panic => panic!("lookup double panics"),
                Reply::Ok {
                    ns,
                    restricted,
                    oversize,
                } => Ok(CredentialAnswer {
                    k_signing: SigningKey::new([0xA5; 32]),
                    credential: CredentialRef {
                        id: tid::<_>(9),
                        generation: CredentialGeneration::new(
                            self.generation.load(Ordering::SeqCst),
                        )
                        .unwrap(),
                    },
                    principal: tid::<_>(7),
                    namespace_id: tid::<_>(ns),
                    restriction: restricted.then(|| {
                        let n = if oversize { 65 } else { 2 };
                        (
                            (1..=n).map(tid::<_>).collect::<Vec<BucketId>>(),
                            vec!["s3:GetObject".to_owned()],
                        )
                    }),
                    not_after_ms: 1_900_000_000_000,
                    principal_kind: PrincipalKind::ServiceAccount,
                    principal_home: PrincipalHome::System,
                    membership: MembershipFact::Active,
                    principal_mirror_generation: core::num::NonZeroU64::new(3).unwrap(),
                }),
            }
        }
    }

    #[derive(Default)]
    struct Clock(AtomicU64);
    impl Clock {
        fn advance(&self, ns: u64) {
            self.0.fetch_add(ns, Ordering::SeqCst);
        }
    }
    impl MonotonicClock for &Clock {
        fn boottime_ns(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    fn ask<L: CredentialLookup, C: MonotonicClock>(
        p: &LbSigningKeyProvider<L, C>,
        ep: &EndpointBindingRef,
        akid: &str,
    ) -> Result<SigningKeyGrant, SigningKeyError> {
        p.signing_key(
            ep,
            &AccessKeyId::new(akid.as_bytes()).unwrap(),
            SigV4Date::new(*b"20261103").unwrap(),
            &SigningRegion::new(b"us-east-1").unwrap(),
        )
    }

    const OK2: Reply = Reply::Ok {
        ns: 2,
        restricted: false,
        oversize: false,
    };

    fn refetch<L: CredentialLookup, C: MonotonicClock>(
        p: &LbSigningKeyProvider<L, C>,
        ep: &EndpointBindingRef,
        akid: &str,
        budget: Duration,
    ) -> Result<SigningKeyGrant, SigningKeyError> {
        p.refetch_after_mismatch(
            ep,
            &AccessKeyId::new(akid.as_bytes()).unwrap(),
            SigV4Date::new(*b"20261103").unwrap(),
            &SigningRegion::new(b"us-east-1").unwrap(),
            budget,
        )
    }

    const BUDGET: Duration = Duration::from_secs(2);

    fn code(r: Result<SigningKeyGrant, SigningKeyError>) -> ErrorCode {
        match r {
            Ok(_) => panic!("granted where a refusal was expected"),
            Err(e) => e.0.code(),
        }
    }

    /// PRESERVE: the grant equals the answer field for field; a second call within 5 s makes no lookup.
    #[test]
    fn the_grant_is_the_answer_field_for_field_and_cached() {
        let clock = Clock::default();
        let d = Double::new(Reply::Ok {
            ns: 2,
            restricted: true,
            oversize: false,
        });
        let p = LbSigningKeyProvider::new(&d, &clock);
        let g = ask(&p, &endpoint(2), "NXAKID").unwrap();
        assert_eq!(*g.k_signing, [0xA5; 32]);
        assert_eq!(g.credential.generation.get(), 4);
        assert_eq!(g.principal, tid::<_>(7));
        assert_eq!(g.namespace_id, tid::<_>(2));
        assert_eq!(g.not_after_ms, 1_900_000_000_000);
        let r = g.restriction.unwrap();
        assert_eq!(r.buckets().len(), 2);
        assert_eq!(&*r.actions()[0], "s3:GetObject");
        clock.advance(MAX_STALENESS_NS);
        assert!(ask(&p, &endpoint(2), "NXAKID").is_ok());
        assert_eq!(
            d.calls.load(Ordering::SeqCst),
            1,
            "served from the cache within 5 s"
        );
    }

    const NS3: Reply = Reply::Ok {
        ns: 3,
        restricted: false,
        oversize: false,
    };

    fn holds<L: CredentialLookup, C: MonotonicClock>(
        p: &LbSigningKeyProvider<L, C>,
        ep: &EndpointBindingRef,
        akid: &str,
    ) -> bool {
        p.holds(
            ep,
            &AccessKeyId::new(akid.as_bytes()).unwrap(),
            SigV4Date::new(*b"20261103").unwrap(),
            &SigningRegion::new(b"us-east-1").unwrap(),
        )
    }

    /// The full `ErrorStatus` of a refusal: what the front end renders from (code, kind, retry and the rest).
    fn status(r: Result<SigningKeyGrant, SigningKeyError>) -> nv_stx_errors::map::rpc::ErrorStatus {
        match r {
            Ok(_) => panic!("granted where a refusal was expected"),
            Err(e) => e.0.to_status(),
        }
    }

    /// Fix round 3e (the SEAM-14 owner's revised ruling on G2; renamed from
    /// `a_foreign_namespace_answer_is_a_peer_failure_and_never_cached`, which pinned 503 `AUZ_DEPENDENCY_UNAVAILABLE`).
    /// Answer integrity (SEAM-03 INV-MD-34), not binding check 2, answered as a miss (SEAM-14 INV-AUZ-41).
    /// DENY: the C2 answer for endpoint 2's lookup names namespace 3: refused `AUZ_CREDENTIAL_UNKNOWN`, its `ErrorStatus`
    /// equal field for field to a real unknown key's on the same endpoint, before any cache insert: the cache holds no
    /// entry for the key, and the alarm counted the occurrence on the cache path. No negative cache: the next request
    /// looks up again (and is answered the same). PRESERVE on the same fixture: the endpoint of namespace 3 gets its
    /// grant; once the peer is repaired, the next request on endpoint 2 is granted and cached. Mutant MF17 (a 503 at
    /// the site) turns the DENY red.
    #[test]
    fn a_foreign_namespace_answer_answers_as_an_unknown_key_and_is_never_cached() {
        let clock = Clock::default();
        let d = Double::new(NS3);
        let p = LbSigningKeyProvider::new(&d, &clock);
        let foreign = status(ask(&p, &endpoint(2), "NXAKID"));
        assert_eq!(
            ErrorCode::from_wire(foreign.code),
            Some(auz::AUZ_CREDENTIAL_UNKNOWN),
            "DENY: answered as an unknown key, never a 503"
        );
        // the reference: a real unknown key on the same endpoint
        let unknown = Double::new(Reply::Unknown);
        let pu = LbSigningKeyProvider::new(&unknown, &clock);
        assert_eq!(
            foreign,
            status(ask(&pu, &endpoint(2), "NXAKID")),
            "the same ErrorStatus as a key that exists nowhere"
        );
        assert!(
            !holds(&p, &endpoint(2), "NXAKID"),
            "nothing of the foreign answer is cached"
        );
        assert_eq!(p.counters().0, 0);
        assert_eq!(p.alarm_occurrences(AlarmPath::Cache), 1);
        assert_eq!(p.alarm_occurrences(AlarmPath::Meta), 0);
        assert_eq!(status(ask(&p, &endpoint(2), "NXAKID")), foreign);
        assert_eq!(
            d.calls.load(Ordering::SeqCst),
            2,
            "never negatively cached: looked up again"
        );
        assert_eq!(
            p.alarm_occurrences(AlarmPath::Cache),
            2,
            "every occurrence is counted"
        );
        // PRESERVE: the endpoint of the answer's namespace gets its grant
        assert!(ask(&p, &endpoint(3), "NXAKID").is_ok());
        // PRESERVE: the peer repaired, the next request for endpoint 2 is granted and cached
        d.set(OK2);
        let g = ask(&p, &endpoint(2), "NXAKID").expect("PRESERVE: the repaired peer serves");
        assert_eq!(g.namespace_id, tid::<_>(2));
        assert!(holds(&p, &endpoint(2), "NXAKID"));
    }

    /// Fix round 3e on the refetch path (renamed from `a_foreign_namespace_refetch_never_replaces_the_cached_grant`,
    /// which pinned 503 `AUZ_DEPENDENCY_UNAVAILABLE` and kept the earlier grant cached). DENY: a refetch after a
    /// signature mismatch that answers another namespace is refused exactly as an unknown-key refetch: the same
    /// `ErrorStatus`, and the cached grant evicted as an unknown credential's is (SEAM-14 §3.8), never replaced by the
    /// foreign answer. PRESERVE: the peer repaired, the next request looks up again and is granted (no negative cache);
    /// after the 1 s reuse window a same-namespace refetch is granted.
    #[test]
    fn a_foreign_namespace_refetch_answers_as_an_unknown_one_and_evicts() {
        let clock = Clock::default();
        let d = Double::new(OK2);
        let p = LbSigningKeyProvider::new(&d, &clock);
        assert!(ask(&p, &endpoint(2), "NXAKID").is_ok());
        d.set(NS3);
        let foreign = status(refetch(&p, &endpoint(2), "NXAKID", BUDGET));
        // the reference: the same sequence where the refetch finds the key unknown
        let u = Double::new(OK2);
        let pu = LbSigningKeyProvider::new(&u, &clock);
        assert!(ask(&pu, &endpoint(2), "NXAKID").is_ok());
        u.set(Reply::Unknown);
        assert_eq!(
            foreign,
            status(refetch(&pu, &endpoint(2), "NXAKID", BUDGET)),
            "DENY: the same ErrorStatus as an unknown-key refetch"
        );
        assert_eq!(
            ErrorCode::from_wire(foreign.code),
            Some(auz::AUZ_CREDENTIAL_UNKNOWN)
        );
        assert_eq!(
            holds(&p, &endpoint(2), "NXAKID"),
            holds(&pu, &endpoint(2), "NXAKID"),
            "the same cache effect as an unknown-key refetch"
        );
        assert!(
            !holds(&p, &endpoint(2), "NXAKID"),
            "evicted, never replaced"
        );
        assert_eq!(p.alarm_occurrences(AlarmPath::Cache), 1);
        // PRESERVE: the peer repaired, the next request looks up again and is granted
        d.set(OK2);
        let calls = d.calls.load(Ordering::SeqCst);
        let g = ask(&p, &endpoint(2), "NXAKID").expect("PRESERVE: the repaired peer serves");
        assert_eq!(g.namespace_id, tid::<_>(2));
        assert_eq!(d.calls.load(Ordering::SeqCst), calls + 1, "looked up again");
        // PRESERVE: after the 1 s reuse window, a same-namespace refetch is granted
        clock.advance(REFETCH_REUSE_NS + 1);
        assert!(refetch(&p, &endpoint(2), "NXAKID", BUDGET).is_ok());
    }

    fn nsid(i: u32) -> NamespaceId {
        let [a, b, c, d] = i.to_be_bytes();
        TypedId::from_bytes([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, a, b, c, d]).unwrap()
    }

    /// Fix round 3e, the alarm's rate limiter on an injected clock (it answers whether to log; the lb has no capture
    /// layer, so the answer is asserted, never the log output). The first event of a (namespace, path) key logs; a repeat
    /// within the window is suppressed, up to its last nanosecond; the first event at the window's end logs again, and
    /// the window restarts there. Every event is counted, the suppressed ones too. Mutants MF18a (never suppress) and
    /// MF18b (always suppress) turn it red. (Fix round 3f: `Some` is "logs", `None` is "suppressed".)
    #[test]
    fn the_peer_alarm_logs_the_first_suppresses_repeats_and_logs_after_the_window() {
        let clock = Clock::default();
        let a = PeerAlarm::new();
        let ns = nsid(1);
        assert!(
            a.should_log(&&clock, ns, AlarmPath::Cache).is_some(),
            "the first event logs"
        );
        clock.advance(1);
        assert!(
            a.should_log(&&clock, ns, AlarmPath::Cache).is_none(),
            "a repeat is suppressed"
        );
        clock.advance(PEER_ALARM_WINDOW_NS - 2);
        assert!(
            a.should_log(&&clock, ns, AlarmPath::Cache).is_none(),
            "suppressed to the window's last nanosecond"
        );
        clock.advance(1);
        assert!(
            a.should_log(&&clock, ns, AlarmPath::Cache).is_some(),
            "after the window it logs again"
        );
        clock.advance(1);
        assert!(
            a.should_log(&&clock, ns, AlarmPath::Cache).is_none(),
            "the window restarts at the line logged"
        );
        assert_eq!(
            a.occurrences(AlarmPath::Cache),
            5,
            "the three suppressed events are counted too"
        );
        assert_eq!(a.occurrences(AlarmPath::Meta), 0);
    }

    /// The two paths of one namespace, and two namespaces on one path, are rate-limited independently, and each path
    /// has its own count.
    #[test]
    fn the_peer_alarm_limits_paths_and_namespaces_independently() {
        let clock = Clock::default();
        let a = PeerAlarm::new();
        let (n1, n2) = (nsid(1), nsid(2));
        assert!(a.should_log(&&clock, n1, AlarmPath::Cache).is_some());
        assert!(
            a.should_log(&&clock, n1, AlarmPath::Meta).is_some(),
            "the META path of the same namespace has its own window"
        );
        assert!(
            a.should_log(&&clock, n2, AlarmPath::Cache).is_some(),
            "another namespace has its own window"
        );
        assert!(a.should_log(&&clock, n1, AlarmPath::Cache).is_none());
        assert!(a.should_log(&&clock, n1, AlarmPath::Meta).is_none());
        assert!(a.should_log(&&clock, n2, AlarmPath::Cache).is_none());
        assert_eq!(a.occurrences(AlarmPath::Cache), 4);
        assert_eq!(a.occurrences(AlarmPath::Meta), 2);
        assert_eq!(AlarmPath::Cache.label(), "cache");
        assert_eq!(AlarmPath::Meta.label(), "meta");
    }

    /// The map is bounded: at most [`PEER_ALARM_MAX_KEYS`] keys; a new key when it is full evicts the key logged longest
    /// ago (whose next event then logs again), while a recent key stays suppressed. A key whose window has passed is
    /// dropped before anything live is evicted. (Fix round 3f, the suppressed counts.) The evicted key and the dropped
    /// key each had one suppressed repeat, and each next line reports 0: the count left the map with the key. A
    /// resident key whose window has passed reports its 1. The per-path counter still counts every occurrence.
    #[test]
    fn the_peer_alarm_map_is_bounded_and_evicts_the_oldest() {
        let clock = Clock::default();
        let a = PeerAlarm::new();
        let max = u32::try_from(PEER_ALARM_MAX_KEYS).unwrap();
        for i in 0..max {
            assert_eq!(a.should_log(&&clock, nsid(i), AlarmPath::Cache), Some(0));
            if i == 0 {
                // the clock unchanged, so nsid(0) stays the key logged longest ago
                assert_eq!(
                    a.should_log(&&clock, nsid(0), AlarmPath::Cache),
                    None,
                    "the oldest key suppresses one repeat before the map fills"
                );
            }
            clock.advance(1);
        }
        assert_eq!(a.tracked(), PEER_ALARM_MAX_KEYS);
        assert_eq!(
            a.should_log(&&clock, nsid(max), AlarmPath::Cache),
            Some(0),
            "a new key logs"
        );
        assert_eq!(a.tracked(), PEER_ALARM_MAX_KEYS, "bounded");
        assert_eq!(
            a.should_log(&&clock, nsid(0), AlarmPath::Cache),
            Some(0),
            "the oldest key was evicted, so it logs again, its suppressed repeat gone with it"
        );
        assert_eq!(a.tracked(), PEER_ALARM_MAX_KEYS, "still bounded");
        assert_eq!(
            a.should_log(&&clock, nsid(max - 1), AlarmPath::Cache),
            None,
            "a recent key is still suppressed"
        );
        assert_eq!(
            a.should_log(&&clock, nsid(max), AlarmPath::Cache),
            None,
            "the new key suppresses one repeat"
        );
        // past every window
        clock.advance(PEER_ALARM_WINDOW_NS);
        assert_eq!(
            a.should_log(&&clock, nsid(max - 1), AlarmPath::Cache),
            Some(1),
            "a resident key whose window has passed reports its suppressed repeat"
        );
        assert_eq!(
            a.tracked(),
            PEER_ALARM_MAX_KEYS,
            "a resident key sweeps nothing"
        );
        // a new key drops the expired keys instead of evicting a live one
        assert_eq!(
            a.should_log(&&clock, nsid(max + 1), AlarmPath::Cache),
            Some(0)
        );
        assert_eq!(
            a.tracked(),
            2,
            "the expired keys were dropped: only the key just logged and the new key remain"
        );
        assert_eq!(
            a.should_log(&&clock, nsid(max), AlarmPath::Cache),
            Some(0),
            "a dropped key's next line starts at 0, its suppressed repeat gone with it"
        );
        assert_eq!(
            a.occurrences(AlarmPath::Cache),
            u64::from(max) + 8,
            "every event counted, the suppressed repeats of the evicted and the dropped key too"
        );
    }

    /// Fix round 3f (SEAM-18 §3.4: WARN and above are rate-limited with an explicit `suppressed` count). A logged line
    /// carries the occurrences of its key suppressed since the key's last line: the first line 0, the line after two
    /// suppressed repeats 2, and the line after a window with no repeat 0 again. A suppressed event returns `None`.
    /// Mutants MF19 (the count is never accumulated) and MF19b (it is not reset when a line is due) turn it red.
    #[test]
    fn the_peer_alarm_reports_the_suppressed_count_on_the_next_line() {
        let clock = Clock::default();
        let a = PeerAlarm::new();
        let ns = nsid(1);
        assert_eq!(
            a.should_log(&&clock, ns, AlarmPath::Meta),
            Some(0),
            "the first line reports 0"
        );
        clock.advance(1);
        assert_eq!(a.should_log(&&clock, ns, AlarmPath::Meta), None);
        clock.advance(1);
        assert_eq!(a.should_log(&&clock, ns, AlarmPath::Meta), None);
        clock.advance(PEER_ALARM_WINDOW_NS);
        assert_eq!(
            a.should_log(&&clock, ns, AlarmPath::Meta),
            Some(2),
            "the next line after the window reports the two suppressed repeats"
        );
        clock.advance(PEER_ALARM_WINDOW_NS);
        assert_eq!(
            a.should_log(&&clock, ns, AlarmPath::Meta),
            Some(0),
            "a fresh window with no repeat reports 0: the count was reset by the last line"
        );
        clock.advance(1);
        assert_eq!(a.should_log(&&clock, ns, AlarmPath::Meta), None);
        clock.advance(PEER_ALARM_WINDOW_NS);
        assert_eq!(a.should_log(&&clock, ns, AlarmPath::Meta), Some(1));
        assert_eq!(
            a.occurrences(AlarmPath::Meta),
            7,
            "the per-path counter counts every occurrence"
        );
        assert_eq!(a.occurrences(AlarmPath::Cache), 0);
    }

    /// Fix round 3f, F8 (the SEAM-14 owner's MED-1: the limiter never waits) and fix round 3g (the SEAM-18 owner's
    /// ruling: on contention no line). DENY: while the test holds the alarm's map, a call for a FRESH key from another
    /// thread answers at once with `None`, no line logged; the per-path counter went up by exactly 1, and the map,
    /// read through the held guard (never `tracked()`, which would take the same lock on this thread), does not hold
    /// the fresh key, and the key seen before keeps its entry and a suppressed count of 0. The call runs on a spawned
    /// thread behind a bounded `recv_timeout`, so a limiter that blocks fails the test instead of hanging it. PRESERVE:
    /// once the map is free, the same fresh key's next call logs (`Some(0)`, the independent proof that the contended
    /// call inserted nothing), and a repeat within its window is suppressed (`None`), the counter +1 each time.
    /// Mutants MF20 (`lock()` put back), MF22 (`Some(0)` on contention restored) and MF23 (the counter moved below the
    /// `try_lock`) each turn it red.
    #[test]
    fn the_peer_alarm_never_waits_for_its_map() {
        let clock = Arc::new(Clock::default());
        let a = Arc::new(PeerAlarm::new());
        let (seen, fresh) = (nsid(1), nsid(2));
        assert_eq!(a.should_log(&&*clock, seen, AlarmPath::Cache), Some(0));
        let held = a.last_logged.lock().unwrap();
        let before = a.occurrences(AlarmPath::Cache);
        let (tx, rx) = std::sync::mpsc::channel();
        let (a2, c2) = (Arc::clone(&a), Arc::clone(&clock));
        std::thread::spawn(move || {
            let _ = tx.send(a2.should_log(&&*c2, fresh, AlarmPath::Cache));
        });
        let got = rx.recv_timeout(Duration::from_secs(5));
        assert_eq!(
            got,
            Ok(None),
            "DENY: with the map held, the call answers at once and logs no line"
        );
        assert_eq!(
            a.occurrences(AlarmPath::Cache),
            before + 1,
            "the contended occurrence is counted, exactly once, in the per-path counter"
        );
        assert_eq!(
            held.get(&(fresh, AlarmPath::Cache)),
            None,
            "the map is untouched: the fresh key is not in it"
        );
        assert_eq!(
            held.get(&(seen, AlarmPath::Cache)),
            Some(&(0, 0)),
            "the key seen before keeps its entry, its suppressed count still 0"
        );
        assert_eq!(held.len(), 1, "nothing else entered the map");
        drop(held);
        clock.advance(1);
        assert_eq!(
            a.should_log(&&*clock, fresh, AlarmPath::Cache),
            Some(0),
            "PRESERVE: with the map free, the fresh key's next occurrence logs its first line"
        );
        assert_eq!(a.occurrences(AlarmPath::Cache), before + 2);
        clock.advance(1);
        assert_eq!(
            a.should_log(&&*clock, fresh, AlarmPath::Cache),
            None,
            "a repeat within its window is suppressed"
        );
        assert_eq!(a.occurrences(AlarmPath::Cache), before + 3);
    }

    /// DENY: an answer outside its shape (65 buckets) fails closed, as CP-019's failure `AUZ_DEPENDENCY_UNAVAILABLE`
    /// (fix round 3, LOW-1: never `AUZ_PROVIDER_UNAVAILABLE`, SEAM-14 §6's external authentication provider).
    /// PRESERVE: the same restricted answer within its shape is granted, its restriction carried.
    #[test]
    fn an_answer_outside_its_shape_fails_closed() {
        let clock = Clock::default();
        let d = Double::new(Reply::Ok {
            ns: 2,
            restricted: true,
            oversize: true,
        });
        let p = LbSigningKeyProvider::new(&d, &clock);
        assert_eq!(
            code(ask(&p, &endpoint(2), "NXAKID")),
            auz::AUZ_DEPENDENCY_UNAVAILABLE
        );
        assert_eq!(p.counters().0, 0);
        let clock = Clock::default();
        let d = Double::new(Reply::Ok {
            ns: 2,
            restricted: true,
            oversize: false,
        });
        let p = LbSigningKeyProvider::new(&d, &clock);
        let grant = ask(&p, &endpoint(2), "NXAKID").expect("PRESERVE: within its shape");
        assert!(grant.restriction.is_some(), "the restriction is carried");
    }

    /// DENY: a lookup error passes through unchanged and is never cached.
    #[test]
    fn errors_pass_through_and_are_not_cached() {
        let clock = Clock::default();
        let d = Double::new(Reply::Unknown);
        let p = LbSigningKeyProvider::new(&d, &clock);
        assert_eq!(
            code(ask(&p, &endpoint(2), "NXAKID")),
            auz::AUZ_CREDENTIAL_UNKNOWN
        );
        assert_eq!(
            code(ask(&p, &endpoint(2), "NXAKID")),
            auz::AUZ_CREDENTIAL_UNKNOWN
        );
        assert_eq!(
            d.calls.load(Ordering::SeqCst),
            2,
            "an error is looked up again, never cached"
        );
        d.set(Reply::Ok {
            ns: 2,
            restricted: false,
            oversize: false,
        });
        assert!(
            ask(&p, &endpoint(2), "NXAKID").is_ok(),
            "a new credential is visible at once"
        );
    }

    /// Staleness: after 5 s the entry is looked up again, and a failed refresh is never answered from the stale entry.
    #[test]
    fn a_stale_entry_is_never_served() {
        let clock = Clock::default();
        let d = Double::new(Reply::Ok {
            ns: 2,
            restricted: false,
            oversize: false,
        });
        let p = LbSigningKeyProvider::new(&d, &clock);
        assert!(ask(&p, &endpoint(2), "NXAKID").is_ok());
        clock.advance(MAX_STALENESS_NS + 1);
        d.set(Reply::Unknown);
        assert_eq!(
            code(ask(&p, &endpoint(2), "NXAKID")),
            auz::AUZ_CREDENTIAL_UNKNOWN
        );
        assert_eq!(d.calls.load(Ordering::SeqCst), 2);
    }

    /// The 5 s window runs from before the C2 read: a 3 s lookup leaves the entry 2 s of life, not 5.
    #[test]
    fn a_slow_lookup_does_not_stretch_the_window() {
        struct Slow<'a> {
            clock: &'a Clock,
            inner: Double,
        }
        impl CredentialLookup for Slow<'_> {
            fn lookup(&self, req: &LookupCredential) -> Result<CredentialAnswer, NvStxError> {
                self.clock.advance(3_000_000_000);
                self.inner.lookup(req)
            }
        }
        let clock = Clock::default();
        let slow = Slow {
            clock: &clock,
            inner: Double::new(Reply::Ok {
                ns: 2,
                restricted: false,
                oversize: false,
            }),
        };
        let p = LbSigningKeyProvider::new(&slow, &clock);
        assert!(ask(&p, &endpoint(2), "NXAKID").is_ok()); // read began at 0, returned at 3 s
        clock.advance(2_000_000_000 + 1); // 5 s + 1 ns after the read began
        assert!(ask(&p, &endpoint(2), "NXAKID").is_ok());
        assert_eq!(
            slow.inner.calls.load(Ordering::SeqCst),
            2,
            "an entry older than 5 s from its read is looked up again"
        );
    }

    /// Isolation: the same access key, date and region on two namespaces never share an entry.
    #[test]
    fn namespaces_never_share_an_entry() {
        let clock = Clock::default();
        let d = Double::new(Reply::Ok {
            ns: 2,
            restricted: false,
            oversize: false,
        });
        let p = LbSigningKeyProvider::new(&d, &clock);
        assert_eq!(
            ask(&p, &endpoint(2), "NXAKID").unwrap().namespace_id,
            tid::<_>(2)
        );
        d.set(Reply::Ok {
            ns: 3,
            restricted: false,
            oversize: false,
        });
        assert_eq!(
            ask(&p, &endpoint(3), "NXAKID").unwrap().namespace_id,
            tid::<_>(3)
        );
        assert_eq!(d.calls.load(Ordering::SeqCst), 2, "no cross-namespace hit");
        assert_eq!(p.counters().0, 2);
    }

    /// The bound: at most 65 536 entries, the least recently used evicted.
    #[test]
    fn the_cache_is_bounded_lru() {
        let clock = Clock::default();
        let d = Double::new(Reply::Ok {
            ns: 2,
            restricted: false,
            oversize: false,
        });
        let p = LbSigningKeyProvider::new(&d, &clock);
        for i in 0..=MAX_ENTRIES {
            assert!(ask(&p, &endpoint(2), &format!("K{i}")).is_ok());
        }
        let (len, _, _, evictions) = p.counters();
        assert_eq!((len, evictions), (MAX_ENTRIES, 1));
        let before = d.calls.load(Ordering::SeqCst);
        assert!(ask(&p, &endpoint(2), "K0").is_ok());
        assert_eq!(
            d.calls.load(Ordering::SeqCst),
            before + 1,
            "the oldest entry was evicted"
        );
    }

    /// The lock is never held across a lookup: a slow lookup for one key does not block another key's cached grant.
    #[test]
    fn the_lock_is_free_during_a_lookup() {
        let clock = Clock::default();
        let gate = Arc::new(Barrier::new(2));
        let d = Double::gated(OK2, gate.clone());
        let p = LbSigningKeyProvider::new(&d, &clock);
        assert!(ask(&p, &endpoint(2), "FAST").is_ok());
        std::thread::scope(|s| {
            let slow = s.spawn(|| ask(&p, &endpoint(2), "SLOW").is_ok());
            gate.wait(); // the slow lookup is in progress
            assert!(
                ask(&p, &endpoint(2), "FAST").is_ok(),
                "a cached key is served meanwhile"
            );
            gate.wait(); // let the slow lookup finish
            assert!(slow.join().unwrap());
        });
    }

    // ---- SEAM-14 §3.8 "No recency oracle during a ring outage" (nv-stx8's review of #489) ----

    /// PRESERVE: a refetch answers from C2, replaces the cached grant at once (a rotation is visible before 5 s), and
    /// the signing path then serves the new grant from the cache.
    #[test]
    fn a_refetch_replaces_the_cached_grant() {
        let clock = Clock::default();
        let d = Double::new(OK2);
        let p = LbSigningKeyProvider::new(&d, &clock);
        assert_eq!(
            ask(&p, &endpoint(2), "AK")
                .unwrap()
                .credential
                .generation
                .get(),
            4
        );
        d.generation.store(5, Ordering::SeqCst);
        let g = refetch(&p, &endpoint(2), "AK", BUDGET).unwrap();
        assert_eq!(
            g.credential.generation.get(),
            5,
            "answered from the refetch, never the cache"
        );
        assert_eq!(
            ask(&p, &endpoint(2), "AK")
                .unwrap()
                .credential
                .generation
                .get(),
            5
        );
        assert_eq!(d.calls.load(Ordering::SeqCst), 2);
    }

    /// DENY: a refetch that finds the credential unknown or revoked evicts the entry at once; the signing path looks
    /// up again instead of serving the cached grant.
    #[test]
    fn an_unknown_or_revoked_refetch_evicts_at_once() {
        for (reply, want) in [
            (Reply::Unknown, auz::AUZ_CREDENTIAL_UNKNOWN),
            (Reply::Revoked, auz::AUZ_CREDENTIAL_REVOKED),
        ] {
            let clock = Clock::default();
            let d = Double::new(OK2);
            let p = LbSigningKeyProvider::new(&d, &clock);
            assert!(ask(&p, &endpoint(2), "AK").is_ok());
            d.set(reply);
            assert_eq!(code(refetch(&p, &endpoint(2), "AK", BUDGET)), want);
            assert_eq!(p.counters().0, 0, "evicted");
            assert_eq!(code(ask(&p, &endpoint(2), "AK")), want);
            assert_eq!(
                d.calls.load(Ordering::SeqCst),
                3,
                "the signing path looked up again"
            );
        }
    }

    /// S3.6 slice 4 (SEAM-14 owner nv-stx7's ruling 14b Q4 of 20 November 2026; SEAM-14 §3.18, INV-AUZ-30; CT-S3-49):
    /// a key revoked through `POST .../s3-credentials/{credential_id}/revoke` (after which `LookupCredential` answers
    /// `AUZ_CREDENTIAL_REVOKED`, SEAM-03 §3.16) stops signing new requests once [`MAX_STALENESS_NS`] has passed since its
    /// grant was fetched: no invalidation class, the time bound alone. DENY: past the window the request on the revoked
    /// key is refused exactly as a never-issued key on the same endpoint (one S3 rendering, `InvalidAccessKeyId` 403;
    /// one kind, retry class, effect and message; one `ErrorStatus` but for the internal code and message_id, which
    /// SEAM-14 §6 0.21 keeps distinct and never renders), and nothing stays cached.
    /// PRESERVE: up to the bound itself the cached grant still serves (the ruled ≤ 5 s window, not a stricter one).
    #[test]
    fn s36r_a_revoked_key_is_refused_like_an_unknown_one_once_the_window_passed() {
        let clock = Clock::default();
        let d = Double::new(OK2);
        let p = LbSigningKeyProvider::new(&d, &clock);
        assert!(ask(&p, &endpoint(2), "NXREVOKEDKEY").is_ok());
        // the revoke commits: from now on the C2 lookup answers AUZ_CREDENTIAL_REVOKED
        d.set(Reply::Revoked);
        clock.advance(MAX_STALENESS_NS);
        assert!(
            ask(&p, &endpoint(2), "NXREVOKEDKEY").is_ok(),
            "within the 5 s bound"
        );
        clock.advance(1);
        let revoked = ask(&p, &endpoint(2), "NXREVOKEDKEY").unwrap_err();
        assert_eq!(revoked.0.code(), auz::AUZ_CREDENTIAL_REVOKED);
        assert_eq!(p.counters().0, 0, "nothing cached for the revoked key");
        // a key never issued, on the same endpoint
        d.set(Reply::Unknown);
        let unknown = ask(&p, &endpoint(2), "NXNEVERISSUED").unwrap_err();
        let s3 = |e: &SigningKeyError| {
            nv_stx_errors::map::s3::to_s3(&e.0, nv_stx_errors::map::s3::S3Resource::Object)
        };
        assert_eq!(s3(&revoked), s3(&unknown), "one S3 rendering");
        assert_eq!(
            (s3(&unknown).code, s3(&unknown).http),
            ("InvalidAccessKeyId", 403)
        );
        let (r, u) = (revoked.0.entry().unwrap(), unknown.0.entry().unwrap());
        assert_eq!(
            (r.message(), r.kind(), r.retry(), r.effect()),
            (u.message(), u.kind(), u.retry(), u.effect())
        );
        // the code and its message_id stay distinct internally and are never rendered on S3 (SEAM-14 §6 0.21)
        let (mut rs, mut us) = (revoked.0.to_status(), unknown.0.to_status());
        assert_ne!(rs.message_id, us.message_id, "two internal message_ids");
        (rs.code, us.code) = (0, 0);
        (rs.message_id, us.message_id) = (String::new(), String::new());
        assert_eq!(
            rs, us,
            "one ErrorStatus but for the internal code and message_id"
        );
        // and the next request on the revoked key is looked up again, refused the same way
        d.set(Reply::Revoked);
        assert_eq!(
            code(ask(&p, &endpoint(2), "NXREVOKEDKEY")),
            auz::AUZ_CREDENTIAL_REVOKED
        );
        assert_eq!(d.calls.load(Ordering::SeqCst), 4);
    }

    /// PRESERVE: an outage refetch returns the uncached path's 503 and evicts nothing, so a validly signed request on
    /// the cached grant is still served within the 5 s deadline.
    #[test]
    fn an_outage_refetch_keeps_the_valid_path() {
        let clock = Clock::default();
        let d = Double::new(OK2);
        let p = LbSigningKeyProvider::new(&d, &clock);
        assert!(ask(&p, &endpoint(2), "AK").is_ok());
        d.set(Reply::Down);
        assert_eq!(
            code(refetch(&p, &endpoint(2), "AK", BUDGET)),
            auz::AUZ_DEPENDENCY_UNAVAILABLE
        );
        assert!(
            ask(&p, &endpoint(2), "AK").is_ok(),
            "the valid path is still served"
        );
        assert_eq!(d.calls.load(Ordering::SeqCst), 2);
    }

    /// A refetch's outcome is reused for at most 1 s per grant-cache key, grant or error; after 1 s + 1 ns it is
    /// fetched again.
    #[test]
    fn a_refetch_outcome_is_reused_for_one_second() {
        let clock = Clock::default();
        let d = Double::new(Reply::Down);
        let p = LbSigningKeyProvider::new(&d, &clock);
        assert!(refetch(&p, &endpoint(2), "AK", BUDGET).is_err());
        clock.advance(REFETCH_REUSE_NS);
        d.set(OK2);
        assert_eq!(
            code(refetch(&p, &endpoint(2), "AK", BUDGET)),
            auz::AUZ_DEPENDENCY_UNAVAILABLE,
            "the outcome of the last second is reused"
        );
        assert_eq!(d.calls.load(Ordering::SeqCst), 1);
        clock.advance(1);
        assert!(refetch(&p, &endpoint(2), "AK", BUDGET).is_ok());
        assert_eq!(d.calls.load(Ordering::SeqCst), 2);
    }

    /// DENY: the reuse is keyed by the full grant-cache key, so a probe on another namespace's endpoint never reuses
    /// this namespace's refetch.
    #[test]
    fn refetch_reuse_is_keyed_by_namespace() {
        let clock = Clock::default();
        let d = Double::new(OK2);
        let p = LbSigningKeyProvider::new(&d, &clock);
        assert_eq!(
            refetch(&p, &endpoint(2), "AK", BUDGET)
                .unwrap()
                .namespace_id,
            tid::<_>(2)
        );
        d.set(Reply::Ok {
            ns: 3,
            restricted: false,
            oversize: false,
        });
        assert_eq!(
            refetch(&p, &endpoint(3), "AK", BUDGET)
                .unwrap()
                .namespace_id,
            tid::<_>(3)
        );
        assert_eq!(
            d.calls.load(Ordering::SeqCst),
            2,
            "no cross-namespace reuse"
        );
    }

    /// Concurrent refetches for one key make one lookup and share its outcome (single-flight).
    #[test]
    fn concurrent_refetches_are_single_flight() {
        let clock = Clock::default();
        let gate = Arc::new(Barrier::new(2));
        let d = Double::gated(OK2, gate.clone());
        let p = LbSigningKeyProvider::new(&d, &clock);
        std::thread::scope(|s| {
            let first = s.spawn(|| refetch(&p, &endpoint(2), "SLOW", BUDGET).is_ok());
            gate.wait(); // the first refetch is inside its lookup
            let second = s.spawn(|| refetch(&p, &endpoint(2), "SLOW", BUDGET).is_ok());
            std::thread::sleep(Duration::from_millis(50)); // let the second join the flight
            gate.wait(); // release the lookup
            assert!(first.join().unwrap());
            assert!(second.join().unwrap());
        });
        assert_eq!(d.calls.load(Ordering::SeqCst), 1, "one lookup for both");
    }

    /// DENY: a waiter whose head budget runs out gets `AUZ_DEPENDENCY_UNAVAILABLE`, never the cached grant.
    #[test]
    fn a_waiter_past_its_budget_gets_the_outage_503() {
        let clock = Clock::default();
        let gate = Arc::new(Barrier::new(2));
        let d = Double::gated(OK2, gate.clone());
        let p = LbSigningKeyProvider::new(&d, &clock);
        std::thread::scope(|s| {
            let first = s.spawn(|| refetch(&p, &endpoint(2), "SLOW", BUDGET).is_ok());
            gate.wait();
            assert_eq!(
                code(refetch(&p, &endpoint(2), "SLOW", Duration::from_millis(20))),
                auz::AUZ_DEPENDENCY_UNAVAILABLE
            );
            gate.wait();
            assert!(first.join().unwrap());
        });
    }

    /// DENY: an older generation never replaces a newer cached grant of the same credential.
    #[test]
    fn an_older_generation_never_replaces_a_newer_grant() {
        let clock = Clock::default();
        let d = Double::new(OK2);
        d.generation.store(5, Ordering::SeqCst);
        let p = LbSigningKeyProvider::new(&d, &clock);
        assert!(ask(&p, &endpoint(2), "AK").is_ok());
        d.generation.store(4, Ordering::SeqCst);
        assert!(refetch(&p, &endpoint(2), "AK", BUDGET).is_ok());
        assert_eq!(
            ask(&p, &endpoint(2), "AK")
                .unwrap()
                .credential
                .generation
                .get(),
            5,
            "the cache kept the newer grant"
        );
    }

    /// A refetch whose lookup panics leaves no running flight behind: the next refetch for the key proceeds.
    #[test]
    fn a_panicking_refetch_does_not_wedge_the_key() {
        let clock = Clock::default();
        let d = Double::new(Reply::Panic);
        let p = LbSigningKeyProvider::new(&d, &clock);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            refetch(&p, &endpoint(2), "AK", BUDGET)
        }));
        assert!(r.is_err());
        d.set(OK2);
        let started = Instant::now();
        assert!(refetch(&p, &endpoint(2), "AK", BUDGET).is_ok());
        assert!(started.elapsed() < BUDGET, "did not wait on a dead flight");
    }

    /// INV-AUZ-42: diagnostics never show key material.
    #[test]
    fn debug_shows_no_key() {
        let clock = Clock::default();
        let d = Double::new(Reply::Ok {
            ns: 2,
            restricted: false,
            oversize: false,
        });
        let p = LbSigningKeyProvider::new(&d, &clock);
        assert!(ask(&p, &endpoint(2), "NXAKID").is_ok());
        let shown = format!("{p:?}");
        assert!(
            !shown.contains("165") && !shown.to_lowercase().contains("a5"),
            "{shown}"
        );
        assert!(shown.contains("entries: 1"), "{shown}");
    }

    // --- WP-D0-16 P5-3d-1: the asynchronous refetch (bed builds, where the META client exists) ---------------------

    /// The asynchronous C2 read over a [`Double`]: it records that it started, then waits for the gate's permit (when
    /// gated), then answers as the double does.
    struct AsyncDouble<'a> {
        d: &'a Double,
        gate: Option<tokio::sync::Semaphore>,
        started: tokio::sync::Notify,
    }

    impl<'a> AsyncDouble<'a> {
        fn new(d: &'a Double, gated: bool) -> Self {
            Self {
                d,
                gate: gated.then(|| tokio::sync::Semaphore::new(0)),
                started: tokio::sync::Notify::new(),
            }
        }
        fn release(&self, n: usize) {
            if let Some(g) = &self.gate {
                g.add_permits(n);
            }
        }
    }

    impl CredentialFetch for AsyncDouble<'_> {
        async fn fetch(
            &self,
            req: &LookupCredential,
            _endpoint: &NamespaceScope,
        ) -> Result<CredentialAnswer, FetchError> {
            self.started.notify_one();
            if let Some(g) = &self.gate {
                g.acquire().await.unwrap().forget();
            }
            self.d.lookup(req).map_err(FetchError::Status)
        }
    }

    async fn refetch_async<L: CredentialLookup, C: MonotonicClock>(
        p: &LbSigningKeyProvider<L, C>,
        f: &AsyncDouble<'_>,
        ep: &EndpointBindingRef,
        akid: &str,
        budget: Duration,
    ) -> Result<SigningKeyGrant, SigningKeyError> {
        p.refetch_with(
            f,
            ep,
            &AccessKeyId::new(akid.as_bytes()).unwrap(),
            SigV4Date::new(*b"20261103").unwrap(),
            &SigningRegion::new(b"us-east-1").unwrap(),
            budget,
        )
        .await
        .map(|g| g.grant)
    }

    /// A qualified instant whose protective side (`upper`) is `upper_ms`.
    fn upper_at(upper_ms: i64) -> QualifiedNow {
        use nv_stx_locks::time::{TimeEvidenceId, UnixMillis};
        QualifiedNow::new(
            UnixMillis::from_millis(upper_ms - 1_000),
            UnixMillis::from_millis(upper_ms),
            nv_stx_types::generation::TimePolicyGeneration::new(1).unwrap(),
            TimeEvidenceId::new(1).unwrap(),
            nv_stx_types::id::NodeId::from_bytes([0x5A; 16]).unwrap(),
        )
        .unwrap()
    }

    /// CT-S3-50 (P5-3d-2; #673 review nv-stx7 LOW-2; SEAM-14 §3.8 "No recency oracle during a ring outage",
    /// INV-AUZ-41), both halves on one cached grant (`not_after_ms` 1,900,000,000,000), with C2 down after the first
    /// read. PRESERVE: one millisecond before `not_after_ms` the cached grant is served, with no second read. DENY: with
    /// `not_after_ms` strictly between the interval's `lower` and `upper` (the bed-clock amendment's case: a lower-bound
    /// comparison would serve it), and again at `not_after_ms`, it is never served: it is looked up afresh, and the
    /// outage's 503 is the answer, as for an uncached key.
    #[test]
    fn ct_s3_50_a_cached_grant_past_not_after_is_never_served() {
        let clock = Clock::default();
        let d = Double::new(OK2);
        let f = AsyncDouble::new(&d, false);
        let p = LbSigningKeyProvider::new(&d, &clock);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ask_at = |upper_ms: i64| {
            rt.block_on(p.grant_for(
                &f,
                &endpoint(2),
                &AccessKeyId::new(b"NXAKID").unwrap(),
                SigV4Date::new(*b"20261103").unwrap(),
                &SigningRegion::new(b"us-east-1").unwrap(),
                &upper_at(upper_ms),
            ))
            .map(|g| g.grant)
        };
        let first = ask_at(1_899_999_000_000).expect("the first read fills the cache");
        assert_eq!(first.not_after_ms, 1_900_000_000_000);
        *d.reply.lock().unwrap() = Reply::Down;
        // PRESERVE: before not_after_ms, the cached grant (no second read)
        assert!(ask_at(1_899_999_999_999).is_ok());
        assert_eq!(d.calls.load(Ordering::SeqCst), 1, "served from the cache");
        // DENY, on the protective side: not_after_ms strictly between lower (upper - 1 s) and upper is past it; the
        // cached grant is never served (a lower-bound comparison would serve it), a fresh read answers the outage
        assert_eq!(
            code(ask_at(1_900_000_000_500)),
            auz::AUZ_DEPENDENCY_UNAVAILABLE
        );
        assert_eq!(d.calls.load(Ordering::SeqCst), 2, "looked up afresh");
        // DENY: at not_after_ms, never the cached grant: a fresh read, and its outage
        assert_eq!(
            code(ask_at(1_900_000_000_000)),
            auz::AUZ_DEPENDENCY_UNAVAILABLE
        );
        assert_eq!(d.calls.load(Ordering::SeqCst), 3, "looked up afresh");
    }

    /// The longest an async test may run before it is a failure: 10× `BUDGET`, and twice the longest wait a mutant
    /// is meant to provoke (a waiter outwaiting its budget by 10 s), so no passing test comes near it.
    const TEST_HANG_CAP: Duration = Duration::from_secs(20);

    /// Runs an async test body on a current-thread runtime. A body still pending after [`TEST_HANG_CAP`] (a wedged
    /// flight or a waiter nobody wakes) fails the test instead of hanging it. Only an async wedge is caught: a body
    /// that blocks the thread starves the timer too.
    fn block_on<T>(f: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            // the timeout is created inside the runtime (on the first poll), never before it exists
            .block_on(async move { tokio::time::timeout(TEST_HANG_CAP, f).await })
            .unwrap_or_else(|_| {
                panic!(
                    "the test's future did not finish within TEST_HANG_CAP ({TEST_HANG_CAP:?}): a wedged flight or \
                     waiter"
                )
            })
    }

    /// PRESERVE (async front): a signature failure's refetch is answered from the C2 read, never the cache, and
    /// replaces the cached grant, which the synchronous path then serves.
    #[test]
    fn an_async_refetch_replaces_the_cached_grant() {
        let clock = Clock::default();
        let d = Double::new(OK2);
        let f = AsyncDouble::new(&d, false);
        let p = LbSigningKeyProvider::new(&d, &clock);
        assert_eq!(gen_of(ask(&p, &endpoint(2), "AK")), 4);
        d.generation.store(5, Ordering::SeqCst);
        let g = block_on(refetch_async(&p, &f, &endpoint(2), "AK", BUDGET)).unwrap();
        assert_eq!(
            g.credential.generation.get(),
            5,
            "answered from the refetch, never the cache"
        );
        assert_eq!(gen_of(ask(&p, &endpoint(2), "AK")), 5);
        assert_eq!(d.calls.load(Ordering::SeqCst), 2);
    }

    fn gen_of(r: Result<SigningKeyGrant, SigningKeyError>) -> u64 {
        r.unwrap().credential.generation.get()
    }

    /// DENY (async front): an unknown or revoked refetch evicts the cached grant at once.
    #[test]
    fn an_async_unknown_or_revoked_refetch_evicts_at_once() {
        for (reply, want) in [
            (Reply::Unknown, auz::AUZ_CREDENTIAL_UNKNOWN),
            (Reply::Revoked, auz::AUZ_CREDENTIAL_REVOKED),
        ] {
            let clock = Clock::default();
            let d = Double::new(OK2);
            let f = AsyncDouble::new(&d, false);
            let p = LbSigningKeyProvider::new(&d, &clock);
            assert!(ask(&p, &endpoint(2), "AK").is_ok());
            d.set(reply);
            assert_eq!(
                code(block_on(refetch_async(&p, &f, &endpoint(2), "AK", BUDGET))),
                want
            );
            assert_eq!(p.counters().0, 0, "evicted");
        }
    }

    /// The async refetch's outcome is reused for at most 1 s per key, like the synchronous one's.
    #[test]
    fn an_async_refetch_outcome_is_reused_for_one_second() {
        let clock = Clock::default();
        let d = Double::new(Reply::Down);
        let f = AsyncDouble::new(&d, false);
        let p = LbSigningKeyProvider::new(&d, &clock);
        assert!(block_on(refetch_async(&p, &f, &endpoint(2), "AK", BUDGET)).is_err());
        clock.advance(REFETCH_REUSE_NS);
        d.set(OK2);
        assert!(
            block_on(refetch_async(&p, &f, &endpoint(2), "AK", BUDGET)).is_err(),
            "the outcome of the last second is reused"
        );
        assert_eq!(d.calls.load(Ordering::SeqCst), 1);
        clock.advance(1);
        assert!(block_on(refetch_async(&p, &f, &endpoint(2), "AK", BUDGET)).is_ok());
        assert_eq!(d.calls.load(Ordering::SeqCst), 2);
    }

    /// Concurrent async refetches for one key make one C2 read and share its outcome; the waiters sleep on the
    /// runtime (one thread here) and are woken by the leader's finish.
    #[test]
    fn concurrent_async_refetches_are_single_flight() {
        let clock = Clock::default();
        let d = Double::new(OK2);
        let f = AsyncDouble::new(&d, true);
        let p = LbSigningKeyProvider::new(&d, &clock);
        let ep = endpoint(2);
        let (a, b, c) = block_on(async {
            let leader = refetch_async(&p, &f, &ep, "SLOW", BUDGET);
            let rest = async {
                f.started.notified().await; // the leader is inside its read
                let w = tokio::join!(
                    refetch_async(&p, &f, &ep, "SLOW", BUDGET),
                    refetch_async(&p, &f, &ep, "SLOW", BUDGET),
                    async {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        f.release(1);
                    }
                );
                (w.0, w.1)
            };
            let (l, (w1, w2)) = tokio::join!(leader, rest);
            (l, w1, w2)
        });
        assert!(a.is_ok() && b.is_ok() && c.is_ok());
        assert_eq!(
            d.calls.load(Ordering::SeqCst),
            1,
            "one C2 read for all three"
        );
    }

    /// DENY (async front): a waiter whose budget runs out gets `AUZ_DEPENDENCY_UNAVAILABLE`, never the cached grant;
    /// PRESERVE: the leader still completes.
    #[test]
    fn an_async_waiter_past_its_budget_gets_the_outage_503() {
        let clock = Clock::default();
        let d = Double::new(OK2);
        let f = AsyncDouble::new(&d, true);
        let p = LbSigningKeyProvider::new(&d, &clock);
        assert!(
            ask(&p, &endpoint(2), "SLOW").is_ok(),
            "a cached grant exists"
        );
        let ep = endpoint(2);
        let (leader, waiter) = block_on(async {
            let leader = refetch_async(&p, &f, &ep, "SLOW", BUDGET);
            let waiter = async {
                f.started.notified().await;
                let t = std::time::Instant::now();
                let w = refetch_async(&p, &f, &ep, "SLOW", Duration::from_millis(30)).await;
                let waited = t.elapsed();
                f.release(1);
                (w, waited)
            };
            tokio::join!(leader, waiter)
        });
        let (waiter, waited) = waiter;
        assert_eq!(code(waiter), auz::AUZ_DEPENDENCY_UNAVAILABLE);
        assert!(
            waited < Duration::from_millis(1_000),
            "the waiter gave up at its own budget: {waited:?}"
        );
        assert!(leader.is_ok());
    }

    /// A leader whose future is dropped mid-read clears its flight and wakes its waiters, so the key is never wedged:
    /// the waiter then leads its own read and succeeds within its budget.
    #[test]
    fn a_cancelled_async_leader_does_not_wedge_the_key() {
        let clock = Clock::default();
        let d = Double::new(OK2);
        let f = AsyncDouble::new(&d, true);
        let p = LbSigningKeyProvider::new(&d, &clock);
        let ep = endpoint(2);
        let (cancelled, waiter) = block_on(async {
            let leader = tokio::time::timeout(
                Duration::from_millis(100),
                refetch_async(&p, &f, &ep, "SLOW", BUDGET),
            );
            let waiter = async {
                f.started.notified().await;
                let w = refetch_async(&p, &f, &ep, "SLOW", BUDGET);
                let release = async {
                    // after the leader is cancelled, the waiter's own read may pass
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    f.release(1);
                };
                tokio::join!(w, release).0
            };
            tokio::join!(leader, waiter)
        });
        assert!(cancelled.is_err(), "the leader was cancelled mid-read");
        assert!(waiter.is_ok(), "the waiter led its own read: {waiter:?}");
        assert_eq!(
            d.calls.load(Ordering::SeqCst),
            1,
            "only the waiter's read reached C2"
        );
    }
}
