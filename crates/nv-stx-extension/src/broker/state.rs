//! Binding-private state behind host methods 0x0006 `state_get` and 0x0007 `state_compare_exchange` (SEAM-16
//! §3.12.4, capability `state.private`; WP-D2-02 slice 5).
//!
//! A [`StateStore`] is one binding's state. The broker session that serves a binding's worker holds that binding's
//! store (`BrokerSession::set_state_store`), and the worker names only a key, never a binding, so it can reach no other
//! binding's state: binding-scoped by construction. Versions start at 1 and grow by 1 on each successful exchange. A
//! version mismatch is a normal answer ([`CasOutcome::Mismatch`]), not an error.
//!
//! [`MemoryStateStore`] keeps one binding's state in memory, for `nv-stx-plugin dev` and tests: at most
//! [`MEMORY_MAX_KEYS`] keys and [`MEMORY_MAX_VALUE_BYTES`] bytes of values. The product store, MD family 0x85
//! `BindingState` keyed by `(binding_id, binding_key)`, is SEAM-03's (metadata lane) and is not here.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use nv_stx_extension_api::errors::ExtError;

/// The longest binding key (§3.12.4: key ≤ 256 B).
pub const MAX_STATE_KEY: usize = 256;
/// The largest value (§3.12.4: value ≤ 61,440 B = 60 KiB, the SEAM-16 owner's ruling of 10 November 2026): the one
/// constant [`nv_stx_extension_api::nvwk::STATE_VALUE_MAX`], which the worker runtime's copy is held to.
pub const MAX_STATE_VALUE: usize = nv_stx_extension_api::nvwk::STATE_VALUE_MAX;
/// The most state calls (`state_get` and `state_compare_exchange` together) the broker serves per invocation.
pub const STATE_CALLS_PER_INVOCATION: u32 = 64;
/// The most keys a [`MemoryStateStore`] holds.
pub const MEMORY_MAX_KEYS: usize = 1024;
/// The most bytes of values a [`MemoryStateStore`] holds.
pub const MEMORY_MAX_VALUE_BYTES: usize = 16 * 1024 * 1024;

/// What a compare-exchange did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CasOutcome {
    /// The value was stored; this is its new version (1 for a created key).
    Swapped(u64),
    /// Nothing changed: the expected version did not match. This is the key's current version, 0 when it is absent.
    Mismatch(u64),
}

/// One binding's private state.
///
/// Every method refuses a key outside 1..=[`MAX_STATE_KEY`] bytes or a value over [`MAX_STATE_VALUE`] with
/// `EXT_WORKER_RESOURCE_EXCEEDED`, whatever the caller checked before. A refused call changes nothing.
pub trait StateStore: Send + Sync {
    /// The key's version and value, or `None` when it is absent.
    fn get(&self, key: &[u8]) -> Result<Option<(u64, Vec<u8>)>, ExtError>;

    /// Stores `value` under `key` if the key's current version is `expected`, where `None` means "absent" (create
    /// only). `Err(EXT_WORKER_RESOURCE_EXCEEDED)` for a bound, a store limit or a version that would pass `u64::MAX`.
    fn compare_exchange(
        &self,
        key: &[u8],
        expected: Option<u64>,
        value: &[u8],
    ) -> Result<CasOutcome, ExtError>;
}

/// Whether `key` is a binding key: 1..=[`MAX_STATE_KEY`] bytes.
pub fn key_ok(key: &[u8]) -> bool {
    (1..=MAX_STATE_KEY).contains(&key.len())
}

#[derive(Default)]
struct Entries {
    map: BTreeMap<Vec<u8>, (u64, Vec<u8>)>,
    value_bytes: usize,
}

/// One binding's state in memory. `new` (or `default`) makes an empty store, which is a new binding's state; a clone
/// shares the state of the store it was cloned from (the same binding, seen by several sessions or replacement
/// workers). Two stores made by `new` never see each other's keys.
#[derive(Clone, Default)]
pub struct MemoryStateStore {
    inner: Arc<Mutex<Entries>>,
}

// The values are the binding's data: `Debug` shows the counts, never a key or a value.
impl fmt::Debug for MemoryStateStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let e = self.entries();
        f.debug_struct("MemoryStateStore")
            .field("keys", &e.map.len())
            .field("value_bytes", &e.value_bytes)
            .finish()
    }
}

impl MemoryStateStore {
    /// An empty store: a new binding's state.
    pub fn new() -> MemoryStateStore {
        MemoryStateStore::default()
    }

    /// How many keys the store holds.
    pub fn len(&self) -> usize {
        self.entries().map.len()
    }

    /// Whether the store holds no key.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn entries(&self) -> std::sync::MutexGuard<'_, Entries> {
        // every update below is computed before anything is written, so a panic elsewhere while the lock was held
        // cannot have left a half-made change behind
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl StateStore for MemoryStateStore {
    fn get(&self, key: &[u8]) -> Result<Option<(u64, Vec<u8>)>, ExtError> {
        if !key_ok(key) {
            return Err(ExtError::WorkerResourceExceeded);
        }
        Ok(self.entries().map.get(key).cloned())
    }

    fn compare_exchange(
        &self,
        key: &[u8],
        expected: Option<u64>,
        value: &[u8],
    ) -> Result<CasOutcome, ExtError> {
        if !key_ok(key) || value.len() > MAX_STATE_VALUE {
            return Err(ExtError::WorkerResourceExceeded);
        }
        let mut e = self.entries();
        let current = e.map.get(key).map(|(v, old)| (*v, old.len()));
        match (expected, current) {
            // create only when absent, within the store's key and byte limits
            (None, None) => {
                let bytes = e
                    .value_bytes
                    .checked_add(value.len())
                    .filter(|b| *b <= MEMORY_MAX_VALUE_BYTES)
                    .ok_or(ExtError::WorkerResourceExceeded)?;
                if e.map.len() >= MEMORY_MAX_KEYS {
                    return Err(ExtError::WorkerResourceExceeded);
                }
                e.map.insert(key.to_vec(), (1, value.to_vec()));
                e.value_bytes = bytes;
                Ok(CasOutcome::Swapped(1))
            }
            // replace at exactly the expected version; the next version must exist and the bytes fit
            (Some(want), Some((version, old_len))) if want == version => {
                let next = version
                    .checked_add(1)
                    .ok_or(ExtError::WorkerResourceExceeded)?;
                let bytes = e
                    .value_bytes
                    .saturating_sub(old_len)
                    .checked_add(value.len())
                    .filter(|b| *b <= MEMORY_MAX_VALUE_BYTES)
                    .ok_or(ExtError::WorkerResourceExceeded)?;
                e.map.insert(key.to_vec(), (next, value.to_vec()));
                e.value_bytes = bytes;
                Ok(CasOutcome::Swapped(next))
            }
            // a stale version, an existing key under "create only", or a version for an absent key (0 never matches)
            (_, current) => Ok(CasOutcome::Mismatch(current.map_or(0, |(v, _)| v))),
        }
    }
}

/// The length of a correlation (a 16-byte ID).
pub const CORRELATION_LEN: usize = 16;

/// The typed request context shared by the ordered hooks of one request (SEAM-16 §3.11, "Correlation and state": keyed
/// by the correlation, one request's lifetime, kept by the broker; S3.8 correlated state). Its one key is the
/// correlation itself, the key a worker reads as `correlation_key()`: what `put.admit` stores there, the same
/// request's `object.pre-publish` reads. Any other key is binding-private state, which this is not, so it answers
/// `EXT_UNSUPPORTED` here and goes to the binding's own store when the session has one. It holds one value of at most
/// [`MAX_STATE_VALUE`] bytes, so a request context costs at most 60 KiB, and it is dropped with the request.
#[derive(Clone)]
pub struct RequestState {
    correlation: [u8; CORRELATION_LEN],
    store: MemoryStateStore,
}

// The value is the binding's data: `Debug` shows the counts, never the correlation's value.
impl fmt::Debug for RequestState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestState")
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}

impl RequestState {
    /// An empty context for the request `correlation` names; `None` for an all-zero ID (no request: SEAM-16 sends
    /// none).
    #[must_use]
    pub fn new(correlation: [u8; CORRELATION_LEN]) -> Option<RequestState> {
        (correlation != [0; CORRELATION_LEN]).then(|| RequestState {
            correlation,
            store: MemoryStateStore::new(),
        })
    }

    /// The request's correlation, the invocation context's `correlation` and the context's one key.
    #[must_use]
    pub fn correlation(&self) -> [u8; CORRELATION_LEN] {
        self.correlation
    }

    /// Whether `key` is this context's key.
    #[must_use]
    pub fn holds(&self, key: &[u8]) -> bool {
        key == self.correlation
    }
}

impl StateStore for RequestState {
    fn get(&self, key: &[u8]) -> Result<Option<(u64, Vec<u8>)>, ExtError> {
        if !self.holds(key) {
            return Err(ExtError::Unsupported);
        }
        self.store.get(key)
    }

    fn compare_exchange(
        &self,
        key: &[u8],
        expected: Option<u64>,
        value: &[u8],
    ) -> Result<CasOutcome, ExtError> {
        if !self.holds(key) {
            return Err(ExtError::Unsupported);
        }
        self.store.compare_exchange(key, expected, value)
    }
}

/// The most request contexts a [`RequestContexts`] keeps: past it the oldest is dropped, and a later hook of that
/// request finds an empty context (a plugin reads that as "no earlier hook recorded anything"), never another
/// request's. At [`MAX_STATE_VALUE`] each, 256 contexts are at most 15 MiB.
pub const MAX_LIVE_REQUESTS: usize = 256;

/// The live request contexts of one gate (S3.8 correlated state): opened by a request's first hook, taken by its last
/// (`object.pre-publish`), and bounded by [`MAX_LIVE_REQUESTS`], so a request that ends early (its body failed, its
/// client left) costs a slot until it is the oldest, never unbounded memory.
#[derive(Debug, Default)]
pub struct RequestContexts {
    live: Mutex<std::collections::VecDeque<RequestState>>,
}

impl RequestContexts {
    /// An empty set.
    #[must_use]
    pub fn new() -> RequestContexts {
        RequestContexts::default()
    }

    fn live(&self) -> std::sync::MutexGuard<'_, std::collections::VecDeque<RequestState>> {
        // each update is one push or one remove, so a panic while the lock was held leaves a consistent queue
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The context of the request `correlation` names, opened when it has none (the oldest dropped past
    /// [`MAX_LIVE_REQUESTS`]); `None` for an all-zero ID.
    #[must_use]
    pub fn open(&self, correlation: [u8; CORRELATION_LEN]) -> Option<RequestState> {
        let mut live = self.live();
        if let Some(r) = live.iter().find(|r| r.correlation == correlation) {
            return Some(r.clone());
        }
        let r = RequestState::new(correlation)?;
        if live.len() >= MAX_LIVE_REQUESTS {
            live.pop_front();
        }
        live.push_back(r.clone());
        Some(r)
    }

    /// The context of the request `correlation` names, if it has one, left in the set (a hook between the request's
    /// first and last, such as `put.inspect`).
    #[must_use]
    pub fn find(&self, correlation: [u8; CORRELATION_LEN]) -> Option<RequestState> {
        self.live()
            .iter()
            .find(|r| r.correlation == correlation)
            .cloned()
    }

    /// The context of the request `correlation` names, removed from the set (the request's last hook): the one its
    /// earlier hooks used, or an empty one when they opened none or it was dropped; `None` for an all-zero ID.
    #[must_use]
    pub fn take(&self, correlation: [u8; CORRELATION_LEN]) -> Option<RequestState> {
        let mut live = self.live();
        match live.iter().position(|r| r.correlation == correlation) {
            Some(i) => live.remove(i),
            None => RequestState::new(correlation),
        }
    }

    /// How many contexts are live.
    #[must_use]
    pub fn len(&self) -> usize {
        self.live().len()
    }

    /// Whether none is.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXCEEDED: Result<CasOutcome, ExtError> = Err(ExtError::WorkerResourceExceeded);

    /// S3.8 correlated state. ALLOW: what one hook stores under the request's correlation, the request's later hook
    /// reads (open, then take). DENY: another key is not this context's (`EXT_UNSUPPORTED`); another request's context
    /// is empty; an all-zero correlation opens none; a taken context is gone, and the set is bounded.
    #[test]
    fn a_request_context_holds_its_correlation_only_and_is_bounded() {
        let set = RequestContexts::new();
        let (a, b) = ([0xA1; 16], [0xB2; 16]);
        let first = set.open(a).unwrap();
        assert_eq!(
            first.compare_exchange(&a, None, b"admitted"),
            Ok(CasOutcome::Swapped(1))
        );
        assert_eq!(first.get(b"other"), Err(ExtError::Unsupported));
        assert_eq!(
            first.compare_exchange(b"other", None, b"x"),
            Err(ExtError::Unsupported)
        );
        assert_eq!(set.open(b).unwrap().get(&b), Ok(None), "another request's");
        let last = set.take(a).unwrap();
        assert_eq!(last.get(&a), Ok(Some((1, b"admitted".to_vec()))));
        assert_eq!(set.take(a).unwrap().get(&a), Ok(None), "taken once");
        assert!(set.open([0; 16]).is_none() && set.take([0; 16]).is_none());
        for i in 0..=MAX_LIVE_REQUESTS {
            let mut c = [1u8; 16];
            c[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let _ = set.open(c);
        }
        assert_eq!(set.len(), MAX_LIVE_REQUESTS);
    }

    /// ALLOW: get on an absent key is `None`; create gives version 1; get returns (1, value); a replace at 1 gives 2.
    #[test]
    fn versions_start_at_one_and_grow_by_one() {
        let s = MemoryStateStore::new();
        assert_eq!(s.get(b"k"), Ok(None));
        assert_eq!(
            s.compare_exchange(b"k", None, b"a"),
            Ok(CasOutcome::Swapped(1))
        );
        assert_eq!(s.get(b"k"), Ok(Some((1, b"a".to_vec()))));
        assert_eq!(
            s.compare_exchange(b"k", Some(1), b"bb"),
            Ok(CasOutcome::Swapped(2))
        );
        assert_eq!(s.get(b"k"), Ok(Some((2, b"bb".to_vec()))));
        assert_eq!(s.entries().value_bytes, 2);
    }

    /// DENY: a stale version, "create only" on an existing key and any version for an absent key are mismatches with
    /// the current version (0 when absent), and the value stays as it was.
    #[test]
    fn a_mismatch_reports_the_current_version_and_changes_nothing() {
        let s = MemoryStateStore::new();
        assert_eq!(
            s.compare_exchange(b"k", Some(1), b"x"),
            Ok(CasOutcome::Mismatch(0))
        );
        assert_eq!(
            s.compare_exchange(b"k", Some(0), b"x"),
            Ok(CasOutcome::Mismatch(0)),
            "version 0 names no state"
        );
        assert!(s.is_empty());
        s.compare_exchange(b"k", None, b"a").unwrap();
        s.compare_exchange(b"k", Some(1), b"b").unwrap();
        assert_eq!(
            s.compare_exchange(b"k", Some(1), b"stale"),
            Ok(CasOutcome::Mismatch(2))
        );
        assert_eq!(
            s.compare_exchange(b"k", None, b"again"),
            Ok(CasOutcome::Mismatch(2))
        );
        assert_eq!(s.get(b"k"), Ok(Some((2, b"b".to_vec()))));
    }

    /// DENY: a 0- or 257-byte key and a 61,441-byte value (the cap + 1) are refused and store nothing; PRESERVE: a
    /// 256-byte key with a value of exactly the cap, 61,440 bytes, is stored.
    #[test]
    fn keys_and_values_over_their_bounds_are_refused() {
        let s = MemoryStateStore::new();
        let long = vec![b'k'; MAX_STATE_KEY + 1];
        assert_eq!(s.get(b""), Err(ExtError::WorkerResourceExceeded));
        assert_eq!(s.get(&long), Err(ExtError::WorkerResourceExceeded));
        assert_eq!(s.compare_exchange(b"", None, b"v"), EXCEEDED);
        assert_eq!(s.compare_exchange(&long, None, b"v"), EXCEEDED);
        assert_eq!(
            s.compare_exchange(b"k", None, &vec![0; MAX_STATE_VALUE + 1]),
            EXCEEDED
        );
        assert!(s.is_empty());
        let key = vec![b'k'; MAX_STATE_KEY];
        assert_eq!(
            s.compare_exchange(&key, None, &vec![0; MAX_STATE_VALUE]),
            Ok(CasOutcome::Swapped(1))
        );
        // a replace over the value bound is refused too, and the old value stays
        assert_eq!(
            s.compare_exchange(&key, Some(1), &vec![0; MAX_STATE_VALUE + 1]),
            EXCEEDED
        );
        assert_eq!(
            s.get(&key).unwrap().map(|(v, b)| (v, b.len())),
            Some((1, MAX_STATE_VALUE))
        );
    }

    /// DENY: the 1,025th key and a value past 16 MiB in total are refused; an existing key can still be replaced.
    #[test]
    fn the_store_limits_refuse_a_new_key() {
        let s = MemoryStateStore::new();
        for i in 0..MEMORY_MAX_KEYS {
            let k = format!("k{i}");
            assert_eq!(
                s.compare_exchange(k.as_bytes(), None, b""),
                Ok(CasOutcome::Swapped(1))
            );
        }
        assert_eq!(s.compare_exchange(b"one-more", None, b""), EXCEEDED);
        assert_eq!(s.get(b"one-more"), Ok(None));
        assert_eq!(s.len(), MEMORY_MAX_KEYS);
        assert_eq!(
            s.compare_exchange(b"k0", Some(1), b"v"),
            Ok(CasOutcome::Swapped(2))
        );
        // 16 MiB of values: 273 values at the 60 KiB cap plus one 4 KiB remainder fill it exactly; one more byte is
        // refused, a replace that shrinks is not
        let b = MemoryStateStore::new();
        let full = vec![0u8; MAX_STATE_VALUE];
        for i in 0..MEMORY_MAX_VALUE_BYTES / MAX_STATE_VALUE {
            let k = format!("v{i}");
            b.compare_exchange(k.as_bytes(), None, &full).unwrap();
        }
        let rest = MEMORY_MAX_VALUE_BYTES % MAX_STATE_VALUE;
        if rest > 0 {
            b.compare_exchange(b"rest", None, &vec![0; rest]).unwrap();
        }
        assert_eq!(b.entries().value_bytes, MEMORY_MAX_VALUE_BYTES);
        assert_eq!(b.compare_exchange(b"extra", None, b"x"), EXCEEDED);
        assert_eq!(
            b.compare_exchange(b"v0", Some(1), b"x"),
            Ok(CasOutcome::Swapped(2)),
            "a replace that shrinks fits"
        );
        assert_eq!(
            b.compare_exchange(b"extra", None, b"x"),
            Ok(CasOutcome::Swapped(1)),
            "and frees bytes for a new key"
        );
        assert_eq!(
            b.compare_exchange(b"v1", Some(1), &vec![0; MAX_STATE_VALUE]),
            Ok(CasOutcome::Swapped(2)),
            "a same-size replace fits"
        );
    }

    /// DENY: a version that would pass `u64::MAX` is refused, and the key keeps its version and value.
    #[test]
    fn a_version_overflow_is_refused() {
        let s = MemoryStateStore::new();
        s.entries()
            .map
            .insert(b"k".to_vec(), (u64::MAX, b"old".to_vec()));
        assert_eq!(s.compare_exchange(b"k", Some(u64::MAX), b"new"), EXCEEDED);
        assert_eq!(s.get(b"k"), Ok(Some((u64::MAX, b"old".to_vec()))));
    }

    /// Isolation: two stores (two bindings) never see each other's keys; a clone is the same binding's state.
    #[test]
    fn two_bindings_never_share_state() {
        let a = MemoryStateStore::new();
        let b = MemoryStateStore::new();
        a.compare_exchange(b"shared-name", None, b"a's").unwrap();
        assert_eq!(b.get(b"shared-name"), Ok(None));
        assert_eq!(
            b.compare_exchange(b"shared-name", None, b"b's"),
            Ok(CasOutcome::Swapped(1)),
            "b's own key, created independently"
        );
        assert_eq!(a.get(b"shared-name"), Ok(Some((1, b"a's".to_vec()))));
        let a2 = a.clone();
        assert_eq!(a2.get(b"shared-name"), Ok(Some((1, b"a's".to_vec()))));
        assert!(!format!("{a:?}").contains("a's"), "Debug shows no value");
    }
}
