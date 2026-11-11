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

#[cfg(test)]
mod tests {
    use super::*;

    const EXCEEDED: Result<CasOutcome, ExtError> = Err(ExtError::WorkerResourceExceeded);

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
