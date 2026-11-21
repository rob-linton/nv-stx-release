//! The emission-time fold of `ext.hook.denied` (0x00080015; S3.7 task 4b, nv-stx3's SEAM-18 ruling of 18 November
//! 2026: "via S1 + emission fold"). Pure: the kernel's S1 writer owns the clock and the spool.
//!
//! - **Key.** (namespace, bucket, hook, refusal code). At most [`HOOK_DENIAL_KEYS`] such keys are held; a refusal whose
//!   key the full table does not hold is counted into its hook's overflow key, so the table stays bounded and nothing
//!   is dropped without a count.
//! - **One record per key per window.** A key's window is 60 s ([`FOLD_WINDOW_MS`]) on the node's monotonic clock,
//!   opened by its first refusal. The window's record names that first refusal and carries in `suppressed` the number
//!   of the key's later refusals folded into it (N refusals: one record, `suppressed = N - 1`). It is written at the
//!   first of: the window-end [`tick`](HookDenialFold::tick), the key's next refusal after the window (before that
//!   refusal opens the next window), or a clean stop ([`drain`](HookDenialFold::drain)).
//! - **Visible loss.** A record that is not admitted goes back with [`restore`](HookDenialFold::restore), and
//!   occurrences a full queue refused with [`lost`](HookDenialFold::lost): their count is written by the key's next
//!   record. An admitted record is never folded later.

use std::collections::HashMap;

use super::FOLD_WINDOW_MS;

/// The fold table's own keys before a hook's overflow key takes a refusal (one per hook beyond these).
pub const HOOK_DENIAL_KEYS: usize = 1_024;

/// One refusal of a hook gate, handed to the S1 writer after its answer: IDs and code names only (SEAM-18 condition 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookDenial {
    /// The owning tenant (the namespace stream's scope).
    pub tenant: [u8; 16],
    /// The namespace whose stream the record names.
    pub namespace: [u8; 16],
    /// The bucket of the refused request.
    pub bucket: [u8; 16],
    /// The hook's catalogue name: `put.admit` or `object.pre-publish`.
    pub hook: &'static str,
    /// The SEAM-20 code name the caller saw.
    pub code: &'static str,
    /// The refused request's `RequestId`.
    pub request_id: [u8; 16],
}

/// A fold key: a refusal's own (namespace, bucket, hook, code), or its hook's overflow key once the table is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HookDenialKey {
    /// The key a refusal takes while the table has room or already holds it.
    Own {
        /// The namespace.
        namespace: [u8; 16],
        /// The bucket.
        bucket: [u8; 16],
        /// The hook's catalogue name.
        hook: &'static str,
        /// The refusal's code name.
        code: &'static str,
    },
    /// A hook's overflow key: refusals of many keys, whose record names no namespace or bucket.
    Overflow {
        /// The hook's catalogue name.
        hook: &'static str,
    },
}

impl HookDenialKey {
    /// Whether this is a hook's overflow key.
    #[must_use]
    pub const fn is_overflow(&self) -> bool {
        matches!(self, Self::Overflow { .. })
    }
}

/// One record the fold asks to admit: the window's first refusal and the number of later ones folded into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookDenialRecord {
    /// The key.
    pub key: HookDenialKey,
    /// The first refusal the record counts (its `RequestId` is the envelope's).
    pub first: HookDenial,
    /// The later refusals folded into this record (saturating at `u32::MAX`).
    pub suppressed: u32,
}

#[derive(Debug)]
struct Entry {
    window_start_ms: u64,
    first: HookDenial,
    /// Refusals counted, including `first`; at least 1.
    count: u64,
}

impl Entry {
    fn record(&self, key: HookDenialKey) -> HookDenialRecord {
        HookDenialRecord {
            key,
            first: self.first,
            suppressed: u32::try_from(self.count.saturating_sub(1)).unwrap_or(u32::MAX),
        }
    }
}

/// The `ext.hook.denied` fold table (module doc).
#[derive(Debug, Default)]
pub struct HookDenialFold {
    entries: HashMap<HookDenialKey, Entry>,
    own: usize,
}

impl HookDenialFold {
    /// An empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The keys held now, overflow keys included.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the table holds no key.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The key `d` takes: its own while the table has room or already holds it, else its hook's overflow key.
    fn key_for(&self, d: &HookDenial) -> HookDenialKey {
        let own = HookDenialKey::Own {
            namespace: d.namespace,
            bucket: d.bucket,
            hook: d.hook,
            code: d.code,
        };
        if self.own < HOOK_DENIAL_KEYS || self.entries.contains_key(&own) {
            own
        } else {
            HookDenialKey::Overflow { hook: d.hook }
        }
    }

    fn insert(&mut self, key: HookDenialKey, e: Entry) {
        if self.entries.insert(key, e).is_none() && !key.is_overflow() {
            self.own = self.own.saturating_add(1);
        }
    }

    fn remove(&mut self, key: &HookDenialKey) -> Option<Entry> {
        let e = self.entries.remove(key)?;
        if !key.is_overflow() {
            self.own = self.own.saturating_sub(1);
        }
        Some(e)
    }

    /// One refusal at `now_ms` (monotonic): the record of the key's ended window when this refusal opens the next one
    /// (the window-end tick had not yet written it), else nothing: the refusal is counted.
    pub fn observe(&mut self, now_ms: u64, d: HookDenial) -> Vec<HookDenialRecord> {
        let key = self.key_for(&d);
        let fresh = Entry {
            window_start_ms: now_ms,
            first: d,
            count: 1,
        };
        match self.entries.get_mut(&key) {
            Some(e) if now_ms < e.window_start_ms.saturating_add(FOLD_WINDOW_MS) => {
                e.count = e.count.saturating_add(1);
                Vec::new()
            }
            Some(e) => {
                let ended = e.record(key);
                *e = fresh;
                vec![ended]
            }
            None => {
                self.insert(key, fresh);
                Vec::new()
            }
        }
    }

    /// The records of every window ended at `now_ms`; their keys leave the table.
    pub fn tick(&mut self, now_ms: u64) -> Vec<HookDenialRecord> {
        let ended: Vec<HookDenialKey> = self
            .entries
            .iter()
            .filter(|(_, e)| now_ms >= e.window_start_ms.saturating_add(FOLD_WINDOW_MS))
            .map(|(k, _)| *k)
            .collect();
        ended
            .into_iter()
            .filter_map(|k| self.remove(&k).map(|e| e.record(k)))
            .collect()
    }

    /// Every outstanding record, for a clean stop; the table is left empty.
    pub fn drain(&mut self) -> Vec<HookDenialRecord> {
        self.own = 0;
        self.entries.drain().map(|(k, e)| e.record(k)).collect()
    }

    /// `count` refusals (at least 1) a full admission queue refused, the first of them `first`: counted into the key
    /// they would have taken, so its next record writes them.
    pub fn lost(&mut self, now_ms: u64, first: HookDenial, count: u64) {
        let key = self.key_for(&first);
        self.add(key, first, count.max(1), now_ms, false);
    }

    /// A record that was not admitted (an unavailable or read-only spool, the reserve tier, a failed write): its
    /// refusals return to its key, so the key's next record writes them (none is dropped without a count).
    pub fn restore(&mut self, r: HookDenialRecord, now_ms: u64) {
        let count = u64::from(r.suppressed).saturating_add(1);
        self.add(r.key, r.first, count, now_ms, true);
    }

    /// Counts `count` refusals into `key`; `older` (a restored record) makes `first` the key's first refusal.
    fn add(&mut self, key: HookDenialKey, first: HookDenial, count: u64, now_ms: u64, older: bool) {
        match self.entries.get_mut(&key) {
            Some(e) => {
                if older {
                    e.first = first;
                }
                e.count = e.count.saturating_add(count);
            }
            None => self.insert(
                key,
                Entry {
                    window_start_ms: now_ms,
                    first,
                    count,
                },
            ),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn denial(bucket: u8, code: &'static str, req: u8) -> HookDenial {
        HookDenial {
            tenant: [0x71; 16],
            namespace: [0x4E; 16],
            bucket: [bucket; 16],
            hook: "put.admit",
            code,
            request_id: [req; 16],
        }
    }

    /// DENY: N refusals of one key in a window give exactly one record, written at the window's end, naming the first
    /// refusal with `suppressed = N - 1`; nothing is written before the window ends.
    #[test]
    fn n_refusals_in_a_window_are_one_record_with_suppressed_n_minus_1() {
        let mut f = HookDenialFold::new();
        for i in 0..5u8 {
            assert!(
                f.observe(u64::from(i) * 1_000, denial(1, "EXT_HOOK_DENIED", i))
                    .is_empty()
            );
        }
        assert!(f.tick(FOLD_WINDOW_MS - 1).is_empty(), "the window is open");
        let recs = f.tick(FOLD_WINDOW_MS);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].suppressed, 4);
        assert_eq!(recs[0].first.request_id, [0; 16], "the first refusal");
        assert!(f.is_empty(), "the key leaves the table");
        // one refusal alone: one record, suppressed 0
        f.observe(100_000, denial(1, "EXT_HOOK_DENIED", 9));
        let one = f.tick(100_000 + FOLD_WINDOW_MS);
        assert_eq!((one.len(), one[0].suppressed), (1, 0));
    }

    /// Each (bucket, code) is its own key; the key's next refusal after its window writes the ended window first.
    #[test]
    fn keys_are_separate_and_a_late_refusal_flushes_the_ended_window() {
        let mut f = HookDenialFold::new();
        f.observe(0, denial(1, "EXT_HOOK_DENIED", 1));
        f.observe(1, denial(2, "EXT_HOOK_DENIED", 2));
        f.observe(2, denial(1, "EXT_GATE_INDETERMINATE", 3));
        f.observe(3, denial(1, "EXT_HOOK_DENIED", 4));
        assert_eq!(f.len(), 3);
        let late = f.observe(FOLD_WINDOW_MS + 5, denial(1, "EXT_HOOK_DENIED", 5));
        assert_eq!(late.len(), 1);
        assert_eq!((late[0].first.request_id, late[0].suppressed), ([1; 16], 1));
        // the late refusal opened a new window of its own
        let at_end = f.tick(2 * FOLD_WINDOW_MS + 5);
        let mine = at_end
            .iter()
            .find(|r| r.first.request_id == [5; 16])
            .unwrap();
        assert_eq!(mine.suppressed, 0);
    }

    /// DENY: the table holds at most HOOK_DENIAL_KEYS own keys; the next new key's refusals go to the hook's overflow
    /// key, whose record counts them all (never silent), and an own key already held keeps taking its refusals.
    #[test]
    fn a_full_table_counts_new_keys_into_the_hook_s_overflow_key() {
        let mut f = HookDenialFold::new();
        for i in 0..HOOK_DENIAL_KEYS {
            let mut d = denial(0, "EXT_HOOK_DENIED", 0);
            d.bucket[..8].copy_from_slice(&(i as u64).to_le_bytes());
            f.observe(0, d);
        }
        assert_eq!(f.len(), HOOK_DENIAL_KEYS);
        f.observe(1, denial(0xEE, "EXT_HOOK_DENIED", 1));
        f.observe(2, denial(0xEF, "EXT_HOOK_DENIED", 2));
        f.observe(3, denial(0, "EXT_HOOK_DENIED", 3));
        assert_eq!(f.len(), HOOK_DENIAL_KEYS + 1, "one overflow key");
        let recs = f.tick(FOLD_WINDOW_MS + 3);
        let over: Vec<_> = recs.iter().filter(|r| r.key.is_overflow()).collect();
        assert_eq!(over.len(), 1);
        assert_eq!(over[0].suppressed, 1, "two refusals of two new keys");
        assert_eq!(over[0].first.request_id, [1; 16]);
        let held = recs
            .iter()
            .find(|r| r.first.bucket == [0; 16] && !r.key.is_overflow())
            .unwrap();
        assert_eq!(held.suppressed, 1, "the held key took its own refusal");
        assert!(f.is_empty());
    }

    /// Visible loss: a record not admitted returns its whole count to its key, and occurrences a full queue refused
    /// are counted in; the key's next record writes them all, the oldest first.
    #[test]
    fn a_restored_record_and_lost_occurrences_are_written_by_the_next_record() {
        let mut f = HookDenialFold::new();
        f.observe(0, denial(1, "EXT_HOOK_DENIED", 1));
        f.observe(1, denial(1, "EXT_HOOK_DENIED", 2));
        let recs = f.tick(FOLD_WINDOW_MS);
        assert_eq!(recs[0].suppressed, 1);
        f.restore(recs[0], FOLD_WINDOW_MS);
        f.lost(FOLD_WINDOW_MS + 1, denial(1, "EXT_HOOK_DENIED", 7), 3);
        let again = f.drain();
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].suppressed, 4, "2 restored + 3 lost = 5 refusals");
        assert_eq!(
            again[0].first.request_id, [1; 16],
            "the restored record's first"
        );
        assert!(f.is_empty());
    }
}
