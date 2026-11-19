//! The S1 node spool's pure rules (SEAM-18 §3.7 "S1, the node protected spool", "Rejection folding", "Integrity
//! alarms"; §3.8 "The spool segment"; §3.9; nv-stx3's rulings D1-D4 of 10 November 2026). No I/O: the kernel's
//! `resources::audit` writer owns the files, this module owns the names, the boot choice, the rejection fold table and
//! the integrity-alarm dedupe table, so each rule has one statement.
//!
//! - Names: `s1-<boot:08x>-<created_seq:016x>.nvj` and its temporary `.tmp-s1-…nvj`, lowercase hex, nothing before
//!   or after ([`classify`]).
//! - Boot: `max(boot_seq, 1 + the highest boot on disk)`, at least 1; `None` past `u32::MAX` (fail closed).
//! - Folding: one record per (reason, verified peer) or (reason, listener) per 60 s window, the first at once and the
//!   rest as one summary; at most [`FOLD_KEYS_PER_LISTENER`] keys per listener plus one overflow key per (listener,
//!   reason) ([`RejectionFold`]).
//! - Dedupe: at most one admitted event per key per process lifetime, in an LRU of [`DEDUPE_ENTRIES`]; an occurrence
//!   that is not admitted is counted (`unadmitted`) and written by the key's first admitted event ([`Dedupe`]).
//! - Hook refusals (S3.7 task 4b): one `ext.hook.denied` record per (namespace, bucket, hook, code) per window, at its
//!   end, with the window's other refusals in `suppressed` ([`HookDenialFold`]).

mod hook_denial;
pub use hook_denial::{
    HOOK_DENIAL_KEYS, HookDenial, HookDenialFold, HookDenialKey, HookDenialRecord,
};

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;

/// The node spool's budget (§3.9 "(0.15) The node spool's budget is 256 MiB per node").
pub const SPOOL_BUDGET_BYTES: u64 = 256 << 20;
/// The rejection fold window (§3.7 "Rejection folding": 60 s on the node's monotonic clock), in milliseconds.
pub const FOLD_WINDOW_MS: u64 = 60_000;
/// The fold table's keys per listener before the overflow keys take a rejection (§3.7 "Bound").
pub const FOLD_KEYS_PER_LISTENER: usize = 1_024;
/// The integrity-alarm dedupe LRU (nv-stx3's ruling D4: 1,024 entries per process).
pub const DEDUPE_ENTRIES: usize = 1_024;

const SEGMENT_PREFIX: &str = "s1-";
const SEGMENT_SUFFIX: &str = ".nvj";
const TEMP_PREFIX: &str = ".tmp-";

/// The segment file name of `boot` whose header frame has seq `created_seq` (§3.8 "Names").
#[must_use]
pub fn segment_name(boot: u32, created_seq: u64) -> String {
    format!("{SEGMENT_PREFIX}{boot:08x}-{created_seq:016x}{SEGMENT_SUFFIX}")
}

/// The temporary name a segment is created under before it is linked into place (§3.8 "Names", revision 3).
#[must_use]
pub fn temp_name(boot: u32, created_seq: u64) -> String {
    format!("{TEMP_PREFIX}{}", segment_name(boot, created_seq))
}

/// What a name in the spool directory is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpoolName {
    /// A segment.
    Segment {
        /// Its boot.
        boot: u32,
        /// Its header frame's seq.
        created_seq: u64,
    },
    /// A segment's temporary, a leftover of a crash during create.
    Temp {
        /// Its boot.
        boot: u32,
        /// Its header frame's seq.
        created_seq: u64,
    },
    /// Anything else, a near miss of either form included: corruption (`ReadOnly`), never unlinked.
    Other,
}

fn lower_hex(s: &str, digits: usize) -> Option<u64> {
    (s.len() == digits
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then(|| u64::from_str_radix(s, 16).ok())
    .flatten()
}

fn parse_segment(s: &str) -> Option<(u32, u64)> {
    let body = s
        .strip_prefix(SEGMENT_PREFIX)?
        .strip_suffix(SEGMENT_SUFFIX)?;
    let (boot, seq) = body.split_once('-')?;
    let boot = u32::try_from(lower_hex(boot, 8)?).ok()?;
    Some((boot, lower_hex(seq, 16)?))
}

/// Classifies one directory entry's name exactly: 8 and 16 lowercase hex digits, nothing before or after.
#[must_use]
pub fn classify(name: &[u8]) -> SpoolName {
    let Ok(s) = std::str::from_utf8(name) else {
        return SpoolName::Other;
    };
    if let Some(t) = s.strip_prefix(TEMP_PREFIX) {
        return parse_segment(t).map_or(SpoolName::Other, |(boot, created_seq)| SpoolName::Temp {
            boot,
            created_seq,
        });
    }
    parse_segment(s).map_or(SpoolName::Other, |(boot, created_seq)| SpoolName::Segment {
        boot,
        created_seq,
    })
}

/// The spool's boot at open (§3.7 S1 "Position", revision 2): `max(boot_seq, 1 + highest boot on disk)`, at least 1.
/// `None` when it would pass `u32::MAX`: the spool is then unavailable (fail closed), never wrapped.
#[must_use]
pub fn choose_boot(boot_seq: u32, highest_on_disk: Option<u32>) -> Option<u32> {
    let next_disk = match highest_on_disk {
        Some(h) => h.checked_add(1)?,
        None => 1,
    };
    Some(boot_seq.max(next_disk))
}

/// Who a rejection is folded by (§3.7 "Rejection folding", "Key").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FoldPeer {
    /// A peer that passed HELLO admission: its verified `NodeId`.
    Verified([u8; 16]),
    /// `forged_peer`: the local listener, never the claimed `NodeId`.
    Listener(u16),
    /// The listener's overflow key for this reason, once the table holds [`FOLD_KEYS_PER_LISTENER`] keys.
    Overflow(u16),
}

/// A fold key: the reason (the `RpcRejectReason` wire value) and the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FoldKey {
    /// `RpcRejectReason` as its wire value.
    pub reason: i32,
    /// The peer or listener.
    pub peer: FoldPeer,
}

/// One record the fold table asks to admit: `folded` rejections from `first` to `last`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoldRecord {
    /// The key.
    pub key: FoldKey,
    /// The listener the key's rejections arrived on.
    pub listener: u16,
    /// The verified `NodeId` of the first rejection the record counts (verified reasons); `None` for `forged_peer`.
    pub peer: Option<[u8; 16]>,
    /// The first counted `RequestId` (also the envelope's `request_id`).
    pub first: [u8; 16],
    /// The last counted `RequestId`.
    pub last: [u8; 16],
    /// How many rejections the record stands for, at least 1.
    pub folded: u64,
}

#[derive(Debug, Clone)]
struct Pending {
    peer: Option<[u8; 16]>,
    first: [u8; 16],
    last: [u8; 16],
    count: u64,
}

#[derive(Debug)]
struct FoldEntry {
    listener: u16,
    window_start_ms: u64,
    pending: Option<Pending>,
}

/// The emission-time rate limit of `rpc.request.rejected` (§3.7 "Rejection folding"): one record per key per window,
/// written at the first rejection; the rest of the window as one summary at the window-end [`tick`](Self::tick), the
/// key's next rejection after the window (before that rejection's own record), or a clean stop ([`drain`](Self::drain)).
/// A record that is not admitted goes back with [`restore`](Self::restore), so its count is written by the key's next
/// record: none is dropped without being counted.
#[derive(Debug, Default)]
pub struct RejectionFold {
    entries: HashMap<FoldKey, FoldEntry>,
    per_listener: HashMap<u16, usize>,
}

impl RejectionFold {
    /// An empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The key a rejection takes: its own while the listener's table has room or already holds it, else the
    /// listener's overflow key for its reason.
    fn key_for(&self, listener: u16, reason: i32, peer: FoldPeer) -> FoldKey {
        let own = FoldKey { reason, peer };
        let full = self.per_listener.get(&listener).copied().unwrap_or(0) >= FOLD_KEYS_PER_LISTENER;
        if self.entries.contains_key(&own) || !full {
            own
        } else {
            FoldKey {
                reason,
                peer: FoldPeer::Overflow(listener),
            }
        }
    }

    fn insert(&mut self, key: FoldKey, listener: u16, now_ms: u64) {
        if !matches!(key.peer, FoldPeer::Overflow(_)) {
            let n = self.per_listener.entry(listener).or_insert(0);
            *n = n.saturating_add(1);
        }
        self.entries.insert(
            key,
            FoldEntry {
                listener,
                window_start_ms: now_ms,
                pending: None,
            },
        );
    }

    fn remove(&mut self, key: &FoldKey) {
        if let Some(e) = self.entries.remove(key)
            && !matches!(key.peer, FoldPeer::Overflow(_))
            && let Some(n) = self.per_listener.get_mut(&e.listener)
        {
            *n = n.saturating_sub(1);
        }
    }

    fn summary(key: FoldKey, e: &mut FoldEntry) -> Option<FoldRecord> {
        e.pending.take().map(|p| FoldRecord {
            key,
            listener: e.listener,
            peer: p.peer,
            first: p.first,
            last: p.last,
            folded: p.count,
        })
    }

    /// One rejection at `now_ms` (monotonic) on `listener`: the records to admit now, in order (a summary of the
    /// key's earlier window, then this rejection's first-in-window record), or none when it is counted.
    pub fn observe(
        &mut self,
        now_ms: u64,
        listener: u16,
        reason: i32,
        peer: FoldPeer,
        verified: Option<[u8; 16]>,
        request_id: [u8; 16],
    ) -> Vec<FoldRecord> {
        let key = self.key_for(listener, reason, peer);
        let mut out = Vec::new();
        let in_window = self
            .entries
            .get(&key)
            .is_some_and(|e| now_ms < e.window_start_ms.saturating_add(FOLD_WINDOW_MS));
        if in_window {
            if let Some(e) = self.entries.get_mut(&key) {
                match e.pending.as_mut() {
                    Some(p) => {
                        p.last = request_id;
                        p.count = p.count.saturating_add(1);
                    }
                    None => {
                        e.pending = Some(Pending {
                            peer: verified,
                            first: request_id,
                            last: request_id,
                            count: 1,
                        });
                    }
                }
            }
            return out;
        }
        match self.entries.get_mut(&key) {
            Some(e) => {
                if let Some(s) = Self::summary(key, e) {
                    out.push(s);
                }
                e.window_start_ms = now_ms;
            }
            None => self.insert(key, listener, now_ms),
        }
        out.push(FoldRecord {
            key,
            listener,
            peer: verified,
            first: request_id,
            last: request_id,
            folded: 1,
        });
        out
    }

    /// The window-end summaries due at `now_ms`; a key whose window ended with nothing pending leaves the table.
    pub fn tick(&mut self, now_ms: u64) -> Vec<FoldRecord> {
        let ended: Vec<FoldKey> = self
            .entries
            .iter()
            .filter(|(_, e)| now_ms >= e.window_start_ms.saturating_add(FOLD_WINDOW_MS))
            .map(|(k, _)| *k)
            .collect();
        let mut out = Vec::new();
        for key in ended {
            if let Some(e) = self.entries.get_mut(&key) {
                match Self::summary(key, e) {
                    // the summary is written now; the key keeps its slot until its next quiet tick
                    Some(s) => out.push(s),
                    None => self.remove(&key),
                }
            }
        }
        out
    }

    /// Every outstanding count, for a clean stop.
    pub fn drain(&mut self) -> Vec<FoldRecord> {
        let keys: Vec<FoldKey> = self.entries.keys().copied().collect();
        let mut out = Vec::new();
        for key in keys {
            if let Some(e) = self.entries.get_mut(&key)
                && let Some(s) = Self::summary(key, e)
            {
                out.push(s);
            }
        }
        out
    }

    /// `count` rejections a full admission queue refused (§3.7 "Visible loss"), from `first` to `last`: counted into
    /// the key they would have taken, so its next admitted record writes them as `folded`. Returns that key.
    #[allow(
        clippy::too_many_arguments,
        reason = "one occurrence's fields, as observe takes them, plus the count"
    )]
    pub fn lost(
        &mut self,
        now_ms: u64,
        listener: u16,
        reason: i32,
        peer: FoldPeer,
        verified: Option<[u8; 16]>,
        first: [u8; 16],
        last: [u8; 16],
        count: u64,
    ) -> FoldKey {
        let key = self.key_for(listener, reason, peer);
        self.restore(
            FoldRecord {
                key,
                listener,
                peer: verified,
                first,
                last,
                folded: count,
            },
            now_ms,
        );
        key
    }

    /// A record that was not admitted (reserve tier, a full queue, a failed write): its count returns to the key's
    /// pending count, so the key's next admitted record writes it (§3.9 "(0.15) Rejection records").
    pub fn restore(&mut self, r: FoldRecord, now_ms: u64) {
        if !self.entries.contains_key(&r.key) {
            self.insert(r.key, r.listener, now_ms);
        }
        if let Some(e) = self.entries.get_mut(&r.key) {
            match e.pending.as_mut() {
                // the restored record is the older one: its first stays first
                Some(p) => {
                    p.first = r.first;
                    p.peer = r.peer.or(p.peer);
                    p.count = p.count.saturating_add(r.folded);
                }
                None => {
                    e.pending = Some(Pending {
                        peer: r.peer,
                        first: r.first,
                        last: r.last,
                        count: r.folded,
                    });
                }
            }
        }
    }
}

/// What to do with an integrity-alarm occurrence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DedupeDecision {
    /// Admit it, carrying `unadmitted`: the key's occurrences not admitted since its last admitted event.
    Admit {
        /// The visible-loss count to write.
        unadmitted: u32,
    },
    /// The key already has an admitted event in this process: nothing is written.
    Suppress,
}

#[derive(Debug, Clone, Copy, Default)]
struct DedupeEntry {
    admitted: bool,
    /// An occurrence was let through and its append has not answered yet.
    pending: bool,
    unadmitted: u32,
}

/// The integrity alarms' dedupe set (§3.6 "Dedupe", §3.7 "Visible loss"; ruling D4): at most one admitted event per
/// key per process lifetime, unless the entry is evicted (LRU, [`DEDUPE_ENTRIES`]). An occurrence that is not admitted
/// does not consume the entry: it is counted, and the count is written by the key's first admitted event.
#[derive(Debug)]
pub struct Dedupe<K> {
    entries: HashMap<K, DedupeEntry>,
    order: VecDeque<K>,
    cap: usize,
}

impl<K: Eq + Hash + Clone> Dedupe<K> {
    /// An empty set of at most `cap` entries.
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
        }
    }

    fn touch(&mut self, k: &K) {
        if let Some(i) = self.order.iter().position(|x| x == k) {
            self.order.remove(i);
        }
        self.order.push_back(k.clone());
        while self.order.len() > self.cap {
            if let Some(old) = self.order.pop_front() {
                self.entries.remove(&old);
            }
        }
    }

    /// One occurrence of `k`. Suppressed when `k` has an admitted event, or one in flight (let through and not yet
    /// answered by [`admitted`](Self::admitted) or [`not_admitted`](Self::not_admitted)).
    pub fn occur(&mut self, k: &K) -> DedupeDecision {
        let mut e = self.entries.get(k).copied().unwrap_or_default();
        let decision = if e.admitted || e.pending {
            DedupeDecision::Suppress
        } else {
            e.pending = true;
            DedupeDecision::Admit {
                unadmitted: e.unadmitted,
            }
        };
        self.entries.insert(k.clone(), e);
        self.touch(k);
        decision
    }

    /// Reserve relief: lets `k` through again with its count when it has neither an admitted event nor one in
    /// flight; `None` otherwise (also when the entry was evicted).
    pub fn retry(&mut self, k: &K) -> Option<u32> {
        let e = self.entries.get_mut(k)?;
        if e.admitted || e.pending {
            return None;
        }
        e.pending = true;
        Some(e.unadmitted)
    }

    /// `k`'s event was admitted: later occurrences are suppressed and the count is spent.
    pub fn admitted(&mut self, k: &K) {
        if let Some(e) = self.entries.get_mut(k) {
            e.admitted = true;
            e.pending = false;
            e.unadmitted = 0;
        }
    }

    /// `k`'s occurrence was not admitted: counted, the entry kept for the next occurrence or reserve relief.
    pub fn not_admitted(&mut self, k: &K) {
        let e = self.entries.entry(k.clone()).or_default();
        e.pending = false;
        e.unadmitted = e.unadmitted.saturating_add(1);
        self.touch(k);
    }

    /// `n` occurrences of `k` a full admission queue refused (§3.7 "Visible loss"): counted, and written by `k`'s
    /// first admitted event. An event in flight is left in flight.
    pub fn lost(&mut self, k: &K, n: u32) {
        let e = self.entries.entry(k.clone()).or_default();
        e.unadmitted = e.unadmitted.saturating_add(n);
        self.touch(k);
    }

    /// The count `k` holds now (0 when it holds none).
    #[must_use]
    pub fn unadmitted(&self, k: &K) -> u32 {
        self.entries.get(k).map_or(0, |e| e.unadmitted)
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;

    #[test]
    fn names_are_exact_lowercase_hex() {
        assert_eq!(segment_name(3, 1), "s1-00000003-0000000000000001.nvj");
        assert_eq!(temp_name(3, 1), ".tmp-s1-00000003-0000000000000001.nvj");
        assert_eq!(
            classify(b"s1-0000000a-00000000000000ff.nvj"),
            SpoolName::Segment {
                boot: 10,
                created_seq: 255
            }
        );
        assert_eq!(
            classify(b".tmp-s1-00000003-0000000000000001.nvj"),
            SpoolName::Temp {
                boot: 3,
                created_seq: 1
            }
        );
        // near misses are corruption, never a segment or a temporary
        for n in [
            "s1-0000000A-00000000000000ff.nvj",
            "s1-000000a-00000000000000ff.nvj",
            "s1-0000000a-00000000000000ff.nvj.1",
            "xs1-0000000a-00000000000000ff.nvj",
            ".tmp-s1-0000000a-00000000000000f.nvj",
            "stage-meter.v1.jsonl",
            "s1-+000000a-00000000000000ff.nvj",
        ] {
            assert_eq!(classify(n.as_bytes()), SpoolName::Other, "{n}");
        }
    }

    #[test]
    fn the_boot_never_reuses_a_position() {
        assert_eq!(choose_boot(0, None), Some(1));
        assert_eq!(choose_boot(5, None), Some(5));
        // a reset boot-seq below what the disk holds: the disk wins
        assert_eq!(choose_boot(1, Some(7)), Some(8));
        assert_eq!(choose_boot(9, Some(7)), Some(9));
        assert_eq!(choose_boot(0, Some(u32::MAX)), None);
    }

    const P: [u8; 16] = [7; 16];
    fn req(n: u8) -> [u8; 16] {
        [n; 16]
    }

    /// §3.7 "Rejection folding": the first at once, 59 more counted, the summary at the window-end tick with no
    /// further rejection, the first and last RequestId it covers.
    #[test]
    fn a_window_writes_one_first_record_and_one_summary() {
        let mut f = RejectionFold::new();
        let peer = FoldPeer::Verified(P);
        let first = f.observe(0, 1, 1, peer, Some(P), req(1));
        assert_eq!(first.len(), 1);
        assert_eq!(
            (first[0].folded, first[0].first, first[0].last),
            (1, req(1), req(1))
        );
        for i in 2..=60u8 {
            assert!(
                f.observe(u64::from(i), 1, 1, peer, Some(P), req(i))
                    .is_empty()
            );
        }
        assert!(f.tick(59_999).is_empty());
        let s = f.tick(60_000);
        assert_eq!(s.len(), 1);
        assert_eq!((s[0].folded, s[0].first, s[0].last), (59, req(2), req(60)));
        // a quiet window frees the key's slot
        assert!(f.tick(120_000).is_empty());
        assert!(f.entries.is_empty());
    }

    #[test]
    fn the_next_rejection_after_the_window_writes_the_summary_first() {
        let mut f = RejectionFold::new();
        let peer = FoldPeer::Verified(P);
        f.observe(0, 1, 1, peer, Some(P), req(1));
        f.observe(10, 1, 1, peer, Some(P), req(2));
        let out = f.observe(70_000, 1, 1, peer, Some(P), req(3));
        assert_eq!(out.len(), 2);
        assert_eq!((out[0].folded, out[0].first), (1, req(2)));
        assert_eq!((out[1].folded, out[1].first), (1, req(3)));
    }

    #[test]
    fn a_full_table_folds_into_one_overflow_key_per_reason() {
        let mut f = RejectionFold::new();
        let mut written = 0;
        for i in 0..1_100u32 {
            let mut node = [0u8; 16];
            node[..4].copy_from_slice(&i.to_be_bytes());
            written += f
                .observe(0, 9, 2, FoldPeer::Verified(node), Some(node), req(1))
                .len();
        }
        // 1,024 own keys, then one overflow key's first record; the other 75 counted
        assert_eq!(written, 1_025);
        assert_eq!(f.entries.len(), 1_025);
        assert!(f.entries.contains_key(&FoldKey {
            reason: 2,
            peer: FoldPeer::Overflow(9)
        }));
        // a forged-peer spray on one listener is one key
        let mut g = RejectionFold::new();
        let n: usize = (0..1_000u32)
            .map(|_| {
                g.observe(0, 3, 5, FoldPeer::Listener(3), None, req(9))
                    .len()
            })
            .sum();
        assert_eq!(n, 1);
    }

    /// DENY: a record that was not admitted is never dropped: restored, its count rides on the key's next record.
    #[test]
    fn a_record_not_admitted_is_written_by_the_next_one() {
        let mut f = RejectionFold::new();
        let peer = FoldPeer::Verified(P);
        let r = f.observe(0, 1, 1, peer, Some(P), req(1)).remove(0);
        f.restore(r, 1);
        f.observe(2, 1, 1, peer, Some(P), req(2));
        let s = f.tick(60_000);
        assert_eq!((s[0].folded, s[0].first, s[0].last), (2, req(1), req(2)));
        let d = f.drain();
        assert!(d.is_empty());
    }

    #[test]
    fn dedupe_admits_once_and_counts_what_it_could_not_admit() {
        let mut d = Dedupe::new(2);
        let k = [1u8; 16];
        assert_eq!(d.occur(&k), DedupeDecision::Admit { unadmitted: 0 });
        d.not_admitted(&k);
        d.not_admitted(&k);
        assert_eq!(d.occur(&k), DedupeDecision::Admit { unadmitted: 2 });
        d.admitted(&k);
        assert_eq!(d.occur(&k), DedupeDecision::Suppress);
        // LRU: two more keys evict the first, which may then be written again (§3.7 "Loss")
        d.occur(&[2u8; 16]);
        d.occur(&[3u8; 16]);
        assert_eq!(d.occur(&k), DedupeDecision::Admit { unadmitted: 0 });
    }

    #[test]
    fn dedupe_suppresses_while_the_first_is_in_flight_and_retries_after_a_miss() {
        let mut d = Dedupe::new(4);
        let k = [7u8; 16];
        assert_eq!(d.occur(&k), DedupeDecision::Admit { unadmitted: 0 });
        // the same batch: the first is not appended yet, so the second is suppressed
        assert_eq!(d.occur(&k), DedupeDecision::Suppress);
        assert_eq!(d.retry(&k), None, "nothing to retry while one is in flight");
        d.not_admitted(&k);
        assert_eq!(d.retry(&k), Some(1));
        assert_eq!(d.retry(&k), None);
        d.admitted(&k);
        assert_eq!(d.occur(&k), DedupeDecision::Suppress);
        assert_eq!(d.retry(&k), None);
    }
}
