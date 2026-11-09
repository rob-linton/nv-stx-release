//! The replay ring of one (tenant, namespace) scope (SEAM-18 §3.21, ruling R3): closed views in seq order, capped by
//! a count of intervals (60 s at 1 Hz) and by bytes (4 MiB), whichever is reached first. The oldest entry goes first;
//! the newest always stays. The ring knows the highest seq it ever dropped, so a cursor whose next entry was dropped
//! is told `expired` instead of being resumed past a hole.
//!
//! The module is `replay`, not `ring`: `cargo xtask check-deps` reads a `ring::` path as a call into the banned
//! `ring` crate (SEAM-01 INV-WS-11).

use std::collections::VecDeque;
use std::sync::Arc;

use super::interval::View;

/// One retained view and its encoded size.
#[derive(Clone, Debug)]
struct Slot {
    view: Arc<View>,
    bytes: usize,
}

/// The replay ring of one scope.
#[derive(Debug)]
pub struct Ring {
    slots: VecDeque<Slot>,
    bytes: usize,
    max_entries: u64,
    max_bytes: usize,
    evicted_through: Option<u64>,
    evicted: u64,
}

impl Ring {
    /// An empty ring holding at most `max_entries` consecutive intervals and `max_bytes` encoded bytes.
    #[must_use]
    pub fn new(max_entries: u64, max_bytes: usize) -> Self {
        Self {
            slots: VecDeque::new(),
            bytes: 0,
            max_entries: max_entries.max(1),
            max_bytes,
            evicted_through: None,
            evicted: 0,
        }
    }

    /// Appends the view of the next closed interval (seqs only grow) and drops the oldest entries over either cap.
    pub fn push(&mut self, view: View) {
        let bytes = view.encoded_len();
        let seq = view.seq;
        self.bytes = self.bytes.saturating_add(bytes);
        self.slots.push_back(Slot {
            view: Arc::new(view),
            bytes,
        });
        // SEAM-18 INV-TEL-26: eviction drops the oldest entry and records it, so a cursor behind it gets a reset,
        // never a silent skip
        while self.slots.len() > 1 {
            let Some(front) = self.slots.front() else {
                break;
            };
            let too_old = seq.saturating_sub(front.view.seq) >= self.max_entries;
            if !too_old && self.bytes <= self.max_bytes {
                break;
            }
            if let Some(gone) = self.slots.pop_front() {
                self.bytes = self.bytes.saturating_sub(gone.bytes);
                self.evicted = self.evicted.saturating_add(1);
                self.evicted_through = Some(
                    self.evicted_through
                        .map_or(gone.view.seq, |e| e.max(gone.view.seq)),
                );
            }
        }
    }

    /// Records that every interval up to `through` that the ring does not hold is gone: the baseline skipped them
    /// without views, so a cursor at or below `through` resets as expired.
    pub fn mark_skipped(&mut self, through: u64) {
        self.evicted_through = Some(self.evicted_through.map_or(through, |e| e.max(through)));
    }

    /// The `[from_seq, to_seq]` the ring actually holds; `None` when empty.
    #[must_use]
    pub fn range(&self) -> Option<(u64, u64)> {
        match (self.slots.front(), self.slots.back()) {
            (Some(f), Some(b)) => Some((f.view.seq, b.view.seq)),
            _ => None,
        }
    }

    /// The highest seq ever dropped from this ring.
    #[must_use]
    pub fn evicted_through(&self) -> Option<u64> {
        self.evicted_through
    }

    /// How many entries were dropped.
    #[must_use]
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// The encoded bytes held.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// The retained views whose seq is `from` or more, oldest first.
    #[must_use]
    pub fn since(&self, from: u64) -> Vec<Arc<View>> {
        self.slots
            .iter()
            .filter(|s| s.view.seq >= from)
            .map(|s| Arc::clone(&s.view))
            .collect()
    }
}
