//! `nv-stx-cp-017-gc`: CP-017 provider (static); implements SEAM-16.
//!
//! WP-D0-13 task 6, basic CP-017 (MVP §10 L744: "CP-017 implements traversal, compaction and reclamation planning. Its
//! proposals name exact generations and do not grant deletion authority"). This basic slice holds the plan's input:
//! the versions storage handed over after an overwrite or a DELETE committed, each due once the conservative
//! reclamation delay has passed (SEAM-05 §3.23, default 1 hour). It deletes nothing and reads nothing: the kernel's
//! object engine (`nv_stx_object_io::pipeline::reclaim`) rechecks reachability and asks CP-014 for the scoped unlink.
//!
//! The queue lives in memory. A version handed over before a crash is not retired after it (the residual: a later
//! full mark, DEV-3), and a full queue drops what it cannot hold, counted, never blocking a PUT or a DELETE.
//!
//! S4.4 slice 1 (WP-D3-04 task 3): [`compaction`], the planner that picks which mostly-dead segments are compacted and
//! when (dead ratio, a per-pass segment budget, a byte rate). It proposes only.
#![forbid(unsafe_code)]

pub mod compaction;

use std::collections::VecDeque;

/// Superseded versions, oldest first, each with the time (milliseconds) from which it may be retired.
#[derive(Debug)]
pub struct ReclaimQueue<T> {
    pending: VecDeque<(u64, T)>,
    cap: usize,
    dropped: u64,
}

impl<T> ReclaimQueue<T> {
    /// An empty queue holding at most `cap` versions.
    pub fn new(cap: usize) -> Self {
        Self {
            pending: VecDeque::new(),
            cap,
            dropped: 0,
        }
    }

    /// Queues `item`, due at `due_ms`. A full queue drops it and returns `false`: reclamation is an optimisation of
    /// space, never a condition of a client's request.
    pub fn push(&mut self, due_ms: u64, item: T) -> bool {
        if self.pending.len() >= self.cap {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        self.pending.push_back((due_ms, item));
        true
    }

    /// Removes and returns every item due at `now_ms`, in the order queued. Items are queued with a constant delay, so
    /// they fall due in order; one queued with a later time stops the take.
    pub fn take_due(&mut self, now_ms: u64) -> Vec<T> {
        let mut out = Vec::new();
        while self.pending.front().is_some_and(|(due, _)| *due <= now_ms) {
            if let Some((_, item)) = self.pending.pop_front() {
                out.push(item);
            }
        }
        out
    }

    /// Versions waiting.
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// No version waiting.
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Versions dropped because the queue was full.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn items_fall_due_in_order_and_a_full_queue_drops_counted() {
        let mut q = ReclaimQueue::new(2);
        assert!(q.push(10, "a"));
        assert!(q.push(20, "b"));
        assert!(!q.push(30, "c"), "full: dropped, never blocking");
        assert_eq!(q.dropped(), 1);
        assert!(q.take_due(9).is_empty(), "nothing before its delay");
        assert_eq!(q.take_due(15), vec!["a"]);
        assert_eq!(q.take_due(100), vec!["b"]);
        assert!(q.is_empty());
    }
}
