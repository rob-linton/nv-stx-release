//! The development verifier's revocation feed (SEAM-13 §3.16; WP-D3-17 task 2, S4.17 slice (a)).
//!
//! One [`FeedLog`] per process, behind the same lock as every decision generation it draws, so that a
//! re-admission's revocation entry and its new decision are one step: the generation is drawn, the entry's room is
//! checked, the decision is signed, then the entry is appended, all under the lock, and the decision bytes leave only
//! after it is released. A refusal in between leaves neither.
//!
//! **Generations survive a restart.** Every decision and feed generation is drawn from the issue time in
//! milliseconds, strictly increasing within the process, never a counter from 1. A `Service { node, role,
//! below_generation }` entry therefore also covers lineages issued before a restart (their generations are lower), and a
//! consumer that held the old feed never sees the generation go back.
//!
//! **Crash residual (no journal yet, OD-ID-03).** The log is memory only. A restart loses the entries already
//! published: a consumer that applied them keeps them (`RevocationView` never removes an entry), but a fresh consumer's
//! snapshot misses them until the decisions they revoked expire (72 h at most, `decision::ttl`) or the next re-admission of that
//! `(node, role)` revokes them again. A crash never leaves a `(node, role)` with no live lineage: the old decision stays
//! valid until a new one exists.

use std::collections::VecDeque;

use nv_stx_identity::revocation::{MAX_ENTRIES, RevocationEntry, RevocationFeed, Subject};

/// Deltas kept for `WatchRevocations`; a watch from before them gets a snapshot.
pub(crate) const RETAINED: usize = 256;

/// The feed's state and the process's generation clock.
pub(crate) struct FeedLog {
    trust_domain: String,
    cluster_id: [u8; 16],
    /// The highest generation drawn (decisions and feed alike).
    clock: u64,
    /// The feed's generation.
    generation: u64,
    /// The snapshot set: the newest entry per subject key.
    current: Vec<RevocationEntry>,
    /// The entries in force since `floor`, in generation order.
    log: VecDeque<RevocationEntry>,
    /// A delta from any generation at or above this is complete.
    floor: u64,
}

/// Two entries with one key: the newer replaces the older in the snapshot (a `Service` entry's `below_generation`
/// only grows for one `(node, role, qualifier)`).
fn same_key(a: &Subject, b: &Subject) -> bool {
    match (a, b) {
        (
            Subject::Service {
                node_id: n1,
                role: r1,
                qualifier: q1,
                ..
            },
            Subject::Service {
                node_id: n2,
                role: r2,
                qualifier: q2,
                ..
            },
        ) => n1 == n2 && r1 == r2 && q1 == q2,
        _ => false,
    }
}

impl FeedLog {
    /// A feed with no entries, at a generation drawn from `now_ms`.
    pub(crate) fn new(trust_domain: &str, cluster_id: [u8; 16], now_ms: u64) -> Self {
        let g = now_ms.max(1);
        Self {
            trust_domain: trust_domain.to_owned(),
            cluster_id,
            clock: g,
            generation: g,
            current: Vec::new(),
            log: VecDeque::new(),
            floor: g,
        }
    }

    /// A generation above every one drawn before and at least `now_ms`.
    pub(crate) fn draw(&mut self, now_ms: u64) -> u64 {
        self.clock = now_ms.max(self.clock.saturating_add(1));
        self.clock
    }

    /// Whether [`FeedLog::append`] of an entry with `subject` will succeed (checked before the decision is signed).
    pub(crate) fn has_room(&self, subject: &Subject) -> bool {
        self.current.len() < MAX_ENTRIES
            || self.current.iter().any(|e| same_key(&e.subject, subject))
    }

    /// Append `e`, in force from its `effective_generation` (a generation [`FeedLog::draw`] gave, above the feed's).
    /// The caller checked [`FeedLog::has_room`] under the same lock.
    pub(crate) fn append(&mut self, e: RevocationEntry) {
        self.generation = e.effective_generation;
        match self
            .current
            .iter_mut()
            .find(|c| same_key(&c.subject, &e.subject))
        {
            Some(c) => *c = e.clone(),
            None => self.current.push(e.clone()),
        }
        self.log.push_back(e);
        if self.log.len() > RETAINED
            && let Some(old) = self.log.pop_front()
        {
            self.floor = old.effective_generation;
        }
    }

    /// Whether an entry in force revokes `node` under `MK` key epoch `key_epoch`, or its device `lineage` (S4.17: the
    /// `MK` feed gate, and no new device decision in a revoked lineage). A `Node` entry counts at that epoch (its
    /// `below_key_epoch` bound, if any, above it); a `DeviceDecision` entry naming the lineage counts whatever its
    /// `below_generation` (the session carries no generation: fail closed, as `RevocationView::revokes_leaf`).
    pub(crate) fn revokes_node(&self, node: &[u8; 16], key_epoch: u64, lineage: &[u8; 16]) -> bool {
        self.current.iter().any(|e| match &e.subject {
            Subject::Node {
                node_id,
                below_key_epoch,
            } => node_id == node && below_key_epoch.is_none_or(|b| key_epoch < b),
            Subject::DeviceDecision { admission_id, .. } => admission_id == lineage,
            Subject::Service { .. } | Subject::Certificate { .. } => false,
        })
    }

    /// The feed's generation.
    #[cfg(test)]
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// Test only: appends `subject` at a freshly drawn generation (the hooks below).
    #[cfg(test)]
    fn test_append(&mut self, subject: Subject, now_ms: u64) {
        let g = self.draw(now_ms);
        self.append(RevocationEntry {
            id: [0xA7; 16],
            subject,
            // no verifier route revokes yet: the only registered reason code
            reason: nv_stx_identity::revocation::REASON_SUPERSEDED,
            effective_generation: g,
            effective_from_ms: now_ms,
            issued_by: [0xA7; 16],
        });
    }
}

/// WP-D3-17 L2a test-only revoke hook (`cfg(test)` only, never in a build): a `Node` entry for `node`, bounded below
/// `below_key_epoch` when given, as an administrator's revocation would append it once a route exists.
#[cfg(test)]
pub(crate) fn test_revoke_node(
    log: &mut FeedLog,
    node: &[u8; 16],
    below_key_epoch: Option<u64>,
    now_ms: u64,
) {
    log.test_append(
        Subject::Node {
            node_id: *node,
            below_key_epoch,
        },
        now_ms,
    );
}

/// The test-only hook's lineage twin: a `DeviceDecision` entry for device `lineage`, every generation below the next.
#[cfg(test)]
pub(crate) fn test_revoke_lineage(log: &mut FeedLog, lineage: &[u8; 16], now_ms: u64) {
    log.test_append(
        Subject::DeviceDecision {
            admission_id: *lineage,
            below_generation: u64::MAX,
        },
        now_ms,
    );
}

impl FeedLog {
    fn message(&self, base: u64, entries: Vec<RevocationEntry>, now_ms: u64) -> RevocationFeed {
        RevocationFeed {
            cluster_id: self.cluster_id,
            trust_domain: self.trust_domain.clone(),
            generation: self.generation,
            base_generation: base,
            issued_at_ms: now_ms,
            heartbeat: entries.is_empty(),
            entries,
            trust_bundle_generation: 1,
        }
    }

    /// The full snapshot (`base_generation` 0).
    pub(crate) fn snapshot(&self, now_ms: u64) -> RevocationFeed {
        self.message(0, self.current.clone(), now_ms)
    }

    /// What a consumer holding `from` needs next: a heartbeat at the held generation, a delta from it, or a snapshot
    /// when `from` is 0, ahead of the feed, or older than the retained deltas.
    pub(crate) fn since(&self, from: u64, now_ms: u64) -> RevocationFeed {
        if from == self.generation {
            return self.message(from, Vec::new(), now_ms);
        }
        if from == 0 || from < self.floor || from > self.generation {
            return self.snapshot(now_ms);
        }
        let entries = self
            .log
            .iter()
            .filter(|e| e.effective_generation > from)
            .cloned()
            .collect();
        self.message(from, entries, now_ms)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use nv_stx_identity::revocation::REASON_SUPERSEDED;

    fn svc(node: u8, role: u64, below: u64) -> RevocationEntry {
        RevocationEntry {
            id: [below as u8; 16],
            subject: Subject::Service {
                node_id: [node; 16],
                role,
                qualifier: None,
                below_generation: below,
            },
            reason: REASON_SUPERSEDED,
            effective_generation: below,
            effective_from_ms: below,
            issued_by: [0x4D; 16],
        }
    }

    #[test]
    fn generations_only_rise_and_follow_the_clock() {
        let mut f = FeedLog::new("dev-x", [1; 16], 1_000);
        assert_eq!(
            f.draw(500),
            1_001,
            "a clock step back never draws a lower generation"
        );
        assert_eq!(f.draw(5_000), 5_000);
        assert_eq!(f.draw(5_000), 5_001);
    }

    #[test]
    fn deltas_heartbeats_and_snapshots_follow_what_the_consumer_holds() {
        let mut f = FeedLog::new("dev-x", [1; 16], 1_000);
        let start = f.generation();
        let g1 = f.draw(2_000);
        f.append(svc(7, 5, g1));
        let g2 = f.draw(3_000);
        f.append(svc(7, 5, g2));
        // the snapshot holds the newest entry per (node, role)
        let s = f.snapshot(3_000);
        assert_eq!(
            (s.base_generation, s.generation, s.entries.len()),
            (0, g2, 1)
        );
        let d = f.since(start, 3_000);
        assert_eq!((d.base_generation, d.entries.len()), (start, 2));
        let d = f.since(g1, 3_000);
        assert_eq!((d.base_generation, d.entries.len()), (g1, 1));
        let h = f.since(g2, 3_000);
        assert!(h.heartbeat && h.base_generation == g2 && h.generation == g2);
        assert_eq!(f.since(0, 3_000).base_generation, 0);
        assert_eq!(
            f.since(g2 + 1, 3_000).base_generation,
            0,
            "ahead of the feed: a snapshot"
        );
    }

    #[test]
    fn a_full_snapshot_set_refuses_a_new_key_but_not_a_replacement() {
        let mut f = FeedLog::new("dev-x", [1; 16], 1);
        let mut first = None;
        for n in 0..MAX_ENTRIES {
            let g = f.draw(0);
            let mut e = svc(1, 5, g);
            if let Subject::Service { node_id, .. } = &mut e.subject {
                node_id[0] = u8::try_from(n % 256).unwrap();
                node_id[1] = u8::try_from(n / 256).unwrap();
            }
            assert!(f.has_room(&e.subject));
            first.get_or_insert_with(|| e.subject.clone());
            f.append(e);
        }
        let mut fresh = svc(1, 9, 0);
        if let Subject::Service { node_id, .. } = &mut fresh.subject {
            node_id[2] = 9;
        }
        assert!(!f.has_room(&fresh.subject));
        let first = first.unwrap();
        assert!(
            f.has_room(&first),
            "an existing (node, role) is replaced in place"
        );
        let g = f.draw(0);
        let mut again = svc(1, 5, g);
        again.subject = first;
        if let Subject::Service {
            below_generation, ..
        } = &mut again.subject
        {
            *below_generation = g;
        }
        f.append(again);
        // the oldest delta is no longer retained: a watch from before it gets a snapshot, one after it a delta
        assert_eq!(f.since(1, 0).base_generation, 0);
        assert_eq!(f.since(2, 0).base_generation, 2);
    }
}
