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
//! **The journal (S5.4 slice 1, OD-ID-03 (a)).** With `serve --journal FILE` every entry is appended to the
//! [`crate::journal::Journal`] and synced **before** it enters the feed, so a published entry is on disk, and a
//! journal refusal leaves the feed (and the decision it would have accompanied) unchanged. At start
//! [`FeedLog::restore`] puts every journalled entry back in the snapshot set: a restarted member's
//! `GetRevocationSnapshot` and `WatchRevocations` serve everything it published before. The restored feed's
//! generation is at least every journalled entry's and its delta floor is that generation, so a watch from before the
//! restart gets a snapshot, never a delta with a gap.
//!
//! **The replicated journal (S5.4 slice 2).** With `serve --journal-raft DIR` the journal is
//! [`crate::journal::raft::ReplicatedJournal`] instead, under the same rule: an entry enters the feed only once it is
//! committed by a majority of the journal's members and applied (one member in development), and a refusal (no
//! quorum within the append timeout) leaves the feed unchanged. [`FeedLog::restore`] takes every committed entry, in
//! commit order.
//!
//! **Residuals.** Without a journal the log is memory only, as before: a restart loses the entries already
//! published (a consumer that applied them keeps them, `RevocationView` never removes an entry, but a fresh
//! consumer's snapshot misses them until the decisions they revoked expire, 72 h at most). A crash never leaves a
//! `(node, role)` with no live lineage. With a journal, decision generations drawn after the last journalled entry
//! are not journalled: a restart under a host clock that stepped back below them can draw a lower one (development
//! trust domain, host clock; SEAM-06 trusted time is owed).

use std::collections::VecDeque;

use nv_stx_identity::revocation::{MAX_ENTRIES, RevocationEntry, RevocationFeed, Subject};

use crate::journal::{FeedJournal, JournalError};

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
    /// (S5.4) Where every entry is made durable before it enters the feed; `None` without `--journal` or
    /// `--journal-raft`.
    journal: Option<FeedJournal>,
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
            journal: None,
        }
    }

    /// (S5.4) The feed over `journal`, holding the `entries` it returned at open, in append (commit) order (module
    /// docs, "The journal"): the snapshot set is every subject key's newest entry; the generation and the clock are at
    /// least `now_ms` and every entry's; no delta is retained, so a watch from before the restart gets a snapshot.
    pub(crate) fn restore(
        trust_domain: &str,
        cluster_id: [u8; 16],
        now_ms: u64,
        journal: impl Into<FeedJournal>,
        entries: Vec<RevocationEntry>,
    ) -> Self {
        let journal = journal.into();
        let mut f = Self::new(trust_domain, cluster_id, now_ms);
        for e in entries {
            f.clock = f.clock.max(e.effective_generation);
            f.put_current(e);
        }
        f.generation = f.clock;
        f.floor = f.clock;
        f.journal = Some(journal);
        f
    }

    /// Puts `e` in the snapshot set, replacing the entry of its subject key.
    fn put_current(&mut self, e: RevocationEntry) {
        match self
            .current
            .iter_mut()
            .find(|c| same_key(&c.subject, &e.subject))
        {
            Some(c) => *c = e,
            None => self.current.push(e),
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
    ///
    /// # Errors
    /// (S5.4) The journal's refusal: then nothing changed, and the caller releases nothing that needed the entry.
    pub(crate) fn append(&mut self, e: RevocationEntry) -> Result<(), JournalError> {
        // SEAM-13 INV-ID-10: an entry enters the feed only once it is on disk, so a restart never drops a revocation
        // this member published
        if let Some(j) = self.journal.as_mut() {
            j.append(&e)?;
        }
        self.generation = e.effective_generation;
        self.put_current(e.clone());
        self.log.push_back(e);
        if self.log.len() > RETAINED
            && let Some(old) = self.log.pop_front()
        {
            self.floor = old.effective_generation;
        }
        Ok(())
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

    /// (S5.4 P4) Whether `node` is quarantined: an entry in force revokes the node whole (a `Node` entry with no
    /// `below_key_epoch`: a replaced card's, SEAM-13 §3.22 step 1). No key epoch escapes it, so only a new `NodeId`
    /// (the card re-activated and associated as a new node) is admitted again.
    pub(crate) fn quarantines(&self, node: &[u8; 16]) -> bool {
        self.current.iter().any(|e| {
            matches!(&e.subject, Subject::Node { node_id, below_key_epoch: None } if node_id == node)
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
        let appended = self.append(RevocationEntry {
            id: [0xA7; 16],
            subject,
            // no verifier route revokes yet: the only registered reason code
            reason: nv_stx_identity::revocation::REASON_SUPERSEDED,
            effective_generation: g,
            effective_from_ms: now_ms,
            issued_by: [0xA7; 16],
        });
        assert!(appended.is_ok(), "a test hook's journal refused");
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
    use crate::journal::Journal;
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
        f.append(svc(7, 5, g1)).unwrap();
        let g2 = f.draw(3_000);
        f.append(svc(7, 5, g2)).unwrap();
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
            f.append(e).unwrap();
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
        f.append(again).unwrap();
        // the oldest delta is no longer retained: a watch from before it gets a snapshot, one after it a delta
        assert_eq!(f.since(1, 0).base_generation, 0);
        assert_eq!(f.since(2, 0).base_generation, 2);
    }

    /// S5.4 slice 1: a journalled feed restored after a restart. DENY: the revocations published before the restart
    /// still revoke (the node gate, and in the snapshot), and the restored generation never falls below them. ALLOW:
    /// an unrevoked node still passes; a watch from before the restart gets a snapshot, never a gapped delta; a later
    /// append continues the journal.
    #[test]
    fn s54_a_journalled_feed_serves_its_entries_after_a_restart() {
        const TD: &str = "dev-feedj";
        let dir = std::env::temp_dir().join(format!("nvstx-feedj-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("journal");
        let (revoked, kept) = ([0x31; 16], [0x32; 16]);
        let lineage = [0x5A; 16];
        let (j, got) = Journal::open(&path, TD, [0xC1; 16]).unwrap();
        assert!(got.is_empty());
        let mut f = FeedLog::restore(TD, [0xC1; 16], 1_000, j, got);
        test_revoke_node(&mut f, &revoked, None, 5_000);
        f.append(svc(7, 5, f.clock + 1)).unwrap();
        let before = f.generation();
        drop(f);
        // the restart, under a host clock that stepped back
        let (j, got) = Journal::open(&path, TD, [0xC1; 16]).unwrap();
        assert_eq!(got.len(), 2);
        let mut f = FeedLog::restore(TD, [0xC1; 16], 10, j, got);
        assert!(f.revokes_node(&revoked, 1, &lineage), "DENY: still revoked");
        assert!(!f.revokes_node(&kept, 1, &lineage), "ALLOW: never revoked");
        assert!(f.generation() >= before);
        assert_eq!(f.snapshot(0).entries.len(), 2);
        // a watch at the restored generation holds everything: a heartbeat; one from before it: a snapshot, never a
        // delta (no delta survives the restart)
        let held = f.since(before, 0);
        assert!(held.heartbeat && held.base_generation == f.generation());
        assert_eq!(
            f.since(before - 1, 0).base_generation,
            0,
            "a snapshot, not a delta"
        );
        assert!(
            f.draw(0) > before,
            "the clock never falls below a journalled entry"
        );
        test_revoke_lineage(&mut f, &lineage, 6_000);
        drop(f);
        let (_, got) = Journal::open(&path, TD, [0xC1; 16]).unwrap();
        assert_eq!(got.len(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
