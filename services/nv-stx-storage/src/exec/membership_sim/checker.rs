//! S6.23 P1, the independent history oracle: it judges a run from its event log alone ([`Ev`]), never from the state of
//! the code under test or of the simulated store.
//! - S1 no stale read: a read admitted after an ack of its key returns that write, a newer one (by order `T`), or 503.
//!   An ack whose newest predecessor was a delete and that a read undercuts is reported as S2 (resurrection).
//! - S2 no delete-over-pending: DeleteBucket never commits while an acked write of the bucket is unpublished, unless
//!   the media holding it was lost before.
//! - S3 every acked write not on lost media is published by the end of the run (after heal, restart and drain).
//! - M8 a committed membership record changes no entry but its writer's; a new record seeds every other entry.
//! - A1 (S6.23 M4): a node commits its own entry Active only if every other member of the record it CASed over that
//!   may hold an ack (Joining, Active, Draining, Declared-seeded) had a lease row write committed no more than one TTL
//!   (stretched by the slowest clock rate, 900 per mille, plus 1 ms) before that node's lease read: a member seen as
//!   Declared-seeded with no live lease at the check's read never lets it be Active.
//! - L1 (no-fault runs only): every started node's own entry is Active in the last record (every seeded node started
//!   in the drain), and no last read is a 503. S6.23 M6a: except a node released after its last start (that process
//!   stopped for good, C1). S6.23 M6b-2: a released node's later start withdraws its covered writes and rejoins, so it
//!   is no exception.
//! - S6.23 M6a, the release: M8 allows exactly one other entry turned Fenced from a state that may hold an ack, by a
//!   Joining or Active writer, with the cluster epoch + 1. The victim's acks unpublished at the release are COVERED
//!   (its PROVISIONAL loss report): S1, S2 and S3 accept exactly those. R1 (B2): no one-sync ack by a released node's
//!   process after its release (until it starts again). R2 (review HIGH-2, no resurrection): no covered write is ever
//!   published after its release (by the released process, its restart's replay, or a healed process's pipeline).
//! - P1 (S6.23 M6b-1, the XO's ruling q135): the store's infrastructure audit stream, logged once after the run, holds
//!   exactly one PROVISIONAL record per committed release, at the seq the release answered, naming its member,
//!   releasing member, epoch and N; seqs run 1..=n with no gap, and no record exists without a committed release (a
//!   refused or `Changed` release writes none). S6.23 M6b-2: a FINAL record exists exactly for each committed FINAL,
//!   at its seq.
//! - S6.23 M6b-2 (option R-a): W1 a node withdraws only its own acked writes its release covered, never one published,
//!   and none is published after (R2). F1 at most one FINAL per (node, release epoch), for its last release, and only
//!   once every write that release covered is withdrawn or on lost media. F2 its `dropped` counts at least every
//!   withdrawal of the start that rejoined, and at most the node's withdrawals not on lost media (an older withdrawal
//!   still above the replay floor may count again: the documented residual).

use std::collections::{BTreeMap, BTreeSet};

use nv_stx_metadata::records::cluster_membership::MemberState;
use nv_stx_telemetry::audit::proto::TopMembershipStatus;

use super::model::{Cov, Ev, Got, bucket_of};

/// A rule a run broke, at log index `at`.
#[derive(Debug)]
pub(super) struct Violation {
    pub(super) rule: &'static str,
    pub(super) at: usize,
    pub(super) what: String,
}

struct AckRec {
    at: usize,
    node: usize,
    key: u8,
    t: u64,
    vid: u64,
    del: bool,
}

/// Checks `log`; `liveness` adds L1.
pub(super) fn check(log: &[Ev], liveness: bool) -> Result<(), Violation> {
    let bad = |rule, at, what: String| Err(Violation { rule, at, what });
    let mut acks: Vec<AckRec> = Vec::new();
    let mut published: BTreeSet<u64> = BTreeSet::new();
    // per node: acked vids not yet published (cleared, as lost, by a media-loss crash)
    let mut unpub: BTreeMap<usize, BTreeSet<u64>> = BTreeMap::new();
    let mut lost: BTreeSet<u64> = BTreeSet::new();
    let mut members: Option<BTreeMap<usize, (i32, u64)>> = None;
    let mut started: BTreeSet<usize> = BTreeSet::new();
    // A1: per node, its last committed lease write (global µs, TTL ms), and its running process's last lease read
    let mut lease_written: BTreeMap<usize, (u64, u32)> = BTreeMap::new();
    let mut lease_read: BTreeMap<usize, u64> = BTreeMap::new();
    let active = MemberState::Active as i32;
    // S6.23 M6a: acks covered by a release, the nodes released since their last start, the cluster epoch, and per node
    // the log index of its last start and last release, and whether its last start held a replayed bucket
    let mut covered: BTreeSet<u64> = BTreeSet::new();
    let mut released: BTreeSet<usize> = BTreeSet::new();
    let mut epoch = 1u64;
    let mut last_start: BTreeMap<usize, usize> = BTreeMap::new();
    let mut last_release: BTreeMap<usize, usize> = BTreeMap::new();
    // P1: per committed release, (audit_seq -> member, releasing member, epoch, N, log index); whether the stream came
    let mut provisional: BTreeMap<u64, (usize, usize, u64, usize, usize)> = BTreeMap::new();
    let mut stream_seen = false;
    // S6.23 M6b-2: per node its last release (epoch, covered vids); withdrawn vids (each node's, and its current
    // start's); committed FINALs (audit_seq -> node, epoch, dropped, log index) and their (node, epoch) pairs
    let mut release_of: BTreeMap<usize, (u64, BTreeSet<u64>)> = BTreeMap::new();
    let mut withdrawn: BTreeMap<usize, BTreeSet<u64>> = BTreeMap::new();
    let mut withdrawn_this_start: BTreeMap<usize, u64> = BTreeMap::new();
    let mut finals: BTreeMap<u64, (usize, u64, u64, usize)> = BTreeMap::new();
    let mut final_pairs: BTreeSet<(usize, u64)> = BTreeSet::new();
    for (at, e) in log.iter().enumerate() {
        match e {
            Ev::Ack {
                node,
                key,
                t,
                vid,
                del,
                one_sync,
            } => {
                if *one_sync && released.contains(node) {
                    return bad(
                        "R1",
                        at,
                        format!("node {node} acked one-sync vid {vid} after its release"),
                    );
                }
                if !published.contains(vid) {
                    unpub.entry(*node).or_default().insert(*vid);
                }
                acks.push(AckRec {
                    at,
                    node: *node,
                    key: *key,
                    t: *t,
                    vid: *vid,
                    del: *del,
                });
            }
            Ev::Publish { node, vid, .. } => {
                // S6.23 M6a (review HIGH-2): a write its node's release covered is never published after it (M6b
                // reconciles it): a late publication could undo a DELETE committed after the release
                if covered.contains(vid) || withdrawn.values().any(|w| w.contains(vid)) {
                    return bad(
                        "R2",
                        at,
                        format!("node {node} published vid {vid}, which its release covered"),
                    );
                }
                published.insert(*vid);
                for s in unpub.values_mut() {
                    s.remove(vid);
                }
            }
            Ev::Crash {
                node,
                media_lost: true,
            } => {
                lost.extend(unpub.remove(node).unwrap_or_default());
                // S6.23 M6b-2: its covered writes not withdrawn are lost with the media, and so are its withdrawn
                // records (no later start reads them again)
                if let Some((_, c)) = release_of.get(node) {
                    let w = withdrawn.get(node);
                    lost.extend(c.iter().filter(|v| w.is_none_or(|w| !w.contains(v))));
                }
                if let Some(w) = withdrawn.remove(node) {
                    lost.extend(w);
                }
                lease_read.remove(node);
            }
            Ev::Withdraw { node, vid } => {
                // W1: only its own acked write that its release covered, never a published one
                let own = acks.iter().any(|a| a.node == *node && a.vid == *vid);
                if !own || !covered.contains(vid) || published.contains(vid) {
                    return bad(
                        "W1",
                        at,
                        format!(
                            "node {node} withdrew vid {vid}: not its own covered, unpublished ack"
                        ),
                    );
                }
                withdrawn.entry(*node).or_default().insert(*vid);
                *withdrawn_this_start.entry(*node).or_default() += 1;
            }
            Ev::Final {
                node,
                epoch: e,
                dropped,
                audit_seq,
            } => {
                // F1: once per (node, epoch), for its last release, after every covered write is withdrawn or lost
                let Some((last, c)) = release_of.get(node) else {
                    return bad(
                        "F1",
                        at,
                        format!("node {node} wrote a FINAL with no release"),
                    );
                };
                let w = withdrawn.get(node);
                let open = c
                    .iter()
                    .find(|v| !lost.contains(v) && w.is_none_or(|w| !w.contains(v)));
                if *last != *e || !final_pairs.insert((*node, *e)) || open.is_some() {
                    return bad(
                        "F1",
                        at,
                        format!(
                            "node {node}'s FINAL for epoch {e} (last release {last}, covered write {open:?} still \
                             open, or a second FINAL)"
                        ),
                    );
                }
                // F2: at least this start's withdrawals, at most the node's not on lost media
                let this_start = withdrawn_this_start.get(node).copied().unwrap_or(0);
                let all = w.map_or(0, |w| w.len() as u64);
                if *dropped < this_start || *dropped > all {
                    return bad(
                        "F2",
                        at,
                        format!(
                            "node {node}'s FINAL counts {dropped} dropped: its start withdrew {this_start}, it holds \
                             {all} withdrawn"
                        ),
                    );
                }
                finals.insert(*audit_seq, (*node, *e, *dropped, at));
            }
            Ev::Read {
                node,
                key,
                admitted,
                got,
                last,
            } => {
                // S6.23 M6a: a process stopped for good by a release is not live
                let stopped = released.contains(node);
                if liveness && *last && *got == Got::Unavailable && !stopped {
                    return bad(
                        "L1",
                        at,
                        format!("node {node}'s last read of key {key} is a 503 after the drain"),
                    );
                }
                let (got_t, got_vid) = match got {
                    Got::Value { t, vid } => (*t, Some(*vid)),
                    Got::Absent => (0, None),
                    Got::Unavailable | Got::NoBucket => continue,
                };
                if let Some(v) = got_vid
                    && !published.contains(&v)
                {
                    return bad(
                        "S1",
                        at,
                        format!("node {node} read key {key} value {v}, never published"),
                    );
                }
                let newest = acks
                    .iter()
                    .filter(|a| {
                        a.at < *admitted
                            && a.key == *key
                            && !lost.contains(&a.vid)
                            && !covered.contains(&a.vid)
                    })
                    .max_by_key(|a| a.t);
                if let Some(a) = newest
                    && got_t < a.t
                {
                    let rule = if a.del { "S2-resurrection" } else { "S1" };
                    return bad(
                        rule,
                        at,
                        format!(
                            "node {node} read key {key} at order {got_t} after node {}'s ack (log {}) of order {} vid {}{}",
                            a.node,
                            a.at,
                            a.t,
                            a.vid,
                            if a.del { " (a delete)" } else { "" }
                        ),
                    );
                }
            }
            Ev::DeleteBucket { node, bucket } => {
                let pending: Vec<&AckRec> = acks
                    .iter()
                    .filter(|a| {
                        bucket_of(a.key) == *bucket
                            && unpub.get(&a.node).is_some_and(|s| s.contains(&a.vid))
                    })
                    .collect();
                if let Some(a) = pending.first() {
                    return bad(
                        "S2",
                        at,
                        format!(
                            "node {node}'s DeleteBucket {bucket} committed over node {}'s acked unpublished write \
                             (log {}, key {}, order {})",
                            a.node, a.at, a.key, a.t
                        ),
                    );
                }
            }
            Ev::Start { node } => {
                started.insert(*node);
                lease_read.remove(node);
                released.remove(node);
                last_start.insert(*node, at);
                withdrawn_this_start.remove(node);
            }
            Ev::Release {
                writer,
                victim,
                epoch: e,
                entries,
                pending,
                audit_seq,
            } => {
                if provisional
                    .insert(*audit_seq, (*victim, *writer, *e, *pending, at))
                    .is_some()
                {
                    return bad(
                        "P1",
                        at,
                        format!("two committed releases answered audit seq {audit_seq}"),
                    );
                }
                let new: BTreeMap<usize, (i32, u64)> =
                    entries.iter().map(|(n, s, g)| (*n, (*s, *g))).collect();
                let fenced = MemberState::Fenced as i32;
                let ok = members.as_ref().is_some_and(|old| {
                    old.get(writer)
                        .is_some_and(|(s, _)| *s == active || *s == MemberState::Joining as i32)
                        && old.get(victim).is_some_and(|(s, _)| may_hold_ack(*s))
                        && new.get(victim).is_some_and(|(s, _)| *s == fenced)
                        && old.len() == new.len()
                        && old
                            .iter()
                            .all(|(n, v)| n == victim || new.get(n) == Some(v))
                });
                if !ok || *e != epoch + 1 {
                    return bad(
                        "M8",
                        at,
                        format!(
                            "node {writer}'s release of node {victim} changed more than its entry to Fenced, or the \
                             epoch {epoch} -> {e}"
                        ),
                    );
                }
                epoch = *e;
                members = Some(new);
                let c = unpub.remove(victim).unwrap_or_default();
                covered.extend(c.iter().copied());
                release_of.insert(*victim, (*e, c));
                released.insert(*victim);
                last_release.insert(*victim, at);
            }
            Ev::LeaseWrite {
                node,
                at_us,
                ttl_ms,
            } => {
                lease_written.insert(*node, (*at_us, *ttl_ms));
            }
            Ev::LeaseRead { node, at_us } => {
                lease_read.insert(*node, *at_us);
            }
            Ev::Members { writer, entries } => {
                let new: BTreeMap<usize, (i32, u64)> =
                    entries.iter().map(|(n, s, g)| (*n, (*s, *g))).collect();
                let seeded = MemberState::DeclaredSeeded as i32;
                let changed_other = match &members {
                    None => new.iter().any(|(n, (s, _))| n != writer && *s != seeded),
                    Some(old) => {
                        old.iter()
                            .any(|(n, v)| n != writer && new.get(n) != Some(v))
                            || new.keys().any(|n| n != writer && !old.contains_key(n))
                    }
                };
                if changed_other {
                    return bad(
                        "M8",
                        at,
                        format!("node {writer} committed a record changing another entry"),
                    );
                }
                let was_active = members
                    .as_ref()
                    .and_then(|m| m.get(writer))
                    .is_some_and(|(s, _)| *s == active);
                if !was_active && new.get(writer).is_some_and(|(s, _)| *s == active) {
                    for (n, (s, _)) in &new {
                        if n == writer || !may_hold_ack(*s) {
                            continue;
                        }
                        let fresh = lease_read.get(writer).is_some_and(|r| {
                            lease_written.get(n).is_some_and(|(w, ttl)| {
                                w + u64::from(*ttl) * 1000 * 1000 / 900 + 1000 >= *r
                            })
                        });
                        if !fresh {
                            return bad(
                                "A1",
                                at,
                                format!(
                                    "node {writer} committed Active while member {n} (state {s}) showed no lease \
                                     write within a TTL before its check's read"
                                ),
                            );
                        }
                    }
                }
                members = Some(new);
            }
            Ev::Crash { node, .. } | Ev::Stop { node } => {
                lease_read.remove(node);
            }
            Ev::AuditStream { rows } => {
                stream_seen = true;
                let provisional_code = TopMembershipStatus::Provisional as i32;
                let final_code = TopMembershipStatus::Final as i32;
                for (i, (seq, m, by, ep, n, st, d)) in rows.iter().enumerate() {
                    if *seq != i as u64 + 1 {
                        return bad("P1", at, format!("audit seq {seq} at position {i}: a gap"));
                    }
                    // S6.23 M6b-2: a FINAL record is exactly a committed FINAL, at its seq
                    if *st == final_code {
                        match finals.get(seq) {
                            Some(&(f, e, dr, _)) if (f, e, dr) == (*m, *ep, *d) => continue,
                            other => {
                                return bad(
                                    "P1",
                                    at,
                                    format!(
                                        "audit seq {seq} is a FINAL ({m}, {ep}, {d}) with no such committed FINAL \
                                         ({other:?})"
                                    ),
                                );
                            }
                        }
                    }
                    if *st != provisional_code || *d != 0 {
                        return bad(
                            "P1",
                            at,
                            format!("audit seq {seq} has status {st}, not PROVISIONAL"),
                        );
                    }
                    match provisional.get(seq) {
                        Some(&(v, w, e, p, _)) if (v, w, e, p) == (*m, *by, *ep, *n) => {}
                        Some(r) => {
                            return bad(
                                "P1",
                                at,
                                format!(
                                    "audit seq {seq} names ({m}, {by}, {ep}, {n}), its release {r:?}"
                                ),
                            );
                        }
                        None => {
                            return bad(
                                "P1",
                                at,
                                format!(
                                    "audit seq {seq} has no committed release (a refused release wrote one)"
                                ),
                            );
                        }
                    }
                }
                if let Some((seq, r)) = provisional.iter().find(|(s, _)| **s > rows.len() as u64) {
                    return bad(
                        "P1",
                        r.4,
                        format!(
                            "the release at log {} answered audit seq {seq}, which the stream lacks",
                            r.4
                        ),
                    );
                }
                if let Some((seq, f)) = finals.iter().find(|(s, _)| **s > rows.len() as u64) {
                    return bad(
                        "P1",
                        f.3,
                        format!(
                            "the FINAL at log {} has seq {seq}, which the stream lacks",
                            f.3
                        ),
                    );
                }
            }
            Ev::Partition { .. } | Ev::Heal { .. } | Ev::Cov { .. } => {}
        }
    }
    if !stream_seen && !(provisional.is_empty() && finals.is_empty()) {
        return bad(
            "P1",
            log.len(),
            "releases committed but the audit stream was never logged".into(),
        );
    }
    if let Some((node, vid)) = unpub.iter().find_map(|(n, s)| s.first().map(|v| (*n, *v))) {
        let a = acks.iter().find(|a| a.vid == vid).map_or(0, |a| a.at);
        return bad(
            "S3",
            a,
            format!("node {node}'s acked write vid {vid} (log {a}) was never published"),
        );
    }
    if liveness {
        for n in &started {
            // S6.23 M6a: a process released after its start stopped for good (M6b-2: a later start rejoins)
            let released_after = last_release
                .get(n)
                .is_some_and(|r| last_start.get(n).is_none_or(|s| r > s));
            if released_after {
                continue;
            }
            if !members
                .as_ref()
                .and_then(|m| m.get(n))
                .is_some_and(|(s, _)| *s == active)
            {
                return bad(
                    "L1",
                    log.len(),
                    format!("node {n} started but its own entry is not Active at the end"),
                );
            }
        }
    }
    Ok(())
}

/// A member state that may hold a one-sync ack (A1).
fn may_hold_ack(s: i32) -> bool {
    [
        MemberState::Joining,
        MemberState::Active,
        MemberState::Draining,
        MemberState::DeclaredSeeded,
    ]
    .iter()
    .any(|m| *m as i32 == s)
}

/// What a run exercised, counted from its log (the coverage floor of the fixed seeds).
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct Counts {
    pub(super) one_sync_acks: u64,
    pub(super) two_sync_acks: u64,
    pub(super) deletes: u64,
    /// Reads admitted while another node held an acked unpublished write of the key: passed (a value), refused (503).
    pub(super) contested_passed: u64,
    pub(super) contested_refused: u64,
    pub(super) reads_503: u64,
    pub(super) delete_buckets: u64,
    pub(super) crashes: u64,
    pub(super) media_lost: u64,
    pub(super) starts: u64,
    pub(super) stops: u64,
    pub(super) partitions: u64,
    pub(super) member_writes: u64,
    pub(super) fast_passes: u64,
    pub(super) handshakes_lapsed: u64,
    pub(super) q4_races: u64,
    pub(super) holds_replayed: u64,
    pub(super) j1a_refusals: u64,
    pub(super) acks_after_takeover: u64,
    pub(super) mid_op_crashes: u64,
    pub(super) ambiguous_members: u64,
    pub(super) ambiguous_leases: u64,
    pub(super) ambiguous_rows: u64,
    /// S6.23 M4: committed Active CASes, ambiguous ones, and reads refused for an UNKNOWN member.
    pub(super) active_cases: u64,
    pub(super) ambiguous_actives: u64,
    pub(super) unknown_refusals: u64,
    /// S6.23 M6a: releases; of a node never started; of a node whose process was running; acks they covered; rejoins
    /// of a released node (its fenced row re-acquired) and its entry back to Joining after its release.
    pub(super) releases: u64,
    pub(super) never_booted_releases: u64,
    pub(super) running_releases: u64,
    pub(super) covered_acks: u64,
    pub(super) rejoins: u64,
    pub(super) rejoined_entries: u64,
    /// S6.23 M6a (review HIGH-2): publications of a released process refused by the membership fence.
    pub(super) fence_refusals: u64,
    /// S6.23 M6a: starts whose replay kept a place the membership fence refused (no rejoin).
    pub(super) fenced_left: u64,
    /// S6.23 M6b-2: covered writes a returning node's start withdrew, and FINAL records committed (with a non-zero
    /// `dropped`).
    pub(super) withdrawals: u64,
    pub(super) finals: u64,
    pub(super) finals_dropping: u64,
}

impl Counts {
    /// Adds `o` (a seed's counts) to these.
    pub(super) fn add(&mut self, o: &Self) {
        let f = |a: &mut u64, b: u64| *a += b;
        f(&mut self.one_sync_acks, o.one_sync_acks);
        f(&mut self.two_sync_acks, o.two_sync_acks);
        f(&mut self.deletes, o.deletes);
        f(&mut self.contested_passed, o.contested_passed);
        f(&mut self.contested_refused, o.contested_refused);
        f(&mut self.reads_503, o.reads_503);
        f(&mut self.delete_buckets, o.delete_buckets);
        f(&mut self.crashes, o.crashes);
        f(&mut self.media_lost, o.media_lost);
        f(&mut self.starts, o.starts);
        f(&mut self.stops, o.stops);
        f(&mut self.partitions, o.partitions);
        f(&mut self.member_writes, o.member_writes);
        f(&mut self.fast_passes, o.fast_passes);
        f(&mut self.handshakes_lapsed, o.handshakes_lapsed);
        f(&mut self.q4_races, o.q4_races);
        f(&mut self.holds_replayed, o.holds_replayed);
        f(&mut self.j1a_refusals, o.j1a_refusals);
        f(&mut self.acks_after_takeover, o.acks_after_takeover);
        f(&mut self.mid_op_crashes, o.mid_op_crashes);
        f(&mut self.ambiguous_members, o.ambiguous_members);
        f(&mut self.ambiguous_leases, o.ambiguous_leases);
        f(&mut self.ambiguous_rows, o.ambiguous_rows);
        f(&mut self.active_cases, o.active_cases);
        f(&mut self.ambiguous_actives, o.ambiguous_actives);
        f(&mut self.unknown_refusals, o.unknown_refusals);
        f(&mut self.releases, o.releases);
        f(&mut self.never_booted_releases, o.never_booted_releases);
        f(&mut self.running_releases, o.running_releases);
        f(&mut self.covered_acks, o.covered_acks);
        f(&mut self.rejoins, o.rejoins);
        f(&mut self.rejoined_entries, o.rejoined_entries);
        f(&mut self.fence_refusals, o.fence_refusals);
        f(&mut self.fenced_left, o.fenced_left);
        f(&mut self.withdrawals, o.withdrawals);
        f(&mut self.finals, o.finals);
        f(&mut self.finals_dropping, o.finals_dropping);
    }
}

/// Counts what `log` exercised.
pub(super) fn counts(log: &[Ev], c: &mut Counts) {
    let mut unpub: BTreeMap<u64, (usize, u8)> = BTreeMap::new();
    let mut at_admission: Vec<BTreeMap<u64, (usize, u8)>> = Vec::with_capacity(log.len());
    let mut own: BTreeMap<usize, i32> = BTreeMap::new();
    let (mut ever, mut running) = (BTreeSet::new(), BTreeSet::new());
    for e in log {
        at_admission.push(unpub.clone());
        match e {
            Ev::Ack {
                node,
                key,
                vid,
                one_sync,
                del,
                ..
            } => {
                if *one_sync {
                    c.one_sync_acks += 1;
                    unpub.insert(*vid, (*node, *key));
                } else if *del {
                    c.deletes += 1;
                } else {
                    c.two_sync_acks += 1;
                }
            }
            Ev::Publish { vid, .. } => {
                unpub.remove(vid);
            }
            Ev::Read {
                node,
                key,
                admitted,
                got,
                ..
            } => {
                let contested = at_admission
                    .get(*admitted)
                    .is_some_and(|u| u.values().any(|(n, k)| n != node && k == key));
                match (contested, got) {
                    (true, Got::Value { .. } | Got::Absent) => c.contested_passed += 1,
                    (true, Got::Unavailable) => c.contested_refused += 1,
                    _ => {}
                }
                if *got == Got::Unavailable {
                    c.reads_503 += 1;
                }
            }
            Ev::DeleteBucket { .. } => c.delete_buckets += 1,
            Ev::Crash { node, media_lost } => {
                c.crashes += 1;
                c.media_lost += u64::from(*media_lost);
                running.remove(node);
            }
            Ev::Start { node } => {
                c.starts += 1;
                ever.insert(*node);
                running.insert(*node);
            }
            Ev::Stop { node } => {
                c.stops += 1;
                running.remove(node);
            }
            Ev::Release {
                victim, entries, ..
            } => {
                c.releases += 1;
                c.never_booted_releases += u64::from(!ever.contains(victim));
                c.running_releases += u64::from(running.contains(victim));
                let n = unpub.values().filter(|x| x.0 == *victim).count();
                c.covered_acks += n as u64;
                unpub.retain(|_, x| x.0 != *victim);
                own = entries.iter().map(|(n, s, _)| (*n, *s)).collect();
            }
            Ev::Partition { .. } => c.partitions += 1,
            Ev::Members { writer, entries } => {
                c.member_writes += 1;
                let active = MemberState::Active as i32;
                let now = entries
                    .iter()
                    .find(|(n, _, _)| n == writer)
                    .map(|(_, s, _)| *s);
                if now == Some(active) && own.get(writer) != Some(&active) {
                    c.active_cases += 1;
                }
                if now == Some(MemberState::Joining as i32)
                    && own.get(writer) == Some(&(MemberState::Fenced as i32))
                {
                    c.rejoined_entries += 1;
                }
                own = entries.iter().map(|(n, s, _)| (*n, *s)).collect();
            }
            Ev::Cov { what, .. } => match what {
                Cov::FastPass => c.fast_passes += 1,
                Cov::HandshakeLapsed => c.handshakes_lapsed += 1,
                Cov::Q4Race => c.q4_races += 1,
                Cov::HoldReplayed => c.holds_replayed += 1,
                Cov::J1aRefused => c.j1a_refusals += 1,
                Cov::AckAfterTakeover => c.acks_after_takeover += 1,
                Cov::MidOpCrash => c.mid_op_crashes += 1,
                Cov::AmbiguousMembership => c.ambiguous_members += 1,
                Cov::AmbiguousLease => c.ambiguous_leases += 1,
                Cov::AmbiguousRow => c.ambiguous_rows += 1,
                Cov::AmbiguousActive => c.ambiguous_actives += 1,
                Cov::UnknownRefused => c.unknown_refusals += 1,
                Cov::Rejoined => c.rejoins += 1,
                Cov::FenceRefused => c.fence_refusals += 1,
                Cov::FencedLeft => c.fenced_left += 1,
            },
            Ev::Withdraw { .. } => c.withdrawals += 1,
            Ev::Final { dropped, .. } => {
                c.finals += 1;
                c.finals_dropping += u64::from(*dropped > 0);
            }
            Ev::Heal { .. }
            | Ev::LeaseWrite { .. }
            | Ev::LeaseRead { .. }
            | Ev::AuditStream { .. } => {}
        }
    }
}
