//! S6.23 P1, the independent history oracle: it judges a run from its event log alone ([`Ev`]), never from the state of
//! the code under test or of the simulated store.
//! - S1 no stale read: a read admitted after an ack of its key returns that write, a newer one (by order `T`), or 503.
//!   An ack whose newest predecessor was a delete and that a read undercuts is reported as S2 (resurrection).
//! - S2 no delete-over-pending: DeleteBucket never commits while an acked write of the bucket is unpublished, unless
//!   the media holding it was lost before.
//! - S3 every acked write not on lost media is published by the end of the run (after heal, restart and drain).
//! - M8 a committed membership record changes no entry but its writer's; a new record seeds every other entry.
//! - L1 (no-fault runs only): every started node's own entry is Joining or Active in the last record, and no last read
//!   is a 503.

use std::collections::{BTreeMap, BTreeSet};

use nv_stx_metadata::records::cluster_membership::MemberState;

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
    for (at, e) in log.iter().enumerate() {
        match e {
            Ev::Ack {
                node,
                key,
                t,
                vid,
                del,
                ..
            } => {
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
            Ev::Publish { vid, .. } => {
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
            }
            Ev::Read {
                node,
                key,
                admitted,
                got,
                last,
            } => {
                if liveness && *last && *got == Got::Unavailable {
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
                    .filter(|a| a.at < *admitted && a.key == *key && !lost.contains(&a.vid))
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
                members = Some(new);
            }
            Ev::Crash { .. }
            | Ev::Stop { .. }
            | Ev::Partition { .. }
            | Ev::Heal { .. }
            | Ev::Cov { .. } => {}
        }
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
        let joined = |s: i32| s == MemberState::Joining as i32 || s == MemberState::Active as i32;
        for n in &started {
            if !members
                .as_ref()
                .and_then(|m| m.get(n))
                .is_some_and(|(s, _)| joined(*s))
            {
                return bad(
                    "L1",
                    log.len(),
                    format!("node {n} started but its own entry is not Joining or Active"),
                );
            }
        }
    }
    Ok(())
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
    }
}

/// Counts what `log` exercised.
pub(super) fn counts(log: &[Ev], c: &mut Counts) {
    let mut unpub: BTreeMap<u64, (usize, u8)> = BTreeMap::new();
    let mut at_admission: Vec<BTreeMap<u64, (usize, u8)>> = Vec::with_capacity(log.len());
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
            Ev::Crash { media_lost, .. } => {
                c.crashes += 1;
                c.media_lost += u64::from(*media_lost);
            }
            Ev::Start { .. } => c.starts += 1,
            Ev::Stop { .. } => c.stops += 1,
            Ev::Partition { .. } => c.partitions += 1,
            Ev::Members { .. } => c.member_writes += 1,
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
            },
            Ev::Heal { .. } => {}
        }
    }
}
