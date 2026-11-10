//! SEAM-06 §3.15.4 step 6, the peer check, as a pure rule (TrustedTime T2; design note §4: "a no-op with one node,
//! written so that ≥ 2 nodes without peer status stay Unqualified (fail closed)"; the XO's rulings of 11 November
//! 2026 on its review M1 and M2).
//!
//! - **What a peer publishes** (SEAM-03 infrastructure NodeTimeStatus `0x18`) is its steps 1-5 interval: its own clock
//!   bounds before its peer check. Each sampler publishes that before it runs step 6, so the check is not symmetric
//!   on the final state and a cluster can qualify (a peer that is Unqualified only because of its own step 6 still
//!   publishes its interval). A peer whose steps 1-5 produced no interval publishes none.
//! - **Age.** A published interval was true when published; by now true time has moved on by the status's age. The
//!   peer's upper bound is widened by `age_ms` plus `drift_bound_ppm × age_ms` before comparing (its lower bound
//!   stays: true time only moves forward). `age_ms` must be observer-local, never derived from either clock: the
//!   reader's own `CLOCK_BOOTTIME` since it first saw that record revision, plus its read interval. A record that
//!   stops changing therefore ages out.
//! - **Fail closed.** A peer with no usable status (absent, undecodable, a newer version, no interval) or one older
//!   than `max_age_ms` (the policy's `evidence_max_age_ms`) keeps this node Unqualified.
//! - **Disagreement.** A peer whose aged interval misses this node's by more than `max_peer_disagreement_ms` blocks it:
//!   `Blocked(PeerDisagreement)`, and the caller raises `RetentionExpiryBlock`. It wins over a missing status.
//!
//! With no peers the check passes. The caller lists every peer except itself.

use nv_stx_types::id::NodeId;

use super::{BlockReason, QualifiedNow, TimeState, UnixMillis};

/// One peer as this node sees its published status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerView {
    /// A status carrying the peer's steps 1-5 interval `[lower, upper]`, `age_ms` old (observer-local).
    Published {
        /// The peer's lower bound at publication.
        lower: UnixMillis,
        /// The peer's upper bound at publication.
        upper: UnixMillis,
        /// How long ago it was published, by this node's own monotonic clock.
        age_ms: u64,
    },
    /// No usable status.
    Unusable,
}

/// The policy bounds step 6 reads (SEAM-06 §3.15.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerBounds {
    /// `max_peer_disagreement_ms` (default 5 s).
    pub max_peer_disagreement_ms: u32,
    /// `drift_bound_ppm` (default 100).
    pub drift_bound_ppm: u32,
    /// `evidence_max_age_ms` (default 300 s): an older status is unusable.
    pub max_age_ms: u32,
}

/// The step 6 verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerVerdict {
    /// No peer, or every peer's aged interval is within the bound of this node's: step 6 passes.
    Agree,
    /// A peer has no usable or fresh status: this node stays Unqualified.
    NoPeerStatus,
    /// A peer's aged interval misses this node's by more than the bound.
    Disagree,
}

impl PeerVerdict {
    /// The state this verdict forces, or `None` when step 6 passes. The caller applies it only over a steps 1-5
    /// state that is Qualified: it never relaxes a Blocked or Degraded state steps 1-5 reached.
    #[must_use]
    pub const fn forced_state(self) -> Option<TimeState> {
        match self {
            Self::Agree => None,
            Self::NoPeerStatus => Some(TimeState::Unqualified),
            Self::Disagree => Some(TimeState::Blocked(BlockReason::PeerDisagreement)),
        }
    }
}

/// The gap in ms between `[al, au]` and `[bl, bu]`: 0 when they overlap.
fn gap_ms(al: UnixMillis, au: UnixMillis, bl: UnixMillis, bu: UnixMillis) -> u64 {
    au.min(bu).saturating_ms_until(al.max(bl))
}

/// `upper` widened by `age_ms` and the drift over it (rounded up); saturates at the largest instant.
fn aged_upper(upper: UnixMillis, age_ms: u64, drift_bound_ppm: u32) -> UnixMillis {
    let drift = age_ms
        .saturating_mul(u64::from(drift_bound_ppm))
        .div_ceil(1_000_000);
    upper
        .checked_add_ms(age_ms.saturating_add(drift))
        .unwrap_or(UnixMillis::from_millis(i64::MAX))
}

/// Step 6 for this node's steps 1-5 interval `own` against every other node's `peers`.
#[must_use]
pub fn check_peers(own: &QualifiedNow, peers: &[PeerView], bounds: &PeerBounds) -> PeerVerdict {
    let mut missing = false;
    for p in peers {
        match *p {
            PeerView::Published {
                lower,
                upper,
                age_ms,
            } if lower <= upper && age_ms <= u64::from(bounds.max_age_ms) => {
                let upper = aged_upper(upper, age_ms, bounds.drift_bound_ppm);
                if gap_ms(own.lower(), own.upper(), lower, upper)
                    > u64::from(bounds.max_peer_disagreement_ms)
                {
                    return PeerVerdict::Disagree;
                }
            }
            _ => missing = true,
        }
    }
    if missing {
        PeerVerdict::NoPeerStatus
    } else {
        PeerVerdict::Agree
    }
}

/// The observer-local age of each peer's status: the reader's own `CLOCK_BOOTTIME` since it first saw the record's
/// current `record_revision` change. A peer counts only once its revision has been seen to change since this reader
/// started (nv-stx's restart rule, 11 November 2026, option (a)): a stuck record, with the same revision across any
/// number of reader restarts, never gets a fresh age window and stays no peer status. The cost is one publication
/// interval (about 32 s) at a reader's cold start. Held in memory only, by design: a restart forgets every peer.
#[derive(Debug, Default)]
pub struct PeerAges {
    seen: std::collections::HashMap<NodeId, Seen>,
}

#[derive(Clone, Copy, Debug)]
struct Seen {
    revision: u64,
    /// When the current revision was first seen, once a change has been seen; `None` until then.
    since_ns: Option<u64>,
}

impl PeerAges {
    /// A reader that has seen nothing (a cold start).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records that peer `node`'s status is at `revision` at this node's boottime `now_ns`, and answers its age in ms,
    /// or `None` while it is no peer status (its revision has not changed since this reader started).
    pub fn observe(&mut self, node: NodeId, revision: u64, now_ns: u64) -> Option<u64> {
        let s = self.seen.entry(node).or_insert(Seen {
            revision,
            since_ns: None,
        });
        if s.revision != revision {
            *s = Seen {
                revision,
                since_ns: Some(now_ns),
            };
        }
        s.since_ns.map(|t| now_ns.saturating_sub(t) / 1_000_000)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::time::TimeEvidenceId;
    use nv_stx_types::generation::TimePolicyGeneration;
    use nv_stx_types::id::NodeId;

    const T: i64 = 1_794_268_800_000;
    /// The §3.15.2 defaults.
    const BOUNDS: PeerBounds = PeerBounds {
        max_peer_disagreement_ms: 5_000,
        drift_bound_ppm: 100,
        max_age_ms: 300_000,
    };

    fn ms(v: i64) -> UnixMillis {
        UnixMillis::from_millis(v)
    }

    fn own(lower: i64, upper: i64) -> QualifiedNow {
        QualifiedNow::new(
            ms(lower),
            ms(upper),
            TimePolicyGeneration::new(1).unwrap(),
            TimeEvidenceId::new(1).unwrap(),
            NodeId::from_bytes([7; 16]).unwrap(),
        )
        .unwrap()
    }

    fn peer(lower: i64, upper: i64, age_ms: u64) -> PeerView {
        PeerView::Published {
            lower: ms(lower),
            upper: ms(upper),
            age_ms,
        }
    }

    /// ALLOW (review M1): two healthy nodes publishing 32 s apart agree. B published [T, T+40] 32 s ago (one sample
    /// interval); A is now at [T+32 000, T+32 040]. Unaged, the gap would be 31 960 ms; aged, they overlap.
    #[test]
    fn two_healthy_nodes_32_s_apart_agree() {
        let a = own(T + 32_000, T + 32_040);
        let b = peer(T, T + 40, 32_000);
        assert_eq!(check_peers(&a, &[b], &BOUNDS), PeerVerdict::Agree);
        // the same interval read without its age is far outside the bound: the age is what makes them agree
        assert_eq!(
            check_peers(&a, &[peer(T, T + 40, 0)], &BOUNDS),
            PeerVerdict::Disagree
        );
        // and B, reading A's status at age 0, agrees too
        let b_now = own(T + 32_000, T + 32_040);
        assert_eq!(
            check_peers(&b_now, &[peer(T + 32_000, T + 32_040, 0)], &BOUNDS),
            PeerVerdict::Agree
        );
        assert_eq!(PeerVerdict::Agree.forced_state(), None);
        // one node: no peers, step 6 is a no-op
        assert_eq!(check_peers(&a, &[], &BOUNDS), PeerVerdict::Agree);
    }

    /// ALLOW (review M2): a 3-node cluster all qualifies. Each node checks the other two's published steps 1-5
    /// intervals (none of them has a final Qualified status yet), at staggered ages, and every node agrees.
    #[test]
    fn a_three_node_cluster_all_qualifies() {
        // publication instants of nodes 0, 1, 2, and their steps 1-5 intervals (each with a little skew)
        let published = [
            (T, T + 40),
            (T + 10_000, T + 10_030),
            (T + 21_000, T + 21_050),
        ];
        let now = T + 30_000;
        for me in 0..3 {
            let (pl, pu) = published[me];
            let shift = now - pl;
            let mine = own(pl + shift, pu + shift);
            let others: Vec<PeerView> = (0..3)
                .filter(|&o| o != me)
                .map(|o| {
                    let (l, u) = published[o];
                    peer(l, u, u64::try_from(now - l).unwrap())
                })
                .collect();
            assert_eq!(
                check_peers(&mine, &others, &BOUNDS),
                PeerVerdict::Agree,
                "node {me}"
            );
        }
    }

    /// DENY: a peer whose aged interval is beyond the bound, on either side, blocks with PeerDisagreement, even
    /// beside an unusable peer. A peer clock 20 s behind cannot hide behind its age, which is observer-local.
    #[test]
    fn an_out_of_bound_peer_gives_blocked_peer_disagreement() {
        let me = own(T, T + 40);
        for peers in [
            vec![peer(T + 5_041, T + 5_100, 0)],
            vec![peer(T - 20_000, T - 19_960, 0)],
            vec![peer(T - 20_000, T - 19_960, 10_000)],
            vec![PeerView::Unusable, peer(T + 60_000, T + 60_001, 1_000)],
        ] {
            assert_eq!(
                check_peers(&me, &peers, &BOUNDS),
                PeerVerdict::Disagree,
                "{peers:?}"
            );
        }
        assert_eq!(
            PeerVerdict::Disagree.forced_state(),
            Some(TimeState::Blocked(BlockReason::PeerDisagreement))
        );
        // extreme values never overflow
        assert_eq!(
            check_peers(&me, &[peer(i64::MAX - 1, i64::MAX, 300_000)], &BOUNDS),
            PeerVerdict::Disagree
        );
        // a widening that would pass the largest instant saturates instead of wrapping
        assert_eq!(
            aged_upper(ms(i64::MAX - 1), u64::MAX, u32::MAX),
            ms(i64::MAX)
        );
        assert_eq!(
            check_peers(
                &own(i64::MIN, i64::MIN + 1),
                &[peer(i64::MAX - 1, i64::MAX, 0)],
                &BOUNDS
            ),
            PeerVerdict::Disagree
        );
    }

    /// DENY (fail closed): a stale peer (older than `max_age_ms`), an unusable one or an inverted interval keeps
    /// this node Unqualified, alone or beside agreeing peers; a status exactly `max_age_ms` old still counts.
    #[test]
    fn a_stale_peer_gives_unqualified() {
        let me = own(T + 300_001, T + 300_041);
        for peers in [
            vec![peer(T, T + 40, 300_001)],
            vec![PeerView::Unusable],
            vec![peer(T + 300_000, T + 300_040, 1), PeerView::Unusable],
            vec![peer(T + 300_050, T + 300_000, 0)],
        ] {
            assert_eq!(
                check_peers(&me, &peers, &BOUNDS),
                PeerVerdict::NoPeerStatus,
                "{peers:?}"
            );
        }
        assert_eq!(
            check_peers(&me, &[peer(T, T + 40, 300_000)], &BOUNDS),
            PeerVerdict::Agree
        );
        assert_eq!(
            PeerVerdict::NoPeerStatus.forced_state(),
            Some(TimeState::Unqualified)
        );
    }

    const S: u64 = 1_000_000_000;

    /// DENY (nv-stx's restart rule): a stuck revision is no peer status, before and across any number of reader
    /// restarts, so a restarting reader never gives a dead peer a fresh age window. ALLOW: once the revision changes
    /// the status counts, its age running from that change on this node's clock; another peer is tracked apart.
    #[test]
    fn a_stuck_revision_across_a_reader_restart_is_no_peer_status() {
        let (b, c) = (
            NodeId::from_bytes([8; 16]).unwrap(),
            NodeId::from_bytes([9; 16]).unwrap(),
        );
        let mut r = PeerAges::new();
        assert_eq!(r.observe(b, 41, 100 * S), None, "cold start");
        assert_eq!(r.observe(b, 41, 500 * S), None, "stuck since start");
        for restart in 0..3u64 {
            let mut fresh = PeerAges::new();
            for t in [0, 10, 400] {
                assert_eq!(
                    fresh.observe(b, 41, (1_000 + restart * 1_000 + t) * S),
                    None,
                    "restart {restart} at +{t} s"
                );
            }
        }
        // the revision advances: it counts, aged from the change
        assert_eq!(r.observe(b, 42, 600 * S), Some(0));
        assert_eq!(r.observe(b, 42, 632 * S), Some(32_000));
        assert_eq!(r.observe(c, 7, 632 * S), None, "c is tracked on its own");
        // a peer that then stops publishing ages out through check_peers' max_age
        let age = r.observe(b, 42, 1_000 * S).unwrap();
        assert!(age > u64::from(BOUNDS.max_age_ms));
        let me = own(T, T + 40);
        assert_eq!(
            check_peers(&me, &[peer(T, T + 40, age)], &BOUNDS),
            PeerVerdict::NoPeerStatus
        );
        // a clock that reads earlier never underflows
        assert_eq!(r.observe(b, 43, 50 * S), Some(0));
        assert_eq!(r.observe(b, 43, 10 * S), Some(0));
    }
}
