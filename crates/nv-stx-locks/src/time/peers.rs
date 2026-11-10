//! SEAM-06 §3.15.4 step 6, the peer check, as a pure rule (TrustedTime T2; design note §4: "a no-op with one node,
//! written so that ≥ 2 nodes without peer status stay Unqualified (fail closed)").
//!
//! The caller lists every peer it knows of. A peer counts only with a fresh Qualified published status (SEAM-03
//! infrastructure NodeTimeStatus `0x18`, read through nv-stx-metadata's fail-closed reader `qualified_node_status`);
//! anything else (absent, stale, undecodable, a newer version, not Qualified) is [`PeerView::Unusable`], and one
//! unusable peer keeps this node Unqualified. A qualified peer whose interval misses this node's by more than
//! `max_peer_disagreement_ms` (§3.15.2, default 5 s) blocks it: `Blocked(PeerDisagreement)`, and the caller raises
//! `RetentionExpiryBlock` (§3.15.4 step 6). Disagreement wins over a missing status, since it is an alarm.
//!
//! With no peers the check passes. Until the peer protocol lands (design note §4 "Later"), a cluster of two or more
//! nodes therefore qualifies only once every peer publishes a fresh Qualified status: a deliberate fail-closed start.

use super::{BlockReason, QualifiedNow, TimeState, UnixMillis};

/// One peer as this node sees its published status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerView {
    /// A fresh Qualified status: its published interval `[lower, upper]`.
    Qualified {
        /// The peer's qualified lower bound.
        lower: UnixMillis,
        /// The peer's qualified upper bound.
        upper: UnixMillis,
    },
    /// No usable status.
    Unusable,
}

/// The step 6 verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerVerdict {
    /// No peer, or every peer's interval is within the bound of this node's: step 6 passes.
    Agree,
    /// A peer has no usable status: this node stays Unqualified.
    NoPeerStatus,
    /// A peer's interval misses this node's by more than the bound.
    Disagree,
}

impl PeerVerdict {
    /// The state this verdict forces, or `None` when step 6 passes.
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

/// Step 6 for this node's candidate interval `own` against `peers`. A peer listed with an inverted interval counts as
/// unusable.
#[must_use]
pub fn check_peers(
    own: &QualifiedNow,
    peers: &[PeerView],
    max_peer_disagreement_ms: u32,
) -> PeerVerdict {
    let mut missing = false;
    for p in peers {
        match *p {
            PeerView::Qualified { lower, upper } if lower <= upper => {
                if gap_ms(own.lower(), own.upper(), lower, upper)
                    > u64::from(max_peer_disagreement_ms)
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::time::TimeEvidenceId;
    use nv_stx_types::generation::TimePolicyGeneration;
    use nv_stx_types::id::NodeId;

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

    fn peer(lower: i64, upper: i64) -> PeerView {
        PeerView::Qualified {
            lower: ms(lower),
            upper: ms(upper),
        }
    }

    /// ALLOW: one node (no peers) passes; overlapping peers and a gap of exactly the bound pass.
    #[test]
    fn a_single_node_and_agreeing_peers_pass() {
        let me = own(10_000, 10_040);
        assert_eq!(check_peers(&me, &[], 5_000), PeerVerdict::Agree);
        assert_eq!(PeerVerdict::Agree.forced_state(), None);
        let agree = [
            peer(10_020, 10_060),
            peer(4_000, 5_000),
            peer(15_040, 16_000),
        ];
        assert_eq!(check_peers(&me, &agree, 5_000), PeerVerdict::Agree);
    }

    /// DENY (fail closed): a peer without a usable status keeps this node Unqualified, alone or beside agreeing
    /// peers, and so does an inverted peer interval.
    #[test]
    fn a_peer_without_status_keeps_the_node_unqualified() {
        let me = own(10_000, 10_040);
        for peers in [
            vec![PeerView::Unusable],
            vec![peer(10_000, 10_040), PeerView::Unusable],
            vec![peer(10_050, 10_000)],
        ] {
            assert_eq!(check_peers(&me, &peers, 5_000), PeerVerdict::NoPeerStatus);
        }
        assert_eq!(
            PeerVerdict::NoPeerStatus.forced_state(),
            Some(TimeState::Unqualified)
        );
    }

    /// DENY: a peer beyond the bound, on either side, blocks with PeerDisagreement, even beside an unusable peer.
    #[test]
    fn a_peer_beyond_the_bound_blocks_with_peer_disagreement() {
        let me = own(10_000, 10_040);
        for peers in [
            vec![peer(15_041, 15_100)],
            vec![peer(3_000, 4_999)],
            vec![PeerView::Unusable, peer(20_000, 20_001)],
        ] {
            assert_eq!(check_peers(&me, &peers, 5_000), PeerVerdict::Disagree);
        }
        assert_eq!(
            PeerVerdict::Disagree.forced_state(),
            Some(TimeState::Blocked(BlockReason::PeerDisagreement))
        );
        // extreme values never overflow
        assert_eq!(
            check_peers(&me, &[peer(i64::MAX - 1, i64::MAX)], u32::MAX),
            PeerVerdict::Disagree
        );
        assert_eq!(
            check_peers(
                &own(i64::MIN, i64::MIN + 1),
                &[peer(i64::MAX - 1, i64::MAX)],
                u32::MAX
            ),
            PeerVerdict::Disagree
        );
    }
}
