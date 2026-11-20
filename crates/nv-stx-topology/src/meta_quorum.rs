//! The quorum verdict on restarting one metadata member (OQ-D0-17 (B) slice 1): whether taking this node's PD member or
//! TiKV store down keeps PD's and TiKV's quorums. It is the one-member case of the §3.15 offline-safety check, with the
//! same three answers and the same rule that `Unknown` is treated as `Unsafe` (SEAM-11 §3.15; MVP §11 L793).
//!
//! The input ([`MetaQuorumView`]) is PD's own view, as CP-019 reads it for the broker's meta-health answer, with each
//! member and store already marked local or not by the caller (nv-stx-agent matches the advertised hosts against this
//! node's addresses). Pure: no I/O, no clock.
//!
//! - **PD member.** Safe only when the healthy members other than the local one are a strict majority of all members
//!   (`n / 2 + 1`), so PD keeps its quorum while this one is away.
//! - **TiKV store.** Safe only when PD has a healthy majority now, no region already has a down peer or misses a
//!   peer, and the Up stores other than the local one are a strict majority of `max_replicas` (`max_replicas / 2 + 1`),
//!   so every region keeps a quorum of Up replicas elsewhere.
//! - **Unknown.** No member at all, `max_replicas` 0, or not exactly one local member (for a PD target) or local store
//!   (for a TiKV target): the member to restart cannot be named, so nothing can be judged.

/// Which metadata member a roll would restart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetaRollTarget {
    /// This node's PD member.
    Pd,
    /// This node's TiKV store.
    Tikv,
}

/// One PD member, as the verdict needs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemberHealth {
    /// Whether this member is this node's own.
    pub local: bool,
    /// Whether PD reports it healthy.
    pub healthy: bool,
}

/// One TiKV store, as the verdict needs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreHealth {
    /// Whether this store is this node's own.
    pub local: bool,
    /// Whether PD reports its state as `Up`.
    pub up: bool,
}

/// PD's view of the metadata cluster, with the local member and store marked.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct MetaQuorumView {
    /// Every PD member.
    pub members: Vec<MemberHealth>,
    /// Every TiKV store PD lists.
    pub stores: Vec<StoreHealth>,
    /// PD's replication `max-replicas`.
    pub max_replicas: u64,
    /// How many regions have a down peer.
    pub down_peer_regions: u64,
    /// How many regions miss a peer.
    pub miss_peer_regions: u64,
}

/// The verdict on one member's restart (SEAM-11 §3.15 `Verdict`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Restarting the member keeps PD's and TiKV's quorums.
    Safe,
    /// Restarting it would lose a quorum, or the cluster is already degraded.
    Unsafe(String),
    /// The quorum could not be judged; treated as unsafe.
    Unknown(String),
}

impl Verdict {
    /// Whether the member may be restarted: only [`Verdict::Safe`] (unknown counts as unsafe).
    #[must_use]
    pub fn is_safe(&self) -> bool {
        matches!(self, Self::Safe)
    }
}

/// The smallest strict majority of `n`.
const fn majority(n: u64) -> u64 {
    n / 2 + 1
}

fn count(it: impl Iterator<Item = bool>) -> u64 {
    it.fold(0u64, |n, b| n.saturating_add(u64::from(b)))
}

/// The verdict on restarting this node's `target` member, from `view` (module docs).
#[must_use]
pub fn meta_roll_verdict(target: MetaRollTarget, view: &MetaQuorumView) -> Verdict {
    let n = count(view.members.iter().map(|_| true));
    if n == 0 {
        return Verdict::Unknown("PD lists no member".into());
    }
    match target {
        MetaRollTarget::Pd => {
            let locals = count(view.members.iter().map(|m| m.local));
            if locals != 1 {
                return Verdict::Unknown(format!(
                    "{locals} PD members match this node; exactly one is needed"
                ));
            }
            let others = count(view.members.iter().map(|m| !m.local && m.healthy));
            if others < majority(n) {
                return Verdict::Unsafe(format!(
                    "{others} healthy PD members besides this one, {} of {n} needed for a quorum",
                    majority(n)
                ));
            }
            Verdict::Safe
        }
        MetaRollTarget::Tikv => {
            let healthy = count(view.members.iter().map(|m| m.healthy));
            if healthy < majority(n) {
                return Verdict::Unsafe(format!(
                    "PD has {healthy} healthy members of {n}: no quorum now"
                ));
            }
            if view.max_replicas == 0 {
                return Verdict::Unknown("PD reports max-replicas 0".into());
            }
            let locals = count(view.stores.iter().map(|s| s.local));
            if locals != 1 {
                return Verdict::Unknown(format!(
                    "{locals} TiKV stores match this node; exactly one is needed"
                ));
            }
            if view.down_peer_regions > 0 || view.miss_peer_regions > 0 {
                return Verdict::Unsafe(format!(
                    "regions already degraded: {} with a down peer, {} missing a peer",
                    view.down_peer_regions, view.miss_peer_regions
                ));
            }
            let up = count(view.stores.iter().map(|s| !s.local && s.up));
            let need = majority(view.max_replicas);
            if up < need {
                return Verdict::Unsafe(format!(
                    "{up} Up TiKV stores besides this one, {need} needed for a quorum of max-replicas {}",
                    view.max_replicas
                ));
            }
            Verdict::Safe
        }
    }
}

#[cfg(test)]
mod tests;
