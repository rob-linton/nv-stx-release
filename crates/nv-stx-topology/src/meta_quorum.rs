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
//!   peer, `max_replicas` is at least 3, and every store other than the local one is `Up`. Then a region with a
//!   replica here keeps `max_replicas - 1` Up replicas, a majority of `max_replicas`. A count of Up stores alone is not
//!   enough: it does not say where a region's replicas are (a store just lost shows as a down peer only after PD's
//!   `max-peer-down-duration`), so anything less is unsafe.
//! - **Unknown.** No member at all, `max_replicas` 0, or not exactly one local member (for a PD target) or local store
//!   (for a TiKV target): the member to restart cannot be named, so nothing can be judged.
//! - **Another roll** (both targets). Unsafe while [`MetaQuorumView::other_rolls`] counts any evidence of another roll in
//!   progress anywhere in the cluster (another store under PD's evict-leader scheduler, another holder's roll lease):
//!   PD keeps a restarting store `Up` for a while and down-peer counts lag, so the health fields alone cannot see a
//!   member another roll is restarting right now. One member at a time (SEAM-19 §3.19).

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
    /// The evidence of other rolls in progress in the cluster (module docs, "Another roll"); 0 when none was found.
    pub other_rolls: u64,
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
    // one member at a time: another roll's restart may not show in PD's health yet
    if view.other_rolls > 0 {
        return Verdict::Unsafe(format!(
            "{} other roll(s) in progress in the cluster (another store under PD's evict-leader scheduler or \
             another roll's lease): one member at a time",
            view.other_rolls
        ));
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
            // a count of Up stores elsewhere says nothing about where each region's replicas are: a region with a
            // replica here keeps r - 1 of its r replicas only if every other replica's store is Up, and r - 1 is a
            // majority of r only for r >= 3, so anything less is unsafe (fail closed)
            let r = view.max_replicas;
            if r < 3 {
                return Verdict::Unsafe(format!(
                    "max-replicas {r}: a region with a replica on this store keeps {} of {r} while it is down, no quorum",
                    r - 1
                ));
            }
            let not_up = count(view.stores.iter().map(|s| !s.local && !s.up));
            if not_up > 0 {
                return Verdict::Unsafe(format!(
                    "{not_up} other TiKV store(s) not Up: a region with replicas there and here could lose its quorum"
                ));
            }
            Verdict::Safe
        }
    }
}

#[cfg(test)]
mod tests;
