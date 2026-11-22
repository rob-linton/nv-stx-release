//! S5.6 slice 3a-R1: the acceptor's session budgets by role (SEAM-08 INV-RPC-16; nv-stx8's ruling as the SEAM-08 owner,
//! final, nv-stx7 agreeing).
//!
//! - **Lb** sessions keep the pool they had: [`super::max_sessions_for`] (56 on a big generic host, else 40).
//! - **C4 storage peer** sessions get a separate budget, [`max_peer_sessions_for`] the admitted storage peers:
//!   2 per admitted peer, at most [`MAX_PEER_SESSIONS`], and at most [`PEER_SESSIONS_PER_NODE`] from one peer node.
//! - A session is charged when its HELLO is verified, by the role its verified admission decision names (never the HELLO
//!   alone), before HELLO_ACK. A refusal is the over-cap close (the connection is closed with no SESSION_ERROR, as at the
//!   accept-level cap), with one warning naming the role and the peer's node. Neither budget borrows from the other.
//! - The accept-level cap ([`SessionBudget::accept_cap`]) is the sum of the two, and SEAM-12 §3.7's per-source gate on
//!   `storage.rpc` (`tcp.rs`) applies to both roles unchanged.
//!
//! The admitted storage peers are [`super::storage_peer::StoragePeers`]' set, given with
//! [`super::ProcessCtx::with_storage_peers`]; a process given none admits no peer session, so its peer budget is 0 and
//! its accept-level cap is the lb pool alone, as before.

use std::sync::{Arc, Mutex, PoisonError};

use nv_stx_types::id::NodeId;

/// The most C4 storage peer sessions the acceptor holds at once, however many peers are admitted.
pub(crate) const MAX_PEER_SESSIONS: usize = 16;
/// The most C4 sessions one peer node holds at once.
pub(crate) const PEER_SESSIONS_PER_NODE: usize = 2;

/// The C4 peer session budget for `admitted_peers` admitted storage peers: `min(2 × admitted_peers, 16)`. Pure.
pub(crate) const fn max_peer_sessions_for(admitted_peers: usize) -> usize {
    let n = admitted_peers.saturating_mul(PEER_SESSIONS_PER_NODE);
    if n < MAX_PEER_SESSIONS {
        n
    } else {
        MAX_PEER_SESSIONS
    }
}

/// The role a session is charged as, from its verified admission decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BudgetRole {
    /// An nv-stx-lb initiator (C1 EXEC and C2 META).
    Lb,
    /// A storage peer initiator (C4 PEER).
    Peer,
}

impl BudgetRole {
    /// The role's name in a log field.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Lb => "lb",
            Self::Peer => "storage",
        }
    }
}

/// Why a charge was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Full {
    /// Every session of the role's budget is held.
    Role { limit: usize },
    /// The peer node already holds [`PEER_SESSIONS_PER_NODE`] C4 sessions.
    Node { limit: usize },
}

impl Full {
    fn limit(self) -> usize {
        match self {
            Self::Role { limit } | Self::Node { limit } => limit,
        }
    }

    fn what(self) -> &'static str {
        match self {
            Self::Role { .. } => "role",
            Self::Node { .. } => "peer node",
        }
    }
}

/// The sessions each budget holds.
#[derive(Default)]
struct Held {
    lb: usize,
    peer: usize,
    /// C4 sessions by peer node: at most [`MAX_PEER_SESSIONS`] entries.
    per_node: Vec<(NodeId, usize)>,
}

/// The two session budgets of one acceptor process (module doc).
pub(crate) struct SessionBudget {
    lb_max: usize,
    peer_max: usize,
    held: Mutex<Held>,
}

impl SessionBudget {
    /// An lb pool of `lb_max` sessions and the C4 budget of `admitted_peers` admitted storage peers.
    pub(crate) fn new(lb_max: usize, admitted_peers: usize) -> Self {
        Self {
            lb_max,
            peer_max: max_peer_sessions_for(admitted_peers),
            held: Mutex::new(Held::default()),
        }
    }

    /// A budget whose C4 peer budget is exactly `peer_max` (tests: a cap the 2-per-peer formula cannot give, such as 1).
    #[cfg(test)]
    pub(crate) fn with_caps(lb_max: usize, peer_max: usize) -> Self {
        Self {
            lb_max,
            peer_max,
            held: Mutex::new(Held::default()),
        }
    }

    /// The lb pool.
    pub(crate) fn lb_max(&self) -> usize {
        self.lb_max
    }

    /// The C4 peer budget.
    #[cfg(test)]
    pub(crate) fn peer_max(&self) -> usize {
        self.peer_max
    }

    /// The accept-level cap: lb pool + peer budget.
    pub(crate) fn accept_cap(&self) -> usize {
        self.lb_max.saturating_add(self.peer_max)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Held> {
        // the counts are updated whole under the lock, so a poisoned lock still holds consistent counts
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Charges one session of `role` from `node` (its verified admission decision's), or says which bound is full; the
    /// counts are unchanged on a refusal. The charge is released when the [`RoleCharge`] drops.
    pub(crate) fn charge(
        self: &Arc<Self>,
        role: BudgetRole,
        node: NodeId,
    ) -> Result<RoleCharge, Full> {
        let mut h = self.lock();
        match role {
            BudgetRole::Lb => {
                if h.lb >= self.lb_max {
                    return Err(Full::Role { limit: self.lb_max });
                }
                h.lb += 1;
            }
            BudgetRole::Peer => {
                if h.peer >= self.peer_max {
                    return Err(Full::Role {
                        limit: self.peer_max,
                    });
                }
                let held = &mut h.per_node;
                match held.iter_mut().find(|(n, _)| *n == node) {
                    Some((_, c)) if *c >= PEER_SESSIONS_PER_NODE => {
                        return Err(Full::Node {
                            limit: PEER_SESSIONS_PER_NODE,
                        });
                    }
                    Some((_, c)) => *c += 1,
                    None => held.push((node, 1)),
                }
                h.peer += 1;
            }
        }
        Ok(RoleCharge {
            budget: Arc::clone(self),
            role,
            node,
        })
    }

    /// [`Self::charge`], with the refusal logged once at warn naming the role and the peer's node.
    pub(crate) fn admit(self: &Arc<Self>, role: BudgetRole, node: NodeId) -> Option<RoleCharge> {
        match self.charge(role, node) {
            Ok(c) => Some(c),
            Err(full) => {
                // SEAM-08 INV-RPC-16: bounded per role; the over-cap session is closed, never queued or borrowed
                tracing::warn!(
                    role = role.name(),
                    peer = ?node,
                    bound = full.what(),
                    limit = full.limit(),
                    "nvrpc/1 session closed: session budget of its role full"
                );
                None
            }
        }
    }

    fn release(&self, role: BudgetRole, node: NodeId) {
        let mut h = self.lock();
        match role {
            BudgetRole::Lb => h.lb = h.lb.saturating_sub(1),
            BudgetRole::Peer => {
                h.peer = h.peer.saturating_sub(1);
                if let Some(i) = h.per_node.iter().position(|(n, _)| *n == node) {
                    let left = h.per_node.get(i).map_or(0, |(_, c)| c.saturating_sub(1));
                    if left == 0 {
                        h.per_node.swap_remove(i);
                    } else if let Some((_, c)) = h.per_node.get_mut(i) {
                        *c = left;
                    }
                }
            }
        }
    }

    /// The sessions held as (lb, peer).
    #[cfg(test)]
    pub(crate) fn held(&self) -> (usize, usize) {
        let h = self.lock();
        (h.lb, h.peer)
    }
}

/// One charged session; released on drop, so a session that ends, returns or unwinds gives its charge back.
pub(crate) struct RoleCharge {
    budget: Arc<SessionBudget>,
    role: BudgetRole,
    node: NodeId,
}

impl Drop for RoleCharge {
    fn drop(&mut self) {
        self.budget.release(self.role, self.node);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(i: u8) -> NodeId {
        NodeId::from_bytes([i.max(1); 16]).unwrap()
    }

    fn budget(lb: usize, peers: usize) -> Arc<SessionBudget> {
        Arc::new(SessionBudget::new(lb, peers))
    }

    /// The formula: 2 per admitted peer, capped at 16; 0 admitted peers is no peer budget.
    #[test]
    fn s56_3ar1_the_peer_budget_is_twice_the_admitted_peers_capped_at_16() {
        for (peers, want) in [
            (0, 0),
            (1, 2),
            (3, 6),
            (7, 14),
            (8, 16),
            (9, 16),
            (1_000, 16),
        ] {
            assert_eq!(max_peer_sessions_for(peers), want, "{peers} peers");
        }
        assert_eq!(max_peer_sessions_for(usize::MAX), MAX_PEER_SESSIONS);
    }

    /// DENY (test 1): with 3 admitted peers the C4 budget is 6; the 7th C4 session (2×peers+1, from a node holding
    /// none) is refused by the role budget. At the cap (9 peers, budget 16) the 17th is refused. The refusal leaves the
    /// counts unchanged, and a released charge frees its slot.
    #[test]
    fn s56_3ar1_deny_a_c4_session_over_the_peer_budget() {
        let b = budget(40, 3);
        let held: Vec<_> = (1..=3)
            .flat_map(|n| [n, n])
            .map(|n| {
                b.charge(BudgetRole::Peer, node(n))
                    .expect("within the budget")
            })
            .collect();
        assert_eq!(held.len(), 2 * 3);
        assert_eq!(
            b.charge(BudgetRole::Peer, node(4)).err(),
            Some(Full::Role { limit: 6 })
        );
        assert_eq!(b.held(), (0, 6));
        drop(held);
        assert_eq!(b.held(), (0, 0));

        let b = budget(40, 9);
        let held: Vec<_> = (1..=8)
            .flat_map(|n| [n, n])
            .map(|n| {
                b.charge(BudgetRole::Peer, node(n))
                    .expect("within the budget")
            })
            .collect();
        assert_eq!(held.len(), MAX_PEER_SESSIONS);
        assert_eq!(
            b.charge(BudgetRole::Peer, node(9)).err(),
            Some(Full::Role { limit: 16 }),
            "the 17th C4 session at the cap"
        );
        assert!(b.admit(BudgetRole::Peer, node(9)).is_none());
        assert_eq!(b.held(), (0, 16));
    }

    /// DENY (test 2): a 3rd C4 session from one peer node is refused while the peer budget has room, and an lb
    /// session charged in the same window is still admitted. ALLOW: once one of that node's sessions ends it may open
    /// another.
    #[test]
    fn s56_3ar1_deny_a_third_c4_session_from_one_peer_node() {
        let b = budget(40, 8);
        let first = b.charge(BudgetRole::Peer, node(1)).unwrap();
        let _second = b.charge(BudgetRole::Peer, node(1)).unwrap();
        let lb = b.charge(BudgetRole::Lb, node(0xB0));
        assert_eq!(
            b.charge(BudgetRole::Peer, node(1)).err(),
            Some(Full::Node { limit: 2 })
        );
        assert!(lb.is_ok(), "the lb session in the same window is admitted");
        assert!(b.charge(BudgetRole::Lb, node(0xB0)).is_ok());
        // another peer node is unaffected
        assert!(b.charge(BudgetRole::Peer, node(2)).is_ok());
        drop(first);
        assert!(b.charge(BudgetRole::Peer, node(1)).is_ok());
    }

    /// ALLOW (test 3), both ways, no borrowing: a C4 session opens with every lb slot held, and an lb session opens
    /// with every C4 slot held; each full budget still refuses its own role.
    #[test]
    fn s56_3ar1_allow_each_role_opens_with_the_other_budget_full() {
        let b = budget(40, 8);
        let lbs: Vec<_> = (0..40)
            .map(|_| b.charge(BudgetRole::Lb, node(0xB0)).unwrap())
            .collect();
        assert_eq!(
            b.charge(BudgetRole::Lb, node(0xB0)).err(),
            Some(Full::Role { limit: 40 })
        );
        let peer = b.charge(BudgetRole::Peer, node(1));
        assert!(peer.is_ok(), "C4 opens with every lb slot held");
        drop((lbs, peer));

        let peers: Vec<_> = (1..=8)
            .flat_map(|n| [n, n])
            .map(|n| b.charge(BudgetRole::Peer, node(n)).unwrap())
            .collect();
        assert_eq!(
            b.charge(BudgetRole::Peer, node(9)).err(),
            Some(Full::Role { limit: 16 })
        );
        let lb = b.charge(BudgetRole::Lb, node(0xB0));
        assert!(lb.is_ok(), "lb opens with every C4 slot held");
        assert_eq!(b.held(), (1, 16));
        drop((peers, lb));
        assert_eq!(b.held(), (0, 0));
    }

    /// PRESERVE (test 4): the lb pool is exactly 56 on a big generic host and 40 elsewhere, whatever the peer count;
    /// the accept-level cap is lb + peer, so with no admitted peers it is the lb pool alone, as before.
    #[test]
    fn s56_3ar1_preserve_the_lb_pool_56_40() {
        assert_eq!(super::super::max_sessions_for(true), 56);
        assert_eq!(super::super::max_sessions_for(false), 40);
        for (big, lb) in [(true, 56), (false, 40)] {
            for peers in [0, 1, 8, 100] {
                let b = budget(super::super::max_sessions_for(big), peers);
                assert_eq!(b.lb_max(), lb);
                assert_eq!(b.peer_max(), max_peer_sessions_for(peers));
                assert_eq!(b.accept_cap(), lb + max_peer_sessions_for(peers));
                let held: Vec<_> = (0..lb)
                    .map(|_| b.charge(BudgetRole::Lb, node(0xB0)).unwrap())
                    .collect();
                assert_eq!(
                    b.charge(BudgetRole::Lb, node(0xB0)).err(),
                    Some(Full::Role { limit: lb }),
                    "the lb pool is {lb} with {peers} peers"
                );
                drop(held);
            }
        }
        assert_eq!(budget(40, 0).accept_cap(), 40);
        assert_eq!(budget(56, 0).accept_cap(), 56);
    }
}
