//! S4.32 S5 part 3 (item 2): the bed's `servers[]` source of a PUT's W1 view. A bed build whose config labels its own
//! node (`server`) and every `[[storage_peers]]` entry (`server`) binds each node to a server; [`BedServers`] builds
//! the cross-server resolution's [`W1View`] from that binding:
//!
//! - the snapshot: this node and each configured peer as a `Member` on its labelled server; a peer is `instance_ready`
//!   (and eligible) only while the admitted set fed from the `0x22` record admits it (S5.6 3a-R2), so a Fenced,
//!   Removed or absent peer is never a target;
//! - the pools: this node's own pools (its drives, noted by the PUT arm before its W1 pin), and ONE synthetic pool per
//!   peer, which only lets the evaluator count the peer: a peer chooses its own allocation of the namespace at stage
//!   time (the SEAM-08 target-chosen marker), so no peer pool of the snapshot is ever written to or recorded;
//! - the target policy: `replica3-server1` with a peer configured, `local-dev` alone (OD-TOP-21 (a)).
//!
//! No label anywhere builds no source ([`BedServers::from_config`] answers `None`): every PUT keeps case U, main's
//! path. A product build has no such source at all (the `server` key is unknown there, exit 78).
// S4.32 INTERIM: removed by S5b (the server binding comes from the 0x22 member field `server`)

use std::sync::{Arc, OnceLock};

use nv_stx_topology::layout::DefaultLayout;
use nv_stx_topology::placement::{
    NodeLifecycle, NodeView, OpaquePoolRef, PoolCapacityView, PoolState, ProtectionPolicyId,
    TopologySnapshot,
};
use nv_stx_types::generation::{ClusterEpoch, NodePlacementEpoch};
use nv_stx_types::id::{NodeId, ServerId};

use super::copier::Copier;
use super::cross_server::{W1Source, W1View};
use crate::acceptor::peer_admitted::PeerAdmittedSet;

/// The capacity a bed snapshot gives every pool: the bed source carries no pool capacity, and the evaluator only
/// orders by it (a full pool refuses the write itself).
const BED_POOL_BYTES: u64 = 1 << 50;

/// The synthetic pool a bed snapshot gives peer `node` ([`super::copier::target_chosen_pool`]): never a pool of this
/// node and never written (the peer chooses its own allocation).
pub(crate) fn peer_pool(node: &NodeId) -> [u8; 16] {
    super::copier::target_chosen_pool(node)
}

/// The W1 view's target of a bound bed with (`true`) or without peers. OD-TOP-21 (a): replica3-server1 above one
/// member, local-dev alone.
pub(crate) const fn target(has_peers: bool) -> ProtectionPolicyId {
    if has_peers {
        ProtectionPolicyId::Replica3Server1
    } else {
        ProtectionPolicyId::LocalDev
    }
}

/// The cross-server target the start-up protection line names (nv-stx7 MINOR, 24 Nov 2026): the W1 view's [`target`]
/// when this node's server is bound (`server_bound`), else `"none"` (case U: no W1 view, every PUT node-local).
pub(crate) const fn cross_server_target(server_bound: bool, has_peers: bool) -> &'static str {
    if server_bound {
        target(has_peers).as_str()
    } else {
        "none"
    }
}

/// The bed's server binding and the facts a W1 view reads from it (module doc).
pub(crate) struct BedServers {
    own: NodeId,
    own_server: ServerId,
    peers: Vec<(NodeId, ServerId)>,
    admitted: Arc<PeerAdmittedSet>,
    /// This node's own pools, noted once its data path is open ([`Self::note_own_pools`]).
    own_pools: OnceLock<Vec<[u8; 16]>>,
    copier: OnceLock<Arc<Copier>>,
}

impl BedServers {
    /// The binding of node `own` on `own_server` with `peers` (each node and its server, `None` when unlabelled),
    /// eligible while `admitted` admits them. `None` when no server is bound (case U): `own_server` absent, or any peer
    /// unlabelled (the config refuses that half-bound form at load; refused here too).
    pub(crate) fn new(
        own: NodeId,
        own_server: Option<ServerId>,
        peers: &[(NodeId, Option<ServerId>)],
        admitted: Arc<PeerAdmittedSet>,
    ) -> Option<Self> {
        let own_server = own_server?;
        let peers = peers
            .iter()
            .map(|(n, s)| Some((*n, (*s)?)))
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            own,
            own_server,
            peers,
            admitted,
            own_pools: OnceLock::new(),
            copier: OnceLock::new(),
        })
    }

    /// [`Self::new`] from a bed config's own `server` and `[[storage_peers]]`.
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn from_config(
        own: NodeId,
        cfg: &crate::config::StorageConfig,
        admitted: Arc<PeerAdmittedSet>,
    ) -> Option<Self> {
        let peers: Vec<(NodeId, Option<ServerId>)> = cfg
            .storage_peers
            .iter()
            .map(|p| (p.node, p.server))
            .collect();
        Self::new(own, cfg.server, &peers, admitted)
    }

    /// Notes this node's own pools (its drives' IDs), once; later calls change nothing.
    pub(crate) fn note_own_pools(&self, pools: &[[u8; 16]]) {
        let _ = self.own_pools.set(pools.to_vec());
    }

    /// The copier bound copies placements are written through, set once at start.
    pub(crate) fn set_copier(&self, copier: Arc<Copier>) {
        let _ = self.copier.set(copier);
    }

    fn snapshot(&self) -> TopologySnapshot {
        let member = |node: NodeId, server: ServerId, ready: bool| NodeView {
            node,
            lifecycle: NodeLifecycle::Member,
            instance_ready: ready,
            placement_epoch: NodePlacementEpoch::FIRST,
            server: Some(server),
        };
        let pool = |pool: [u8; 16], node: NodeId| PoolCapacityView {
            pool: OpaquePoolRef::new(pool),
            node,
            state: PoolState::Active,
            usable_bytes: BED_POOL_BYTES,
            free_bytes: BED_POOL_BYTES,
        };
        let mut nodes = vec![member(self.own, self.own_server, true)];
        let mut pools: Vec<PoolCapacityView> = self
            .own_pools
            .get()
            .map(|p| p.iter().map(|id| pool(*id, self.own)).collect())
            .unwrap_or_default();
        for (n, s) in &self.peers {
            // SEAM-11 INV-TOP-04: a peer the 0x22 record does not show Active is no ready member, so never a target
            nodes.push(member(*n, *s, self.admitted.admits(n)));
            pools.push(pool(peer_pool(n), *n));
        }
        TopologySnapshot {
            generation: super::topology_generation(),
            cluster_epoch: ClusterEpoch::FIRST,
            nodes,
            pools,
        }
    }
}

impl W1Source for BedServers {
    fn view(&self) -> Option<W1View> {
        let eligible: Vec<NodeId> = self
            .peers
            .iter()
            .map(|(n, _)| *n)
            .filter(|n| self.admitted.admits(n))
            .collect();
        let mut voters = vec![self.own];
        voters.extend(self.peers.iter().map(|(n, _)| *n));
        Some(W1View {
            snapshot: self.snapshot(),
            eligible,
            coordinator: self.own,
            voters,
            target: target(!self.peers.is_empty()),
            default_layout: DefaultLayout::default(),
            // S4.32 S5e part 3: the bed reads no ClusterMembership floor here, so field 16 is never built
            protocol_floor: 0,
        })
    }

    fn copier(&self) -> Option<Arc<Copier>> {
        self.copier.get().cloned()
    }
}

#[cfg(test)]
mod tests;
