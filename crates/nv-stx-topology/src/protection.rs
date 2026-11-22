//! Failure domains, protection policies and their feasibility (SEAM-11 §3.11, §3.12), the S4.32 slice S1 subset.
//!
//! Two pure functions over a snapshot the caller hands in; neither reads a clock, a socket, a lease or any other runtime
//! state (INV-TOP-46):
//! - [`check`] is the §3.12 feasibility evaluator, steps 1-4 and 6 (step 5, the metadata quorum verdict, is reported
//!   `NotEvaluated`, INV-TOP-10). It runs over proposed or received slots, with their pools. Step 2 is per policy
//!   (S4.32 S1e): one slot per server under the max-1 policies, distinct pools within a server under `ec4p2-server1`.
//! - [`select_copies`] is the copies branch of the S4.32 layout rule (DESIGN §3.2 step 4 under strict distinct
//!   servers, with the §3.3 rotation) plus its refusal (step 5): `replica3-server1` puts its 3 copies on 3 distinct
//!   servers or refuses. It never selects an EC policy; the EC layouts are [`crate::layout::select_layout`]'s.
//!
//! The server binding is [`NodeView::server`](crate::placement::NodeView::server): the coordinator fills it from the
//! catalog or the bed source, never from a peer's own claim. The eligible set (members with a live peer session and
//! lease) is the coordinator's input snapshot; a node outside it is never chosen, and the binding of a node in it still
//! comes from the topology snapshot, not from the set.

use std::collections::{BTreeMap, BTreeSet};

use nv_stx_types::generation::TopologyGeneration;
use nv_stx_types::id::{NodeId, ServerId};

use crate::placement::{
    NodeLifecycle, PolicyLabel, PoolState, ProtectionPolicyId, ProtectionPolicyRef, SlotTarget,
    TopologySnapshot,
};

/// A failure-domain level (§3.11). Protection policies use `Server`, `Rack` or `Site`; `Server` is the lowest
/// independent level.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DomainLevel {
    /// One pool (filesystem).
    Pool,
    /// One node (card or host).
    Node,
    /// One physical server: every DPU, pool and process in it.
    Server,
    /// One rack.
    Rack,
    /// One site.
    Site,
}

/// How a policy protects a record (§3.12).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProtectionScheme {
    /// Whole copies.
    Replicas {
        /// How many copies.
        copies: u8,
    },
    /// Erasure coding.
    Ec {
        /// Data fragments.
        k: u8,
        /// Parity fragments.
        m: u8,
    },
}

impl ProtectionScheme {
    /// The slots one record takes: the copies, or `k + m` fragments.
    pub const fn slots(self) -> usize {
        match self {
            Self::Replicas { copies } => copies as usize,
            Self::Ec { k, m } => k as usize + m as usize,
        }
    }
}

/// The revision of every row of catalogue v1 (§3.12; append-only, a policy never changes meaning in place).
pub const CATALOGUE_V1_REVISION: u32 = 1;

/// A protection policy: one row of the §3.12 catalogue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtectionPolicy {
    /// The catalogue ID.
    pub id: ProtectionPolicyId,
    /// The row's revision.
    pub revision: u32,
    /// Copies or EC.
    pub scheme: ProtectionScheme,
    /// The level the counts below are taken at.
    pub domain: DomainLevel,
    /// f: the simultaneous domain losses advertised at `domain`.
    pub tolerated_failures: u8,
    /// The fewest distinct domains the slots must span.
    pub min_distinct_domains: u8,
    /// The most slots one domain may hold.
    pub max_slots_per_domain: u8,
    /// The label every API and report shows.
    pub label: PolicyLabel,
}

impl ProtectionPolicy {
    /// The catalogue v1 row of `id`. `None` for `local-dev`: its scheme is `Replicas{1..n}` on one node, which the
    /// kernel's one-node check (§3.20 check 3) validates and this evaluator never sees.
    pub const fn catalogue(id: ProtectionPolicyId) -> Option<Self> {
        match id {
            ProtectionPolicyId::LocalDev => None,
            // SEAM-11 OD-TOP-21: replica3-server1, the default (a) of a multi-member cluster; catalogue v1 row 2
            ProtectionPolicyId::Replica3Server1 => Some(Self {
                id,
                revision: CATALOGUE_V1_REVISION,
                scheme: ProtectionScheme::Replicas { copies: 3 },
                domain: DomainLevel::Server,
                tolerated_failures: 1,
                min_distinct_domains: 3,
                max_slots_per_domain: 1,
                label: PolicyLabel::NodeOnly,
            }),
            // catalogue v1 row 4: six independent servers
            ProtectionPolicyId::Ec4p2Server2 => Some(Self {
                id,
                revision: CATALOGUE_V1_REVISION,
                scheme: ProtectionScheme::Ec { k: 4, m: 2 },
                domain: DomainLevel::Server,
                tolerated_failures: 2,
                min_distinct_domains: 6,
                max_slots_per_domain: 1,
                label: PolicyLabel::NodeOnly,
            }),
            // S4.32 S1e (q169): three to five servers, at most two pieces per server on distinct pools; one server's
            // loss removes at most 2 = m pieces
            ProtectionPolicyId::Ec4p2Server1 => Some(Self {
                id,
                revision: CATALOGUE_V1_REVISION,
                scheme: ProtectionScheme::Ec { k: 4, m: 2 },
                domain: DomainLevel::Server,
                tolerated_failures: 1,
                min_distinct_domains: 3,
                max_slots_per_domain: 2,
                label: PolicyLabel::NodeOnly,
            }),
        }
    }

    /// The reference a receipt carries (§3.12, SEAM-04).
    pub const fn reference(&self) -> ProtectionPolicyRef {
        ProtectionPolicyRef {
            id: self.id,
            revision: self.revision,
        }
    }
}

/// Why a set of slots does not satisfy a policy (§3.12 steps 1-4). Never a reason to place weaker (INV-TOP-11).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Infeasibility {
    /// The slots are not the scheme's count (copies, or `k + m`).
    SlotCount {
        /// The scheme's count.
        want: usize,
        /// The slots given.
        got: usize,
    },
    /// Step 1: the slot names a node the snapshot does not have.
    UnknownNode {
        /// The slot.
        index: u8,
    },
    /// Step 1: the slot's node is not `Member`.
    NodeNotMember {
        /// The slot.
        index: u8,
    },
    /// Step 1: the slot's node has no ready, active storage instance.
    InstanceNotReady {
        /// The slot.
        index: u8,
    },
    /// Step 1: the slot's node epoch is not the node's current one.
    StaleNodeEpoch {
        /// The slot.
        index: u8,
    },
    /// Step 1: the slot names a pool the snapshot does not have, or one on another node.
    UnknownPool {
        /// The slot.
        index: u8,
    },
    /// Step 1: the slot's pool is not `Active`.
    PoolNotActive {
        /// The slot.
        index: u8,
    },
    /// Step 1: the slot's node has no server binding: `Unknown`, counted as `SameDomain` with every other slot.
    ServerUnknown {
        /// The slot.
        index: u8,
    },
    /// Step 1: the policy's domain is above `Server` and this snapshot carries no valid rack or site tags, so every
    /// slot is `Unknown` there.
    DomainNotEvaluated,
    /// Step 2, under a policy of at most one slot per server: more than one slot on one server.
    SharedServer {
        /// The server.
        server: ServerId,
        /// Its slots.
        slots: usize,
    },
    /// Step 2, under a policy of more than one slot per server: the slot names a pool an earlier slot already holds
    /// (two slots on one server go to two distinct pools).
    SharedPool {
        /// The slot.
        index: u8,
    },
    /// Step 3: fewer distinct domains than the policy's minimum (`Unknown` slots add none).
    TooFewDomains {
        /// Distinct known domains.
        have: usize,
        /// The policy's minimum.
        need: u8,
    },
    /// Step 3: one domain holds more slots than the policy allows.
    TooManyPerDomain {
        /// The server.
        server: ServerId,
        /// Its slots.
        slots: usize,
        /// The policy's maximum.
        max: u8,
    },
    /// Step 4 (EC): the worst advertised loss removes more than `m` fragments.
    LossExceedsParity {
        /// Fragments lost in the worst case.
        loss: usize,
        /// Parity fragments.
        m: u8,
    },
    /// Step 4 (copies): the worst advertised loss leaves no copy.
    NoSurvivingCopy {
        /// Copies placed.
        copies: usize,
        /// Copies lost in the worst case.
        loss: usize,
    },
}

/// The data verdict (§3.12 step 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DataVerdict {
    /// Every step passed.
    Pass,
    /// The reasons, in step order and, within a step, in slot then server order.
    Fail(Vec<Infeasibility>),
}

/// The metadata verdict (§3.12 step 5, §3.13), reported apart from the data verdict (INV-TOP-10).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MetadataVerdict {
    /// The voters survive the same advertised failure class.
    Pass,
    /// They do not.
    Fail,
    /// Not evaluated: this subset has no voter placement input, so no availability claim follows.
    NotEvaluated,
}

/// A feasibility report (§3.12 step 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeasibilityReport {
    /// The policy evaluated.
    pub policy: ProtectionPolicyRef,
    /// Its label, carried into every report (INV-TOP-11).
    pub label: PolicyLabel,
    /// The data verdict.
    pub data: DataVerdict,
    /// The metadata verdict; never folded into `data`.
    pub metadata: MetadataVerdict,
    /// Slots per known server, sorted by server ID.
    pub per_domain_counts: Vec<(ServerId, usize)>,
    /// Slots whose node has no server binding (or is not in the snapshot).
    pub unknown_slots: usize,
    /// The `f` servers whose loss removes the most slots (most slots first, ties by server ID).
    pub worst_case_set: Vec<ServerId>,
    /// Slots lost in that worst case, counting every `Unknown` slot as lost with it.
    pub worst_case_loss: usize,
    /// The snapshot's topology generation.
    pub topology_generation: TopologyGeneration,
}

impl FeasibilityReport {
    /// Whether the data verdict passed.
    pub fn data_feasible(&self) -> bool {
        self.data == DataVerdict::Pass
    }
}

/// Evaluates `slots` against `policy` over `snapshot` (§3.12 steps 1-4 and 6). Pure and deterministic: the report
/// depends only on the arguments, never on the snapshot's node or pool order (INV-TOP-46).
pub fn check(
    policy: &ProtectionPolicy,
    slots: &[SlotTarget],
    snapshot: &TopologySnapshot,
) -> FeasibilityReport {
    let mut why = Vec::new();
    let want = policy.scheme.slots();
    if slots.len() != want {
        why.push(Infeasibility::SlotCount {
            want,
            got: slots.len(),
        });
    }

    // Step 1: resolve every slot to (pool, node, server).
    let mut per_server: BTreeMap<ServerId, usize> = BTreeMap::new();
    let mut unknown = 0usize;
    let mut pools_seen: BTreeSet<[u8; 16]> = BTreeSet::new();
    let mut repeated_pools: Vec<u8> = Vec::new();
    for slot in slots {
        let index = slot.index;
        let Some(node) = snapshot.node(&slot.node) else {
            why.push(Infeasibility::UnknownNode { index });
            unknown += 1;
            continue;
        };
        if node.lifecycle != NodeLifecycle::Member {
            why.push(Infeasibility::NodeNotMember { index });
        }
        if !node.instance_ready {
            why.push(Infeasibility::InstanceNotReady { index });
        }
        if slot.node_epoch != node.placement_epoch {
            why.push(Infeasibility::StaleNodeEpoch { index });
        }
        match snapshot.pool(&slot.pool) {
            Some(p) if p.node == slot.node => {
                if p.state != PoolState::Active {
                    why.push(Infeasibility::PoolNotActive { index });
                }
            }
            _ => why.push(Infeasibility::UnknownPool { index }),
        }
        match node.server {
            Some(server) => {
                *per_server.entry(server).or_default() += 1;
                if !pools_seen.insert(*slot.pool.as_bytes()) {
                    repeated_pools.push(index);
                }
            }
            None => {
                // SEAM-11 INV-TOP-04: no valid server binding is Unknown, and Unknown counts as SameDomain
                why.push(Infeasibility::ServerUnknown { index });
                unknown += 1;
            }
        }
    }
    if policy.domain > DomainLevel::Server {
        // SEAM-11 INV-TOP-04: no rack or site tags here, so every slot is Unknown at that level: never independent
        why.push(Infeasibility::DomainNotEvaluated);
    }

    // Step 2, per policy (S4.32 S1e): under at most one slot per server, every non-dev slot on a distinct server;
    // under more, the slots of one server on distinct pools (their count is step 3's).
    if policy.max_slots_per_domain <= 1 {
        for (&server, &n) in &per_server {
            if n > 1 {
                // SEAM-11 INV-TOP-05: two pools or two nodes in one server never count as independent slots
                why.push(Infeasibility::SharedServer { server, slots: n });
            }
        }
    } else {
        for &index in &repeated_pools {
            // SEAM-11 INV-TOP-05: two slots on one pool are one slot; the slots a server holds are on distinct pools
            why.push(Infeasibility::SharedPool { index });
        }
    }

    // Step 3: distinct domains and slots per domain at the policy's level (Server: the levels above are refused in
    // step 1, and every slot of one server counts against that server, whatever its pool or node).
    if per_server.len() < usize::from(policy.min_distinct_domains) {
        why.push(Infeasibility::TooFewDomains {
            have: per_server.len(),
            need: policy.min_distinct_domains,
        });
    }
    for (&server, &n) in &per_server {
        if n > usize::from(policy.max_slots_per_domain) {
            why.push(Infeasibility::TooManyPerDomain {
                server,
                slots: n,
                max: policy.max_slots_per_domain,
            });
        }
    }

    // Step 4: the f largest domains lost together, and every Unknown slot with them.
    let mut largest: Vec<(ServerId, usize)> = per_server.iter().map(|(&s, &n)| (s, n)).collect();
    largest.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    largest.truncate(usize::from(policy.tolerated_failures));
    let loss = largest.iter().map(|&(_, n)| n).sum::<usize>() + unknown;
    match policy.scheme {
        // SEAM-11 INV-TOP-08: any advertised failure set removes at most m fragments
        ProtectionScheme::Ec { m, .. } if loss > usize::from(m) => {
            why.push(Infeasibility::LossExceedsParity { loss, m });
        }
        // SEAM-11 INV-TOP-09: a copy survives the advertised failure set
        ProtectionScheme::Replicas { .. } if loss >= slots.len() => {
            why.push(Infeasibility::NoSurvivingCopy {
                copies: slots.len(),
                loss,
            });
        }
        _ => {}
    }

    FeasibilityReport {
        policy: policy.reference(),
        label: policy.label,
        data: if why.is_empty() {
            DataVerdict::Pass
        } else {
            DataVerdict::Fail(why)
        },
        // SEAM-11 INV-TOP-10: the metadata verdict is reported apart and this subset does not evaluate it
        metadata: MetadataVerdict::NotEvaluated,
        per_domain_counts: per_server.into_iter().collect(),
        unknown_slots: unknown,
        worst_case_set: largest.into_iter().map(|(s, _)| s).collect(),
        worst_case_loss: loss,
        topology_generation: snapshot.generation,
    }
}

/// One copy of a [`CopiesLayout`]: the node that writes it and the server it sits in. The target picks its own pool
/// and names it in its receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CopyTarget {
    /// The slot's index; 0 is the coordinator.
    pub index: u8,
    /// The node.
    pub node: NodeId,
    /// Its server, from the snapshot.
    pub server: ServerId,
}

/// Whole copies on distinct servers (DESIGN §3.2 step 4 under strict distinct servers).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopiesLayout {
    /// The policy the layout satisfies.
    pub policy: ProtectionPolicyRef,
    /// Its label.
    pub label: PolicyLabel,
    /// The copies: slot 0 on the coordinator's own server, then one per further server.
    pub targets: Vec<CopyTarget>,
    /// The snapshot's topology generation.
    pub topology_generation: TopologyGeneration,
}

/// Why no copies layout exists. The caller refuses the write before any byte; it never places weaker (INV-TOP-11).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LayoutRefusal {
    /// The policy is not whole copies at `Server` with at most one slot per server (EC narrowing is deferred).
    UnsupportedPolicy,
    /// The coordinator is not in the snapshot, not `Member`, or has no ready storage instance.
    CoordinatorNotEligible,
    /// The coordinator has no server binding, so its own copy could share a server with any other.
    CoordinatorServerUnknown,
    /// Fewer eligible, bound, distinct servers than the policy needs (`TOP_INSUFFICIENT_DOMAINS`).
    InsufficientDomains {
        /// Distinct eligible servers, the coordinator's included.
        eligible_servers: usize,
        /// The servers the policy needs.
        need: usize,
    },
}

impl LayoutRefusal {
    /// The reason as log text.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedPolicy => "unsupported-policy",
            Self::CoordinatorNotEligible => "coordinator-not-eligible",
            Self::CoordinatorServerUnknown => "coordinator-server-unknown",
            Self::InsufficientDomains { .. } => "insufficient-domains",
        }
    }
}

/// Picks the servers for one record's copies under `policy` (`replica3-server1`), or refuses.
///
/// - `eligible` is the coordinator's snapshot of the nodes it may target now (Active, live peer session, live member
///   lease); order and duplicates do not matter. A node counts only if `snapshot` also has it as a ready `Member` with
///   a server binding: the binding is read from `snapshot`, never from `eligible`.
/// - Slot 0 is `coordinator`'s own server (its copy is local), whether or not `eligible` lists it.
/// - A server with several eligible nodes is one domain; its lowest node ID is its target.
/// - The further slots are the next servers, in sorted server-ID order, of the rotation that starts at
///   `rotation mod S` over the `S` eligible servers, skipping the coordinator's (DESIGN §3.3; the caller derives
///   `rotation` from the commit ID).
///
/// Pure and deterministic over these inputs (INV-TOP-46).
///
/// # Errors
/// [`LayoutRefusal`] when the policy is not one this function selects for, or the copies cannot each go to a distinct,
/// known, eligible server.
pub fn select_copies(
    policy: &ProtectionPolicy,
    snapshot: &TopologySnapshot,
    eligible: &[NodeId],
    coordinator: NodeId,
    rotation: u64,
) -> Result<CopiesLayout, LayoutRefusal> {
    let ProtectionScheme::Replicas { copies } = policy.scheme else {
        return Err(LayoutRefusal::UnsupportedPolicy);
    };
    if policy.domain != DomainLevel::Server || policy.max_slots_per_domain != 1 || copies == 0 {
        return Err(LayoutRefusal::UnsupportedPolicy);
    }
    let need = usize::from(copies.max(policy.min_distinct_domains));

    let selectable = |id: &NodeId| {
        snapshot
            .node(id)
            .filter(|n| n.lifecycle == NodeLifecycle::Member && n.instance_ready)
    };
    let own = selectable(&coordinator).ok_or(LayoutRefusal::CoordinatorNotEligible)?;
    // SEAM-11 INV-TOP-04: an unbound coordinator could share a server with any target, so the layout is refused
    let own_server = own.server.ok_or(LayoutRefusal::CoordinatorServerUnknown)?;

    let mut by_server: BTreeMap<ServerId, NodeId> = BTreeMap::new();
    for id in eligible {
        // SEAM-11 INV-TOP-04: a node without a server binding is never counted as an independent domain
        let Some(server) = selectable(id).and_then(|n| n.server) else {
            continue;
        };
        by_server
            .entry(server)
            .and_modify(|n| *n = (*n).min(*id))
            .or_insert(*id);
    }
    // the coordinator holds its own server's slot
    by_server.insert(own_server, coordinator);

    if by_server.len() < need {
        // SEAM-11 INV-TOP-11: too few servers refuses the write; it never falls back to fewer servers or local-dev
        return Err(LayoutRefusal::InsufficientDomains {
            eligible_servers: by_server.len(),
            need,
        });
    }

    let servers: Vec<(ServerId, NodeId)> = by_server.into_iter().collect();
    let count = servers.len();
    // `count` is at least 1 (the coordinator's server), and the remainder is below it, so the cast cannot truncate
    let start = (rotation % count as u64) as usize;
    let others = (0..count)
        .map(|i| servers[(start + i) % count])
        .filter(|&(s, _)| s != own_server)
        .take(need - 1);
    let targets = std::iter::once((own_server, coordinator))
        .chain(others)
        .zip(0u8..)
        .map(|((server, node), index)| CopyTarget {
            index,
            node,
            server,
        })
        .collect();

    Ok(CopiesLayout {
        policy: policy.reference(),
        label: policy.label,
        targets,
        topology_generation: snapshot.generation,
    })
}
