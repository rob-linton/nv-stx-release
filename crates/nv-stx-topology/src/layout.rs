//! The S4.32 layout evaluators (DESIGN §3.1-§3.6): the target policy T and the per-PUT layout, with its coverage.
//!
//! - [`target_policy`] (slice S1e) is T, chosen from membership (never from the live count), with
//!   `protection.forget_after_ms` for fenced members (§3.2 T table).
//! - [`select_layout`] (slice S1e) is the per-PUT rule of §3.2: the single switch point of `protection.default_layout`
//!   and the EC gate, then E6, E3 (with the exact fill order of §3.3) or the copies side below.
//! - [`degraded_layout`] (slice S1b) is the copies side.
//!
//! [`degraded_layout`] maps the eligible bound servers `S` of one PUT to a case of DESIGN §3.6:
//! - `S ≥ 3`: **C3**, three whole copies on three distinct servers, by [`select_copies`] (unchanged);
//! - `S = 2`: **D2**, three copies on three distinct pools with at most two on one server, or two copies (one per
//!   server) when the two servers hold only two eligible pools; always `below_policy`;
//! - `S < 2`: **R** (R1), [`Refusal::R`]; the caller answers a retryable 503 with Retry-After before any byte;
//! - **U**: at least two `Member` nodes and none with a server binding: [`Layout::Unbound`], main's path, never
//!   refused, `below_policy`, coverage level `Node`, tolerating no server.
//!
//! Everything here is pure (INV-TOP-46): no clock, no I/O, no logging and no randomness. The caller hands in the W4
//! snapshot, the eligible set it already filtered (Active, live peer session, live member lease, breaker closed or
//! half-open), the coordinator, the rotation it derived from the commit ID and the metadata voters. A peer the breaker
//! excludes is simply absent from `eligible`; this module never reads a breaker or a session.
//!
//! A one-member cluster is `local-dev`: its target policy has no catalogue row, so it never reaches
//! [`degraded_layout`] (whose `target` is a catalogue row); [`select_layout`] answers it with [`Layout::LocalDev`]
//! ([`Case::LocalDev`]), and the caller keeps main's `local-dev` path unchanged.

use std::collections::{BTreeMap, BTreeSet};

use nv_stx_types::generation::TopologyGeneration;
use nv_stx_types::id::{NodeId, ServerId};

use crate::placement::{
    NodeLifecycle, OpaquePoolRef, PolicyLabel, PoolCapacityView, PoolState, ProtectionPolicyId,
    ProtectionPolicyRef, TopologySnapshot,
};
use crate::protection::{
    CopiesLayout, DomainLevel, LayoutRefusal, ProtectionPolicy, ProtectionScheme, select_copies,
};

/// The default of `protection.forget_after_ms`: a fenced member counts in T for 24 hours (the q163 B horizon).
pub const DEFAULT_FORGET_AFTER_MS: u64 = 24 * 60 * 60 * 1000;

/// The cluster key `protection.default_layout` (DESIGN §3.2, the single switch point).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DefaultLayout {
    /// `ec4p2`, the default (q169, kept by q175): EC from 3 servers when the pools allow.
    #[default]
    Ec4p2,
    /// `ec4p2-from6`: EC only from 6 servers; 3-5 servers take copies.
    Ec4p2From6,
    /// `replica3`: copies at every size.
    Replica3,
}

impl DefaultLayout {
    /// The key's text form.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ec4p2 => "ec4p2",
            Self::Ec4p2From6 => "ec4p2-from6",
            Self::Replica3 => "replica3",
        }
    }

    /// The value with this exact text form; `None` for any other spelling.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ec4p2" => Some(Self::Ec4p2),
            "ec4p2-from6" => Some(Self::Ec4p2From6),
            "replica3" => Some(Self::Replica3),
            _ => None,
        }
    }
}

/// Whether EC codes a body (the q125 list). An uncoded body always takes copies.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BodyClass {
    /// EC may code it.
    Coded,
    /// EC does not code it.
    Uncoded,
}

/// One membership entry, as the coordinator read it from the infrastructure catalog (never from the node's claim).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemberFacts {
    /// Its lifecycle.
    pub lifecycle: NodeLifecycle,
    /// Its server binding; `None` is `Unknown`.
    pub server: Option<ServerId>,
    /// When a `Fenced` member was fenced (released), in the caller's milliseconds; `None` keeps it counted.
    pub fenced_at_ms: Option<u64>,
}

/// The target policy T of a cluster (DESIGN §3.2), with the membership counts it was chosen from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TargetPolicy {
    /// T.
    pub policy: ProtectionPolicyId,
    /// Members that are not `Removed`, fenced ones included.
    pub members: usize,
    /// S_m: distinct bound servers of the counted members.
    pub servers: usize,
    /// Σ min(2, p_s) over the counted members' `Active` pools.
    pub n2: usize,
}

/// One PUT's view: the W4 snapshot and what the caller derived from it.
#[derive(Clone, Copy, Debug)]
pub struct PutView<'a> {
    /// The topology snapshot: bindings, lifecycles and pools.
    pub snapshot: &'a TopologySnapshot,
    /// The caller's filtered eligible set (sessions, leases and the breaker already applied).
    pub eligible: &'a [NodeId],
    /// The coordinator.
    pub coordinator: NodeId,
    /// The rotation, derived by the caller from the commit ID.
    pub rotation: u64,
    /// The metadata voters.
    pub voters: &'a [NodeId],
}

/// An EC stripe's layout (cases E6, E3): `k + m` pieces, at most `max_slots_per_domain` per server, on distinct pools.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EcLayout {
    /// The catalogue policy the stripe satisfies (`ec4p2-server2` or `ec4p2-server1`).
    pub policy: ProtectionPolicyRef,
    /// Its label.
    pub label: PolicyLabel,
    /// The pieces in index order (§3.3 fill): piece 0 on the coordinator's own pool.
    pub pieces: Vec<PieceTarget>,
    /// The snapshot's topology generation.
    pub topology_generation: TopologyGeneration,
}

/// The coverage one layout gives (DESIGN §3.2 "Tolerated servers" and "Below policy", §3.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Coverage {
    /// Below the target policy T: the tolerated servers are fewer than T's `f`, or fewer than 3 distinct servers hold
    /// the record. Always true for D2 and U.
    pub below_policy: bool,
    /// Distinct servers holding a slot; 0 when unbound.
    pub distinct_servers: u8,
    /// The most slots one server holds; 0 when unbound.
    pub max_per_server: u8,
    /// Whole-server losses the data survives.
    pub tolerated_servers: u8,
    /// The level the counts are taken at: `Server`, or `Node` for an unbound cluster.
    pub level: DomainLevel,
}

/// One slot placed on a named pool: a D2 copy (and, with EC, a piece).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PieceTarget {
    /// The slot's index; slot 0 is on the coordinator.
    pub index: u8,
    /// The node that writes it.
    pub node: NodeId,
    /// Its server, from the snapshot.
    pub server: ServerId,
    /// The pool it is written to; two slots on one server are on two distinct pools.
    pub pool: OpaquePoolRef,
}

/// D2: whole copies on two servers, each copy on a named pool, at most two on one server (DESIGN §3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PooledCopiesLayout {
    /// The copies policy the layout is written under (`replica3-server1`); it is below that policy.
    pub policy: ProtectionPolicyRef,
    /// Its label.
    pub label: PolicyLabel,
    /// The copies: slot 0 on the coordinator's own pool, in fill order (§3.3).
    pub targets: Vec<PieceTarget>,
    /// The snapshot's topology generation.
    pub topology_generation: TopologyGeneration,
}

/// The layout of one PUT.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Layout {
    /// E6 or E3: an EC stripe across servers.
    Ec(EcLayout),
    /// C3: [`select_copies`]'s strict copies, one per server.
    Copies(CopiesLayout),
    /// D2: copies on two servers, on distinct pools.
    PooledCopies(PooledCopiesLayout),
    /// U: no member has a server binding; the caller takes main's path.
    Unbound,
    /// A one-member cluster (T is `local-dev`): the caller takes main's `local-dev` path, unchanged.
    LocalDev,
}

/// The DESIGN §3.6 case a layout is.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Case {
    /// `ec4p2-server2`, one piece on each of 6 servers.
    E6,
    /// `ec4p2-server1` on 3-5 servers, at most 2 pieces per server.
    E3,
    /// Three copies on three servers.
    C3,
    /// Copies on two servers.
    D2,
    /// Unbound cluster.
    U,
    /// One-member cluster.
    LocalDev,
}

impl Case {
    /// The case as log text.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::E6 => "E6",
            Self::E3 => "E3",
            Self::C3 => "C3",
            Self::D2 => "D2",
            Self::U => "U",
            Self::LocalDev => "local-dev",
        }
    }
}

/// A selected layout with its coverage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selected {
    /// The layout.
    pub layout: Layout,
    /// Its case.
    pub case: Case,
    /// The data coverage.
    pub coverage: Coverage,
    /// Whole-server losses that leave a majority of the metadata voters, reported beside (never folded into) the data
    /// coverage.
    pub metadata_tolerated_servers: u8,
    /// The EC gate was closed under an EC value of `protection.default_layout`, so the PUT ran as `replica3`: the
    /// caller logs one ERROR and counts it. Always false from [`degraded_layout`] and for `local-dev`.
    pub gate_forced_copies: bool,
}

impl Selected {
    /// The cluster's tolerated servers: the smaller of the data and the metadata tolerance.
    pub fn cluster_tolerated_servers(&self) -> u8 {
        self.coverage
            .tolerated_servers
            .min(self.metadata_tolerated_servers)
    }
}

/// Why a PUT gets no layout. The caller refuses before any byte; it never places weaker (INV-TOP-11).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// R1: fewer than two eligible bound servers. A retryable 503 with Retry-After.
    R {
        /// Distinct eligible bound servers, the coordinator's included.
        eligible_servers: usize,
    },
    /// The coordinator itself cannot hold slot 0, with [`select_copies`]' reason (`CoordinatorNotEligible`,
    /// `CoordinatorServerUnknown`).
    Layout(LayoutRefusal),
}

impl Refusal {
    /// The reason as log text.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::R { .. } => "fewer-than-2-eligible-servers",
            Self::Layout(r) => r.as_str(),
        }
    }
}

/// The copies side of one PUT's layout (DESIGN §3.6 cases C3, D2, R and U), with its coverage against `target`, the
/// cluster's target policy T.
///
/// - `eligible` is the caller's filtered eligible set; order and duplicates do not matter. A node is a target only if
///   `snapshot` has it as a ready `Member` with a server binding and at least one `Active` pool: the binding and the
///   pools are read from `snapshot`, never from `eligible`. The coordinator holds slot 0 whether or not `eligible`
///   lists it.
/// - `S` is the distinct servers of those nodes, the coordinator's included.
/// - `voters` are the metadata voters; their tolerance is [`metadata_tolerated_servers`].
///
/// Pure and deterministic over these inputs (INV-TOP-46).
///
/// # Errors
/// [`Refusal::R`] when `S < 2`; [`Refusal::Layout`] when the coordinator is not a ready member with an `Active` pool,
/// or (in a cluster where some member is bound) has no server binding.
pub fn degraded_layout(
    target: &ProtectionPolicy,
    snapshot: &TopologySnapshot,
    eligible: &[NodeId],
    coordinator: NodeId,
    rotation: u64,
    voters: &[NodeId],
) -> Result<Selected, Refusal> {
    let metadata = metadata_tolerated_servers(snapshot, voters);
    if unbound_cluster(snapshot) {
        return Ok(unbound(metadata));
    }
    let c = Candidates::new(snapshot, eligible, coordinator)?;
    copies(target, snapshot, &c, rotation, metadata)
}

/// The key value the PUT runs under, and whether the closed EC gate forced it to `replica3` (DESIGN §3.2).
fn effective(default_layout: DefaultLayout, ec_gate_open: bool) -> (DefaultLayout, bool) {
    match default_layout {
        // SEAM-11 INV-TOP-11: a closed gate runs an EC value as replica3 and says so; it never selects EC
        DefaultLayout::Ec4p2 | DefaultLayout::Ec4p2From6 if !ec_gate_open => {
            (DefaultLayout::Replica3, true)
        }
        other => (other, false),
    }
}

/// The cluster's target policy T (DESIGN §3.2 T table), from membership, never from the live count.
///
/// - Members are the entries that are not `Removed`; a `NodeId` listed twice counts once (its first entry). One member
///   (or none) is `local-dev`.
/// - S_m is the distinct bound servers of the members still counted: a `Fenced` member counts until `fenced_at_ms +
///   forget_after_ms` (default [`DEFAULT_FORGET_AFTER_MS`]) and then drops out; with no `fenced_at_ms` it counts.
/// - n2 is Σ_s min(2, p_s) over those members' `Active` pools in `pools` (pools of other nodes are ignored).
///
/// | S_m | T |
/// |---|---|
/// | ≥ 6 | `ec4p2-server2` under `ec4p2` or `ec4p2-from6` with the gate open |
/// | 3-5, n2 ≥ 6 | `ec4p2-server1` under `ec4p2` with the gate open |
/// | otherwise | `replica3-server1` (at S_m = 2 it cannot be met: every write is D2; below 2, every write is R) |
///
/// Pure (INV-TOP-46): the caller passes `now_ms`.
pub fn target_policy(
    default_layout: DefaultLayout,
    ec_gate_open: bool,
    members: &[(NodeId, MemberFacts)],
    pools: &[PoolCapacityView],
    now_ms: u64,
    forget_after_ms: u64,
) -> TargetPolicy {
    let (layout, _) = effective(default_layout, ec_gate_open);
    let mut seen: BTreeSet<NodeId> = BTreeSet::new();
    let mut count = 0usize;
    let mut counted: BTreeMap<NodeId, ServerId> = BTreeMap::new();
    for (id, f) in members {
        if !seen.insert(*id) || f.lifecycle == NodeLifecycle::Removed {
            continue;
        }
        count += 1;
        // SEAM-11 INV-TOP-11: T comes from membership, so a lost server makes new writes report below policy for
        // forget_after_ms instead of lowering the target
        let forgotten = f.lifecycle == NodeLifecycle::Fenced
            && f.fenced_at_ms
                .is_some_and(|t| now_ms >= t.saturating_add(forget_after_ms));
        // SEAM-11 INV-TOP-04: an unbound member adds no server
        if let (false, Some(server)) = (forgotten, f.server) {
            counted.insert(*id, server);
        }
    }
    let mut per_server: BTreeMap<ServerId, BTreeSet<[u8; 16]>> = BTreeMap::new();
    for server in counted.values() {
        per_server.entry(*server).or_default();
    }
    for p in pools {
        if p.state != PoolState::Active {
            continue;
        }
        if let Some(server) = counted.get(&p.node) {
            per_server
                .entry(*server)
                .or_default()
                .insert(*p.pool.as_bytes());
        }
    }
    let servers = per_server.len();
    // SEAM-11 INV-TOP-05: pools beyond two on one server add nothing; each server holds at most two pieces
    let n2: usize = per_server.values().map(|p| p.len().min(2)).sum();
    let policy = if count <= 1 {
        ProtectionPolicyId::LocalDev
    } else if servers >= 6 && layout != DefaultLayout::Replica3 {
        ProtectionPolicyId::Ec4p2Server2
    } else if (3..=5).contains(&servers) && n2 >= 6 && layout == DefaultLayout::Ec4p2 {
        ProtectionPolicyId::Ec4p2Server1
    } else {
        ProtectionPolicyId::Replica3Server1
    };
    TargetPolicy {
        policy,
        members: count,
        servers,
        n2,
    }
}

/// One PUT's layout under target `target` (DESIGN §3.2 per-PUT table, §3.3 fill, §3.6 cases).
///
/// `default_layout` and `ec_gate_open` are read here only, before the width test (the single switch point). A closed
/// gate runs an EC value as `replica3` and sets [`Selected::gate_forced_copies`]. Then, over the eligible bound servers
/// `S` (as [`degraded_layout`] counts them) and n2 = Σ_s min(2, p_s) over their eligible `Active` pools:
/// - `target` `local-dev` (a one-member cluster): [`Layout::LocalDev`], [`Case::LocalDev`], unchanged;
/// - an unbound cluster: case U;
/// - a coded body under `ec4p2` (or `ec4p2-from6` at S ≥ 6): S ≥ 6 is E6 (one piece on each of 6 servers), S 3-5
///   with n2 ≥ 6 is E3 (at most 2 pieces per server, distinct pools);
/// - everything else (an uncoded body, `replica3`, S 3-5 with n2 < 6, S ≤ 2) is [`degraded_layout`]'s: C3, D2 or R.
///
/// E3 fill (§3.3): over the rotation r0 (the coordinator's server), r1, …, the first 6 − S servers with at least two
/// eligible pools take two pieces each and the others one, in index order server by server; E6: r_i takes piece i. A
/// server's pieces go to its lowest pool IDs, the coordinator's own pools first on its server.
///
/// Pure and deterministic over these inputs (INV-TOP-46).
///
/// # Errors
/// As [`degraded_layout`]: [`Refusal::R`] when S < 2, [`Refusal::Layout`] when the coordinator cannot hold slot 0.
pub fn select_layout(
    default_layout: DefaultLayout,
    ec_gate_open: bool,
    target: ProtectionPolicyId,
    body: BodyClass,
    put: &PutView<'_>,
) -> Result<Selected, Refusal> {
    // the single switch point (§3.2): the key and the gate are read here, before the width test, and nowhere else
    let (layout, gate_forced_copies) = effective(default_layout, ec_gate_open);
    let metadata = metadata_tolerated_servers(put.snapshot, put.voters);
    let Some(t) = ProtectionPolicy::catalogue(target) else {
        // SEAM-11 INV-TOP-33: a one-member cluster stays local-dev, never a server layout
        return Ok(Selected {
            layout: Layout::LocalDev,
            case: Case::LocalDev,
            coverage: Coverage {
                below_policy: false,
                distinct_servers: 0,
                max_per_server: 0,
                tolerated_servers: 0,
                level: DomainLevel::Node,
            },
            metadata_tolerated_servers: metadata,
            gate_forced_copies: false,
        });
    };
    let mut selected = if unbound_cluster(put.snapshot) {
        unbound(metadata)
    } else {
        let c = Candidates::new(put.snapshot, put.eligible, put.coordinator)?;
        let s = c.servers.len();
        let ec_from = match layout {
            DefaultLayout::Ec4p2 => 3,
            DefaultLayout::Ec4p2From6 => 6,
            DefaultLayout::Replica3 => usize::MAX,
        };
        let ec = body == BodyClass::Coded && s >= ec_from;
        let stripe = if ec && s >= 6 {
            ec_stripe(
                &t,
                put,
                &c,
                ProtectionPolicyId::Ec4p2Server2,
                Case::E6,
                metadata,
            )
        } else if ec && s <= 5 && c.n2() >= 6 {
            ec_stripe(
                &t,
                put,
                &c,
                ProtectionPolicyId::Ec4p2Server1,
                Case::E3,
                metadata,
            )
        } else {
            None
        };
        match stripe {
            Some(sel) => sel,
            None => copies(&t, put.snapshot, &c, put.rotation, metadata)?,
        }
    };
    selected.gate_forced_copies = gate_forced_copies;
    Ok(selected)
}

/// An EC stripe under catalogue policy `id`, filled over the rotation; `None` if the candidates cannot hold one (the
/// caller's width test already makes that unreachable).
fn ec_stripe(
    target: &ProtectionPolicy,
    put: &PutView<'_>,
    c: &Candidates,
    id: ProtectionPolicyId,
    case: Case,
    metadata: u8,
) -> Option<Selected> {
    let policy = ProtectionPolicy::catalogue(id)?;
    let ProtectionScheme::Ec { k, .. } = policy.scheme else {
        return None;
    };
    let slots = policy.scheme.slots();
    let mut order = c.rotation_order(put.rotation);
    // E6: one piece on each of the first `slots` servers of the rotation; E3: every server, 2 on the first 6 − S
    order.truncate(slots);
    let pieces = c.fill(&order, slots);
    let servers: Vec<ServerId> = pieces.iter().map(|p| p.server).collect();
    let per_server_ok = order.iter().all(|s| {
        servers.iter().filter(|x| *x == s).count() <= usize::from(policy.max_slots_per_domain)
    });
    // SEAM-11 INV-TOP-08: a stripe is placed only whole, within its per-server cap, so one advertised loss removes at
    // most m pieces
    if pieces.len() != slots || !per_server_ok {
        return None;
    }
    Some(Selected {
        coverage: coverage(target, &servers, usize::from(k)),
        layout: Layout::Ec(EcLayout {
            policy: policy.reference(),
            label: policy.label,
            pieces,
            topology_generation: put.snapshot.generation,
        }),
        case,
        metadata_tolerated_servers: metadata,
        gate_forced_copies: false,
    })
}

/// Whole-server losses that leave a majority of `voters` (DESIGN §3.2): the largest `f` such that removing the `f`
/// servers holding the most voters leaves more than half of them. A voter without a server binding (or missing from
/// `snapshot`) is `Unknown` and lost with any server. Duplicates count once; no voters tolerate 0.
pub fn metadata_tolerated_servers(snapshot: &TopologySnapshot, voters: &[NodeId]) -> u8 {
    let voters: BTreeSet<NodeId> = voters.iter().copied().collect();
    let total = voters.len();
    let mut per_server: BTreeMap<ServerId, usize> = BTreeMap::new();
    let mut unknown = 0usize;
    for v in &voters {
        // SEAM-11 INV-TOP-05: voters count per physical server; an unbound voter is never an independent one
        match snapshot.node(v).and_then(|n| n.server) {
            Some(s) => *per_server.entry(s).or_default() += 1,
            None => unknown += 1,
        }
    }
    let mut counts: Vec<usize> = per_server.into_values().collect();
    counts.sort_unstable_by(|a, b| b.cmp(a));
    // SEAM-11 INV-TOP-10: the metadata tolerance is computed apart from the data tolerance
    let mut lost = unknown;
    let mut f = 0usize;
    for n in counts {
        lost += n;
        if (total - lost) * 2 > total {
            f += 1;
        } else {
            break;
        }
    }
    clamp(f)
}

/// The tolerated servers of slot counts per server: the largest `f` such that removing the `f` servers holding the
/// most slots leaves at least `survive` slots. With `survive` = 1 (copies) it is the distinct servers − 1.
fn tolerated(counts: &[usize], survive: usize) -> usize {
    let mut sorted = counts.to_vec();
    sorted.sort_unstable_by(|a, b| b.cmp(a));
    let total: usize = sorted.iter().sum();
    let mut lost = 0usize;
    let mut f = 0usize;
    for n in sorted {
        lost += n;
        if total - lost >= survive {
            f += 1;
        } else {
            break;
        }
    }
    f
}

/// S4.32 S5e part 3 (the XO's M3 ruling, 24 November 2026): the coverage of an erasure-coded stripe of catalogue
/// policy `policy` whose members are on `servers` (one entry per member, as they were actually written), under target
/// `target`: the same count [`select_layout`] gives a stripe it places, taken over the members' FINAL servers, so a
/// member re-placed onto a server another member holds is never counted as a distinct one. `None` for a policy that is
/// not EC.
///
/// Pure and deterministic over these inputs (INV-TOP-46).
pub fn ec_coverage(
    target: &ProtectionPolicy,
    policy: &ProtectionPolicy,
    servers: &[ServerId],
) -> Option<Coverage> {
    let ProtectionScheme::Ec { k, .. } = policy.scheme else {
        return None;
    };
    // SEAM-11 INV-TOP-05: the members count per physical server, as written
    Some(coverage(target, servers, usize::from(k)))
}

/// The coverage of slots on `servers` (one entry per slot) under target `target`, surviving with `survive` slots.
fn coverage(target: &ProtectionPolicy, servers: &[ServerId], survive: usize) -> Coverage {
    let mut per: BTreeMap<ServerId, usize> = BTreeMap::new();
    for s in servers {
        *per.entry(*s).or_default() += 1;
    }
    let counts: Vec<usize> = per.into_values().collect();
    let tolerated = tolerated(&counts, survive);
    let distinct = counts.len();
    // SEAM-11 INV-TOP-11: a layout under T is reported below its policy, never as T
    let below_policy = tolerated < usize::from(target.tolerated_failures) || distinct < 3;
    Coverage {
        below_policy,
        distinct_servers: clamp(distinct),
        max_per_server: clamp(counts.iter().copied().max().unwrap_or(0)),
        tolerated_servers: clamp(tolerated),
        level: DomainLevel::Server,
    }
}

fn clamp(n: usize) -> u8 {
    u8::try_from(n).unwrap_or(u8::MAX)
}

/// Case U: at least two `Member` nodes and none with a server binding.
fn unbound_cluster(snapshot: &TopologySnapshot) -> bool {
    let members: BTreeMap<NodeId, bool> = snapshot
        .nodes
        .iter()
        .filter(|n| n.lifecycle == NodeLifecycle::Member)
        .map(|n| (n.node, n.server.is_some()))
        .collect();
    members.len() >= 2 && members.values().all(|bound| !bound)
}

fn unbound(metadata: u8) -> Selected {
    Selected {
        layout: Layout::Unbound,
        case: Case::U,
        // SEAM-11 INV-TOP-04: no binding is Unknown, never a distinct server: level Node, no server tolerated
        coverage: Coverage {
            below_policy: true,
            distinct_servers: 0,
            max_per_server: 0,
            tolerated_servers: 0,
            level: DomainLevel::Node,
        },
        metadata_tolerated_servers: metadata,
        gate_forced_copies: false,
    }
}

/// The target nodes of one PUT, grouped by server, with their `Active` pools.
struct Candidates {
    coordinator: NodeId,
    own_server: ServerId,
    /// Per server: its eligible pools (by pool ID) and the node each is on.
    servers: BTreeMap<ServerId, BTreeMap<[u8; 16], NodeId>>,
}

impl Candidates {
    fn new(
        snapshot: &TopologySnapshot,
        eligible: &[NodeId],
        coordinator: NodeId,
    ) -> Result<Self, Refusal> {
        let selectable = |id: &NodeId| {
            snapshot
                .node(id)
                .filter(|n| n.lifecycle == NodeLifecycle::Member && n.instance_ready)
        };
        let own = selectable(&coordinator)
            .ok_or(Refusal::Layout(LayoutRefusal::CoordinatorNotEligible))?;
        // SEAM-11 INV-TOP-04: an unbound coordinator could share a server with any target, so the layout is refused
        let own_server = own
            .server
            .ok_or(Refusal::Layout(LayoutRefusal::CoordinatorServerUnknown))?;

        let nodes: BTreeSet<NodeId> = eligible
            .iter()
            .copied()
            .chain(std::iter::once(coordinator))
            .collect();
        let mut servers: BTreeMap<ServerId, BTreeMap<[u8; 16], NodeId>> = BTreeMap::new();
        for id in nodes {
            // SEAM-11 INV-TOP-04: a node without a server binding is never counted as an independent domain
            let Some(server) = selectable(&id).and_then(|n| n.server) else {
                continue;
            };
            let pools: BTreeMap<[u8; 16], NodeId> = snapshot
                .pools
                .iter()
                // the pool as `snapshot.pool` resolves it, as `check` does: on this node and Active
                .filter(|p| p.node == id && p.state == PoolState::Active)
                .filter(|p| snapshot.pool(&p.pool).is_some_and(|q| q.node == id))
                .map(|p| (*p.pool.as_bytes(), id))
                .collect();
            if pools.is_empty() {
                if id == coordinator {
                    return Err(Refusal::Layout(LayoutRefusal::CoordinatorNotEligible));
                }
                continue;
            }
            servers.entry(server).or_default().extend(pools);
        }
        Ok(Self {
            coordinator,
            own_server,
            servers,
        })
    }

    /// The servers in fill order (§3.3): the coordinator's first, then the rotation that starts at `rotation mod S`
    /// over the sorted server IDs, skipping the coordinator's.
    fn rotation_order(&self, rotation: u64) -> Vec<ServerId> {
        let ids: Vec<ServerId> = self.servers.keys().copied().collect();
        let count = ids.len();
        if count == 0 {
            return Vec::new();
        }
        // the remainder is below `count`, so the cast cannot truncate
        let start = (rotation % count as u64) as usize;
        std::iter::once(self.own_server)
            .chain(
                (0..count)
                    .map(|i| ids[(start + i) % count])
                    .filter(|s| *s != self.own_server),
            )
            .collect()
    }

    /// Server `server`'s pools in pick order: the lowest pool IDs, with the coordinator's own pools first on its server
    /// (its share stays local).
    fn pools(&self, server: ServerId) -> Vec<(OpaquePoolRef, NodeId)> {
        let Some(pools) = self.servers.get(&server) else {
            return Vec::new();
        };
        let mut out: Vec<(OpaquePoolRef, NodeId)> = pools
            .iter()
            .map(|(p, n)| (OpaquePoolRef::new(*p), *n))
            .collect();
        if server == self.own_server {
            // a stable sort: the coordinator's pools first, each group still in pool-ID order
            out.sort_by_key(|&(_, n)| n != self.coordinator);
        }
        out
    }

    /// n2 = Σ_s min(2, p_s) over the eligible servers: the most EC pieces they hold at two per server.
    fn n2(&self) -> usize {
        // SEAM-11 INV-TOP-05: pools beyond two on one server add nothing; each server holds at most two pieces
        self.servers.values().map(|p| p.len().min(2)).sum()
    }

    /// Every candidate node.
    fn nodes(&self) -> Vec<NodeId> {
        let set: BTreeSet<NodeId> = self
            .servers
            .values()
            .flat_map(|p| p.values().copied())
            .collect();
        set.into_iter().collect()
    }

    /// Fills `slots` slots over `order` (§3.3): the first `slots − |order|` servers in order with at least two pools
    /// take two slots each, the others one, in index order server by server; each slot on a distinct pool.
    fn fill(&self, order: &[ServerId], slots: usize) -> Vec<PieceTarget> {
        let mut doubles = slots.saturating_sub(order.len());
        let mut out = Vec::with_capacity(slots);
        for &server in order {
            let pools = self.pools(server);
            let take = if doubles > 0 && pools.len() >= 2 {
                doubles -= 1;
                2
            } else {
                1
            };
            // SEAM-11 INV-TOP-05: two slots on one server go to two distinct pools, and still count as one server
            for &(pool, node) in pools.iter().take(take) {
                if out.len() == slots {
                    break;
                }
                out.push(PieceTarget {
                    index: clamp(out.len()),
                    node,
                    server,
                    pool,
                });
            }
        }
        out
    }
}

/// The copies branch over the candidates: C3, D2 or R.
fn copies(
    target: &ProtectionPolicy,
    snapshot: &TopologySnapshot,
    c: &Candidates,
    rotation: u64,
    metadata: u8,
) -> Result<Selected, Refusal> {
    let s = c.servers.len();
    if s < 2 {
        // SEAM-11 INV-TOP-11: R1, a lone server refuses the write; it never falls back to one server or local-dev
        return Err(Refusal::R {
            eligible_servers: s,
        });
    }
    let Some(replica3) = ProtectionPolicy::catalogue(ProtectionPolicyId::Replica3Server1) else {
        return Err(Refusal::Layout(LayoutRefusal::UnsupportedPolicy));
    };
    if s >= 3 {
        // C3: the S1 strict copies, unchanged; the candidates' nodes are the eligible set, so select_copies counts the
        // same servers
        let layout = select_copies(&replica3, snapshot, &c.nodes(), c.coordinator, rotation)
            .map_err(Refusal::Layout)?;
        let servers: Vec<ServerId> = layout.targets.iter().map(|t| t.server).collect();
        return Ok(Selected {
            coverage: coverage(target, &servers, 1),
            layout: Layout::Copies(layout),
            case: Case::C3,
            metadata_tolerated_servers: metadata,
            gate_forced_copies: false,
        });
    }
    // D2: three copies on three distinct pools when the two servers hold three, else one per server
    let order = c.rotation_order(rotation);
    let pools: usize = c.servers.values().map(BTreeMap::len).sum();
    let targets = c.fill(&order, if pools >= 3 { 3 } else { 2 });
    let servers: Vec<ServerId> = targets.iter().map(|t| t.server).collect();
    Ok(Selected {
        coverage: coverage(target, &servers, 1),
        layout: Layout::PooledCopies(PooledCopiesLayout {
            policy: replica3.reference(),
            label: replica3.label,
            targets,
            topology_generation: snapshot.generation,
        }),
        case: Case::D2,
        metadata_tolerated_servers: metadata,
        gate_forced_copies: false,
    })
}
