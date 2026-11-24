//! S4.32 slice S5 (DESIGN §3.2-§3.6): one PUT's cross-server placement, resolved at its W1 pin before `Accepted` and any
//! byte, from the pure evaluators of S1b/S1e (`nv_stx_topology::layout`).
//!
//! - [`resolve`] maps the W4 eligible snapshot to a [`ResolvedPlacement`] (cases C3, D2, U and `local-dev`) or to a
//!   [`RefusedPlacement`] (case R, R1): the caller answers a retryable 503 (`IO_ADMISSION_REJECTED`) carrying
//!   `RpcStatus.retry_after_ms` = [`REFUSE_RETRY_AFTER_S`] × 1000, before any byte.
//! - [`ResolvedPlacement::one_sync_holders`] and [`ResolvedPlacement::below_policy`] are the two facts the ack mode
//!   reads at W1 (§3.8): this slice's two-sync rule and S6.23 slice G's one-sync gate read the same values.
//! - [`ResolvedPlacement::recheck`] is the W6 re-check of §3.5 rule 2 over the copies the PUT holds, under the
//!   layout's OWN caps: C3 at most one copy per server on 3 distinct servers; D2 at most 2 per server on distinct pools
//!   and 2 distinct servers (never C3's max-1, nv-stx3 #3895 LOW-4).
//!
//! The EC gate (§3.2 M3) is the compiled constant [`EC_GATE_OPEN`], false until S7g: every EC value of
//! `protection.default_layout` runs as `replica3`, with one ERROR per EC value and one count ([`gate_forced_count`],
//! `exec::ec::GATE_REPORT`: S5e part 3 routes the W1 selection through `exec::ec::select_cluster_layout`).
//! Everything here but that ERROR and count is pure over its inputs (SEAM-11 INV-TOP-46).
#![cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "S4.32 S5 W1 API surface: route_put's W1 pin calls it in the next commit"
    )
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use aws_lc_rs::digest;
use nv_stx_topology::layout::{
    BodyClass, Case, Coverage, DefaultLayout, Layout, PutView, Refusal, Selected,
};
use nv_stx_topology::placement::{NodeLifecycle, ProtectionPolicyId, TopologySnapshot};
use nv_stx_types::id::{CommitId, NodeId, ServerId};

/// `protection.refuse_retry_after_s` (DESIGN §3.6 R1): the Retry-After of a refused write, the breaker's first open
/// interval.
pub(crate) const REFUSE_RETRY_AFTER_S: u32 = 5;

/// (S4.32 S5 part 2; XO wrap-up order of 23 November 2026; lifted for bed builds by part 3) Whether a bound copies PUT
/// may be ACKED through the cross-server copier. `true` in a bed build (`bed-config-source`) and this crate's tests,
/// now that the commit-time versioning re-read holds (part 3 item 1: a bound write that reads a versioned bucket at
/// commit runs two-sync, `Early::BoundVersioned`) and the copier needs no prior knowledge of its peers (item 3, the
/// target-chosen marker). `false` in every product build (no feature): the `copier_missing` refusal (503, Retry-After
/// 5) stays, and a product start has no W1 source anyway until S5b.
// SEAM-05 INV-IO-17: never acked on fewer copies; a product build refuses a bound copies PUT retryable
pub(crate) const COPIER_ACKS: bool = cfg!(any(test, feature = "bed-config-source"));

/// `protection.ec_gate_open` (DESIGN §3.2 M3): THE one gate, `crate::ec`'s constant (false until the gate PR, S7g), so
/// flipping it opens the node's EC write layout and this W1 placement together (S5e part 2 item 1; the source scan
/// `crate::ec::tests::s432_s5e_one_ec_gate` holds that no other module defines one).
// SEAM-11 INV-TOP-11: one switch for the EC layout; a second constant could open one half without the other
pub(crate) use crate::ec::EC_GATE_OPEN;

/// How many PUTs the closed EC gate ran as `replica3` since the start (the one counter, `exec::ec::GATE_REPORT`).
pub(crate) fn gate_forced_count() -> u64 {
    super::ec::GATE_REPORT.forced()
}

/// One slot of a resolved layout: a copy (or, with EC, a piece) on a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Slot {
    /// The slot's index; slot 0 is the coordinator's own copy.
    pub(crate) index: u8,
    /// The node that writes it.
    pub(crate) node: NodeId,
    /// Its server, from the snapshot (U and `local-dev` have no slots).
    pub(crate) server: ServerId,
    /// The pool, when the layout names one (D2 and EC); a C3 copy goes to the target's own allocation.
    pub(crate) pool: Option<[u8; 16]>,
}

/// One PUT's placement at its W1 pin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedPlacement {
    selected: Selected,
    slots: Vec<Slot>,
}

/// Why a PUT gets no placement: the caller refuses it before any byte with a retryable 503 and Retry-After (R1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RefusedPlacement {
    /// The evaluator's reason.
    pub(crate) refusal: Refusal,
}

impl RefusedPlacement {
    /// `RpcStatus.retry_after_ms` of the refusal (DESIGN §3.6 R1).
    pub(crate) const fn retry_after_ms(&self) -> u32 {
        REFUSE_RETRY_AFTER_S * 1000
    }
}

/// Why the W6 re-check refused the copies a PUT holds (DESIGN §3.5 rule 2). The PUT is then a retryable 503 and
/// nothing is acked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum W6Refusal {
    /// A held copy's node is not in the snapshot, or no longer a ready member.
    NotMember,
    /// A held copy's node has no server binding.
    Unbound,
    /// More copies on one server than the layout's own cap.
    PerServerCap,
    /// Two copies on one pool.
    SamePool,
    /// Fewer distinct servers than the layout placed.
    TooFewServers,
    /// The held copies are not the layout's slots (another count or another node).
    NotTheLayout,
}

impl W6Refusal {
    /// The reason as log text.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NotMember => "holder-not-a-ready-member",
            Self::Unbound => "holder-unbound",
            Self::PerServerCap => "over-the-per-server-cap",
            Self::SamePool => "two-copies-on-one-pool",
            Self::TooFewServers => "too-few-servers",
            Self::NotTheLayout => "not-the-placed-layout",
        }
    }
}

/// The rotation of `commit` (DESIGN §3.3: `H(commit_id) mod S`): the first 8 bytes of its SHA-256.
pub(crate) fn rotation(commit: CommitId) -> u64 {
    let d = digest::digest(&digest::SHA256, commit.as_bytes());
    let mut b = [0u8; 8];
    b.copy_from_slice(d.as_ref().get(..8).unwrap_or(&[0; 8]));
    u64::from_be_bytes(b)
}

/// One PUT's placement under the cluster's target policy `target` and `protection.default_layout`, over `put` (the W4
/// eligible snapshot). `local-dev` (one member) and U (unbound) resolve to main's path; C3 and D2 to their copies; R
/// (fewer than two eligible bound servers), or a coordinator that cannot hold slot 0, is refused.
///
/// # Errors
/// [`RefusedPlacement`]: the caller answers 503 with Retry-After before any byte, never places weaker (INV-TOP-11).
pub(crate) fn resolve(
    default_layout: DefaultLayout,
    target: ProtectionPolicyId,
    put: &PutView<'_>,
) -> Result<ResolvedPlacement, RefusedPlacement> {
    resolve_with(default_layout, EC_GATE_OPEN, target, BodyClass::Coded, put)
}

/// (S4.32 S5e part 3) [`resolve`] of a `body` (coded or not) under the EC gate `gate_open`: the selection goes through
/// `exec::ec::select_cluster_layout` (the one switch point and the one closed-gate report, `exec::ec::GATE_REPORT`).
///
/// # Errors
/// As [`resolve`].
pub(crate) fn resolve_with(
    default_layout: DefaultLayout,
    gate_open: bool,
    target: ProtectionPolicyId,
    body: BodyClass,
    put: &PutView<'_>,
) -> Result<ResolvedPlacement, RefusedPlacement> {
    // SEAM-11 INV-TOP-11: the body class matters only once the EC gate opens (S5e, S7g)
    let selected = super::ec::select_cluster_layout(
        &super::ec::GATE_REPORT,
        default_layout,
        gate_open,
        target,
        body,
        put,
    )
    .map_err(|refusal| RefusedPlacement { refusal })?;
    let slots = slots_of(&selected.layout);
    Ok(ResolvedPlacement { selected, slots })
}

/// The cluster facts one PUT's W1 pin reads (DESIGN §3.1, §3.3): the W4 snapshot with its server bindings, the
/// coordinator's filtered eligible set (Active, a live C4 session and member lease, a closed or half-open breaker), the
/// metadata voters, the target policy T and the key `protection.default_layout`. Read from the catalog or the bed
/// source, never from a peer's claim.
#[derive(Clone, Debug)]
pub(crate) struct W1View {
    pub(crate) snapshot: TopologySnapshot,
    pub(crate) eligible: Vec<NodeId>,
    pub(crate) coordinator: NodeId,
    pub(crate) voters: Vec<NodeId>,
    pub(crate) target: ProtectionPolicyId,
    pub(crate) default_layout: DefaultLayout,
    /// (S4.32 S5e part 3) The ClusterMembership record's `protocol_floor`, read with the snapshot: field 16 is built at
    /// W6 against the FRESH view's floor (`exec::ec`). Floors only rise, so a stale read can only under-write (a row
    /// left without field 16), never write one a member cannot decode.
    pub(crate) protocol_floor: u32,
}

impl W1View {
    /// [`resolve`] of the PUT of `commit` over this view.
    ///
    /// # Errors
    /// As [`resolve`].
    pub(crate) fn resolve(&self, commit: CommitId) -> Result<ResolvedPlacement, RefusedPlacement> {
        self.resolve_at(rotation(commit), EC_GATE_OPEN, BodyClass::Coded)
    }

    /// (S4.32 S5e part 3) [`resolve_with`] over this view at `rotation`, for a `body` under the EC gate `gate_open`.
    /// `route_put` pre-selects at rotation 0 before the session begins (the case and its policy depend on the eligible
    /// servers only, never on the rotation, which orders the fill) and resolves again at the commit's own rotation.
    ///
    /// # Errors
    /// As [`resolve`].
    pub(crate) fn resolve_at(
        &self,
        rotation: u64,
        gate_open: bool,
        body: BodyClass,
    ) -> Result<ResolvedPlacement, RefusedPlacement> {
        let put = PutView {
            snapshot: &self.snapshot,
            eligible: &self.eligible,
            coordinator: self.coordinator,
            rotation,
            voters: &self.voters,
        };
        resolve_with(self.default_layout, gate_open, self.target, body, &put)
    }
}

/// Where a PUT's W1 pin reads its [`W1View`]. `None` from [`W1Source::view`] means this node has no bound view (every
/// product build until S5b binds servers, and a bed with no `servers[]`): the PUT takes main's path, as case U does.
pub(crate) trait W1Source: Send + Sync {
    /// The view now (the W4 snapshot), or `None`.
    fn view(&self) -> Option<W1View>;

    /// (S4.32 S5 part 2) The cross-server copier a bound copies placement (C3, D2) is written through; `None` (the
    /// default, and every live start until S5b) keeps the fail-closed refusal ([`copier_missing`]).
    fn copier(&self) -> Option<std::sync::Arc<super::copier::Copier>> {
        None
    }

    /// (S4.32 S5e part 3) The parity coder an EC layout's stripe is coded with; `None` (the default, every live start
    /// until the EC gate PR) refuses an EC layout (503), never writes it as copies (`exec::ec::cluster_write`).
    fn parity_coder(
        &self,
    ) -> Option<std::sync::Arc<dyn nv_stx_object_io::pipeline::ec::ParityCoder>> {
        None
    }

    /// (S4.32 S5e part 3, tests only) The EC gate this source's PUTs run under: the product constant, which a test may
    /// pass open as an input. A non-test build reads [`EC_GATE_OPEN`] alone.
    #[cfg(test)]
    fn ec_gate_open(&self) -> bool {
        EC_GATE_OPEN
    }
}

/// (S4.32 S5e part 3) The EC gate a PUT whose W1 pin reads `source` runs under: [`EC_GATE_OPEN`], the one gate; a test
/// source may pass it open.
pub(crate) fn gate_open(source: &dyn W1Source) -> bool {
    #[cfg(test)]
    {
        source.ec_gate_open()
    }
    #[cfg(not(test))]
    {
        let _ = source;
        EC_GATE_OPEN
    }
}

/// The last level the W1 pin logged: 0 none yet, 1 writes served, 2 writes refused (R).
static LEVEL: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// Tests whose PUTs reach a W1 pin with a view share the process-wide level of [`report_level`]: they hold this lock, so
/// one test's count of the level's log lines is never moved by another's PUTs.
#[cfg(test)]
pub(crate) static W1_PIN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// How many PUTs R1 refused since the start.
static REFUSED: AtomicU64 = AtomicU64::new(0);

/// How many PUTs R1 refused since the start.
pub(crate) fn refused_count() -> u64 {
    REFUSED.load(Ordering::Relaxed)
}

/// The copies write path's peer copier is not wired, so a bound copies placement (C3, D2) is refused retryable instead
/// of being written as one local copy: one ERROR per process, then a count.
static COPIER_MISSING_LOGGED: AtomicBool = AtomicBool::new(false);
static COPIER_MISSING: AtomicU64 = AtomicU64::new(0);

/// Records a PUT refused because its placement `p` needs cross-server copies and no peer copier is wired.
pub(crate) fn copier_missing(p: &ResolvedPlacement) {
    COPIER_MISSING.fetch_add(1, Ordering::Relaxed);
    if !COPIER_MISSING_LOGGED.swap(true, Ordering::AcqRel) {
        tracing::error!(
            case = p.case().as_str(),
            holders = p.one_sync_holders(),
            "S4.32 S5: a bound copies placement needs the cross-server copier, which this build does not wire; the PUT \
             is refused retryable (503, Retry-After), never acked as one local copy"
        );
    }
}

/// How many PUTs [`copier_missing`] refused since the start.
pub(crate) fn copier_missing_count() -> u64 {
    COPIER_MISSING.load(Ordering::Relaxed)
}

/// DESIGN §3.6 reporting: one ERROR on entering R, one WARN on leaving it, never one line per PUT. `outcome` is the
/// W1 pin's result.
pub(crate) fn report_level(outcome: &Result<ResolvedPlacement, RefusedPlacement>) {
    // S4.32 S5m: one `nvstx_io_put_layout_total{case}` count per PUT the pin resolved or refused (R)
    super::protection_metrics::PUT_LAYOUT_COUNTS.record(outcome);
    let now = if outcome.is_err() { 2 } else { 1 };
    let was = LEVEL.swap(now, Ordering::AcqRel);
    match outcome {
        Err(r) => {
            REFUSED.fetch_add(1, Ordering::Relaxed);
            if was != 2 {
                // SEAM-05 INV-IO-17: a refused write is never silent
                tracing::error!(
                    reason = r.refusal.as_str(),
                    retry_after_s = REFUSE_RETRY_AFTER_S,
                    "S4.32 R1: writes refused: fewer than 2 eligible servers; PUTs answer 503 with Retry-After until a \
                     second server is eligible again; reads keep serving"
                );
            }
        }
        Ok(p) if was == 2 => tracing::warn!(
            case = p.case().as_str(),
            below_policy = p.below_policy(),
            "S4.32 R1 cleared: writes resume (a second eligible server is back), no operator step"
        ),
        Ok(_) => {}
    }
}

fn slots_of(layout: &Layout) -> Vec<Slot> {
    match layout {
        Layout::Copies(c) => c
            .targets
            .iter()
            .map(|t| Slot {
                index: t.index,
                node: t.node,
                server: t.server,
                pool: None,
            })
            .collect(),
        Layout::PooledCopies(p) => p
            .targets
            .iter()
            .map(|t| Slot {
                index: t.index,
                node: t.node,
                server: t.server,
                pool: Some(*t.pool.as_bytes()),
            })
            .collect(),
        Layout::Ec(e) => e
            .pieces
            .iter()
            .map(|t| Slot {
                index: t.index,
                node: t.node,
                server: t.server,
                pool: Some(*t.pool.as_bytes()),
            })
            .collect(),
        // U and local-dev take main's path: the writer's own node only
        _ => Vec::new(),
    }
}

impl ResolvedPlacement {
    /// The DESIGN §3.6 case.
    pub(crate) fn case(&self) -> Case {
        self.selected.case
    }

    /// The data coverage the layout gives (DESIGN §3.2), reported and (at floor ≥ 4) stored as field 16.
    pub(crate) fn coverage(&self) -> Coverage {
        self.selected.coverage
    }

    /// The evaluator's selection.
    pub(crate) fn selected(&self) -> &Selected {
        &self.selected
    }

    /// The slots in index order (empty for U and `local-dev`).
    pub(crate) fn slots(&self) -> &[Slot] {
        &self.slots
    }

    /// The number of distinct NODES that will hold a durable copy of this PUT under the layout, the writer's own
    /// included: C3 3, D2 2 (its copies on two servers), `local-dev` and U 1 (main's path writes on the writer only).
    /// An EC layout gives its pieces' distinct nodes, but is never one-sync (§7 Q11: EC writes are always two-sync).
    /// S6.23 slice G reads it at W1, before the ack mode is fixed.
    pub(crate) fn one_sync_holders(&self) -> usize {
        if self.slots.is_empty() {
            return 1;
        }
        let nodes: BTreeSet<NodeId> = self.slots.iter().map(|s| s.node).collect();
        nodes.len()
    }

    /// Whether the layout is below the cluster's target policy, as S1b/S1e's evaluator marks it: always for D2 and U,
    /// for E3 under T = `ec4p2-server2`, never for C3 or `local-dev`. The S5 ack rule and S6.23 slice G read this one
    /// fact.
    pub(crate) fn below_policy(&self) -> bool {
        self.selected.coverage.below_policy
    }

    /// Whether the PUT's copies are bound across servers (C3, D2): the writes `protection.ack_mode` governs (§3.8).
    pub(crate) fn bound_copies(&self) -> bool {
        matches!(self.selected.case, Case::C3 | Case::D2)
    }

    /// Whether the layout is EC (E6, E3; only with the gate open).
    pub(crate) fn is_ec(&self) -> bool {
        matches!(self.selected.case, Case::E6 | Case::E3)
    }

    /// The layout's own per-server cap: C3 1, D2 2, EC its policy's `max_slots_per_domain`.
    fn per_server_cap(&self) -> usize {
        match &self.selected.layout {
            Layout::PooledCopies(_) => 2,
            Layout::Ec(e) => nv_stx_topology::protection::ProtectionPolicy::catalogue(e.policy.id)
                .map_or(1, |p| usize::from(p.max_slots_per_domain)),
            _ => 1,
        }
    }

    /// (S4.32 S5 part 2, DESIGN §3.5) This placement with slot `index` re-placed on `node` of `server` (its pool
    /// `pool`, the target's own allocation's): the copier re-places a slot whose peer cannot be reached once, before any
    /// byte, and [`Self::recheck`] then holds the held copies to the slots as re-placed, under the same caps. `None`
    /// when no slot has that index.
    pub(crate) fn with_slot(
        &self,
        index: u8,
        node: NodeId,
        server: ServerId,
        pool: Option<[u8; 16]>,
    ) -> Option<Self> {
        let mut next = self.clone();
        let slot = next.slots.iter_mut().find(|s| s.index == index)?;
        slot.node = node;
        slot.server = server;
        slot.pool = pool;
        Some(next)
    }

    /// The W6 re-check (DESIGN §3.5 rule 2) of the copies this PUT holds, `held` = (node, pool) of each durable copy,
    /// the coordinator's own included, against `snapshot` read again at W6: every holder a ready member with a server
    /// binding; the holders exactly the layout's nodes, one copy per slot; at most the layout's OWN per-server cap
    /// (D2: 2, never C3's 1); distinct pools; and as many distinct servers as the layout placed. Returns the coverage
    /// the held copies give. U and `local-dev` have nothing to re-check.
    ///
    /// # Errors
    /// [`W6Refusal`]: nothing is acked.
    pub(crate) fn recheck(
        &self,
        snapshot: &TopologySnapshot,
        held: &[(NodeId, [u8; 16])],
    ) -> Result<Coverage, W6Refusal> {
        if self.slots.is_empty() {
            return Ok(self.selected.coverage);
        }
        if held.len() != self.slots.len() {
            return Err(W6Refusal::NotTheLayout);
        }
        let mut want: Vec<NodeId> = self.slots.iter().map(|s| s.node).collect();
        let mut got: Vec<NodeId> = held.iter().map(|(n, _)| *n).collect();
        want.sort_unstable();
        got.sort_unstable();
        if want != got {
            return Err(W6Refusal::NotTheLayout);
        }
        let mut per_server: BTreeMap<ServerId, usize> = BTreeMap::new();
        let mut pools: BTreeSet<[u8; 16]> = BTreeSet::new();
        for (node, pool) in held {
            let Some(v) = snapshot.node(node) else {
                return Err(W6Refusal::NotMember);
            };
            // SEAM-11 INV-TOP-04: a holder fenced or gone since W4 does not count
            if v.lifecycle != NodeLifecycle::Member || !v.instance_ready {
                return Err(W6Refusal::NotMember);
            }
            let Some(server) = v.server else {
                return Err(W6Refusal::Unbound);
            };
            // SEAM-05 INV-IO-16: every copy on its own pool
            if !pools.insert(*pool) {
                return Err(W6Refusal::SamePool);
            }
            *per_server.entry(server).or_default() += 1;
        }
        // SEAM-11 INV-TOP-08: the layout's own cap (D2's 2 per server), never another policy's
        if per_server.values().any(|n| *n > self.per_server_cap()) {
            return Err(W6Refusal::PerServerCap);
        }
        let placed: BTreeSet<ServerId> = self.slots.iter().map(|s| s.server).collect();
        if per_server.len() < placed.len() {
            return Err(W6Refusal::TooFewServers);
        }
        Ok(self.selected.coverage)
    }
}

#[cfg(test)]
mod tests;
