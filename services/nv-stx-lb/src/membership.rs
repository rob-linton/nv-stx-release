//! S6.23 M5a: the lb follows the cluster's ClusterMembership `0x22` record (plan `s623-m5`, nv-stx's binding conditions
//! C1-C3 of 15 November 2026). Routing only: no safety decision rests on the lb. Storage refuses on its own what it must
//! not serve (the M4 gate, `nv-stx-storage` `exec::membership::Serving`; the M6a membership fence, CP-019
//! `authority::MemberFence`, `MD_INSTANCE_FENCED`); this view decides only where traffic goes.
//!
//! - **Read.** Every lb (S6.23 L1: the product's as well as the bed's) reads the record through C2
//!   `ReadClusterMembership` every [`POLL_EVERY`] and at once when a session is lost ([`MembershipView::wake`]).
//! - **Product rule (S6.23 L1, the XO's ruling Q1 of 18 November 2026).** A product lb ([`MembershipView::product`])
//!   bars only Fenced and Removed nodes (with C3's generation bar below, unchanged), and gives Draining and Drained no
//!   new writes (C2); every other node (Declared-seeded, Declared-api, Joining, Active, a node the record does not name)
//!   is routed exactly as a product lb routed it before it read the record: every request. The bed's rule follows.
//! - **Absent is not empty (C1).** Before the first answer, and while storage answers that no record exists, every
//!   configured target is routed as before. Only a present record filters.
//! - **By state.** Active: everything. Draining (and Drained): everything but a new PutObject or CreateMultipartUpload
//!   (C2: the steps of an upload created before, and reads, listings and deletes, still go to the node that holds the
//!   upload; the lb keeps no multipart state, SEAM-05 INV-IO-25). Joining: everything, as Active, but a new write's
//!   pick and a read's pick prefer an Active node and take a Joining one only when no Active one can (the lb owner's
//!   ruling; an existing upload's steps stay on their node either way). A deviation from design M4.4, which left
//!   Joining unrouted: the safety line is the Joining storage's own M4 gate (it 503s its cross-node serving while any
//!   member is UNKNOWN), and a node below the protocol floor never reaches Joining (M7); unrouted, every bed start and
//!   every node restart would be an lb-made 503 window, and a double fault (one node down, another restarting) would
//!   hold the restarting node Joining, routed nothing, until the down node's release. Declared-seeded, Declared-api,
//!   and a node the record does not name: nothing. Fenced and Removed: nothing, and not again until the node's entry
//!   shows a higher instance generation (C3), whatever a later read says.
//! - **Fail static (C3).** A read that fails keeps the last map; its age is logged and counted.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use nv_stx_metadata::records::cluster_membership::{ClusterMembership, MemberState};

/// How often an lb reads the record.
pub(crate) const POLL_EVERY: Duration = Duration::from_secs(2);

/// A failed read is logged on the first failure after an answer and then once per this many failures (~1 min).
const WARN_EVERY: u64 = 30;

/// Where the lb may send a session's requests, by its storage node's entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    /// Every request: no record (or none read yet, C1), or the node is Active.
    All,
    /// Every request, as [`Route::All`], but a pick prefers an [`Route::All`] node (module documentation): the node is
    /// Joining.
    Joining,
    /// Draining or Drained: every request but a new PutObject or CreateMultipartUpload (C2).
    NoNewWrites,
    /// Nothing: Fenced / Removed (C3); in a bed lb also Declared or not in the record.
    Nothing,
}

/// Each member's state and instance generation, by node.
type Members = HashMap<[u8; 16], (MemberState, u64)>;

/// What the lb knows of the record.
#[derive(Debug, Default)]
struct Known {
    /// `None`: never answered (C1); `Some(None)`: no record exists (C1); `Some(Some(_))`: the record's members.
    record: Option<Option<Members>>,
    /// C3: per node, the highest instance generation any read saw it Fenced or Removed at. Kept across every later
    /// read, failed or not: the node routes again only once its entry shows a higher generation.
    barred: HashMap<[u8; 16], u64>,
    /// When the record was last answered (present or absent), on this node's monotonic clock.
    answered_at: Option<Instant>,
}

/// The membership the lb routes by, shared by the poller, the exec pool and each exec session. [`Default`] is the bed's
/// view; [`MembershipView::product`] the product's.
#[derive(Debug, Default)]
pub(crate) struct MembershipView {
    /// S6.23 L1: the product rule (module documentation); `false`: the bed's.
    product: bool,
    known: RwLock<Known>,
    /// Session nodes already logged as not in the record (logged once each).
    told: Mutex<HashSet<[u8; 16]>>,
    wake: tokio::sync::Notify,
    /// Reads answered with a record.
    pub(crate) reads_present: AtomicU64,
    /// Reads answered with no record.
    pub(crate) reads_absent: AtomicU64,
    /// Reads that failed (the last map kept).
    pub(crate) reads_failed: AtomicU64,
}

impl MembershipView {
    /// S6.23 L1: a product lb's view: only Fenced and Removed bar a node, Draining and Drained take no new writes, and
    /// every other node is routed (the XO's ruling Q1, module documentation).
    #[cfg_attr(
        feature = "bed-file-identity",
        allow(dead_code, reason = "a bed start routes by the bed's view")
    )]
    pub(crate) fn product() -> Self {
        Self {
            product: true,
            ..Self::default()
        }
    }

    /// Where `node`'s sessions may be routed.
    pub(crate) fn route(&self, node: &[u8; 16]) -> Route {
        let k = self.known.read().unwrap_or_else(PoisonError::into_inner);
        let entry = match &k.record {
            Some(Some(map)) => Some(map.get(node).copied()),
            None | Some(None) => None,
        };
        // C3: a node seen Fenced or Removed routes again only at a higher instance generation
        if let Some(barred) = k.barred.get(node) {
            match entry {
                Some(Some((state, generation))) if generation > *barred && !barring(state) => {}
                _ => return Route::Nothing,
            }
        }
        if self.product {
            return product_route(entry);
        }
        match entry {
            // C1: no record, or none read yet: every configured target, as before
            None => Route::All,
            Some(None) => {
                drop(k);
                if self
                    .told
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(*node)
                {
                    tracing::warn!(
                        node = %hex(node),
                        "S6.23 M5a: a storage session's node is not in the ClusterMembership record; not routed"
                    );
                }
                Route::Nothing
            }
            Some(Some((state, _))) => match state {
                MemberState::Active => Route::All,
                MemberState::Joining => Route::Joining,
                MemberState::Draining | MemberState::Drained => Route::NoNewWrites,
                _ => Route::Nothing,
            },
        }
    }

    /// Asks the poller for a read now (a session was lost).
    pub(crate) fn wake(&self) {
        self.wake.notify_one();
    }

    /// The age of the last answer at `now`; `None` before the first.
    pub(crate) fn age(&self, now: Instant) -> Option<Duration> {
        self.known
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .answered_at
            .map(|t| now.saturating_duration_since(t))
    }

    /// Takes one read's outcome at `now`: `Ok(None)` no record, `Ok(Some(_))` the record, `Err(class)` a failure.
    pub(crate) fn apply(
        &self,
        read: Result<Option<ClusterMembership>, &'static str>,
        now: Instant,
    ) {
        let record = match read {
            Ok(r) => r,
            Err(class) => {
                // FAIL STATIC (C3): availability only. The last map stays, and no Fenced or Removed node is revived by
                // it (`barred` is never cleared here). The safety line is storage's own: its M4 gate refuses the
                // cross-node serving of a member it cannot judge (nv-stx-storage exec/membership.rs `Serving`) and the
                // M6a fence refuses a released process's write commits (CP-019 authority.rs `MemberFence`,
                // MD_INSTANCE_FENCED), whatever this lb routes.
                let failed = self.reads_failed.fetch_add(1, Ordering::Relaxed);
                let age_ms = self
                    .age(now)
                    .map(|a| u64::try_from(a.as_millis()).unwrap_or(u64::MAX));
                if failed.checked_rem(WARN_EVERY) == Some(0) {
                    tracing::warn!(
                        class,
                        age_ms,
                        failed = failed.saturating_add(1),
                        "S6.23 M5a: the ClusterMembership read failed; routing keeps the last map (never read: every \
                         configured target)"
                    );
                }
                return;
            }
        };
        let mut k = self.known.write().unwrap_or_else(PoisonError::into_inner);
        k.answered_at = Some(now);
        let Some(record) = record else {
            self.reads_absent.fetch_add(1, Ordering::Relaxed);
            if !matches!(k.record, Some(None)) {
                tracing::info!(
                    "S6.23 M5a: no ClusterMembership record; every configured target is routed"
                );
            }
            k.record = Some(None);
            return;
        };
        self.reads_present.fetch_add(1, Ordering::Relaxed);
        let mut map = HashMap::with_capacity(record.members.len());
        for m in &record.members {
            let Ok(node) = <[u8; 16]>::try_from(m.node.as_slice()) else {
                continue;
            };
            let state = m.member_state();
            if barring(state) {
                let at = m.instance_generation.max(m.fenced_at_generation);
                let b = k.barred.entry(node).or_insert(at);
                *b = (*b).max(at);
            }
            map.insert(node, (state, m.instance_generation));
        }
        if k.record.as_ref().and_then(Option::as_ref) != Some(&map) {
            let count = |f: fn(MemberState) -> bool| map.values().filter(|(s, _)| f(*s)).count();
            tracing::info!(
                members = map.len(),
                active = count(|s| s == MemberState::Active),
                draining = count(|s| matches!(s, MemberState::Draining | MemberState::Drained)),
                fenced_or_removed = count(barring),
                cluster_epoch = record.cluster_epoch,
                "S6.23 M5a: ClusterMembership changed; routing follows it"
            );
        }
        k.record = Some(Some(map));
    }
}

/// S6.23 L1, the XO's ruling Q1: a product lb's route for a node not barred by C3, by its entry (`None`: no record or
/// none read yet; `Some(None)`: the record does not name it). Only Fenced and Removed are refused; Draining and Drained
/// take no new writes; everything else is routed as before the product lb read the record.
fn product_route(entry: Option<Option<(MemberState, u64)>>) -> Route {
    match entry {
        Some(Some((state, _))) if barring(state) => Route::Nothing,
        Some(Some((MemberState::Draining | MemberState::Drained, _))) => Route::NoNewWrites,
        None | Some(None | Some(_)) => Route::All,
    }
}

/// Fenced or Removed: a state that bars the node until a higher instance generation (C3).
fn barring(s: MemberState) -> bool {
    matches!(s, MemberState::Fenced | MemberState::Removed)
}

pub(crate) fn hex(b: &[u8; 16]) -> String {
    use core::fmt::Write as _;
    b.iter().fold(String::with_capacity(32), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// One read of the record over `meta` (C2 `ReadClusterMembership`), under a fresh `RequestId` from the lb kernel's
/// minter, a [`POLL_EVERY`] budget and a system-scope trace; `Err` names the failure's class only.
pub(crate) async fn read_through(
    meta: &crate::meta::MetaClient,
    config_generation: core::num::NonZeroU64,
) -> Result<Option<ClusterMembership>, &'static str> {
    use nv_stx_telemetry::{TraceContext, TraceFlags, TraceScope};
    use nv_stx_types::id::RequestKind;
    let mut entropy = crate::serve::respond::Entropy::new();
    let request_id = nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Lb, RequestKind>(&mut entropy)
        .map_err(|_| "request_id")?;
    let h = crate::meta::MetaHeader {
        request_id,
        // not sent: the membership read carries no scope
        scope: nv_stx_rpc::proto::EnvelopeScope::default(),
        deadline: nv_stx_errors::Deadline::after(Instant::now(), POLL_EVERY),
        trace: TraceContext {
            flags: TraceFlags::default(),
            scope: TraceScope::System,
            trace_id: *request_id.as_bytes(),
            parent_span_id: crate::pipeline::root_span_id(&request_id),
            sample_rate_ppm: 0,
        }
        .encode(),
        config_generation,
    };
    meta.read_cluster_membership(&h)
        .await
        .map_err(|e| e.class())
}

/// The lb's poller (bed and product): reads the record through `read` every [`POLL_EVERY`], or at once on [`MembershipView::wake`],
/// and applies each outcome. It runs until the process ends.
pub(crate) async fn poll<F, Fut>(view: std::sync::Arc<MembershipView>, read: F)
where
    F: Fn() -> Fut,
    Fut: core::future::Future<Output = Result<Option<ClusterMembership>, &'static str>>,
{
    loop {
        let r = read().await;
        view.apply(r, Instant::now());
        tokio::select! {
            () = tokio::time::sleep(POLL_EVERY) => {}
            () = view.wake.notified() => {}
        }
    }
}

#[cfg(test)]
mod tests;
