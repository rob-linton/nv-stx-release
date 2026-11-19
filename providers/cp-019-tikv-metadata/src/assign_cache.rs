//! S4.21 task 5, slice 5a: [`RecordAcceptance`], the product source of `AppendMeterCheckpoint`'s acceptance facts
//! (SEAM-03 §3.16 acceptance rule, INV-MD-61; SEAM-25 INV-BIL-30) and of [`ServiceAssignments`], read from the
//! infrastructure records instead of a stand-in: ServiceAssignment `0x0E` (which lb member serves which namespace) and
//! TelemetryAssignment `0x11` (which `ProducerId` the management authority recorded for `(node, kind, index)`).
//!
//! The adapter's ports are synchronous, so the facts are an in-memory snapshot of both families, filled by
//! [`RecordAcceptance::refresh`]: one bounded prefix scan of each family through the [`AssignmentStore`] (at most
//! [`MAX_SERVICE_ROWS`] rows and [`MAX_TELEMETRY_RECORDS`] records; more is a refused load). The host runs a refresh
//! every [`REFRESH_EVERY`]. Fail closed, never a stale guess:
//! - a snapshot older than [`MAX_AGE`] (measured on the monotonic clock from the start of the load that filled it),
//!   one never loaded, and one whose last load failed (a scan error, a record that does not decode, a bound exceeded,
//!   or a producer recorded twice across records) all answer `None` / `false`: every append is then refused with the
//!   adapter's one uniform `BIL_EVIDENCE_REJECTED`, with no new detail;
//! - (S4.21 5b-2, pilot review HIGH) the two halves fail apart: a load whose ServiceAssignment half fails drops the
//!   whole snapshot, but one whose TelemetryAssignment half alone fails (a scan error, a record that does not decode,
//!   the bound, or a producer recorded twice, as a half-finished `own_producer` convergence leaves it) keeps the
//!   ServiceAssignment half with producers marked not loaded. Every method-7 fact (`assigned_scope`, `producer_of`,
//!   `is_assigned`) still needs both halves, so appends stay refused; only `is_ingress_member` answers from the
//!   ServiceAssignment half, so C2 `OwnMeterProducer` still reaches `own_producer::own_lb_producer`, which reads the
//!   records itself and converges them. Both halves share the snapshot's age bound;
//! - only ACTIVE rows of role `ingress` (SEAM-11 DeploymentRole 1, nv-stx-lb) count; `assigned_scope` matches the
//!   peer's node to the row's member and the namespace to the key's, and the tenant comes from the key. One namespace
//!   under two tenants (which no correct store holds) answers `None`.
//!
//! The answers are hints for one call's acceptance only: they change no record, and the append itself still runs the
//! sealed meter scope's own checks (SEAM-03 INV-MD-61).
// SEAM-03 INV-MD-61 OD-MD-29: the acceptance facts from the records, replacing the stand-in rows in a product build

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::authority::MdError;
use nv_stx_metadata::key::strinc;
use nv_stx_metadata::records::service_assignment::{
    AssignmentState, decode_service_assignment, service_assignment_prefix,
};
use nv_stx_metadata::records::telemetry_assignment::{
    decode_telemetry_assignment, telemetry_assignment_prefix,
};
use nv_stx_types::id::{NamespaceId, NodeId, ProducerId, TenantId};
use nv_stx_types::{DeploymentRole, NamespaceScope, ServiceInstanceRef, ServiceRole};

use crate::infra_assign::AssignmentStore;
use crate::lb_adapter::ServiceAssignments;

/// How often the host refreshes the snapshot.
pub const REFRESH_EVERY: Duration = Duration::from_secs(5);
/// The oldest snapshot that answers; an older one answers nothing.
pub const MAX_AGE: Duration = Duration::from_secs(30);
/// The most ServiceAssignment rows one load reads (a larger family is a refused load).
pub const MAX_SERVICE_ROWS: u32 = 16_384;
/// The most TelemetryAssignment records one load reads (each holds at most 4096 producers).
pub const MAX_TELEMETRY_RECORDS: u32 = 256;

/// The ServiceAssignment half: `(member node, namespace)` → the key's tenant, ACTIVE `ingress` rows only; `None` for a
/// namespace two tenants' rows name.
type Assigned = BTreeMap<([u8; 16], [u8; 16]), Option<TenantId>>;
/// The TelemetryAssignment half: `(node, kind, index)` → the recorded ProducerId.
type Producers = BTreeMap<([u8; 16], u8, u16), ProducerId>;

/// One loaded snapshot of both families.
struct Loaded {
    /// When the load that filled it started (monotonic).
    at: Instant,
    /// The ServiceAssignment half.
    assigned: Assigned,
    /// The TelemetryAssignment half; `None` when that half of this load failed (every producer fact then answers
    /// nothing).
    producers: Option<Producers>,
}

/// The acceptance facts from the assignment records over store `S` (module docs).
pub struct RecordAcceptance<S> {
    store: Arc<S>,
    max_age: Duration,
    loaded: RwLock<Option<Loaded>>,
}

impl<S> core::fmt::Debug for RecordAcceptance<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RecordAcceptance").finish_non_exhaustive()
    }
}

fn bound_exceeded() -> MdError {
    NvStxError::builder(md::MD_BOUND_EXCEEDED).build()
}

fn malformed(why: &'static str) -> MdError {
    nv_stx_metadata::MdCodecError::ValueMalformed(why).into()
}

impl<S: AssignmentStore> RecordAcceptance<S> {
    /// Over `store`, never loaded: every answer is `None` until the first [`Self::refresh`] succeeds.
    #[must_use]
    pub fn new(store: Arc<S>) -> Self {
        Self {
            store,
            max_age: MAX_AGE,
            loaded: RwLock::new(None),
        }
    }

    /// The same cache with a shorter age bound (at most [`MAX_AGE`]; a longer one is clamped to it).
    #[must_use]
    pub fn with_max_age(mut self, max_age: Duration) -> Self {
        self.max_age = max_age.min(MAX_AGE);
        self
    }

    /// Loads both families and replaces the snapshot. A failure of the ServiceAssignment half drops the snapshot
    /// (every answer `None` until a later load succeeds); a failure of the TelemetryAssignment half alone keeps the
    /// ServiceAssignment half with producers not loaded (module docs). Either failure is logged and returned.
    ///
    /// # Errors
    /// The store's failure class; `MD_BOUND_EXCEEDED` past [`MAX_SERVICE_ROWS`] or [`MAX_TELEMETRY_RECORDS`];
    /// `MD_VALUE_MALFORMED` for a record that does not decode or a producer recorded twice.
    pub async fn refresh(&self) -> Result<(), MdError> {
        let at = Instant::now();
        let (snapshot, outcome) = match self.load_assigned().await {
            Ok(assigned) => match self.load_producers().await {
                Ok(p) => (Some((assigned, Some(p))), Ok(())),
                Err(e) => {
                    // SEAM-03 INV-MD-19: producers not loaded answer nothing, never a stale map; the ServiceAssignment
                    // half stays so OwnMeterProducer can still reach the records and converge them
                    tracing::warn!(
                        code = %e.code(),
                        "md.assign_cache: TelemetryAssignment records not loaded; meter appends are refused until a load succeeds"
                    );
                    (Some((assigned, None)), Err(e))
                }
            },
            Err(e) => {
                tracing::warn!(
                    code = %e.code(),
                    "md.assign_cache: assignment records not loaded; meter appends are refused until a load succeeds"
                );
                (None, Err(e))
            }
        };
        // a poisoned lock is never read again: `with_current` then answers nothing
        if let Ok(mut slot) = self.loaded.write() {
            *slot = snapshot.map(|(assigned, producers)| Loaded {
                at,
                assigned,
                producers,
            });
        }
        outcome
    }

    /// The ServiceAssignment half: `(member node, namespace)` → tenant, ACTIVE `ingress` rows only.
    async fn load_assigned(&self) -> Result<Assigned, MdError> {
        let mut assigned = BTreeMap::new();
        for (key, value) in self
            .scan_family(service_assignment_prefix(), MAX_SERVICE_ROWS)
            .await?
        {
            let (id, body) = decode_service_assignment(&key, &value)?;
            // SEAM-03 INV-MD-61: only an ACTIVE ingress (nv-stx-lb) row assigns a namespace to the member
            if id.role != DeploymentRole::Ingress || body.state() != Some(AssignmentState::Active) {
                continue;
            }
            let slot = (*id.member.as_bytes(), *id.scope.namespace.as_bytes());
            let tenant = Some(id.scope.tenant);
            assigned
                .entry(slot)
                .and_modify(|t: &mut Option<TenantId>| {
                    if *t != tenant {
                        *t = None;
                    }
                })
                .or_insert(tenant);
        }
        Ok(assigned)
    }

    /// The TelemetryAssignment half: `(node, kind, index)` → the recorded ProducerId.
    async fn load_producers(&self) -> Result<Producers, MdError> {
        let mut producers = BTreeMap::new();
        let mut ids = BTreeMap::new();
        for (key, value) in self
            .scan_family(telemetry_assignment_prefix(), MAX_TELEMETRY_RECORDS)
            .await?
        {
            let (_, body) = decode_telemetry_assignment(&key, &value)?;
            for p in &body.producers {
                let (node, kind, index, id) = p
                    .parts()
                    .ok_or_else(|| malformed("a producer that does not decode"))?;
                let slot = (*node.as_bytes(), kind, index);
                // SEAM-03 INV-MD-61: (SEAM-18 §3.18) one ProducerId per producer across every record; two answers
                // for one producer, or one ProducerId for two, refuse the load rather than pick one
                if producers.insert(slot, id).is_some()
                    || ids.insert(*id.as_bytes(), slot).is_some()
                {
                    return Err(malformed(
                        "a producer recorded twice across assignment records",
                    ));
                }
            }
        }
        Ok(producers)
    }

    /// Every row of the family starting `prefix`, at most `max`: one scan of `max + 1` so a larger family is seen and
    /// refused, never read in part.
    async fn scan_family(
        &self,
        prefix: Vec<u8>,
        max: u32,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, MdError> {
        let end = strinc(&prefix)?;
        // SEAM-03 INV-MD-08: a bounded scan; past the bound the load is refused, never served partly
        let rows = self.store.scan(prefix, end, max.saturating_add(1)).await?;
        if rows.len() > usize::try_from(max).unwrap_or(usize::MAX) {
            return Err(bound_exceeded());
        }
        Ok(rows)
    }
}

impl<S> RecordAcceptance<S> {
    /// The current snapshot's answer to `f`, or `None` when there is none or it is older than the age bound.
    fn with_current<T>(&self, f: impl FnOnce(&Loaded) -> Option<T>) -> Option<T> {
        let guard = self.loaded.read().ok()?;
        // SEAM-03 INV-MD-19: no snapshot, or one past its age bound, is no answer, never a stale guess
        let loaded = guard.as_ref().filter(|l| l.at.elapsed() <= self.max_age)?;
        f(loaded)
    }

    /// [`Self::with_current`] for a method-7 fact: also `None` while the producers are not loaded, so a TelemetryAssignment
    /// half that failed refuses every append (only `is_ingress_member` reads the ServiceAssignment half alone).
    fn with_complete<T>(&self, f: impl FnOnce(&Loaded) -> Option<T>) -> Option<T> {
        self.with_current(|l| l.producers.as_ref().and_then(|_| f(l)))
    }

    fn scope_of(&self, node: &NodeId, namespace: &NamespaceId) -> Option<NamespaceScope> {
        self.with_complete(|l| {
            let tenant = (*l.assigned.get(&(*node.as_bytes(), *namespace.as_bytes()))?)?;
            Some(NamespaceScope {
                tenant,
                namespace: *namespace,
            })
        })
    }
}

impl<S> crate::lb_adapter::seal::Sealed for RecordAcceptance<S> {}

impl<S: Send + Sync> crate::lb_adapter::MeterAcceptance for RecordAcceptance<S> {
    fn assigned_scope(
        &self,
        peer: &ServiceInstanceRef,
        namespace: &NamespaceId,
    ) -> Option<NamespaceScope> {
        self.scope_of(&peer.node, namespace)
    }

    fn producer_of(&self, node: &NodeId, kind: u8, index: u16) -> Option<ProducerId> {
        self.with_complete(|l| {
            l.producers
                .as_ref()?
                .get(&(*node.as_bytes(), kind, index))
                .copied()
        })
    }

    fn is_ingress_member(&self, node: &NodeId) -> bool {
        // SEAM-03 INV-MD-61: (S4.21 5b-2) at least one ACTIVE ingress row names the node, whatever its namespace (a
        // namespace two tenants' rows name still counts: the node is assigned either way). (Pilot review HIGH) It reads
        // the ServiceAssignment half alone, within the age bound, so a TelemetryAssignment half that does not load
        // (a half-finished convergence) never stops OwnMeterProducer from converging it
        self.with_current(|l| {
            l.assigned
                .range((*node.as_bytes(), [0u8; 16])..=(*node.as_bytes(), [0xFF; 16]))
                .next()
                .map(|_| ())
        })
        .is_some()
    }
}

impl<S: Send + Sync> ServiceAssignments for RecordAcceptance<S> {
    fn is_assigned(&self, peer: &ServiceInstanceRef, scope: &NamespaceScope) -> bool {
        peer.role == ServiceRole::Lb
            && self
                .scope_of(&peer.node, &scope.namespace)
                .is_some_and(|s| s == *scope)
    }
}

#[cfg(test)]
#[path = "assign_cache_tests.rs"]
mod tests;
