//! C2 `AppendMeterCheckpoint` (SEAM-08 method 7; SEAM-03 §3.16, INV-MD-61, CT-MD-56; SEAM-25 INV-BIL-30): the
//! adapter's one write. S4.20 slice 1 (owner rulings Q1-Q5).
//!
//! The order; every step before the append refuses without a read or a write:
//! 1. no meter ports: `ERR_FEATURE_DISABLED` (an adapter built without them), before the body is read. Since S4.21 5a
//!    a product build wires them, with [`crate::assign_cache::RecordAcceptance`] as the acceptance facts;
//! 2. decode (`wire::decode_append_meter_checkpoint`): a kind other than LbRelay (1) is `BIL_EVIDENCE_REJECTED`, any
//!    other shape fault `ERR_MALFORMED_MESSAGE`;
//! 3. the acceptance rule, one uniform `BIL_EVIDENCE_REJECTED` with no detail: the peer is nv-stx-lb, its node holds a
//!    ServiceAssignment for the request's namespace ([`MeterAcceptance::assigned_scope`]), and the producer the
//!    assignment records map `(peer node, LbRelay, producer_index)` to ([`MeterAcceptance::producer_of`]) is the
//!    request's `producer_id`. An unassigned namespace and another member's namespace answer byte-identically, so the
//!    answer never tells whether a namespace exists or whose it is. The producer is the authenticated peer's, never the
//!    body's alone;
//! 4. the append ([`MeterLog::append`] with a [`MeterAppend`] only this module builds): storage mints the CommitId and
//!    OutboxEventIds and runs CP-019's transaction (`meter_append`), which also holds every part's header to the
//!    request's (`BIL_EVIDENCE_REJECTED`) and refuses an empty part list (`ERR_MALFORMED_MESSAGE`);
//! 5. the answer, `Committed` or `Duplicate` with the first part's commit order, shape-checked and encoded. It carries
//!    no read: the order only. (S4.21 task 5) A stale-by-one `Duplicate` (a late append of seq M after M + 1 committed
//!    and deleted M's row) answers with the next checkpoint's (M + 1's) first commit order instead.
//!
//! **The sealed door.** The write scope (`MetadataScope::for_lb_meter_append`, feature `mint-lb-meter`, granted to
//! CP-019 alone) is built only inside [`MeterAppend::run`], and a `MeterAppend` is built only by step 3, so storage's
//! [`MeterLog`] supplies IDs and time but never a scope, a namespace or a producer.

use core::future::Future;
use core::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_errors::{Deadline, NvStxError, bil, err};
use nv_stx_metadata::authority::{MdError, MetadataAuthority, MetadataScope};
use nv_stx_metadata::lb_adapter::{AppendMeterCheckpoint, AppendMeterCheckpointResult, wire};
use nv_stx_types::id::{CommitId, NamespaceId, NodeId, OutboxEventId, ProducerId};
use nv_stx_types::{NamespaceScope, ServiceInstanceRef, ServiceRole};

use super::{LbAdapter, error, seal};
use crate::own_producer::ProducerRegistry;

/// The adapter's own bound on one append transaction (below storage's META host bound).
const METER_CALL_BUDGET: Duration = Duration::from_secs(5);

/// The acceptance facts of `AppendMeterCheckpoint` (SEAM-03 §3.16 acceptance rule; SEAM-25 INV-BIL-30).
///
/// **Sealed.** Only CP-019 implements it (the records cache `assign_cache::RecordAcceptance`, and the stand-ins: the
/// catalog, the bed source and the test-doubles fixture), like `GuardStandIns`: the supertrait's module is private to
/// CP-019.
// SEAM-03 INV-MD-61 OD-MD-29: (S4.21 5a) a product build answers from the ServiceAssignment 0x0E and TelemetryAssignment
// 0x11 records; the bed and the tests keep the stand-in rows
pub trait MeterAcceptance: seal::Sealed + Send + Sync {
    /// The `(tenant, namespace)` scope `peer`'s node holds a ServiceAssignment for whose namespace is `namespace`, or
    /// `None` when it holds none. Never a guess and never a fallback.
    fn assigned_scope(
        &self,
        peer: &ServiceInstanceRef,
        namespace: &NamespaceId,
    ) -> Option<NamespaceScope>;

    /// The SEAM-18 `ProducerId` recorded for `(node, kind, index)`, or `None` when none is. Never derived.
    fn producer_of(&self, node: &NodeId, kind: u8, index: u16) -> Option<ProducerId>;

    /// (S4.21 5b-2) True only when `node` holds at least one ACTIVE `ingress` ServiceAssignment row: the
    /// `OwnMeterProducer` acceptance rule. The default, every stand-in's, is `false` (the bed and the fixtures keep
    /// their seeded producers and mint none).
    fn is_ingress_member(&self, _node: &NodeId) -> bool {
        false
    }
}

/// The boxed future of one [`MeterLog::append`] (boxed so the port stays object-safe).
pub type MeterFuture<'a> =
    Pin<Box<dyn Future<Output = Result<AppendMeterCheckpointResult, NvStxError>> + Send + 'a>>;

/// Storage's half of the append: it mints the CommitId (one per call) and one OutboxEventId per part with the storage
/// kernel (SEAM-02 kinds 0x0013 and 0x0022) and runs [`MeterAppend::run`] against its metadata authority.
pub trait MeterLog: Send + Sync {
    /// Runs one accepted append.
    fn append(&self, append: MeterAppend) -> MeterFuture<'_>;
}

/// The meter ports an adapter serves `AppendMeterCheckpoint` with ([`LbAdapter::with_meter`]); without them method 7
/// answers `ERR_FEATURE_DISABLED`. (S4.21 5b-2) `producers`, the record half of `OwnMeterProducer` (method 15) with
/// storage's minting port inside; `None` (the bed's, which keeps its seeded producers) answers method 15
/// `ERR_FEATURE_DISABLED`.
#[derive(Clone)]
pub struct MeterPorts {
    pub log: Arc<dyn MeterLog>,
    pub accept: Arc<dyn MeterAcceptance>,
    pub producers: Option<Arc<dyn ProducerRegistry>>,
}

impl core::fmt::Debug for MeterPorts {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MeterPorts").finish_non_exhaustive()
    }
}

/// One accepted append: the assigned scope, the checkpoint and its deadline. Built only by the adapter's acceptance
/// rule (its fields are private and it has no public constructor); consumed by [`MeterAppend::run`].
#[derive(Debug)]
pub struct MeterAppend {
    scope: NamespaceScope,
    request: AppendMeterCheckpoint,
    deadline: Deadline,
}

impl MeterAppend {
    /// How many parts (OutboxEventIds to mint) the append carries.
    pub fn parts(&self) -> usize {
        self.request.parts.len()
    }

    /// Runs CP-019's append transaction under the sealed `LbAdapter` scope of this append, self-marked with `commit`.
    /// `events` holds one kernel-minted OutboxEventId per part ([`Self::parts`]); `now_unix_ms` stamps the events
    /// (advisory) and the dedup record.
    ///
    /// # Errors
    /// `crate::meter_append::append_meter_checkpoint`'s.
    pub async fn run<A: MetadataAuthority>(
        self,
        authority: &A,
        commit: CommitId,
        events: &[OutboxEventId],
        now_unix_ms: i64,
    ) -> Result<AppendMeterCheckpointResult, MdError> {
        // SEAM-03 INV-MD-61: the one place the meter scope is built, from the acceptance rule's facts
        let scope = MetadataScope::for_lb_meter_append(
            self.scope,
            self.request.producer_id,
            self.deadline,
            commit,
        );
        crate::meter_append::append_meter_checkpoint(
            authority,
            &scope,
            &self.request,
            events,
            now_unix_ms,
        )
        .await
    }
}

/// The uniform refusal of the acceptance rule and of evidence: one code, no detail.
fn rejected() -> NvStxError {
    error(bil::BIL_EVIDENCE_REJECTED)
}

impl<E, S, P, G, O, K, R, H> LbAdapter<E, S, P, G, O, K, R, H> {
    /// The same adapter serving `AppendMeterCheckpoint` through `ports` (the bed's since S4.20 slice 1, the product's since S4.21 5a).
    #[must_use]
    pub fn with_meter(mut self, ports: MeterPorts) -> Self {
        self.meter = Some(ports);
        self
    }

    /// True when meter ports are wired: storage offers META feature bit 14 only then.
    pub fn serves_meter(&self) -> bool {
        self.meter.is_some()
    }

    /// C2 `AppendMeterCheckpoint` (SEAM-08 method 7): the encoded `AppendMeterCheckpointAnswer` for one encoded
    /// `AppendMeterCheckpointRequest` from the authenticated `peer` (module docs).
    ///
    /// # Errors
    /// - `ERR_FEATURE_DISABLED`: no meter ports (before the body is read).
    /// - `ERR_MALFORMED_MESSAGE`: outside the fixed shape, or no part.
    /// - `BIL_EVIDENCE_REJECTED`: a kind other than LbRelay, a peer that is not nv-stx-lb, an unassigned or foreign
    ///   namespace, a producer or index that is not the peer's, a part whose header differs, or a changed resend.
    /// - the append's (`MD_CONFLICT`, `MD_AMBIGUOUS_COMMIT`, the store's failure class, `MD_VALUE_MALFORMED`).
    /// - `ERR_INTERNAL`: an answer that cannot be encoded.
    pub async fn append_meter_checkpoint(
        &self,
        peer: &ServiceInstanceRef,
        request: &[u8],
    ) -> Result<Vec<u8>, NvStxError> {
        // OD-MD-29: without meter ports the method is not served, before the body is read
        let Some(ports) = &self.meter else {
            return Err(error(err::ERR_FEATURE_DISABLED));
        };
        // SEAM-03 INV-MD-34: the fixed shape is checked before any read
        let req = wire::decode_append_meter_checkpoint(request).map_err(|r| {
            if r.is_evidence_rejection() {
                rejected()
            } else {
                error(err::ERR_MALFORMED_MESSAGE)
            }
        })?;
        // INV-MD-61 (SEAM-03) and INV-BIL-30 (SEAM-25): the acceptance rule; every refusal is the same answer
        if peer.role != ServiceRole::Lb {
            return Err(rejected());
        }
        let scope = ports
            .accept
            .assigned_scope(peer, &req.namespace)
            .ok_or_else(rejected)?;
        // the producer is the authenticated peer's: its node, LbRelay and the index, never the body's id alone
        let producer = ports
            .accept
            .producer_of(&peer.node, req.producer_kind, req.producer_index)
            .ok_or_else(rejected)?;
        if producer != req.producer_id {
            return Err(rejected());
        }
        let append = MeterAppend {
            scope,
            request: req,
            deadline: Deadline::after(Instant::now(), METER_CALL_BUDGET),
        };
        let result = ports.log.append(append).await?;
        // SEAM-03 INV-MD-34: the adapter checks its own answer before it leaves
        wire::encode_append_meter_checkpoint_answer(&result).map_err(|_| error(err::ERR_INTERNAL))
    }

    /// (S4.21 5b-2) C2 `OwnMeterProducer` (SEAM-08 method 15): the encoded `OwnMeterProducerAnswer`, the authenticated
    /// `peer`'s own SEAM-18 `LbRelay` producer (index 0), minted and recorded in the TelemetryAssignment `0x11` family
    /// the first time it asks (`own_producer::own_lb_producer`). The producer is always the peer's node's: the request
    /// names nothing.
    ///
    /// The order; every step before the record half refuses without a read or a write:
    /// 1. no meter ports, or meter ports without the producer registry: `ERR_FEATURE_DISABLED`, before the body is read;
    /// 2. decode (`wire::decode_own_meter_producer`): bytes that are not a protobuf message are `ERR_MALFORMED_MESSAGE`;
    /// 3. the acceptance rule, method 7's one uniform `BIL_EVIDENCE_REJECTED` with no detail: the peer is nv-stx-lb and
    ///    its node holds at least one ACTIVE `ingress` ServiceAssignment row ([`MeterAcceptance::is_ingress_member`]);
    /// 4. the record half, then the answer.
    ///
    /// # Errors
    /// - `ERR_FEATURE_DISABLED`, `ERR_MALFORMED_MESSAGE`, `BIL_EVIDENCE_REJECTED` as above;
    /// - the record half's (`MD_CONFLICT` when the family still races: ask again; `MD_BOUND_EXCEEDED`,
    ///   `MD_VALUE_MALFORMED`, the store's failure class, the issuer's).
    pub async fn own_meter_producer(
        &self,
        peer: &ServiceInstanceRef,
        request: &[u8],
    ) -> Result<Vec<u8>, NvStxError> {
        // OD-MD-29: without the meter ports' producer registry the method is not served, before the body is read
        let Some((accept, producers)) = self
            .meter
            .as_ref()
            .and_then(|p| Some((&p.accept, p.producers.as_ref()?)))
        else {
            return Err(error(err::ERR_FEATURE_DISABLED));
        };
        // SEAM-03 INV-MD-34: the fixed shape is checked before any read
        wire::decode_own_meter_producer(request).map_err(|_| error(err::ERR_MALFORMED_MESSAGE))?;
        // INV-MD-61 (SEAM-03) and INV-BIL-30 (SEAM-25): only an assigned lb learns (or causes the minting of) a
        // producer, and every refusal is method 7's one answer
        if peer.role != ServiceRole::Lb || !accept.is_ingress_member(&peer.node) {
            return Err(rejected());
        }
        let answer = producers.own_lb_producer(peer.node).await?;
        Ok(wire::encode_own_meter_producer_answer(&answer))
    }
}

#[cfg(test)]
#[path = "lb_adapter_meter_tests.rs"]
mod tests;
