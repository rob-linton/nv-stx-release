//! S4.21 task 5, slice 5b-2: the record half of C2 `OwnMeterProducer` (SEAM-08 method 15; SEAM-03 §3.16; SEAM-18
//! §3.18): an nv-stx-lb's own SEAM-18 `LbRelay` producer (index 0), found in or added to the TelemetryAssignment `0x11`
//! family, so a product lb learns the `ProducerId` it stamps on its checkpoints with no operator step.
//!
//! [`own_lb_producer`] answers the producer recorded for `(node, LbRelay, 0)` in any `0x11` record. When there is none,
//! it mints a `ProducerId` (SEAM-02 kind `0x00A0`) through the caller's [`ProducerIssuer`] and adds
//! `Producer{node, LbRelay, 0, id}` to the cluster's one record by a compare-and-set on its `assignment_generation`
//! (`infra_assign::put_telemetry_assignment`). The first ask of the cluster creates that record under
//! [`CLUSTER_SITE_RACK`] with a freshly minted `ShardId` (kind `0x00A2`). CP-019 mints neither kind: the issuer is
//! storage's kernel (`ids::mint::<Storage, _>`), passed in as a port.
//!
//! **Convergence.** Several storage nodes may answer first asks at once:
//! - two adds to one record: the loser's compare-and-set is `MD_CONFLICT`; it re-reads and answers what is stored (its
//!   own producer if it was another node's, the winner's if the winner recorded the same node first);
//! - two creates of the record: two minted ShardIds are two keys for one site/rack. Every round that sees more than one
//!   record for [`CLUSTER_SITE_RACK`] converges them on the smallest key: the other record's producers move into it
//!   (one compare-and-set; a producer whose `(node, kind, index)` the smallest record already holds keeps the smallest
//!   record's ID, so the family stays disjoint) and the other record is deleted at the generation that was read
//!   (`infra_assign::delete_telemetry_assignment`, so a producer added to it meanwhile is never lost). A round answers
//!   only from a converged family.
//!
//! Between the move and the delete the moved producers sit in two records, which `assign_cache::RecordAcceptance`
//! refuses to load as producers (fail closed, every append refused) until the delete lands, normally within one round.
//! A convergence cut short (a kill, a store error, the host's budget, [`OWN_ROUNDS`] running out) leaves that state
//! behind; the cache still answers membership from the ServiceAssignment half alone, so the next `OwnMeterProducer`
//! ask reaches this function, which reads the records itself (never the cache) and finishes the convergence (pilot
//! review HIGH). Every round is bounded ([`OWN_ROUNDS`]); a family that is still racing after it is `MD_CONFLICT`, and
//! the caller asks again.
// SEAM-18 OD-TEL-20: (XO ruling (c), 17 November 2026) the signed catalog has no node placement on this branch, so the
// cluster holds ONE TelemetryAssignment shard (site_rack `cluster`); per-rack shards wait for catalog placement

use core::future::Future;
use core::num::NonZeroU64;
use core::pin::Pin;
use std::sync::Arc;

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::authority::MdError;
use nv_stx_metadata::key::strinc;
use nv_stx_metadata::lb_adapter::{OwnMeterProducerAnswer, PRODUCER_KIND_LB_RELAY};
use nv_stx_metadata::records::telemetry_assignment::{
    Producer, TelemetryAssignment, TelemetryAssignmentKey, decode_telemetry_assignment,
    telemetry_assignment_prefix,
};
use nv_stx_types::id::{NodeId, ProducerId, ShardId};

use crate::assign_cache::MAX_TELEMETRY_RECORDS;
use crate::infra_assign::{AssignmentStore, delete_telemetry_assignment, put_telemetry_assignment};

/// The `site_rack` of the cluster's one TelemetryAssignment record (module note: one shard per cluster until the
/// signed catalog carries node placement).
pub const CLUSTER_SITE_RACK: &[u8] = b"cluster";
/// The index of an nv-stx-lb node's one `LbRelay` producer.
pub const LB_PRODUCER_INDEX: u16 = 0;
/// The SEAM-18 §3.18 `ProducerKind` code of `ExtensionHost`: a storage node's plugin-work producer (SEAM-16 §3.25).
pub const PRODUCER_KIND_EXTENSION_HOST: u8 = 6;
/// The index of a storage node's one `ExtensionHost` producer.
pub const EXTENSION_HOST_PRODUCER_INDEX: u16 = 0;

/// The two producer slots this module may record, each a fixed `(kind, index)`: no caller names another kind or index
/// (S3.4 product producers, SEAM-25 owner condition (1), 19 November 2026).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OwnSlot {
    /// An nv-stx-lb's `(LbRelay, 0)`, asked through C2 `OwnMeterProducer` behind the lb gate.
    LbRelay,
    /// A storage node's `(ExtensionHost, 0)`, asked in process by that node's own start.
    ExtensionHost,
}

impl OwnSlot {
    const fn kind_index(self) -> (u8, u16) {
        match self {
            Self::LbRelay => (PRODUCER_KIND_LB_RELAY, LB_PRODUCER_INDEX),
            Self::ExtensionHost => (PRODUCER_KIND_EXTENSION_HOST, EXTENSION_HOST_PRODUCER_INDEX),
        }
    }
}
/// The most read-decide-write rounds one [`own_lb_producer`] runs before a still-racing family is `MD_CONFLICT`.
pub const OWN_ROUNDS: u32 = 8;

/// Mints the two IDs the record half needs and CP-019 may not mint itself (SEAM-02 OD-DM-17: CP-019 has no mint
/// grant). Storage implements it with its kernel's storage marker (`ids::mint::<Storage, ProducerKind>` and
/// `<Storage, ShardKind>`, from the OS CSPRNG).
pub trait ProducerIssuer: Send + Sync {
    /// A fresh `ProducerId` (kind `0x00A0`).
    ///
    /// # Errors
    /// The issuer's failure (no entropy): nothing is written.
    fn producer(&self) -> Result<ProducerId, NvStxError>;

    /// A fresh `ShardId` (kind `0x00A2`), for a TelemetryAssignment record being created.
    ///
    /// # Errors
    /// The issuer's failure (no entropy): nothing is written.
    fn shard(&self) -> Result<ShardId, NvStxError>;
}

/// The boxed future of one [`ProducerRegistry::own_lb_producer`] (boxed so the port stays object-safe).
pub type ProducerFuture<'a> =
    Pin<Box<dyn Future<Output = Result<OwnMeterProducerAnswer, NvStxError>> + Send + 'a>>;

/// The adapter's port to the record half of `OwnMeterProducer` (`lb_adapter::MeterPorts::producers`).
///
/// **Sealed.** Only CP-019 implements it ([`RecordProducers`]), like `MeterAcceptance`: storage supplies the
/// [`ProducerIssuer`], never the records' logic.
pub trait ProducerRegistry: crate::lb_adapter::seal::Sealed + Send + Sync {
    /// [`own_lb_producer`] for `node`, the authenticated peer's node.
    fn own_lb_producer(&self, node: NodeId) -> ProducerFuture<'_>;
}

/// The record half over store `S` with `issuer` (module docs).
pub struct RecordProducers<S> {
    store: Arc<S>,
    issuer: Arc<dyn ProducerIssuer>,
}

impl<S> RecordProducers<S> {
    /// Over `store`, minting with `issuer`.
    #[must_use]
    pub fn new(store: Arc<S>, issuer: Arc<dyn ProducerIssuer>) -> Self {
        Self { store, issuer }
    }
}

impl<S> core::fmt::Debug for RecordProducers<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RecordProducers").finish_non_exhaustive()
    }
}

impl<S> crate::lb_adapter::seal::Sealed for RecordProducers<S> {}

impl<S: AssignmentStore + 'static> ProducerRegistry for RecordProducers<S> {
    fn own_lb_producer(&self, node: NodeId) -> ProducerFuture<'_> {
        Box::pin(async move { own_lb_producer(&*self.store, &*self.issuer, &node).await })
    }
}

/// One stored TelemetryAssignment record.
struct Stored {
    id: TelemetryAssignmentKey,
    body: TelemetryAssignment,
}

fn conflict() -> MdError {
    NvStxError::builder(md::MD_CONFLICT).build()
}

/// The `(node, kind, index)` of a stored producer (the body rules checked it on decode).
fn slot(p: &Producer) -> (&[u8], u32, u32) {
    (p.node_id.as_slice(), p.producer_kind, p.producer_index)
}

/// Every TelemetryAssignment record, in key order: one bounded scan of the family, the bound the reader loads
/// ([`MAX_TELEMETRY_RECORDS`]); past it the call is refused, never served from part of the family.
async fn load<S: AssignmentStore + ?Sized>(store: &S) -> Result<Vec<Stored>, MdError> {
    let prefix = telemetry_assignment_prefix();
    let end = strinc(&prefix)?;
    // SEAM-03 INV-MD-08: a bounded scan; past the bound the call is refused, never answered from part of the family
    let rows = store
        .scan(prefix, end, MAX_TELEMETRY_RECORDS.saturating_add(1))
        .await?;
    if rows.len() > usize::try_from(MAX_TELEMETRY_RECORDS).unwrap_or(usize::MAX) {
        return Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
    }
    rows.iter()
        .map(|(k, v)| -> Result<Stored, MdError> {
            let (id, body) = decode_telemetry_assignment(k, v)?;
            Ok(Stored { id, body })
        })
        .collect()
}

/// The answer for `(node, own)` if a record holds it.
fn find(records: &[Stored], node: &NodeId, own: OwnSlot) -> Option<OwnMeterProducerAnswer> {
    let (kind, index) = own.kind_index();
    records.iter().find_map(|r| {
        let p = r.body.producers.iter().find(|p| {
            slot(p)
                == (
                    node.as_bytes().as_slice(),
                    u32::from(kind),
                    u32::from(index),
                )
        })?;
        let (_, _, index, id) = p.parts()?;
        Some(OwnMeterProducerAnswer {
            producer_id: id,
            producer_index: index,
            assignment_generation: NonZeroU64::new(r.body.assignment_generation)?,
        })
    })
}

/// One convergence step for two records of [`CLUSTER_SITE_RACK`], `winner` the smaller key: moves `loser`'s producers
/// into `winner` and deletes `loser` at the generation read.
async fn converge<S: AssignmentStore + ?Sized>(
    store: &S,
    winner: &Stored,
    loser: &Stored,
) -> Result<(), MdError> {
    let mut merged = winner.body.producers.clone();
    for p in &loser.body.producers {
        // SEAM-03 INV-MD-61: (SEAM-18 §3.18 "disjoint") a producer the winner already records keeps the winner's ID,
        // the same ID or a different one (the loser's is dropped; an lb answered the loser's ID is refused on append
        // and asks again); an ID the winner already uses is never recorded twice
        let taken = merged
            .iter()
            .any(|q| slot(q) == slot(p) || q.producer_id == p.producer_id);
        if !taken {
            merged.push(p.clone());
        }
    }
    if merged != winner.body.producers {
        put_telemetry_assignment(
            store,
            &winner.id,
            merged,
            Some(winner.body.assignment_generation),
        )
        .await?;
    }
    // SEAM-03 INV-MD-16: deleted only at the generation read above; a producer added to it since is a conflict and
    // the next round moves it too
    delete_telemetry_assignment(store, &loser.id, loser.body.assignment_generation).await
}

/// The producer an nv-stx-lb on `node` stamps on its checkpoints (module docs): the one recorded for
/// `(node, LbRelay, 0)` in any TelemetryAssignment record, or a new one minted by `issuer` and recorded in the cluster's
/// record (created with a minted shard when absent). The answer carries the generation of the record holding it.
///
/// # Errors
/// `MD_CONFLICT` when the family still races after [`OWN_ROUNDS`] rounds (nothing is lost: ask again);
/// `MD_BOUND_EXCEEDED` past [`MAX_TELEMETRY_RECORDS`] records; `MD_VALUE_MALFORMED` for a stored record that does not
/// decode or a producer list the body rules refuse (more than 4096); the issuer's error; the store's failure class.
pub async fn own_lb_producer<S: AssignmentStore + ?Sized>(
    store: &S,
    issuer: &dyn ProducerIssuer,
    node: &NodeId,
) -> Result<OwnMeterProducerAnswer, MdError> {
    own_producer(store, issuer, node, OwnSlot::LbRelay).await
}

/// S3.4 (SEAM-25 owner ruling B2 as amended, 19 November 2026: a product build's producer comes from the cluster's
/// TelemetryAssignment `producers[]`): the plugin-work producer a storage node stamps on its broker checkpoints, the one
/// recorded for `(node, ExtensionHost, 0)`, or a new one minted by `issuer` and recorded as [`own_lb_producer`] records
/// an lb's. The caller is the storage node's own start, in process, with `node` its verified product identity's node:
/// this function is never reached from the wire (no C2 method asks it), and it records no other kind or index.
///
/// # Errors
/// [`own_lb_producer`]'s.
pub async fn own_extension_host_producer<S: AssignmentStore + ?Sized>(
    store: &S,
    issuer: &dyn ProducerIssuer,
    node: &NodeId,
) -> Result<OwnMeterProducerAnswer, MdError> {
    own_producer(store, issuer, node, OwnSlot::ExtensionHost).await
}

/// The record half for `(node, own)` ([`own_lb_producer`]'s rules, for either slot).
async fn own_producer<S: AssignmentStore + ?Sized>(
    store: &S,
    issuer: &dyn ProducerIssuer,
    node: &NodeId,
    own: OwnSlot,
) -> Result<OwnMeterProducerAnswer, MdError> {
    let (kind, index) = own.kind_index();
    for _ in 0..OWN_ROUNDS {
        let records = load(store).await?;
        let cluster: Vec<&Stored> = records
            .iter()
            .filter(|r| r.id.site_rack == CLUSTER_SITE_RACK)
            .collect();
        // two creates raced: converge on the smallest key before answering anything
        if let [winner, loser, ..] = cluster.as_slice() {
            match converge(store, winner, loser).await {
                Ok(()) => {}
                Err(e) if e.code() == md::MD_CONFLICT => {}
                Err(e) => return Err(e),
            }
            continue;
        }
        if let Some(answer) = find(&records, node, own) {
            return Ok(answer);
        }
        let producer = issuer.producer()?;
        let mine = Producer::new(node, kind, index, &producer);
        let written = match cluster.first() {
            // the cluster's first producer: the record is created, then re-read (another node may have created one
            // under another shard at once; the next round converges and answers)
            None => {
                let id = TelemetryAssignmentKey {
                    site_rack: CLUSTER_SITE_RACK.to_vec(),
                    shard: issuer.shard()?,
                };
                put_telemetry_assignment(store, &id, vec![mine], None)
                    .await
                    .map(|_| None)
            }
            Some(r) => {
                let mut producers = r.body.producers.clone();
                producers.push(mine);
                put_telemetry_assignment(
                    store,
                    &r.id,
                    producers,
                    Some(r.body.assignment_generation),
                )
                .await
                .map(Some)
            }
        };
        match written {
            Ok(Some(generation)) => {
                let assignment_generation = NonZeroU64::new(generation).ok_or_else(conflict)?;
                return Ok(OwnMeterProducerAnswer {
                    producer_id: producer,
                    producer_index: index,
                    assignment_generation,
                });
            }
            // created, or a racing writer took the generation: re-read and answer what is stored
            Ok(None) => {}
            Err(e) if e.code() == md::MD_CONFLICT => {}
            Err(e) => return Err(e),
        }
    }
    tracing::warn!(
        rounds = OWN_ROUNDS,
        producer_kind = kind,
        "md.own_producer: the TelemetryAssignment family still races; the caller asks again"
    );
    Err(conflict())
}

#[cfg(test)]
#[path = "own_producer_tests.rs"]
mod tests;
