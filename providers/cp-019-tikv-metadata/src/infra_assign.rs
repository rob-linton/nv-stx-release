//! S4.21 task 5, slice 5a: the writers of the infrastructure assignment records behind `AppendMeterCheckpoint`'s
//! acceptance rule (SEAM-03 §3.16; SEAM-25 INV-BIL-30), ServiceAssignment `0x0E` and TelemetryAssignment `0x11`
//! (`nv_stx_metadata::records::{service_assignment, telemetry_assignment}`), and the [`AssignmentStore`] port they and
//! the reader (`assign_cache::RecordAcceptance`) run over.
//!
//! - [`put_service_assignment`]: one row's state at the next revision, a compare-and-set on the stored revision
//!   (`expected_revision`: `None` creates the row at revision 1 and refuses if one exists; `Some(r)` writes `r + 1` only
//!   over revision `r`). Any other stored revision is `MD_CONFLICT` and nothing is written.
//! - [`put_telemetry_assignment`]: one record's producer list at the next assignment generation, the same
//!   compare-and-set on `assignment_generation` (`expected_generation`).
//! - [`ensure_ingress_assignments`] (slice 5b-1): the signed catalog's `assignments[]` as ACTIVE `ingress` rows, each
//!   through [`put_service_assignment`]; storage's product META host runs it at start (`product_meta::build`).
//! - [`delete_telemetry_assignment`] (slice 5b-2): one TelemetryAssignment record deleted at the generation its deleter
//!   read, the convergence step of `own_producer::own_lb_producer` (the TelemetryAssignment writer's product caller,
//!   C2 `OwnMeterProducer`); [`AssignmentStore::delete_if`] deletes nothing outside `0x11`.
//!
//! Each is one transaction of the store ([`AssignmentStore::read_write`]): read the key, decide, write, commit. A
//! stored value that does not decode is refused (`MD_VALUE_MALFORMED`), never overwritten blindly; a concurrent writer
//! of the key fails the commit (`MD_CONFLICT`). They advance no RoutingGeneration `0x06`: CP-019 has no writer of that
//! row yet (SEAM-03 §3.18 "each write also advances RoutingGeneration" is owed with it).
//!
//! **Scope.** These are infrastructure-domain rows: no tenant or namespace `MetadataScope` reaches them (their bodies
//! have no `Record` impl), as CP-019's other infrastructure writes, MemberLease `0x21` and the time state
//! `0x0F`/`0x16`/`0x18`, which run on `TikvAuthority` directly. No mint feature and no authority token are added: the
//! writers are product code in every build (not behind `bed-config-source`). On a product cluster the ServiceAssignment
//! rows come from the signed catalog (slice 5b-1, [`ensure_ingress_assignments`]); the TelemetryAssignment records from
//! an lb's first `OwnMeterProducer` ask (slice 5b-2, `own_producer`).
// SEAM-03 INV-MD-61 OD-MD-29: the records that replace the meter acceptance's stand-in rows; written here only

use core::future::Future;
use std::collections::BTreeMap;

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::MdCodecError;
use nv_stx_metadata::authority::MdError;
use nv_stx_metadata::key::strinc;
use nv_stx_metadata::records::service_assignment::{
    AssignmentState, ServiceAssignment, ServiceAssignmentKey, decode_service_assignment,
    encode_service_assignment, service_assignment_prefix,
};
use nv_stx_metadata::records::telemetry_assignment::{
    Producer, TelemetryAssignment, TelemetryAssignmentKey, decode_telemetry_assignment,
    encode_telemetry_assignment, telemetry_assignment_prefix,
};
use nv_stx_types::id::NodeId;
use nv_stx_types::{DeploymentRole, NamespaceScope};
use tikv_client::{CheckLevel, TimestampExt, TransactionOptions};

use crate::authority::{TikvAuthority, map_client_error};
use crate::lb_adapter::{PolicySnapshot, ScanPairs};

/// The store the assignment writers and the assignment cache run over: CP-019's `TikvAuthority` in every product
/// build; a test's in-memory store otherwise. It names raw infrastructure keys, which only this module and
/// `assign_cache` build (from the record codecs).
pub trait AssignmentStore: Send + Sync {
    /// One transaction: reads `key`, hands its stored value (`None` when absent) to `decide`, writes the value `decide`
    /// answers (`None`: nothing) and commits; answers `decide`'s `T`. `decide`'s error rolls back with nothing
    /// written. A concurrent writer of `key` fails the commit, nothing written.
    ///
    /// # Errors
    /// `decide`'s; the store's failure class (`MD_CONFLICT` for a racing writer).
    fn read_write<T, F>(
        &self,
        key: Vec<u8>,
        decide: F,
    ) -> impl Future<Output = Result<T, MdError>> + Send
    where
        T: Send,
        F: FnOnce(Option<&[u8]>) -> Result<(Option<Vec<u8>>, T), MdError> + Send;

    /// At most `limit` stored `(key, value)` pairs of `[start, end)` in key order, at one read timestamp.
    ///
    /// # Errors
    /// The store's failure class, never a short or empty answer in place of a failure (SEAM-03 INV-MD-19).
    fn scan(
        &self,
        start: Vec<u8>,
        end: Vec<u8>,
        limit: u32,
    ) -> impl Future<Output = Result<ScanPairs, MdError>> + Send;

    /// (S4.21 5b-2) One transaction: reads `key`, hands its stored value (`None` when absent) to `decide`, deletes the
    /// key when `decide` answers `true` and commits. `decide`'s error rolls back with nothing deleted; a concurrent
    /// writer of `key` fails the commit, nothing deleted. Only the TelemetryAssignment `0x11` family may be deleted
    /// ([`delete_telemetry_assignment`], the one caller): CP-019's `TikvAuthority` refuses any other key.
    ///
    /// # Errors
    /// `decide`'s; `MD_SCOPE_VIOLATION` for a key outside `0x11`; the store's failure class (`MD_CONFLICT` for a racing
    /// writer).
    fn delete_if<F>(
        &self,
        key: Vec<u8>,
        decide: F,
    ) -> impl Future<Output = Result<(), MdError>> + Send
    where
        F: FnOnce(Option<&[u8]>) -> Result<bool, MdError> + Send;
}

fn conflict() -> MdError {
    NvStxError::builder(md::MD_CONFLICT).build()
}

/// The revision or generation a compare-and-set writes over `stored`, if `stored` is `expected` (`None`: absent).
fn next_after(stored: Option<u64>, expected: Option<u64>) -> Result<u64, MdError> {
    // SEAM-03 INV-MD-16: written only over the state its writer read; any other is a conflict, nothing written
    if stored != expected {
        return Err(conflict());
    }
    match stored {
        None => Ok(1),
        Some(r) => r
            .checked_add(1)
            .ok_or_else(|| MdCodecError::ValueMalformed("revision overflow").into()),
    }
}

/// Writes the ServiceAssignment row `id` in `state` at the next revision, in one transaction, over the stored revision
/// `expected_revision` (`None`: the row must be absent). Returns the revision written.
///
/// # Errors
/// `MD_CONFLICT` when the stored revision is not `expected_revision` (nothing written); `MD_KEY_MALFORMED` for a zero
/// ID; `MD_VALUE_MALFORMED` for a stored row that does not decode; the store's failure class.
pub async fn put_service_assignment<S: AssignmentStore + ?Sized>(
    store: &S,
    id: &ServiceAssignmentKey,
    state: AssignmentState,
    expected_revision: Option<u64>,
) -> Result<u64, MdError> {
    let key = id.encode()?;
    let at = key.clone();
    store
        .read_write(key, move |stored| {
            let current = stored
                .map(|v| decode_service_assignment(&at, v).map(|(_, b)| b.revision))
                .transpose()?;
            let revision = next_after(current, expected_revision)?;
            let body = ServiceAssignment {
                revision,
                state: state.code(),
            };
            Ok((Some(encode_service_assignment(&at, &body)?), revision))
        })
        .await
}

/// How many times [`ensure_ingress_assignments`] reads and writes one row before a racing writer's `MD_CONFLICT` is
/// returned.
pub const ENSURE_TRIES: u32 = 3;

/// What one [`ensure_ingress_assignments`] run did: rows written ACTIVE (created, or over a DRAINING row) and rows
/// already ACTIVE, left as stored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EnsureSummary {
    /// Rows written ACTIVE by this run.
    pub written: u32,
    /// Rows already ACTIVE, not written.
    pub unchanged: u32,
}

/// The stored ServiceAssignment body at `key` (`None`: absent), read in one transaction that writes nothing.
async fn stored_service_assignment<S: AssignmentStore + ?Sized>(
    store: &S,
    key: Vec<u8>,
) -> Result<Option<ServiceAssignment>, MdError> {
    let at = key.clone();
    store
        .read_write(key, move |stored| {
            let body = stored
                .map(|v| decode_service_assignment(&at, v).map(|(_, b)| b))
                .transpose()?;
            Ok((None, body))
        })
        .await
}

/// S4.21 slice 5b-1: makes each distinct `(member, namespace)` of `rows` (the signed catalog's `assignments[]`) an
/// ACTIVE ServiceAssignment row of role `ingress`: an absent row is created at revision 1, a DRAINING row is written
/// ACTIVE over its revision, an ACTIVE row is left as stored. Each write is [`put_service_assignment`]'s compare-and-set
/// over the revision just read; a racing writer's `MD_CONFLICT` re-reads the row and tries again, up to
/// [`ENSURE_TRIES`] times, so several storage nodes running this at once converge on one ACTIVE row.
///
/// It never touches a row not in `rows`: a member the catalog no longer lists keeps its row (moving it to DRAINING is
/// a later slice, not this one). It is not a transaction over the whole set: a failure part way leaves the rows before
/// it written, and a later run picks up from the stored state.
///
/// # Errors
/// `MD_BOUND_EXCEEDED` for more than [`MAX_SERVICE_ROWS`](crate::assign_cache::MAX_SERVICE_ROWS) rows (nothing read or
/// written); `MD_CONFLICT` when one row still races after [`ENSURE_TRIES`]; `MD_KEY_MALFORMED` for a zero ID;
/// `MD_VALUE_MALFORMED` for a stored row that does not decode (never overwritten); the store's failure class.
pub async fn ensure_ingress_assignments<S: AssignmentStore + ?Sized>(
    store: &S,
    rows: &[(NodeId, NamespaceScope)],
) -> Result<EnsureSummary, MdError> {
    // SEAM-03 INV-MD-08: a bounded input, the same bound the reader loads; more is refused before any read
    if rows.len() > usize::try_from(crate::assign_cache::MAX_SERVICE_ROWS).unwrap_or(usize::MAX) {
        return Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
    }
    let mut distinct = BTreeMap::new();
    for (member, scope) in rows {
        let id = ServiceAssignmentKey {
            scope: *scope,
            role: DeploymentRole::Ingress,
            member: *member,
        };
        distinct.insert(id.encode()?, id);
    }
    let mut summary = EnsureSummary::default();
    for (key, id) in distinct {
        let mut tries = 0;
        loop {
            tries += 1;
            let expected = match stored_service_assignment(store, key.clone()).await? {
                None => None,
                Some(b) if b.state() == Some(AssignmentState::Active) => {
                    summary.unchanged += 1;
                    break;
                }
                Some(b) => Some(b.revision),
            };
            // SEAM-03 INV-MD-16: written only over the revision just read; a racing writer re-reads, never overwrites
            match put_service_assignment(store, &id, AssignmentState::Active, expected).await {
                Ok(_) => {
                    summary.written += 1;
                    break;
                }
                Err(e) if e.code() == md::MD_CONFLICT && tries < ENSURE_TRIES => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(summary)
}

/// Writes the TelemetryAssignment record `id` with `producers` at the next assignment generation, in one transaction,
/// over the stored generation `expected_generation` (`None`: the record must be absent). Returns the generation
/// written.
///
/// # Errors
/// `MD_CONFLICT` when the stored generation is not `expected_generation` (nothing written); `MD_VALUE_MALFORMED` for a
/// producer list the body rules refuse (more than 4096, a repeated producer, a refused kind or index) or a stored record
/// that does not decode; the key codec's; the store's failure class.
pub async fn put_telemetry_assignment<S: AssignmentStore + ?Sized>(
    store: &S,
    id: &TelemetryAssignmentKey,
    producers: Vec<Producer>,
    expected_generation: Option<u64>,
) -> Result<u64, MdError> {
    let key = id.encode()?;
    let at = key.clone();
    store
        .read_write(key, move |stored| {
            let current = stored
                .map(|v| decode_telemetry_assignment(&at, v).map(|(_, b)| b.assignment_generation))
                .transpose()?;
            let generation = next_after(current, expected_generation)?;
            let body = TelemetryAssignment {
                assignment_generation: generation,
                producers,
            };
            Ok((Some(encode_telemetry_assignment(&at, &body)?), generation))
        })
        .await
}

/// (S4.21 5b-2) Deletes the TelemetryAssignment record `id`, in one transaction, only over the stored generation
/// `expected_generation`: the convergence of two records created at once for one site/rack
/// (`own_producer::own_lb_producer`), after their producers have moved to the record that stays.
///
/// # Errors
/// `MD_CONFLICT` when the record is absent or its stored generation is not `expected_generation` (nothing deleted);
/// `MD_VALUE_MALFORMED` for a stored record that does not decode (never deleted blindly); the key codec's; the store's
/// failure class.
pub async fn delete_telemetry_assignment<S: AssignmentStore + ?Sized>(
    store: &S,
    id: &TelemetryAssignmentKey,
    expected_generation: u64,
) -> Result<(), MdError> {
    let key = id.encode()?;
    let at = key.clone();
    store
        .delete_if(key, move |stored| {
            let current = stored
                .map(|v| decode_telemetry_assignment(&at, v).map(|(_, b)| b.assignment_generation))
                .transpose()?;
            // SEAM-03 INV-MD-16: deleted only at the generation its deleter read; producers added since are never lost
            if current != Some(expected_generation) {
                return Err(conflict());
            }
            Ok(true)
        })
        .await
}

/// The two infrastructure families the assignment store may touch: ServiceAssignment (0x0E) and TelemetryAssignment
/// (0x11).
fn assignment_prefixes() -> [Vec<u8>; 2] {
    [service_assignment_prefix(), telemetry_assignment_prefix()]
}

fn scope_violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

/// Whether `key` sits inside one of the two assignment families.
pub(crate) fn key_in_assignment_families(key: &[u8]) -> bool {
    assignment_prefixes().iter().any(|p| key.starts_with(p))
}

/// Whether `[start, end)` lies inside one assignment family: `start` in the family, `end` past `start` and no further
/// than the family's exclusive upper bound.
pub(crate) fn range_in_assignment_families(start: &[u8], end: &[u8]) -> bool {
    assignment_prefixes().iter().any(|p| {
        start.starts_with(p) && strinc(p).is_ok_and(|upper| end > start && end <= upper.as_slice())
    })
}

/// One optimistic transaction of `authority` on one raw infrastructure `key`: reads it, hands its stored value
/// (`None` when absent) to `decide`, writes the value `decide` answers (`None`: nothing, rolled back) and commits.
/// `decide`'s error rolls back with nothing written; a concurrent writer of `key` fails the commit (`MD_CONFLICT`).
/// The caller has already confined `key` to the families its port may reach (this function checks no family): the
/// assignment store ([`AssignmentStore`]) and (q192 G5) the Pool record store (`pool_record::PoolRecordStore`).
pub(crate) async fn infra_read_write<T, F>(
    authority: &TikvAuthority,
    key: Vec<u8>,
    decide: F,
) -> Result<T, MdError>
where
    T: Send,
    F: FnOnce(Option<&[u8]>) -> Result<(Option<Vec<u8>>, T), MdError> + Send,
{
    let active = authority.gc_enter()?;
    let mut txn = authority
        .client()
        .begin_with_options(TransactionOptions::new_optimistic().drop_check(CheckLevel::Warn))
        .await
        .map_err(|e| map_client_error(&e, None))?;
    if let Some(a) = &active {
        a.started(txn.start_timestamp().version());
    }
    let stored = match txn.get(key.clone()).await {
        Ok(v) => v,
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(map_client_error(&e, None));
        }
    };
    let (write, answer) = match decide(stored.as_deref()) {
        Ok(d) => d,
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(e);
        }
    };
    let Some(value) = write else {
        let _ = txn.rollback().await;
        return Ok(answer);
    };
    if let Err(e) = txn.put(key, value).await {
        let _ = txn.rollback().await;
        return Err(map_client_error(&e, None));
    }
    // a concurrent writer of the key surfaces here as MD_CONFLICT; an undetermined commit is the store's
    // unavailable class, and the caller re-reads before writing again
    match txn.commit().await {
        Ok(_) => Ok(answer),
        Err(e) => {
            let _ = txn.rollback().await;
            Err(map_client_error(&e, None))
        }
    }
}

impl AssignmentStore for TikvAuthority {
    async fn read_write<T, F>(&self, key: Vec<u8>, decide: F) -> Result<T, MdError>
    where
        T: Send,
        F: FnOnce(Option<&[u8]>) -> Result<(Option<Vec<u8>>, T), MdError> + Send,
    {
        // SEAM-03 INV-MD-02: this store takes no caller scope, so it reaches only the two assignment families; any
        // other key is refused before a transaction opens
        if !key_in_assignment_families(&key) {
            return Err(scope_violation());
        }
        infra_read_write(self, key, decide).await
    }

    async fn scan(&self, start: Vec<u8>, end: Vec<u8>, limit: u32) -> Result<ScanPairs, MdError> {
        // SEAM-03 INV-MD-07: both bounds inside one assignment family's header, or refused before any read
        if !range_in_assignment_families(&start, &end) {
            return Err(scope_violation());
        }
        // SEAM-03 INV-MD-19: one read-only snapshot at one fresh timestamp; a failure is the store's class
        let (_, mut snap) = self.snapshot_at(None).await?;
        snap.scan(start, end, limit).await
    }

    async fn delete_if<F>(&self, key: Vec<u8>, decide: F) -> Result<(), MdError>
    where
        F: FnOnce(Option<&[u8]>) -> Result<bool, MdError> + Send,
    {
        // SEAM-03 INV-MD-02: (S4.21 5b-2) only a TelemetryAssignment record is ever deleted through this store; a
        // ServiceAssignment row or any other key is refused before a transaction opens
        if !key.starts_with(&telemetry_assignment_prefix()) {
            return Err(scope_violation());
        }
        let active = self.gc_enter()?;
        let mut txn = self
            .client()
            .begin_with_options(TransactionOptions::new_optimistic().drop_check(CheckLevel::Warn))
            .await
            .map_err(|e| map_client_error(&e, None))?;
        if let Some(a) = &active {
            a.started(txn.start_timestamp().version());
        }
        let stored = match txn.get(key.clone()).await {
            Ok(v) => v,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(map_client_error(&e, None));
            }
        };
        match decide(stored.as_deref()) {
            Ok(true) => {}
            Ok(false) => {
                let _ = txn.rollback().await;
                return Ok(());
            }
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        }
        if let Err(e) = txn.delete(key).await {
            let _ = txn.rollback().await;
            return Err(map_client_error(&e, None));
        }
        // a concurrent writer of the key surfaces here as MD_CONFLICT, nothing deleted
        match txn.commit().await {
            Ok(_) => Ok(()),
            Err(e) => {
                let _ = txn.rollback().await;
                Err(map_client_error(&e, None))
            }
        }
    }
}

#[cfg(test)]
#[path = "infra_assign_tests.rs"]
pub(crate) mod tests;
