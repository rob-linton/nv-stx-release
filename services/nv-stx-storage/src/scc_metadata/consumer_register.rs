//! S4.20 P1b-2a: the product start's registration of CP-023's pinned outbox consumer `cp023.metering` (the XO's ruling
//! and SEAM-03 owner nv-stx5's R1-R3 of 19 November 2026; SEAM-19 owner nv-stx's conditions (1)-(5)).
//!
//! Before the supervisor endpoint is served and before READY, [`register_at_product_start`] registers the consumer in
//! every namespace the node's signed catalog assigns it (`ProductStandIns::assigned_namespaces`), under ONE deadline
//! ([`REGISTER_START_TIMEOUT`], well inside the storage unit's start timeout). Each namespace is written under a
//! kernel-minted `OutboxConsumerRegister` (purpose 49) scope whose store gate admits exactly the insert-if-absent of the
//! consumer's fresh rows: a stored row (and its cursor) is kept, never overwritten, rewound or reset, and no other
//! consumer's row is touched. The raw bed registration (`TikvAuthority::bed_register_outbox_consumer`) stays bed-only.
//!
//! - A transient store error (retry class `backoff` or `reconcile`, or an unread live view) is retried
//!   [`REGISTER_ATTEMPTS`] times within the deadline; then the start is refused with one ERROR naming the namespace and
//!   the code (R2).
//! - A permanent refusal (the kernel's mint, the store gate, a stored registration of other classes) refuses the start
//!   at once.
//! - No namespace assigned: no consumer, one WARN naming the reason, and the start continues (never a wildcard).
//!
//! The namespaces registered form the [`ServedNamespaces`] the `0x0101` operations answer from (SEAM-19 condition (5)):
//! a namespace assigned after the start is served only after a restart.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use nv_stx_errors::{Deadline, ErrorCode, RetryClass, err, md};
use nv_stx_kernel::authority::{LiveAuthority, LocalService};
use nv_stx_metadata::authority::{
    GuardedTxn, MdError, MetadataAuthority, MetadataScope, OUTBOX_PARTITIONS, OutboxConsumerKey,
    TxnOptions, consumer_registration,
};
use nv_stx_metadata::records::outbox::OutboxConsumer;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::CommitId;

use super::provider_records::{CONSUMERS, ConsumerRow, ServedNamespaces};

/// The served set the start hands the supervisor endpoint (`provider_records::ServedNamespaces`), named here for
/// `serve.rs`.
pub(crate) type ServedSet = ServedNamespaces;

/// The one deadline the whole registration runs under (SEAM-19 condition (1)): the storage unit sets no
/// `TimeoutStartSec`, so systemd's default (90 s) applies, and this ends well inside it.
pub(crate) const REGISTER_START_TIMEOUT: Duration = Duration::from_secs(30);

/// Attempts per namespace for a transient store error (R2).
pub(crate) const REGISTER_ATTEMPTS: u32 = 3;

/// The pause between two attempts.
const REGISTER_BACKOFF: Duration = Duration::from_millis(200);

/// Partitions one transaction registers (as the bed's `START_REWRITE_BATCH`).
const PARTITIONS_PER_TXN: u16 = 128;

/// What the registration needs beside the namespaces.
pub(crate) trait RegisterDeps {
    type Authority: MetadataAuthority;
    type Live: LiveAuthority;
    /// The metadata store.
    fn authority(&self) -> &Self::Authority;
    /// This storage instance.
    fn local(&self) -> &LocalService;
    /// The live view a grant for `scope` is minted under.
    fn live(
        &self,
        scope: NamespaceScope,
    ) -> impl core::future::Future<Output = Result<Self::Live, ErrorCode>> + Send;
    /// A fresh CommitId, one transaction's reconcile identity.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the entropy source fails.
    fn commit_id(&self) -> Result<CommitId, ErrorCode>;
}

/// Why the registration refused the start.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// `consumer` is no row of the static consumer table.
    NotPinned,
    /// A permanent refusal in `ns`.
    Permanent(NamespaceScope, ErrorCode),
    /// A transient error in `ns` still there after [`REGISTER_ATTEMPTS`] attempts, or the deadline spent.
    Transient(NamespaceScope, ErrorCode),
}

/// One attempt's failure.
enum Attempt {
    Permanent(ErrorCode),
    Transient(ErrorCode),
}

/// A store error's class: `backoff` and `reconcile` are retried (an insert-if-absent re-reads, so a repeat is safe);
/// everything else, the gate's `MD_SCOPE_VIOLATION` included, is permanent.
fn classify(e: &MdError) -> Attempt {
    match e.retry() {
        RetryClass::Backoff | RetryClass::Reconcile => Attempt::Transient(e.code()),
        _ => Attempt::Permanent(e.code()),
    }
}

/// Registers `consumer` in every namespace of `assigned` (the node's signed catalog assignment), each attempt before
/// `end`, and answers the namespaces registered.
///
/// # Errors
/// [`Refused`]: the start is refused.
pub(crate) async fn register_assigned<D: RegisterDeps>(
    deps: &D,
    assigned: &[NamespaceScope],
    consumer: &str,
    end: Instant,
    updated_ns: i64,
) -> Result<ServedNamespaces, Refused> {
    // SEAM-03 INV-MD-02: (R1) a consumer of the static table only, never one a configuration or a request names
    let Some(row) = CONSUMERS.iter().find(|r| r.consumer == consumer) else {
        return Err(Refused::NotPinned);
    };
    if assigned.is_empty() {
        // XO ruling: no namespaces assigned = no consumer, one logged reason, never a wildcard
        tracing::warn!(
            consumer = row.consumer,
            reason = "no_namespaces_assigned",
            "storage: no namespace is assigned to this node; the outbox consumer is registered nowhere"
        );
        return Ok(ServedNamespaces::none(row.consumer));
    }
    let mut seen = BTreeSet::new();
    let mut registered = Vec::with_capacity(assigned.len());
    for ns in assigned {
        if !seen.insert((*ns.tenant.as_bytes(), *ns.namespace.as_bytes())) {
            continue;
        }
        let mut attempt = 0u32;
        loop {
            attempt = attempt.saturating_add(1);
            let now = Instant::now();
            if now >= end {
                return Err(Refused::Transient(*ns, md::MD_DEADLINE));
            }
            match register_one(deps, assigned, row, *ns, end, updated_ns).await {
                Ok(()) => break,
                Err(Attempt::Permanent(code)) => return Err(Refused::Permanent(*ns, code)),
                Err(Attempt::Transient(code)) if attempt >= REGISTER_ATTEMPTS => {
                    return Err(Refused::Transient(*ns, code));
                }
                Err(Attempt::Transient(_)) => {
                    let pause = end
                        .saturating_duration_since(Instant::now())
                        .min(REGISTER_BACKOFF);
                    tokio::time::sleep(pause).await;
                }
            }
        }
        registered.push(*ns);
    }
    Ok(ServedNamespaces::of(row.consumer, &registered))
}

/// One attempt in `ns`: every partition, [`PARTITIONS_PER_TXN`] per transaction, each under its own kernel grant.
async fn register_one<D: RegisterDeps>(
    deps: &D,
    assigned: &[NamespaceScope],
    row: &ConsumerRow,
    ns: NamespaceScope,
    end: Instant,
    updated_ns: i64,
) -> Result<(), Attempt> {
    let mut from = 0u16;
    while from < OUTBOX_PARTITIONS {
        let to = from
            .saturating_add(PARTITIONS_PER_TXN)
            .min(OUTBOX_PARTITIONS);
        let live = deps.live(ns).await.map_err(Attempt::Transient)?;
        let now = Instant::now();
        let deadline = Deadline::after(now, end.saturating_duration_since(now));
        // SEAM-03 INV-MD-02: (R1) a kernel grant per call, for an assigned namespace and the pinned consumer only
        let grant = nv_stx_kernel::authority::mint_outbox_consumer_register_grant(
            &live,
            deps.local(),
            assigned,
            row.consumer,
            ns,
            deadline,
        )
        .map_err(|e| {
            tracing::warn!(refusal = ?e, "storage: the outbox consumer register grant was refused");
            Attempt::Permanent(err::ERR_CONCEALED_NOT_FOUND)
        })?;
        let commit = deps.commit_id().map_err(Attempt::Permanent)?;
        let scope = MetadataScope::for_outbox_consumer_register(grant, commit)
            .map_err(|e| Attempt::Permanent(e.code()))?;
        register_partitions(deps.authority(), &scope, row, from..to, updated_ns).await?;
        from = to;
    }
    Ok(())
}

/// One transaction: each partition's row of the consumer read locked; an absent one inserted, a stored one of the same
/// classes kept (its cursor untouched), one of other classes a permanent `MD_CONFLICT`.
async fn register_partitions<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    row: &ConsumerRow,
    partitions: core::ops::Range<u16>,
    updated_ns: i64,
) -> Result<(), Attempt> {
    let mut t = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await
        .map_err(|e| classify(&e))?;
    let mut written = 0usize;
    for partition in partitions {
        let key = OutboxConsumerKey {
            consumer_id: row.consumer.into(),
            partition,
        };
        let queued = async {
            // SEAM-03 INV-MD-16: the row is locked before it is judged and written
            let stored = t.get_for_update::<OutboxConsumer>(&key).await?;
            let fresh = consumer_registration(
                row.consumer,
                stored.as_ref().map(|s| &s.record),
                true,
                row.classes,
                updated_ns,
            )
            .map_err(|_| Attempt::Permanent(md::MD_CONFLICT))?;
            if let Some(fresh) = fresh {
                // SEAM-03 INV-MD-16: (R1) insert-if-absent only: a stored cursor is never overwritten
                t.put_if_revision(&key, &fresh, None)?;
                return Ok::<bool, Attempt>(true);
            }
            Ok(false)
        }
        .await;
        match queued {
            Ok(w) => written = written.saturating_add(usize::from(w)),
            Err(a) => {
                let _ = t.rollback().await;
                return Err(a);
            }
        }
    }
    if written == 0 {
        // every row stored already: nothing to commit
        let _ = t.rollback().await;
        return Ok(());
    }
    t.commit(None).await.map_err(|e| classify(&e))?;
    Ok(())
}

impl From<MdError> for Attempt {
    fn from(e: MdError) -> Self {
        classify(&e)
    }
}

/// The product start's registration over `deps` (module docs), as `serve.rs` runs it: the served set, or the start's
/// refusal after one ERROR naming the namespace and the code. The caller wraps it in [`REGISTER_START_TIMEOUT`] too.
///
/// # Errors
/// The registration's [`Refused`].
pub(crate) async fn register_at_product_start<D: RegisterDeps>(
    deps: &D,
    assigned: &[NamespaceScope],
    end: Instant,
    updated_ns: i64,
) -> Result<ServedNamespaces, Refused> {
    let consumer = crate::exec::metering_consumer::CONSUMER;
    match register_assigned(deps, assigned, consumer, end, updated_ns).await {
        Ok(served) => {
            tracing::info!(
                consumer,
                assigned = assigned.len(),
                served = served.len(),
                "storage: the metering outbox consumer is registered in the assigned namespaces"
            );
            Ok(served)
        }
        Err(r) => {
            use nv_stx_mgmt_api::provider_records::hex;
            let (ns, code) = match &r {
                Refused::NotPinned => (String::new(), md::MD_SCOPE_VIOLATION),
                Refused::Permanent(ns, code) | Refused::Transient(ns, code) => (
                    format!(
                        "{}/{}",
                        hex(ns.tenant.as_bytes()),
                        hex(ns.namespace.as_bytes())
                    ),
                    *code,
                ),
            };
            tracing::error!(
                consumer,
                namespace = %ns,
                code = %code,
                transient = matches!(r, Refused::Transient(..)),
                "storage: the metering outbox consumer could not be registered; not starting"
            );
            Err(r)
        }
    }
}

/// The product start's [`RegisterDeps`]: the META host's store, the verified catalog, storage's own admission and its
/// instance.
pub(crate) struct ProductRegister<'a> {
    pub(crate) authority: &'a crate::meta_serve::SharedAuthority,
    pub(crate) stand_ins: &'a nv_stx_cp_019_tikv_metadata::catalog::ProductStandIns,
    pub(crate) own: &'a crate::acceptor::OwnAdmission,
    pub(crate) local: LocalService,
}

impl RegisterDeps for ProductRegister<'_> {
    type Authority = nv_stx_cp_019_tikv_metadata::authority::TikvAuthority;
    type Live = super::ProfileLive;
    fn authority(&self) -> &Self::Authority {
        self.authority.authority()
    }
    fn local(&self) -> &LocalService {
        &self.local
    }
    fn live(
        &self,
        scope: NamespaceScope,
    ) -> impl core::future::Future<Output = Result<super::ProfileLive, ErrorCode>> + Send {
        super::live_view(self.authority, self.stand_ins, self.own, self.local, scope)
    }
    fn commit_id(&self) -> Result<CommitId, ErrorCode> {
        use crate::exec::entropy::OsEntropy;
        use nv_stx_kernel::ids::{self, Storage};
        // SEAM-02 INV-DM-24: kernel-issued and random; an entropy failure is an error, never a substitute
        ids::mint::<Storage, nv_stx_types::id::CommitKind>(&mut OsEntropy::new())
            .map_err(|_| err::ERR_INTERNAL)
    }
}
