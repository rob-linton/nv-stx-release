//! S6.25 (F) (SEAM-14 rulings of 9 and 10 November 2026): the sealed read-only grant an idle namespace's outbox is
//! scanned and its `object.committed` events delivered under after a restart, when no commit hands the feed a context.
//! A namespace with an undelivered `object.committed` event and no replay carrier (a two-sync PUT whose reply was lost,
//! a namespace below the E5 floor) is otherwise only drained after its next PUT.
//!
//! - [`mint_grants`]: after the start replay, one grant per namespace of the replay's `scopes` (the pool's
//!   allocations), minted by the kernel from the live view the [`GrantLive`] port reads (`mint_outbox_scan_grant`). A
//!   namespace whose live view cannot be read, or whose mint is refused, is logged (namespace and error code only) and
//!   answered [`Minted::Retry`]: the feed re-queues it with a backoff (S3.4, at least once).
//! - [`owed_partitions`]: the read-only probe. Before EACH page the grant is revalidated against a fresh live view
//!   (`revalidate_outbox_scan`); the page is the feed's own cursor row and the first event past it, read under the
//!   grant's `OutboxScan` scope, which the store limits to the outbox events and the cursor rows (SEAM-03 INV-MD-02,
//!   `nv_stx_metadata::scope_gate`). A refusal drops the grant and stops the namespace (the feed re-adopts it with a
//!   backoff, from a new grant); a failed read is retried.
//! - [`delivery_scope`]: the `FeedDelivery` scope of ONE delivery page, built only from the pass that page's own
//!   revalidation answered (ruling condition 1), never stored or carried to another page.
//!
//! The committed feed (`super::committed_feed`) is the one consumer: it adopts the owed partitions under the grant and
//! delivers them page by page under [`delivery_scope`]. The content-type index feed has no grant path (ruling 2 Q2: its
//! IndexEntry `0x50` / IndexDefinition `0x51` writes are under neither purpose); it stays commit-driven.
//!
//! Every log names the actor as the minting storage instance, never a principal (ruling 4); a refusal names the
//! namespace and its epoch only.
use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

use nv_stx_errors::{Deadline, NvStxError};
use nv_stx_kernel::authority::{LiveAuthority, LocalService, OutboxScanGrant, OutboxScanPass};
#[cfg(feature = "bed-config-source")]
use nv_stx_kernel::authority::{mint_outbox_scan_grant, revalidate_outbox_scan};
use nv_stx_metadata::authority::{
    GuardedTxn, MetadataAuthority, MetadataScope, OUTBOX_PARTITIONS, OutboxConsumerKey, TxnOptions,
};
use nv_stx_metadata::records::outbox::OutboxConsumer;
use nv_stx_types::scope::NamespaceScope;

/// The kernel's grant mint (its feature `outbox-scan-mint`, which storage enables in its `bed-config-source` build only,
/// SEAM-01 `layers.toml`). The committed feed is data-path since P3b-2 S4; a build without the mint (a product build)
/// mints no grant, so its feed delivers an idle namespace only after its next commit, as before S6.25 (F).
#[cfg(feature = "bed-config-source")]
fn mint(
    live: &dyn LiveAuthority,
    local: &LocalService,
    scope: NamespaceScope,
    deadline: Deadline,
) -> Result<OutboxScanGrant, nv_stx_types::DomainError> {
    mint_outbox_scan_grant(live, local, scope, deadline)
}

/// A build without the kernel's `outbox-scan-mint` mints no grant (refused, concealed).
#[cfg(not(feature = "bed-config-source"))]
fn mint(
    _live: &dyn LiveAuthority,
    _local: &LocalService,
    _scope: NamespaceScope,
    _deadline: Deadline,
) -> Result<OutboxScanGrant, nv_stx_types::DomainError> {
    Err(nv_stx_types::DomainError::ScopeMismatch)
}

/// The kernel's per-page revalidation (`outbox-scan-mint`, as [`mint`]).
#[cfg(feature = "bed-config-source")]
fn revalidate<'g>(
    live: &dyn LiveAuthority,
    local: &LocalService,
    grant: &'g OutboxScanGrant,
) -> Result<OutboxScanPass<'g>, nv_stx_types::DomainError> {
    revalidate_outbox_scan(live, local, grant)
}

/// A build without the kernel's `outbox-scan-mint` never minted a grant, so it passes none (refused, concealed).
#[cfg(not(feature = "bed-config-source"))]
fn revalidate<'g>(
    _live: &dyn LiveAuthority,
    _local: &LocalService,
    _grant: &'g OutboxScanGrant,
) -> Result<OutboxScanPass<'g>, nv_stx_types::DomainError> {
    Err(nv_stx_types::DomainError::ScopeMismatch)
}

/// One page's metadata deadline.
const STEP_DEADLINE: Duration = Duration::from_secs(10);

/// What [`GrantLive::live`] answers: a fresh live view of one namespace, or why it could not be read.
pub(crate) type LiveFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Box<dyn LiveAuthority + Send>, NvStxError>> + 'a>>;

/// The live view a grant is minted and revalidated against: this storage instance's own admission and a fresh read of
/// one namespace's current values (the bed's is `ExecReads::recovery_live` with no bucket).
pub(crate) trait GrantLive: Send + Sync {
    /// This storage instance (the grant's minter).
    fn local(&self) -> LocalService;
    /// A fresh live view of `scope`, read now.
    fn live(&self, scope: NamespaceScope) -> LiveFuture<'_>;
    /// (S3.9 slice 5b B2) A fresh live view of `scope` that also answers `bucket`, read now (the requested job mint's
    /// source bucket). A view that reads no bucket answers none, so the mint refuses rather than guesses.
    fn live_bucket(
        &self,
        scope: NamespaceScope,
        bucket: nv_stx_types::id::BucketId,
    ) -> LiveFuture<'_> {
        let _ = bucket;
        self.live(scope)
    }
}

/// What [`mint_grants`] answered for one namespace.
#[derive(Debug)]
pub(crate) enum Minted {
    /// The kernel minted the namespace's grant.
    Grant(OutboxScanGrant),
    /// No grant (the live view was not read, or the mint was refused): try the namespace again later.
    Retry(NamespaceScope),
}

/// Why [`owed_partitions`] stopped.
#[derive(Debug)]
pub(crate) enum ProbeStop {
    /// The grant was refused at a revalidation: drop it; a new one is minted later, from a fresh live view.
    Dropped(NvStxError),
    /// A read failed: the grant stands; probe again on a later tick.
    Failed(NvStxError),
}

/// One answer per namespace of `scopes`, in order: its grant, minted from the live view `port` reads for it, or
/// [`Minted::Retry`] when its view cannot be read or the kernel refuses the mint (logged: namespace, error code).
pub(crate) async fn mint_grants(
    port: &dyn GrantLive,
    scopes: &[NamespaceScope],
    deadline: Deadline,
) -> Vec<Minted> {
    let local = port.local();
    let mut minted = Vec::with_capacity(scopes.len());
    for scope in scopes {
        let live = match port.live(*scope).await {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(
                    namespace = %scope.namespace,
                    code = %e.code(),
                    "outbox scan: the namespace's live view was not read; no grant"
                );
                minted.push(Minted::Retry(*scope));
                continue;
            }
        };
        // SEAM-02 INV-DM-09: S6.25 (F) ruling 2, the kernel mints from the live view only; this names the namespace
        match mint(&*live, &local, *scope, deadline) {
            Ok(g) => minted.push(Minted::Grant(g)),
            Err(e) => {
                tracing::warn!(
                    namespace = %scope.namespace,
                    code = %NvStxError::from(e).code(),
                    "outbox scan: no grant for the namespace"
                );
                minted.push(Minted::Retry(*scope));
            }
        }
    }
    minted
}

/// Logs a grant refused at revalidation: the namespace and its epoch, and the actor (the minting storage instance).
fn dropped(grant: &OutboxScanGrant, e: &NvStxError) {
    tracing::warn!(
        namespace = %grant.namespace(),
        namespace_epoch = grant.namespace_epoch().get(),
        actor = ?grant.minted_by(),
        code = %e.code(),
        "outbox scan: the grant was refused at revalidation; the namespace is dropped and re-adopted after a backoff"
    );
}

/// The `FeedDelivery` scope of ONE page of `grant`'s namespace for the feed `consumer`: `grant` revalidated against
/// `live` first, the scope built from that revalidation's pass (consumed), so a scope never outlives its page's check.
///
/// # Errors
/// The revalidation's refusal (`DM_*`, the grant is dropped) or the scope's (`MD_SCOPE_VIOLATION`).
// SEAM-03 INV-MD-02: S6.25 (F) condition 1 (SEAM-14), a delivery scope only from this page's own revalidation
pub(crate) fn delivery_scope(
    live: &dyn LiveAuthority,
    local: &LocalService,
    grant: &OutboxScanGrant,
    consumer: &str,
    deadline: Deadline,
) -> Result<MetadataScope, NvStxError> {
    let pass = revalidate(live, local, grant).map_err(|e| {
        let e = NvStxError::from(e);
        dropped(grant, &e);
        e
    })?;
    MetadataScope::for_feed_delivery(pass, consumer, deadline)
}

/// The read-only probe: the partitions of `grant`'s namespace where `consumer`'s cursor is behind the outbox. Each
/// partition is one page: the grant revalidated against a fresh view from `port`, then the cursor row and the first
/// event past it read under the grant's `OutboxScan` scope and rolled back. Nothing is written.
///
/// # Errors
/// [`ProbeStop::Dropped`] at the first refused revalidation (nothing more is read); [`ProbeStop::Failed`] when a view
/// or a page could not be read.
pub(crate) async fn owed_partitions<M: MetadataAuthority>(
    md: &M,
    port: &dyn GrantLive,
    grant: &OutboxScanGrant,
    consumer: &str,
) -> Result<Vec<u16>, ProbeStop> {
    let local = port.local();
    let mut owed = Vec::new();
    for partition in 0..OUTBOX_PARTITIONS {
        let live = port.live(grant.scope()).await.map_err(ProbeStop::Failed)?;
        // SEAM-14 INV-AUZ-30: S6.25 (F) ruling 2, revalidated before every page; a refusal drops the grant
        if let Err(e) = revalidate(&*live, &local, grant) {
            let e = NvStxError::from(e);
            dropped(grant, &e);
            return Err(ProbeStop::Dropped(e));
        }
        // SEAM-03 INV-MD-02: the grant's OutboxScan scope reads the outbox events and the cursor rows only
        let scope =
            MetadataScope::for_outbox_scan(grant, Deadline::after(Instant::now(), STEP_DEADLINE));
        let mut t = md
            .begin(&scope, TxnOptions::publication(scope.deadline()))
            .await
            .map_err(ProbeStop::Failed)?;
        let ck = OutboxConsumerKey {
            consumer_id: consumer.into(),
            partition,
        };
        let page = async {
            let acked = t
                .get::<OutboxConsumer>(&ck)
                .await?
                .map_or(0, |c| c.record.acked_order);
            Ok::<_, NvStxError>(!t.outbox_after(partition, acked, 1).await?.is_empty())
        }
        .await;
        let _ = t.rollback().await;
        if page.map_err(ProbeStop::Failed)? {
            owed.push(partition);
        }
    }
    Ok(owed)
}

// the grant against the in-memory metadata double: mint, revalidation, the probe, the per-page delivery scope, and the
// committed feed delivering an idle namespace under it (the bed's build only: the kernel's mint is its; `tests.rs`
// gates itself)
#[cfg(test)]
mod tests;
