//! S6.25 (F) (SEAM-14 ruling of 9 November 2026): the sealed read-only grant an idle namespace's outbox is scanned
//! under after a restart, when no commit hands the feeds a context. A namespace with an undelivered `object.committed`
//! event and no replay carrier (a two-sync PUT whose reply was lost, a namespace below the E5 floor) is otherwise only
//! drained after its next PUT.
//!
//! - [`mint_grants`]: after the start replay, one grant per namespace of the replay's `scopes` (the pool's
//!   allocations), minted by the kernel from the live view (`mint_outbox_scan_grant`). A namespace whose live view
//!   cannot be read, or whose mint is refused, is logged (namespace and error code only) and skipped: the next start
//!   tries again.
//! - [`owed_partitions`]: the read-only probe. Before EACH page the grant is revalidated against a fresh live view
//!   (`revalidate_outbox_scan`); the page is the feed's own cursor row and the first event past it, read under the
//!   grant's `OutboxScan` scope, which the store limits to the outbox events and the cursor rows (SEAM-03 INV-MD-02,
//!   `nv_stx_metadata::scope_gate`). A refusal drops the grant and stops the namespace; a failed read is retried.
//! - [`delivery_scope`]: the `FeedDelivery` scope of ONE delivery page, built only from the pass that page's own
//!   revalidation answered (ruling condition 1), never stored or carried to another page.
//!
//! Every log names the actor as the minting storage instance, never a principal (ruling 4); a refusal names the
//! namespace and its epoch only.
//!
//! Delivery wiring (the feeds' `spaces` holding a grant, `run_once` under it) is NOT here: the feeds' delivery reads
//! and writes families the ruled `FeedDelivery` set refuses (the committed feed's BucketRecord `0x03` and ObjectVersion
//! `0x11` reads; the index feed's IndexEntry `0x50` / IndexDefinition `0x51` writes and ObjectVersion / ObjectHead
//! reads), so it waits for nv-stx7's ruling on that set.
use std::time::{Duration, Instant};

use nv_stx_errors::{Deadline, NvStxError};
use nv_stx_kernel::authority::{
    LiveAuthority, LocalService, OutboxScanGrant, mint_outbox_scan_grant, revalidate_outbox_scan,
};
use nv_stx_metadata::authority::{
    GuardedTxn, MetadataAuthority, MetadataScope, OUTBOX_PARTITIONS, OutboxConsumerKey, TxnOptions,
};
use nv_stx_metadata::records::outbox::OutboxConsumer;
use nv_stx_types::scope::NamespaceScope;

/// One page's metadata deadline.
const STEP_DEADLINE: Duration = Duration::from_secs(10);

/// Why [`owed_partitions`] stopped.
#[derive(Debug)]
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "S6.25 (F): delivery wiring waits for nv-stx7's ruling on the FeedDelivery admit-set"
    )
)]
pub(crate) enum ProbeStop {
    /// The grant was refused at a revalidation: drop it; a new one is minted at the next start or commit.
    Dropped(NvStxError),
    /// A read failed: the grant stands; probe again on a later tick.
    Failed(NvStxError),
}

/// After the start replay: one grant per namespace of `scopes`, each minted from the live view `live_of` reads for it.
/// A namespace whose view cannot be read or whose mint the kernel refuses is logged (namespace, error code) and
/// skipped; the next start tries again.
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "S6.25 (F): delivery wiring waits for nv-stx7's ruling on the FeedDelivery admit-set"
    )
)]
pub(crate) fn mint_grants<L: LiveAuthority>(
    scopes: &[NamespaceScope],
    local: &LocalService,
    live_of: &mut dyn FnMut(&NamespaceScope) -> Result<L, NvStxError>,
    deadline: Deadline,
) -> Vec<OutboxScanGrant> {
    let mut grants = Vec::with_capacity(scopes.len());
    for scope in scopes {
        let live = match live_of(scope) {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(
                    namespace = %scope.namespace,
                    code = %e.code(),
                    "outbox scan: the namespace's live view was not read; no grant (retried next start)"
                );
                continue;
            }
        };
        // SEAM-02 INV-DM-09: S6.25 (F) ruling 2, the kernel mints from the live view only; this names the namespace
        match mint_outbox_scan_grant(&live, local, *scope, deadline) {
            Ok(g) => grants.push(g),
            Err(e) => {
                tracing::warn!(
                    namespace = %scope.namespace,
                    code = %NvStxError::from(e).code(),
                    "outbox scan: no grant for the namespace (retried next start)"
                );
            }
        }
    }
    grants
}

/// Logs a grant refused at revalidation: the namespace and its epoch, and the actor (the minting storage instance).
fn dropped(grant: &OutboxScanGrant, e: &NvStxError) {
    tracing::warn!(
        namespace = %grant.namespace(),
        namespace_epoch = grant.namespace_epoch().get(),
        actor = ?grant.minted_by(),
        code = %e.code(),
        "outbox scan: the grant was refused at revalidation; the namespace is dropped until the next start or commit"
    );
}

/// The `FeedDelivery` scope of ONE page of `grant`'s namespace for the feed `consumer`: `grant` revalidated against
/// `live` first, the scope built from that revalidation's pass (consumed), so a scope never outlives its page's check.
///
/// # Errors
/// The revalidation's refusal (`DM_*`, the grant is dropped) or the scope's (`MD_SCOPE_VIOLATION`).
// SEAM-03 INV-MD-02: S6.25 (F) condition 1 (SEAM-14), a delivery scope only from this page's own revalidation
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "S6.25 (F): delivery wiring waits for nv-stx7's ruling on the FeedDelivery admit-set"
    )
)]
pub(crate) fn delivery_scope(
    live: &dyn LiveAuthority,
    local: &LocalService,
    grant: &OutboxScanGrant,
    consumer: &str,
    deadline: Deadline,
) -> Result<MetadataScope, NvStxError> {
    let pass = revalidate_outbox_scan(live, local, grant).map_err(|e| {
        let e = NvStxError::from(e);
        dropped(grant, &e);
        e
    })?;
    MetadataScope::for_feed_delivery(pass, consumer, deadline)
}

/// The read-only probe: the partitions of `grant`'s namespace where `consumer`'s cursor is behind the outbox. Each
/// partition is one page: the grant revalidated against a fresh view from `live_of`, then the cursor row and the first
/// event past it read under the grant's `OutboxScan` scope and rolled back. Nothing is written.
///
/// # Errors
/// [`ProbeStop::Dropped`] at the first refused revalidation (nothing more is read); [`ProbeStop::Failed`] when a view
/// or a page could not be read.
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "S6.25 (F): delivery wiring waits for nv-stx7's ruling on the FeedDelivery admit-set"
    )
)]
pub(crate) async fn owed_partitions<M: MetadataAuthority, L: LiveAuthority>(
    md: &M,
    live_of: &mut dyn FnMut() -> Result<L, NvStxError>,
    local: &LocalService,
    grant: &OutboxScanGrant,
    consumer: &str,
) -> Result<Vec<u16>, ProbeStop> {
    let mut owed = Vec::new();
    for partition in 0..OUTBOX_PARTITIONS {
        let live = live_of().map_err(ProbeStop::Failed)?;
        // SEAM-14 INV-AUZ-30: S6.25 (F) ruling 2, revalidated before every page; a refusal drops the grant
        if let Err(e) = revalidate_outbox_scan(&live, local, grant) {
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

// the grant against the in-memory metadata double: mint, revalidation, the probe, the per-page delivery scope
#[cfg(test)]
mod tests;
