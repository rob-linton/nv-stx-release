//! S6.23 MAJOR-B (XO design of 18 November 2026, H2 ruled (A): per-key HeldKeyMarker records): after a released
//! node X returns, no key it acked reads 404 on any node, a held key answers a retryable 503, and its resolution goes
//! on in the background past the rejoin wait's cap with no restart.
//!
//! - [`HeldKeys`]: this process's held carriers, by commit ID: the answered PUTs its start replay held (CP-019's
//!   membership fence refused them: `late_published`; or their key was emptied by a DELETE with no order stamp:
//!   `held_unresolved`). Filled by the replay port ([`super::bench_replay::ReplayPort::held_key`]), released one carrier
//!   at a time as a pass publishes or withdraws it ([`super::bench_replay::ReplayPort::resolved`]).
//! - The per-key write gate ([`held_write_gate`]): once the start opens its write gate (after the rejoin wait's cap,
//!   while the second pass may still be pending), a PUT, DELETE or Complete of a held key is refused with the retryable
//!   `MD_AUTHORITY_UNAVAILABLE` (S3 503) until that key resolves; every other key is served. So a held key's late
//!   publication never races a newer local writer that would not wait for it, as the whole-process gate ensured before.
//! - The own-key read check ([`not_found_held`]): a ResolveRead served by this node that would answer not found
//!   (`ERR_CONCEALED_NOT_FOUND`) answers the retryable `MD_AUTHORITY_UNAVAILABLE` instead when the key is in this node's
//!   own held set. Counted and WARNed. Other nodes' reads see the key's HeldKeyMarker record (CP-019).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use nv_stx_metadata::records::held_key_marker::{HeldKeyMarker, MAX_MARKERS_PER_TXN};
use nv_stx_types::context::RequestContext;

use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_errors::NvStxError;
use nv_stx_format::object_meta::ObjectMetaV1;
use nv_stx_rpc::proto::exec as px;
use nv_stx_types::NamespaceScope;

/// One held carrier: where it was read and the key it answers.
#[derive(Clone, Debug)]
struct Held {
    /// The carrier's kernel-minted context (its namespace scopes the key's HeldKeyMarker write).
    ctx: Arc<RequestContext>,
    allocation: [u8; 16],
    bucket: [u8; 16],
    key: Vec<u8>,
    meta: ObjectMetaV1,
    receipt: DurabilityReceipt,
}

#[derive(Debug, Default)]
struct Inner {
    /// By commit ID.
    carriers: BTreeMap<[u8; 16], Held>,
    /// How many held carriers each `(bucket, key)` has.
    keys: BTreeMap<([u8; 16], Vec<u8>), u32>,
    /// (pilot review HIGH-1) The held keys that resolved (their last held carrier), by `(namespace, bucket, key)`, with
    /// a carrier's context: their HeldKeyMarker rows are deleted after the rejoin ([`clear_markers`]) unless the
    /// resolving write already did. Kept across [`HeldKeys::clear`] (the rows outlive a retried start attempt).
    to_clear: BTreeMap<(NamespaceScope, [u8; 16], Vec<u8>), Arc<RequestContext>>,
    /// (pilot review HIGH-1, the sweep) One kernel-minted context of each namespace this start replayed a carrier of
    /// (held or not): the namespaces whose HeldKeyMarker rows [`sweep_markers`] reads. Kept across [`HeldKeys::clear`].
    contexts: BTreeMap<NamespaceScope, Arc<RequestContext>>,
}

/// This process's held carriers (module doc).
#[derive(Debug, Default)]
pub(crate) struct HeldKeys {
    inner: Mutex<Inner>,
    /// Local PUTs, DELETEs and Completes refused because their key is held.
    writes_refused: AtomicU64,
    /// ResolveReads answered retryable instead of not found.
    reads_held: AtomicU64,
}

impl HeldKeys {
    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Notes `m` (carried by `receipt`, read from allocation `allocation`) held. Noting a carrier again changes nothing.
    pub(crate) fn note(
        &self,
        ctx: &Arc<RequestContext>,
        allocation: [u8; 16],
        m: &ObjectMetaV1,
        receipt: &DurabilityReceipt,
    ) {
        let mut h = self.inner();
        if h.carriers.contains_key(&m.commit_id) {
            return;
        }
        h.carriers.insert(
            m.commit_id,
            Held {
                ctx: Arc::clone(ctx),
                allocation,
                bucket: m.bucket,
                key: m.key.clone(),
                meta: m.clone(),
                receipt: receipt.clone(),
            },
        );
        *h.keys.entry((m.bucket, m.key.clone())).or_insert(0) += 1;
        h.contexts
            .entry(*ctx.scope())
            .or_insert_with(|| Arc::clone(ctx));
        // held again: its marker is written again before the rejoin, and cleared only once it resolves again
        h.to_clear.remove(&(*ctx.scope(), m.bucket, m.key.clone()));
    }

    /// The carrier of `commit` is resolved (published, withdrawn, found current or superseded): its key's gate opens
    /// once no other held carrier names the key. Answers whether it was held.
    pub(crate) fn resolved(&self, commit: &[u8; 16]) -> bool {
        let mut h = self.inner();
        let Some(c) = h.carriers.remove(commit) else {
            return false;
        };
        let k = (c.bucket, c.key);
        if let Some(n) = h.keys.get_mut(&k) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                h.keys.remove(&k);
                // (pilot review HIGH-1) its marker goes once this node is unfenced, whether or not a write resolved it
                h.to_clear.insert((*c.ctx.scope(), k.0, k.1), c.ctx);
            }
        }
        true
    }

    /// (the sweep) This start replayed a carrier in `ctx`'s namespace: its HeldKeyMarker rows are swept after the rejoin
    /// ([`sweep_markers`]). The first context of a namespace is kept.
    pub(crate) fn note_namespace(&self, ctx: &RequestContext) {
        let mut h = self.inner();
        if !h.contexts.contains_key(ctx.scope()) {
            h.contexts.insert(*ctx.scope(), Arc::new(ctx.clone()));
        }
    }

    /// One context of each namespace [`HeldKeys::note_namespace`] or a held carrier named.
    fn namespaces(&self) -> Vec<Arc<RequestContext>> {
        self.inner().contexts.values().cloned().collect()
    }

    /// Forgets every carrier (a start attempt that is retried fills it again).
    pub(crate) fn clear(&self) {
        let mut h = self.inner();
        h.carriers.clear();
        h.keys.clear();
    }

    /// Whether a held carrier answers `(bucket, key)`.
    pub(crate) fn holds(&self, bucket: &[u8], key: &[u8]) -> bool {
        let Ok(bucket) = <[u8; 16]>::try_from(bucket) else {
            return false;
        };
        let h = self.inner();
        !h.keys.is_empty() && h.keys.contains_key(&(bucket, key.to_vec()))
    }

    /// The number of held carriers (saturating).
    pub(crate) fn count(&self) -> u32 {
        u32::try_from(self.inner().carriers.len()).unwrap_or(u32::MAX)
    }

    /// Whether nothing is held.
    pub(crate) fn is_empty(&self) -> bool {
        self.inner().carriers.is_empty()
    }

    /// The held carriers read from allocation `allocation`, for the background second pass (which reads no segment).
    pub(crate) fn metas_of(&self, allocation: &[u8; 16]) -> Vec<(ObjectMetaV1, DurabilityReceipt)> {
        self.inner()
            .carriers
            .values()
            .filter(|c| c.allocation == *allocation)
            .map(|c| (c.meta.clone(), c.receipt.clone()))
            .collect()
    }

    /// The HeldKeyMarker write batches of the held keys (nv-stx5's yes, item 2): per namespace, each held key once
    /// (its first carrier's commit as the marker's opaque carrier), at most [`MAX_MARKERS_PER_TXN`] keys a batch, with
    /// the context of one of the batch's carriers (its namespace scopes the write).
    pub(crate) fn marker_batches(&self) -> Vec<MarkerBatch> {
        let h = self.inner();
        let mut by_ns: BTreeMap<NamespaceScope, (Arc<RequestContext>, Vec<HeldKey>)> =
            BTreeMap::new();
        let mut seen = std::collections::BTreeSet::new();
        for (commit, c) in &h.carriers {
            let ns = *c.ctx.scope();
            if !seen.insert((ns, c.bucket, c.key.clone())) {
                continue;
            }
            by_ns
                .entry(ns)
                .or_insert_with(|| (Arc::clone(&c.ctx), Vec::new()))
                .1
                .push(HeldKey {
                    bucket: c.bucket,
                    key: c.key.clone(),
                    carrier: *commit,
                });
        }
        let mut out = Vec::new();
        for (_, (ctx, keys)) in by_ns {
            for chunk in keys.chunks(MAX_MARKERS_PER_TXN) {
                out.push(MarkerBatch {
                    ctx: Arc::clone(&ctx),
                    keys: chunk.to_vec(),
                });
            }
        }
        out
    }

    /// (pilot review HIGH-1) The HeldKeyMarker clean-up batches ([`clear_markers`]): the resolved keys no carrier holds
    /// again, per namespace, at most [`MAX_MARKERS_PER_TXN`] a batch, with a carrier's context of that namespace.
    pub(crate) fn clear_batches(&self) -> Vec<MarkerBatch> {
        let h = self.inner();
        let mut by_ns: BTreeMap<NamespaceScope, (Arc<RequestContext>, Vec<HeldKey>)> =
            BTreeMap::new();
        for ((ns, bucket, key), ctx) in &h.to_clear {
            if h.keys.contains_key(&(*bucket, key.clone())) {
                continue;
            }
            by_ns
                .entry(*ns)
                .or_insert_with(|| (Arc::clone(ctx), Vec::new()))
                .1
                .push(HeldKey {
                    bucket: *bucket,
                    key: key.clone(),
                    carrier: [0; 16],
                });
        }
        let mut out = Vec::new();
        for (_, (ctx, keys)) in by_ns {
            for chunk in keys.chunks(MAX_MARKERS_PER_TXN) {
                out.push(MarkerBatch {
                    ctx: Arc::clone(&ctx),
                    keys: chunk.to_vec(),
                });
            }
        }
        out
    }

    /// The keys of `batch` are cleaned up: forgotten unless held again since.
    fn cleared(&self, batch: &MarkerBatch) {
        let mut h = self.inner();
        let ns = *batch.ctx.scope();
        for k in &batch.keys {
            if !h.keys.contains_key(&(k.bucket, k.key.clone())) {
                h.to_clear.remove(&(ns, k.bucket, k.key.clone()));
            }
        }
    }

    /// How many resolved keys still wait for their marker's clean-up.
    pub(crate) fn uncleared(&self) -> usize {
        self.inner().to_clear.len()
    }

    /// `(writes refused, reads answered retryable)` so far.
    pub(crate) fn counters(&self) -> (u64, u64) {
        (
            self.writes_refused.load(Ordering::Relaxed),
            self.reads_held.load(Ordering::Relaxed),
        )
    }
}

/// One held key a HeldKeyMarker names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HeldKey {
    pub(crate) bucket: [u8; 16],
    pub(crate) key: Vec<u8>,
    /// The commit of its first held carrier (the marker's opaque `carrier`).
    pub(crate) carrier: [u8; 16],
}

/// One HeldKeyMarker write transaction: at most [`MAX_MARKERS_PER_TXN`] keys of one namespace.
#[derive(Clone, Debug)]
pub(crate) struct MarkerBatch {
    /// A carrier's kernel-minted context in that namespace (the `HeldKeyMarker` scope's source).
    pub(crate) ctx: Arc<RequestContext>,
    pub(crate) keys: Vec<HeldKey>,
}

/// Who writes the markers: this node, this process's instance and its lease row's generation.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Holder {
    pub(crate) node: [u8; 16],
    pub(crate) instance: [u8; 16],
    pub(crate) generation: u64,
}

/// S6.23 MAJOR-B (H2 ruled (A); nv-stx5's yes of 18 November 2026, item 2): writes one HeldKeyMarker `0x1D` per held
/// key of `keys`, BEFORE the rejoin, in separate transactions of at most [`MAX_MARKERS_PER_TXN`] (each an upsert under
/// the `HeldKeyMarker` scope, `ScopePurpose` 39, self-marked with a fresh CommitId; CP-019 admits exactly such a write
/// set through the membership fence and refuses a marker naming another node or instance). A crash re-runs it: a
/// re-held key upserts its same single row. Answers the number of markers written.
///
/// # Errors
/// The first transaction's error (the caller then does not rejoin: fail closed); `ERR_INTERNAL` on an entropy failure
/// or an invalid held key.
pub(crate) async fn write_markers<M: nv_stx_metadata::authority::MetadataAuthority>(
    md: &M,
    keys: &HeldKeys,
    holder: Holder,
) -> Result<usize, NvStxError> {
    use nv_stx_kernel::ids::{self, Storage};
    use nv_stx_metadata::authority::{GuardedTxn, HeldKeyMarkerKey, MetadataScope, TxnOptions};
    use nv_stx_types::id::{BucketId, CommitKind};
    use nv_stx_types::name::ObjectKey;
    let internal = || NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build();
    let mut written = 0usize;
    for batch in keys.marker_batches() {
        let commit = ids::mint::<Storage, CommitKind>(&mut super::entropy::OsEntropy::new())
            .map_err(|_| internal())?;
        // SEAM-03 INV-MD-02: the scope comes from a held carrier's kernel-minted context; the purpose only narrows it
        // pilot review HIGH-2: a fresh deadline per transaction, never the carrier context's (minted by the first pass,
        // it may have run out before this write or a retry of it)
        let deadline = super::bench_replay::deadline();
        let scope = MetadataScope::for_held_key_marker(&batch.ctx, deadline, commit);
        let mut t = md.begin(&scope, TxnOptions::publication(deadline)).await?;
        let at_tso = t.start_ts().max(1);
        let mut put = || -> Result<(), NvStxError> {
            for k in &batch.keys {
                let key = HeldKeyMarkerKey {
                    bucket: BucketId::from_bytes(k.bucket).map_err(|_| internal())?,
                    key: ObjectKey::from_wire_bytes(&k.key).map_err(|_| internal())?,
                };
                let body = HeldKeyMarker {
                    bucket: k.bucket.to_vec(),
                    key: k.key.clone(),
                    node: holder.node.to_vec(),
                    instance: holder.instance.to_vec(),
                    generation: holder.generation.max(1),
                    carrier: k.carrier.to_vec(),
                    at_tso,
                };
                // an upsert: a re-held key (a restart) rewrites its one row
                t.put::<HeldKeyMarker>(&key, &body)?;
            }
            Ok(())
        };
        if let Err(e) = put() {
            let _ = t.rollback().await;
            return Err(e);
        }
        t.commit(None).await?;
        written = written.saturating_add(batch.keys.len());
    }
    if written > 0 {
        tracing::info!(
            markers = written,
            "S6.23 MAJOR-B: this returning node wrote a HeldKeyMarker for each key it still holds, before its rejoin"
        );
    }
    Ok(written)
}

/// S6.23 MAJOR-B (pilot review HIGH-1): after this node's rejoin (unfenced), deletes the HeldKeyMarker row of each
/// held key that resolved ([`HeldKeys::clear_batches`]) and whose row still names this `node` (any instance of it:
/// an earlier instance is dead), so a key resolved with no write of its own (found current or superseded, or settled)
/// never answers 503 forever; another node's marker of the same key is untouched. A key whose resolving write deleted
/// its row reads absent and is only forgotten. Batches of at most [`MAX_MARKERS_PER_TXN`], each its own transaction
/// under [`MetadataScope::for_held_key_marker_clear`] (not the put-only `HeldKeyMarker` scope) with a fresh deadline.
/// Answers the number of rows deleted.
///
/// # Errors
/// The first failing transaction's (its keys and every later batch's stay to be cleaned up; a row left is fail safe:
/// its key answers a retryable 503); `ERR_INTERNAL` on an entropy failure or an invalid key.
pub(crate) async fn clear_markers<M: nv_stx_metadata::authority::MetadataAuthority>(
    md: &M,
    keys: &HeldKeys,
    node: [u8; 16],
) -> Result<usize, NvStxError> {
    use nv_stx_kernel::ids::{self, Storage};
    use nv_stx_metadata::authority::{GuardedTxn, MetadataScope, TxnOptions};
    use nv_stx_types::id::CommitKind;
    let internal = || NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build();
    let mut deleted = 0usize;
    for batch in keys.clear_batches() {
        let commit = ids::mint::<Storage, CommitKind>(&mut super::entropy::OsEntropy::new())
            .map_err(|_| internal())?;
        let deadline = super::bench_replay::deadline();
        // SEAM-03 INV-MD-02: the scope comes from a held carrier's kernel-minted context
        let scope = MetadataScope::for_held_key_marker_clear(&batch.ctx, deadline, commit);
        let mut t = md.begin(&scope, TxnOptions::publication(deadline)).await?;
        let mut n = 0usize;
        for k in &batch.keys {
            match clear_one(&mut t, k, node).await {
                Ok(true) => n += 1,
                Ok(false) => {}
                Err(e) => {
                    let _ = t.rollback().await;
                    return Err(e);
                }
            }
        }
        t.commit(None).await?;
        keys.cleared(&batch);
        deleted = deleted.saturating_add(n);
    }
    if deleted > 0 {
        tracing::info!(
            markers = deleted,
            "S6.23 MAJOR-B: this rejoined node deleted the HeldKeyMarker rows of its held keys that resolved"
        );
    }
    Ok(deleted)
}

/// S6.23 MAJOR-B (pilot review HIGH-1, the sweep): after this start's own markers are written and its rejoin is done
/// (unfenced), reads every HeldKeyMarker `0x1D` row of each namespace this start replayed a carrier of
/// ([`HeldKeys::note_namespace`]), page by page ([`MAX_SCAN_READ`](nv_stx_metadata::authority::MAX_SCAN_READ) rows,
/// a full page always followed by the next: never a short answer taken as the end), and deletes each row that names
/// this `node` (any instance: an earlier one is dead) for a key this start does NOT hold. So a marker an earlier
/// instance of this node left (it crashed after its rejoin, before its clean-up; this start found the key current or
/// superseded and never held it) is removed. A row of a key this start holds is its own current upsert and is kept;
/// rows naming another node are kept. Each page is its own transaction under
/// [`MetadataScope::for_held_key_marker_clear`] with a fresh deadline; a candidate is re-read locked before its delete,
/// so a row another node rewrote meanwhile is never deleted. Answers the number of rows deleted.
///
/// # Errors
/// The first failing transaction's (the rows left are fail safe: their keys answer a retryable 503 until a later sweep);
/// `ERR_INTERNAL` on an entropy failure.
pub(crate) async fn sweep_markers<M: nv_stx_metadata::authority::MetadataAuthority>(
    md: &M,
    keys: &HeldKeys,
    node: [u8; 16],
) -> Result<usize, NvStxError> {
    use nv_stx_kernel::ids::{self, Storage};
    use nv_stx_metadata::authority::{
        GuardedTxn, HeldKeyMarkerKey, MAX_SCAN_READ, MetadataScope, ScopedRange, TxnOptions,
    };
    use nv_stx_types::id::CommitKind;
    let internal = || NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build();
    let mut deleted = 0usize;
    for ctx in keys.namespaces() {
        let mut after: Option<HeldKeyMarkerKey> = None;
        loop {
            let commit = ids::mint::<Storage, CommitKind>(&mut super::entropy::OsEntropy::new())
                .map_err(|_| internal())?;
            let deadline = super::bench_replay::deadline();
            // SEAM-03 INV-MD-02: the scope comes from a replayed carrier's kernel-minted context
            let scope = MetadataScope::for_held_key_marker_clear(&ctx, deadline, commit);
            let mut t = md.begin(&scope, TxnOptions::publication(deadline)).await?;
            let range = match after.take() {
                Some(a) => ScopedRange::<HeldKeyMarker>::family().after(a),
                None => ScopedRange::<HeldKeyMarker>::family(),
            };
            let page = match t.scan(&range, MAX_SCAN_READ).await {
                Ok(p) => p,
                Err(e) => {
                    let _ = t.rollback().await;
                    return Err(e);
                }
            };
            let mut n = 0usize;
            for (k, v) in &page {
                if v.record.node != node || keys.holds(k.bucket.as_bytes(), k.key.as_bytes()) {
                    continue;
                }
                // re-read locked: only a row that still names this node is deleted
                let still = match t.get_for_update::<HeldKeyMarker>(k).await {
                    Ok(r) => r.is_some_and(|r| r.record.node == node),
                    Err(e) => {
                        let _ = t.rollback().await;
                        return Err(e);
                    }
                };
                if still {
                    if let Err(e) = t.delete::<HeldKeyMarker>(k) {
                        let _ = t.rollback().await;
                        return Err(e);
                    }
                    n += 1;
                }
            }
            t.commit(None).await?;
            deleted = deleted.saturating_add(n);
            // a full page may have more after it; only a short one ends the namespace's range
            if page.len() < usize::try_from(MAX_SCAN_READ).unwrap_or(usize::MAX) {
                break;
            }
            after = page.last().map(|(k, _)| k.clone());
        }
    }
    if deleted > 0 {
        tracing::info!(
            markers = deleted,
            "S6.23 MAJOR-B: this node's sweep deleted HeldKeyMarker rows of its own that name no key it holds"
        );
    }
    Ok(deleted)
}

/// One key of [`clear_markers`]: deletes its HeldKeyMarker row in `t` when the row names `node`. Answers whether it did.
async fn clear_one<T: nv_stx_metadata::authority::GuardedTxn>(
    t: &mut T,
    k: &HeldKey,
    node: [u8; 16],
) -> Result<bool, NvStxError> {
    use nv_stx_metadata::authority::HeldKeyMarkerKey;
    use nv_stx_types::id::BucketId;
    use nv_stx_types::name::ObjectKey;
    let internal = || NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build();
    let key = HeldKeyMarkerKey {
        bucket: BucketId::from_bytes(k.bucket).map_err(|_| internal())?,
        key: ObjectKey::from_wire_bytes(&k.key).map_err(|_| internal())?,
    };
    // only this node's row: another node's marker of the key is its own to resolve
    let ours = t
        .get::<HeldKeyMarker>(&key)
        .await?
        .is_some_and(|v| v.record.node == node);
    if ours {
        t.delete::<HeldKeyMarker>(&key)?;
    }
    Ok(ours)
}

/// The retryable refusal of a held key (S3 503 with `Retry-After`, CP-019's held-key refusal).
pub(crate) fn held_refusal() -> NvStxError {
    nv_stx_cp_019_tikv_metadata::held_marker::held_refusal()
}

/// The per-key write gate (module doc): a PUT, DELETE or Complete of a key `keys` holds is refused, retryable; every
/// other Dispatch passes.
///
/// # Errors
/// `MD_AUTHORITY_UNAVAILABLE` for a write of a held key.
pub(crate) fn held_write_gate(
    keys: &HeldKeys,
    target: Option<&px::target_identity::Kind>,
) -> Result<(), NvStxError> {
    use px::target_identity::Kind;
    let (bucket, key) = match target {
        Some(Kind::Put(t)) => (&t.bucket, &t.key),
        Some(Kind::Delete(t)) => (&t.bucket, &t.key),
        Some(Kind::Complete(t)) => (&t.bucket, &t.key),
        _ => return Ok(()),
    };
    if !keys.holds(bucket, key) {
        return Ok(());
    }
    let n = keys.writes_refused.fetch_add(1, Ordering::Relaxed) + 1;
    tracing::warn!(
        refused = n,
        held = keys.count(),
        "S6.23: a write of a key this returning node still holds unpublished is refused (retryable) until the key \
         resolves; other keys are served"
    );
    Err(held_refusal())
}

/// The readers' own-key check (module doc) of a ResolveRead of `(bucket, key)` in `scope` that would answer not found:
/// `true` when this node holds the key, so it must answer the retryable refusal instead (counted, one WARN).
pub(crate) fn not_found_held(
    keys: &HeldKeys,
    scope: &NamespaceScope,
    bucket: &[u8; 16],
    key: &[u8],
) -> bool {
    if !keys.holds(bucket, key) {
        return false;
    }
    let n = keys.reads_held.fetch_add(1, Ordering::Relaxed) + 1;
    tracing::warn!(
        reads_held = n,
        namespace = %scope.namespace,
        "S6.23: a read that would answer not found is answered retryable (503): an acked PUT of the key is still held \
         unpublished by this node"
    );
    true
}
