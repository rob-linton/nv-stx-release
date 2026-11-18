//! S6.23 MAJOR-B (XO design of 18 November 2026; the SEAM-03 owner's yes to NodeMdCapabilities field 8 with
//! conditions C1-C5): after a released node X returns, no key it acked reads 404 on any node, a held key answers a
//! retryable 503, and its resolution goes on in the background past the rejoin wait's cap with no restart.
//!
//! - [`HeldKeys`]: this process's held carriers, by commit ID: the answered PUTs its start replay held (CP-019's
//!   membership fence refused them: `late_published`; or their key was emptied by a DELETE with no order stamp:
//!   `held_unresolved`). Filled by the replay port ([`super::bench_replay::ReplayPort::held_key`]), released one carrier
//!   at a time as a pass publishes or withdraws it ([`super::bench_replay::ReplayPort::resolved`]). Its size is the node's
//!   NodeMdCapabilities field 8 `held_count` (written with the acquire, the rejoin and CP-019 `set_node_held`).
//! - The per-key write gate ([`held_write_gate`]): once the start opens its write gate (after the rejoin wait's cap,
//!   while the second pass may still be pending), a PUT, DELETE or Complete of a held key is refused with the retryable
//!   `MD_AUTHORITY_UNAVAILABLE` (S3 503) until that key resolves; every other key is served. So a held key's late
//!   publication never races a newer local writer that would not wait for it, as the whole-process gate ensured before.
//! - The readers' check ([`not_found_held`]): a ResolveRead that would answer not found (`ERR_CONCEALED_NOT_FOUND`)
//!   answers the retryable `MD_AUTHORITY_UNAVAILABLE` instead when the key is in this node's own held set, or when a
//!   member whose placement includes the key's namespace holds work or its held state is unknown (CP-019
//!   `md_held_members`, read fresh at each such decision: the SEAM-03 owner's C1 allows a cached answer only when every
//!   increase of `held_count` changes the cache key, and a plain acquire does not move the ClusterMembership revision;
//!   a failed or bounded-out read is unknown, C5). Counted and WARNed.
//!
//! "Placement includes X": the placement model of a one-sync PUT is the namespace's allocations: any node holding an
//! allocation of the namespace (`ExecSource::assigned_namespaces`) may have answered any key of it, and field 8 is a
//! count, not a key list, so the narrowest scope is (held member) x (namespaces assigned to it). On a bed whose every
//! node holds every namespace that is any node.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_errors::NvStxError;
use nv_stx_format::object_meta::ObjectMetaV1;
use nv_stx_metadata::records::node_md_capabilities::HeldMembers;
use nv_stx_rpc::proto::exec as px;
use nv_stx_types::NamespaceScope;

/// One held carrier: where it was read and the key it answers.
#[derive(Clone, Debug)]
struct Held {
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
    pub(crate) fn note(&self, allocation: [u8; 16], m: &ObjectMetaV1, receipt: &DurabilityReceipt) {
        let mut h = self.inner();
        if h.carriers.contains_key(&m.commit_id) {
            return;
        }
        h.carriers.insert(
            m.commit_id,
            Held {
                allocation,
                bucket: m.bucket,
                key: m.key.clone(),
                meta: m.clone(),
                receipt: receipt.clone(),
            },
        );
        *h.keys.entry((m.bucket, m.key.clone())).or_insert(0) += 1;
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
            }
        }
        true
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

    /// The held carriers: the node's NodeMdCapabilities field 8 (saturating).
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

    /// `(writes refused, reads answered retryable)` so far.
    pub(crate) fn counters(&self) -> (u64, u64) {
        (
            self.writes_refused.load(Ordering::Relaxed),
            self.reads_held.load(Ordering::Relaxed),
        )
    }
}

/// The retryable refusal of a held key (S3 503).
fn held_refusal() -> NvStxError {
    NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE).build()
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

/// A fresh read of the other members' held state (CP-019 `md_held_members`, this node left out).
pub(crate) type HeldRead = Arc<
    dyn Fn() -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<HeldMembers, NvStxError>> + Send>,
        > + Send
        + Sync,
>;

/// Whether a node's placement includes a namespace (`ExecSource::assigned_namespaces`).
pub(crate) type Placed = Arc<dyn Fn(&[u8; 16], &NamespaceScope) -> bool + Send + Sync>;

/// The readers' inputs: the fresh read, the placement, and the read's bound.
#[derive(Clone)]
pub(crate) struct HeldReads {
    pub(crate) read: HeldRead,
    pub(crate) placed: Placed,
    pub(crate) bound: Duration,
}

impl core::fmt::Debug for HeldReads {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HeldReads")
            .field("bound", &self.bound)
            .finish_non_exhaustive()
    }
}

/// The readers' check (module doc) of a ResolveRead of `(bucket, key)` in `scope` that would answer not found:
/// `Some(why)` when it must answer the retryable refusal instead (counted, one WARN), `None` when not found stands.
pub(crate) async fn not_found_held(
    keys: &HeldKeys,
    reads: Option<&HeldReads>,
    scope: &NamespaceScope,
    bucket: &[u8; 16],
    key: &[u8],
) -> Option<&'static str> {
    let why = if keys.holds(bucket, key) {
        Some("held by this node")
    } else if let Some(r) = reads {
        match tokio::time::timeout(r.bound, (r.read)()).await {
            Ok(Ok(v)) => {
                let placed = |n: &[u8; 16]| (r.placed)(n, scope);
                if v.held.iter().any(placed) {
                    Some("a member placed on the namespace holds answered PUTs")
                } else if v.unknown.iter().any(placed) {
                    Some("a member placed on the namespace has an unknown held state")
                } else {
                    None
                }
            }
            Ok(Err(e)) => {
                tracing::warn!(
                    code = %e.code(),
                    "S6.23: the members' held state could not be read; a not-found read is answered retryable"
                );
                Some("the members' held state is unknown (read failed)")
            }
            Err(_) => {
                tracing::warn!(
                    bound_ms = r.bound.as_millis(),
                    "S6.23: the members' held state read ran out of its bound; a not-found read is answered retryable"
                );
                Some("the members' held state is unknown (read bounded out)")
            }
        }
    } else {
        None
    };
    if let Some(why) = why {
        let n = keys.reads_held.fetch_add(1, Ordering::Relaxed) + 1;
        tracing::warn!(
            why,
            reads_held = n,
            namespace = %scope.namespace,
            "S6.23: a read that would answer not found is answered retryable (503): an acked PUT of the key may still \
             be held unpublished"
        );
    }
    why
}

/// The node's own NodeMdCapabilities field 8 write (CP-019 `set_node_held`) for the holder `(node, instance,
/// generation)`: `write(count)` answers whether it wrote. Retried with backoff, bounded (`attempts`), while the count
/// still differs from what was last written; a moved lease (`Ok(false)`) stops (its next acquire writes the count).
pub(crate) fn publish_held(
    keys: &HeldKeys,
    attempts: u32,
    mut write: impl FnMut(u32) -> Result<bool, NvStxError>,
    sleep: &dyn Fn(Duration),
) -> Option<u32> {
    let mut backoff = Duration::from_millis(100);
    for attempt in 1..=attempts.max(1) {
        let count = keys.count();
        match write(count) {
            Ok(wrote) => {
                tracing::warn!(
                    held = count,
                    wrote,
                    "S6.23: this node's held count (NodeMdCapabilities field 8) is published"
                );
                return Some(count);
            }
            Err(e) => {
                tracing::warn!(
                    attempt,
                    code = %e.code(),
                    held = count,
                    "S6.23: this node's held count could not be written; retried"
                );
                sleep(backoff);
                backoff = (backoff * 2).min(Duration::from_secs(5));
            }
        }
    }
    tracing::error!(
        held = keys.count(),
        "S6.23: this node's held count could not be written; readers keep its last value (an over-count only costs \
         retryable 503s) until its next change or acquire"
    );
    None
}
