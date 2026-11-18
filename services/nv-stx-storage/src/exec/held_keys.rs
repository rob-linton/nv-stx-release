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
use std::sync::{Mutex, MutexGuard, PoisonError};

use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_errors::NvStxError;
use nv_stx_format::object_meta::ObjectMetaV1;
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
