//! E4 (a), the XO's pick of 10 November 2026: on a multi-target pool a GET goes to the storage node that last held its
//! key, on the B3 path (storage resolves the version itself), instead of paying a C2 `ResolveRead` first (3.75 of a
//! 5.27 ms two-node GET at c1, run 3's lb spans).
//!
//! A hint is never authority. It only chooses the session; the node resolves the key's current version in its own
//! snapshot of the shared metadata, and a node that holds none of that version's records refuses before `Accepted`
//! (SEAM-08 `SOURCE_MOVED`, object-io `GetError::NotLocal`), so a stale or wrong hint can cost one refused Dispatch
//! but never serve another version's bytes. The hint is then dropped and the GET is routed by `ResolveRead`
//! ([`super::relay`]), which writes the hint again from the plan's holder.
//!
//! Keys are SHA-256 digests of (tenant, namespace, bucket, object key), each length-prefixed, so a slot holds 32 bytes
//! however long the key; a full store is emptied before the next insert ([`HOLDER_HINT_SLOTS`]). A digest collision
//! only misroutes one GET, which the refusal above corrects.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use nv_stx_types::id::BucketId;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::InstanceRef;

/// The most keys [`HolderHints`] holds (about 3 MiB at 48 bytes a slot); a full store is emptied before the next insert.
pub(crate) const HOLDER_HINT_SLOTS: usize = 65_536;

/// One hint's key: the digest of the object's (tenant, namespace, bucket, key).
pub(crate) type HintSlot = [u8; 32];

/// The slot of `key` in `bucket` of `scope`.
pub(crate) fn slot(scope: &NamespaceScope, bucket: &BucketId, key: &[u8]) -> HintSlot {
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    for part in [
        scope.tenant.as_bytes().as_slice(),
        scope.namespace.as_bytes().as_slice(),
        bucket.as_bytes().as_slice(),
        key,
    ] {
        ctx.update(&u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
        ctx.update(part);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

/// The storage instance that last held each hinted key (see the module doc).
#[derive(Default)]
pub(crate) struct HolderHints {
    holders: Mutex<HashMap<HintSlot, InstanceRef>>,
}

impl std::fmt::Debug for HolderHints {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HolderHints")
    }
}

impl HolderHints {
    fn holders(&self) -> MutexGuard<'_, HashMap<HintSlot, InstanceRef>> {
        self.holders.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn get(&self, s: &HintSlot) -> Option<InstanceRef> {
        self.holders().get(s).copied()
    }

    pub(crate) fn put(&self, s: HintSlot, holder: InstanceRef) {
        let mut h = self.holders();
        if !h.contains_key(&s) && h.len() >= HOLDER_HINT_SLOTS {
            h.clear();
        }
        h.insert(s, holder);
    }

    pub(crate) fn forget(&self, s: &HintSlot) {
        self.holders().remove(s);
    }
}
