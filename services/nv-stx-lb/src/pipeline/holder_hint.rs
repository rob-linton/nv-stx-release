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

    /// E4 (a), seeded at the write (run 6, 10 November 2026: on a two-node bed every key's first GET paid a ~8 ms
    /// `ResolveRead`, 0.137 ms of a c1 GET's 0.16 ms gap to MinIO): a PutObject the node at `holder` answered 2xx
    /// stored the key's current version there, so the key is hinted to it. Anything else (a refusal, a 5xx, a relay
    /// error) leaves the store as it was. Like every hint it is never authority: a later write elsewhere only costs
    /// one refused Dispatch and the `ResolveRead` fallback.
    pub(crate) fn seed_put(
        &self,
        s: HintSlot,
        holder: InstanceRef,
        answered: &Result<super::relay::Relayed, nv_stx_s3::adapter::S3Error>,
    ) {
        let status = match answered {
            Ok(super::relay::Relayed::Response(r)) => r.status,
            Ok(super::relay::Relayed::Streamed { head, .. }) => head.status,
            Err(_) => return,
        };
        if (200..300).contains(&status) {
            self.put(s, holder);
        }
    }

    /// TEST ONLY: the slots held (for `pipeline::tests`, which builds with `bed-file-identity` only).
    #[cfg(all(test, feature = "bed-file-identity"))]
    pub(crate) fn slots(&self) -> Vec<HintSlot> {
        self.holders().keys().copied().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::relay::Relayed;
    use nv_stx_s3::adapter::{S3Error, S3Response};
    use nv_stx_types::generation::InstanceGeneration;
    use nv_stx_types::id::InstanceId;

    fn node(b: u8) -> InstanceRef {
        InstanceRef {
            id: InstanceId::from_bytes([b; 16]).unwrap(),
            generation: InstanceGeneration::new(1).unwrap(),
        }
    }

    fn answered(status: u16) -> Result<Relayed, S3Error> {
        Ok(Relayed::Response(S3Response {
            status,
            headers: Vec::new(),
            meta_headers: Vec::new(),
            body: Vec::new(),
        }))
    }

    /// E4 (a) seeded at the write: ALLOW, a PutObject answered 2xx hints (and re-hints) its key to the node that stored
    /// it; DENY, a refused, failed or unrelayed PutObject leaves the store as it was (an earlier hint stays, none is
    /// made), so no key is ever hinted to a node that did not take its write.
    #[test]
    fn e4_a_a_put_answered_2xx_seeds_its_holder_and_nothing_else_does() {
        let h = HolderHints::default();
        let (k, other) = ([1u8; 32], [2u8; 32]);
        // DENY: nothing seeds on a refusal, a 5xx or a relay error
        h.seed_put(k, node(0xA1), &answered(403));
        h.seed_put(k, node(0xA1), &answered(503));
        h.seed_put(
            k,
            node(0xA1),
            &Err(S3Error::code(nv_stx_errors::err::ERR_NOT_AVAILABLE)),
        );
        assert_eq!(h.get(&k), None, "no hint from a PUT that was not stored");
        // ALLOW: a stored PUT seeds; a later stored PUT on another node moves the hint
        h.seed_put(k, node(0xA1), &answered(200));
        assert_eq!(h.get(&k), Some(node(0xA1)));
        h.seed_put(k, node(0xB2), &answered(200));
        assert_eq!(h.get(&k), Some(node(0xB2)));
        // DENY: a failed PUT on a third node leaves the stored holder's hint
        h.seed_put(k, node(0xC3), &answered(500));
        assert_eq!(h.get(&k), Some(node(0xB2)));
        assert_eq!(h.get(&other), None, "one key's seed hints no other key");
    }

    /// E4 (a) tenancy (#1957 review M1): a slot is the key's under one tenant, namespace and bucket. ALLOW: the same
    /// scope, bucket and key find the hint. DENY: changing any one of tenant, namespace or bucket (or the key) finds
    /// none, so no hint crosses a scope boundary.
    #[test]
    fn e4_a_a_slot_is_scoped_by_tenant_namespace_and_bucket() {
        use nv_stx_types::id::{NamespaceId, TenantId};
        let scope = |t: u8, n: u8| NamespaceScope {
            tenant: TenantId::from_bytes([t; 16]).unwrap(),
            namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
        };
        let bucket = |b: u8| BucketId::from_bytes([b; 16]).unwrap();
        let h = HolderHints::default();
        h.put(slot(&scope(1, 2), &bucket(3), b"k"), node(0xA1));
        assert_eq!(
            h.get(&slot(&scope(1, 2), &bucket(3), b"k")),
            Some(node(0xA1)),
            "ALLOW: the same tenant, namespace, bucket and key"
        );
        for (what, s) in [
            ("tenant", slot(&scope(9, 2), &bucket(3), b"k")),
            ("namespace", slot(&scope(1, 9), &bucket(3), b"k")),
            ("bucket", slot(&scope(1, 2), &bucket(9), b"k")),
            ("key", slot(&scope(1, 2), &bucket(3), b"k2")),
        ] {
            assert_eq!(h.get(&s), None, "DENY: another {what}");
        }
    }
}
