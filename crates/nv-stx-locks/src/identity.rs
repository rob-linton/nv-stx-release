//! The writer-lock identity and its canonical digest (SEAM-06 §3.5).
//!
//! A lock identity is `(tenant, namespace, bucket-id, exact key)`: the immutable `BucketId`, never the bucket name, and
//! the key's exact bytes, never normalized (MVP §7 L528, L562). The digest is what tokens, capabilities and logs carry;
//! it is not the TiKV key (SEAM-03 owns that encoding).

use core::fmt;

use aws_lc_rs::digest::{SHA256, digest};
use nv_stx_types::id::{BucketId, NamespaceId, TenantId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::scope::NamespaceScope;

/// Domain-separation prefix of the §3.5 digest, followed by one `0x00` byte.
pub const IDENTITY_DIGEST_DOMAIN: &[u8] = b"nv-stx/SEAM-06/lock-identity/v1";

/// One writer-lock identity (SEAM-06 §3.5).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct LockIdentity {
    /// The owning tenant.
    pub tenant: TenantId,
    /// The namespace inside the tenant.
    pub namespace: NamespaceId,
    /// The immutable bucket ID, never the bucket name.
    pub bucket: BucketId,
    /// The exact, unnormalized key bytes (SEAM-02 bounds).
    pub key: ObjectKey,
}

impl LockIdentity {
    /// SHA-256(`"nv-stx/SEAM-06/lock-identity/v1"` || 0x00 || tenant || namespace || bucket || u32_be(key.len()) ||
    /// key), each ID as its 16 raw bytes.
    pub fn digest(&self) -> [u8; 32] {
        let key = self.key.as_bytes();
        // ObjectKey holds 1..=1,024 bytes (SEAM-02 INV-DM-05), so the length always fits a u32
        let key_len = u32::try_from(key.len()).unwrap_or(u32::MAX);
        let mut buf = Vec::with_capacity(IDENTITY_DIGEST_DOMAIN.len() + 1 + 48 + 4 + key.len());
        buf.extend_from_slice(IDENTITY_DIGEST_DOMAIN);
        buf.push(0x00);
        // SEAM-06 INV-LK-01: the full identity, bucket by immutable ID and the key's exact bytes, never normalized
        buf.extend_from_slice(self.tenant.as_bytes());
        buf.extend_from_slice(self.namespace.as_bytes());
        buf.extend_from_slice(self.bucket.as_bytes());
        buf.extend_from_slice(&key_len.to_be_bytes());
        buf.extend_from_slice(key);
        let d = digest(&SHA256, &buf);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }

    /// The tenant and namespace the identity belongs to.
    pub fn scope(&self) -> NamespaceScope {
        NamespaceScope {
            tenant: self.tenant,
            namespace: self.namespace,
        }
    }
}

impl fmt::Debug for LockIdentity {
    /// The IDs and the key's length only: the key is tenant data and never reaches a log through `Debug`
    /// (MVP §16 L1089).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockIdentity")
            .field("tenant", &self.tenant)
            .field("namespace", &self.namespace)
            .field("bucket", &self.bucket)
            .field("key_len", &self.key.len())
            .finish()
    }
}
