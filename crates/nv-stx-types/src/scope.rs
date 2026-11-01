//! Scope types (SEAM-02 §3.1): each scope carries all of its ancestors, so an ownership check needs no second
//! lookup. `NamespaceScope` is also the `owner` stamp on every customer record (INV-DM-18).

use crate::canon::{Cbe, Reader, Writer};
use crate::error::DomainError;
use crate::id::{BucketId, NamespaceId, TenantId};

/// A tenant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TenantScope {
    /// The tenant.
    pub tenant: TenantId,
}

/// A namespace inside its tenant: the unit of data and security isolation (MVP §1 L40, §6 L411).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NamespaceScope {
    /// The owning tenant.
    pub tenant: TenantId,
    /// The namespace.
    pub namespace: NamespaceId,
}

impl NamespaceScope {
    /// The tenant this namespace belongs to.
    pub const fn tenant_scope(&self) -> TenantScope {
        TenantScope {
            tenant: self.tenant,
        }
    }

    /// Accepts a record only when its ownership stamp is present and equals this scope.
    ///
    /// # Errors
    /// `OwnershipMissing` for no stamp, `OwnershipMismatch` for another scope (including the same namespace ID
    /// under another tenant).
    // SEAM-02 INV-DM-18: missing or inconsistent ownership is rejected (MVP §6 L413).
    pub fn verify_owner(&self, found: Option<&NamespaceScope>) -> Result<(), DomainError> {
        match found {
            None => Err(DomainError::OwnershipMissing),
            Some(o) if o != self => Err(DomainError::OwnershipMismatch),
            Some(_) => Ok(()),
        }
    }

    /// Accepts a two-scope operation only inside one namespace.
    ///
    /// # Errors
    /// `ScopeMismatch` when the scopes differ in tenant or namespace.
    // SEAM-02 INV-DM-33: a cross-namespace copy, clone or reference cannot be expressed.
    pub fn require_same(&self, other: &NamespaceScope) -> Result<(), DomainError> {
        if self == other {
            Ok(())
        } else {
            Err(DomainError::ScopeMismatch)
        }
    }
}

/// A bucket inside its namespace (SEAM-02 §3.1). Carries the whole ancestry, so `ns` is the bucket's owner stamp and
/// a two-bucket operation checks `ns.require_same` (INV-DM-33).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BucketScope {
    /// The owning tenant and namespace.
    pub ns: NamespaceScope,
    /// The bucket (immutable `BucketId`, never the name).
    pub bucket: BucketId,
}

impl BucketScope {
    /// The namespace this bucket belongs to.
    pub const fn namespace_scope(&self) -> NamespaceScope {
        self.ns
    }
}

impl Cbe for BucketScope {
    /// Tenant ID, namespace ID, then bucket ID (48 bytes, no struct header; SEAM-02 §3.16).
    fn encode(&self, w: &mut Writer) {
        self.ns.encode(w);
        self.bucket.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self {
            ns: NamespaceScope::decode(r)?,
            bucket: BucketId::decode(r)?,
        })
    }
}

impl Cbe for TenantScope {
    /// The tenant ID (16 bytes, no struct header; SEAM-02 §3.16).
    fn encode(&self, w: &mut Writer) {
        self.tenant.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self {
            tenant: TenantId::decode(r)?,
        })
    }
}

impl Cbe for NamespaceScope {
    /// Tenant ID then namespace ID (32 bytes, no struct header; SEAM-02 §3.16).
    fn encode(&self, w: &mut Writer) {
        self.tenant.encode(w);
        self.namespace.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self {
            tenant: TenantId::decode(r)?,
            namespace: NamespaceId::decode(r)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(t: u8, n: u8) -> NamespaceScope {
        NamespaceScope {
            tenant: TenantId::from_bytes([t; 16]).unwrap(),
            namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
        }
    }

    /// INV-DM-18. DENY: no stamp, another namespace, and the same namespace ID under another tenant. PRESERVE: the
    /// equal scope is accepted.
    #[test]
    fn inv_dm_18_verify_owner_both_halves() {
        let me = scope(1, 2);
        assert_eq!(me.verify_owner(None), Err(DomainError::OwnershipMissing));
        assert_eq!(
            me.verify_owner(Some(&scope(1, 3))),
            Err(DomainError::OwnershipMismatch)
        );
        assert_eq!(
            me.verify_owner(Some(&scope(9, 2))),
            Err(DomainError::OwnershipMismatch)
        );
        assert_eq!(me.verify_owner(Some(&scope(1, 2))), Ok(()));
    }

    /// INV-DM-33. DENY: another namespace, another tenant. PRESERVE: the same scope.
    #[test]
    fn inv_dm_33_require_same_both_halves() {
        let me = scope(1, 2);
        assert_eq!(
            me.require_same(&scope(1, 3)),
            Err(DomainError::ScopeMismatch)
        );
        assert_eq!(
            me.require_same(&scope(4, 2)),
            Err(DomainError::ScopeMismatch)
        );
        assert_eq!(me.require_same(&scope(1, 2)), Ok(()));
    }

    /// CT-DM-22: `BucketScope` is tenant, namespace and bucket IDs (48 bytes) and refuses a nil bucket; two buckets
    /// in different namespaces are caught by `ns.require_same` (INV-DM-33, DENY), the same namespace passes (PRESERVE).
    #[test]
    fn ct_dm_22_bucket_scope_cbe_and_same_namespace() {
        let b = |t: u8, n: u8, k: u8| BucketScope {
            ns: scope(t, n),
            bucket: BucketId::from_bytes([k; 16]).unwrap(),
        };
        let x = b(0x11, 0x22, 0x33);
        let bytes = x.to_cbe_vec();
        assert_eq!(bytes.len(), 48);
        assert_eq!(&bytes[32..], &[0x33; 16]);
        assert_eq!(BucketScope::from_cbe_slice(&bytes), Ok(x));
        assert_eq!(x.namespace_scope(), scope(0x11, 0x22));
        let mut nil_bucket = bytes.clone();
        nil_bucket[32..].fill(0);
        assert_eq!(
            BucketScope::from_cbe_slice(&nil_bucket),
            Err(DomainError::InvalidId)
        );
        assert!(BucketScope::from_cbe_slice(&bytes[..47]).is_err());
        assert_eq!(
            x.ns.require_same(&b(0x11, 0x23, 0x33).ns),
            Err(DomainError::ScopeMismatch)
        );
        assert_eq!(x.ns.require_same(&b(0x11, 0x22, 0x44).ns), Ok(()));
        assert_eq!(
            BucketId::from_bytes([0x33; 16]).unwrap().to_text()[..3],
            *"bk_"
        );
    }

    #[test]
    fn ct_dm_22_scope_cbe_is_the_two_ids() {
        let s = scope(0x11, 0x22);
        let b = s.to_cbe_vec();
        assert_eq!(&b[..16], &[0x11; 16]);
        assert_eq!(&b[16..], &[0x22; 16]);
        assert_eq!(NamespaceScope::from_cbe_slice(&b), Ok(s));
        assert_eq!(s.tenant_scope().to_cbe_vec(), vec![0x11; 16]);
        let mut zero_ns = b.clone();
        zero_ns[16..].fill(0);
        assert_eq!(
            NamespaceScope::from_cbe_slice(&zero_ns),
            Err(DomainError::InvalidId)
        );
    }
}
