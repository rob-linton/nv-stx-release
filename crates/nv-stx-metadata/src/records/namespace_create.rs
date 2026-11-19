//! S3.6 slice 1b (EN-D2-07; SEAM-03 owner nv-stx5's binding conditions): the bodies a super administrator's
//! `POST /v1/tenants/{tenant_id}/namespaces` writes, and the inner dispatch body CP-023 forwards.
//!
//! - **NamespaceOwnership** (infrastructure `0x02`, pilot schema `0x034B`): the minimal body, the namespace and the
//!   tenant that owns it, its creation time and state `Active`. The key is SEAM-03's registered `(tenant_id,
//!   namespace_id)`; the value repeats both, so a reader checks the stored tenant against its scope's tenant and never
//!   trusts the key alone. Written insert-if-absent in the create's one transaction. NamespaceDescriptor `0x01` and
//!   NamespaceIdRegistry `0x03` bodies wait for a later slice.
//! - **NamespaceNameIndex** (administrative `0x2E`, tenant scope, pilot schema `0x034C`): the per-tenant row that makes
//!   a namespace name unique within its tenant: keyed by the canonical SEAM-02 `NamespaceName` bytes under the
//!   tenant's administrative header, the value names the namespace. Written insert-if-absent in the same transaction:
//!   a name the tenant already holds refuses the create (`MD_NAMESPACE_NAME_TAKEN`) and writes nothing. Another tenant's
//!   namespace may carry the same name.
//! - **NamespaceCreateRequest**: CP-023's inner `metadata.tenant.namespace.create` body, the name only (the IDs are the
//!   storage kernel's draw, the tenant the path's), never a stored record.

use super::publication::{Body, bad, id};
use crate::error::MdCodecError;

/// `schema_id` of the NamespaceOwnership body (pilot allocation, S3.6 slice 1b; checked free against main and the open
/// PR branches, 20 November 2026).
pub const NAMESPACE_OWNERSHIP_SCHEMA_ID: u16 = 0x034B;
/// `schema_version` of the NamespaceOwnership body.
pub const NAMESPACE_OWNERSHIP_SCHEMA_VERSION: u16 = 1;
/// `schema_id` of the NamespaceNameIndex body (pilot allocation, S3.6 slice 1b).
pub const NAMESPACE_NAME_INDEX_SCHEMA_ID: u16 = 0x034C;
/// `schema_version` of the NamespaceNameIndex body.
pub const NAMESPACE_NAME_INDEX_SCHEMA_VERSION: u16 = 1;

/// Namespace ownership state `Active` (the only state a create writes; 0 is invalid).
pub const NAMESPACE_OWNERSHIP_ACTIVE: u32 = 1;

/// NamespaceOwnership infrastructure `0x02` body.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct NamespaceOwnership {
    /// 16 B NamespaceId, non-zero: the namespace the key names.
    #[prost(bytes = "vec", tag = "1")]
    pub namespace_id: Vec<u8>,
    /// 16 B TenantId, non-zero: the tenant that owns it (the key's tenant).
    #[prost(bytes = "vec", tag = "2")]
    pub tenant_id: Vec<u8>,
    /// Unix milliseconds of the create, at least 1.
    #[prost(uint64, tag = "3")]
    pub created_unix_ms: u64,
    /// [`NAMESPACE_OWNERSHIP_ACTIVE`]; any other value is malformed until a later slice registers it.
    #[prost(uint32, tag = "4")]
    pub state: u32,
}

impl Body for NamespaceOwnership {
    const SCHEMA_ID: u16 = NAMESPACE_OWNERSHIP_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.namespace_id,
            "namespace ownership namespace_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.tenant_id,
            "namespace ownership tenant_id is not a 16-byte non-zero id",
        )?;
        if self.created_unix_ms == 0 {
            return Err(bad("namespace ownership created_unix_ms is 0"));
        }
        if self.state != NAMESPACE_OWNERSHIP_ACTIVE {
            return Err(bad("namespace ownership state is malformed"));
        }
        Ok(())
    }
}

/// NamespaceNameIndex administrative `0x2E` body: the namespace holding the key's name in the key's tenant.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct NamespaceNameIndex {
    /// 16 B NamespaceId, non-zero.
    #[prost(bytes = "vec", tag = "1")]
    pub namespace_id: Vec<u8>,
}

impl Body for NamespaceNameIndex {
    const SCHEMA_ID: u16 = NAMESPACE_NAME_INDEX_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.namespace_id,
            "namespace name index namespace_id is not a 16-byte non-zero id",
        )
    }
}

/// CP-023's inner `metadata.tenant.namespace.create` body: the canonical SEAM-02 `NamespaceName`, nothing else. Not a
/// stored record (no schema ID).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct NamespaceCreateRequest {
    /// The canonical name.
    #[prost(string, tag = "1")]
    pub name: String,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::publication::{decode_body, encode_body};
    use super::*;

    fn ownership() -> NamespaceOwnership {
        NamespaceOwnership {
            namespace_id: vec![0x52; 16],
            tenant_id: vec![0x61; 16],
            created_unix_ms: 1_700_000_000_000,
            state: NAMESPACE_OWNERSHIP_ACTIVE,
        }
    }

    /// PRESERVE: a well-formed body round-trips. DENY, refused on encode and decode: a bad ID, a zero time, another
    /// state.
    #[test]
    fn s36_namespace_ownership_is_decoded_strictly() {
        let r = ownership();
        let b = encode_body(&r).unwrap();
        assert_eq!(decode_body::<NamespaceOwnership>(&b).unwrap(), r);
        for bad in [
            NamespaceOwnership {
                namespace_id: vec![0; 16],
                ..ownership()
            },
            NamespaceOwnership {
                tenant_id: vec![0x61; 15],
                ..ownership()
            },
            NamespaceOwnership {
                created_unix_ms: 0,
                ..ownership()
            },
            NamespaceOwnership {
                state: 0,
                ..ownership()
            },
            NamespaceOwnership {
                state: 2,
                ..ownership()
            },
        ] {
            assert!(encode_body(&bad).is_err(), "{bad:?}");
            let raw = prost::Message::encode_to_vec(&bad);
            assert!(decode_body::<NamespaceOwnership>(&raw).is_err(), "{bad:?}");
        }
    }

    /// PRESERVE and DENY for the name index body.
    #[test]
    fn s36_namespace_name_index_is_decoded_strictly() {
        let r = NamespaceNameIndex {
            namespace_id: vec![0x52; 16],
        };
        let b = encode_body(&r).unwrap();
        assert_eq!(decode_body::<NamespaceNameIndex>(&b).unwrap(), r);
        for bad in [vec![0x52; 15], vec![0; 16], Vec::new()] {
            let r = NamespaceNameIndex { namespace_id: bad };
            assert!(encode_body(&r).is_err(), "{r:?}");
            let raw = prost::Message::encode_to_vec(&r);
            assert!(decode_body::<NamespaceNameIndex>(&raw).is_err(), "{r:?}");
        }
    }
}
