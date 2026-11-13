//! SEAM-03 §3.4.6 TenantNameIndex `0x02` (P9 9b-3; pilot schema 0x0339, nv-stx's allocation of 13 November 2026):
//! the system-scope row that makes a tenant name unique across the cluster.
//!
//! Keyed `(AdminScope System, 0x02, name:esc)`, the name being the canonical SEAM-02 §3.3 `TenantName` bytes (no
//! folding: uppercase is refused before any key is built, so byte equality is name equality). The value names the
//! tenant that holds the name. It is written insert-if-absent in the same transaction as that tenant's TenantRecord
//! `0x01` (0x0332): a name held by another tenant refuses the create and writes nothing, the same tenant is idempotent.
//! A tenant's delete keeps the row, so a name is never silently reused. Decoded strictly ([`Body::check`]).

use super::publication::{Body, id};
use crate::error::MdCodecError;

/// `schema_id` of the TenantNameIndex body (pilot allocation by nv-stx, SEAM-03's owner).
pub const TENANT_NAME_INDEX_SCHEMA_ID: u16 = 0x0339;
/// `schema_version` of the TenantNameIndex body.
pub const TENANT_NAME_INDEX_SCHEMA_VERSION: u16 = 1;

/// TenantNameIndex `0x02` body: the tenant holding the name.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct TenantNameIndex {
    /// 16 B TenantId, non-zero: the tenant whose TenantRecord `0x01` field 5 carries the key's name.
    #[prost(bytes = "vec", tag = "1")]
    pub tenant_id: Vec<u8>,
}

impl Body for TenantNameIndex {
    const SCHEMA_ID: u16 = TENANT_NAME_INDEX_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.tenant_id,
            "tenant name index tenant_id is not a 16-byte non-zero id",
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::publication::{decode_body, encode_body};
    use super::*;

    /// PRESERVE: a well-formed body round-trips. DENY, refused on decode and encode: a tenant of 15 bytes, all zero,
    /// or absent.
    #[test]
    fn p9_9b3_tenant_name_index_is_decoded_strictly() {
        let r = TenantNameIndex {
            tenant_id: vec![0x61; 16],
        };
        let b = encode_body(&r).unwrap();
        assert_eq!(decode_body::<TenantNameIndex>(&b).unwrap(), r);
        for bad in [vec![0x61; 15], vec![0; 16], Vec::new()] {
            let r = TenantNameIndex { tenant_id: bad };
            assert!(encode_body(&r).is_err(), "{r:?}");
            let raw = prost::Message::encode_to_vec(&r);
            assert!(decode_body::<TenantNameIndex>(&raw).is_err(), "{r:?}");
        }
    }
}
