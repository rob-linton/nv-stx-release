//! SEAM-14 §3.3 TenantRecord (minimal subset): the administrative TenantRecord `0x01` body (KMS 2e (ii-a2); nv-stx5's
//! SEAM-03 and nv-stx7's SEAM-14 rulings of 14 November 2026), the hand-written prost mirror of
//! `schemas/records/md/tenant-record.v1.proto` (`schema_id` 0x0332).
//!
//! Keyed `(AdminScope Tenant(tenant_id), 0x01)` with an empty tuple ([`crate::authority::TenantRecordKey`]). Fields:
//! 1 `tenant_id` (equal to the key's tenant, R9), 2 `root_principal`, 3 `state`, 4 `state_generation`, 5 `name` (the
//! SEAM-02 §3.3 TenantName, canonical, required; P9 9b-3). 6..15 are reserved for the SEAM-14 root-transfer fields.
//! Decoded strictly ([`Body::check`]); read only here (the namespace security-profile update's owner check, CP-019
//! `namespace_profile`). The data plane never reads it (SEAM-14 §3.3 L245).

use super::publication::{Body, bad, id};
use crate::error::MdCodecError;

/// `schema_id` of the TenantRecord body (pilot allocation, after Principal's 0x0331).
pub const TENANT_RECORD_SCHEMA_ID: u16 = 0x0332;
/// `schema_version` of the TenantRecord body.
pub const TENANT_RECORD_SCHEMA_VERSION: u16 = 1;

/// Tenant state `Active`.
pub const TENANT_ACTIVE: u32 = 1;
/// Tenant state `Suspended`.
pub const TENANT_SUSPENDED: u32 = 2;
/// Tenant state `Deleted`.
pub const TENANT_DELETED: u32 = 3;

/// TenantRecord `0x01` body: SEAM-14 §3.3 TenantRecord (minimal subset) with its `name` (field 5, P9 9b-3); 6..15 are
/// reserved for the SEAM-14 root-transfer fields.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct TenantRecord {
    /// 16 B TenantId, non-zero; equal to the key's tenant.
    #[prost(bytes = "vec", tag = "1")]
    pub tenant_id: Vec<u8>,
    /// 16 B PrincipalId, non-zero: the tenant root.
    #[prost(bytes = "vec", tag = "2")]
    pub root_principal: Vec<u8>,
    /// 1 Active, 2 Suspended, 3 Deleted.
    #[prost(uint32, tag = "3")]
    pub state: u32,
    /// Non-zero; bumped on every state change and root transfer.
    #[prost(uint64, tag = "4")]
    pub state_generation: u64,
    /// SEAM-02 §3.3 TenantName, the canonical bytes (P9 9b-3): the same bytes the TenantNameIndex `0x02` key holds.
    #[prost(string, tag = "5")]
    pub name: String,
}

impl Body for TenantRecord {
    const SCHEMA_ID: u16 = TENANT_RECORD_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.tenant_id,
            "tenant tenant_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.root_principal,
            "tenant root_principal is not a 16-byte non-zero id",
        )?;
        if !matches!(
            self.state,
            TENANT_ACTIVE | TENANT_SUSPENDED | TENANT_DELETED
        ) {
            return Err(bad("tenant state is malformed"));
        }
        if self.state_generation == 0 {
            return Err(bad("tenant state_generation is 0"));
        }
        // P9 9b-3: field 5 is required and canonical (SEAM-02 §3.3; no writer predates it)
        if nv_stx_types::name::TenantName::parse(&self.name).is_err() {
            return Err(bad("tenant name is outside the SEAM-02 TenantName rule"));
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::publication::{decode_body, encode_body};
    use super::*;

    fn ok() -> TenantRecord {
        TenantRecord {
            tenant_id: vec![0x61; 16],
            root_principal: vec![0xa1; 16],
            state: TENANT_ACTIVE,
            state_generation: 3,
            name: "acme".into(),
        }
    }

    /// PRESERVE: a well-formed body round-trips in each state. DENY, each refused on decode and encode: a tenant or
    /// root of 15 bytes or all zero, state 0 or 4, generation 0, and a non-canonical encoding (R4).
    #[test]
    fn kms2e_ii_a2_tenant_record_is_decoded_strictly() {
        for state in [TENANT_ACTIVE, TENANT_SUSPENDED, TENANT_DELETED] {
            let r = TenantRecord { state, ..ok() };
            let b = encode_body(&r).unwrap();
            assert_eq!(decode_body::<TenantRecord>(&b).unwrap(), r);
        }
        let bads = [
            TenantRecord {
                tenant_id: vec![0x61; 15],
                ..ok()
            },
            TenantRecord {
                tenant_id: vec![0; 16],
                ..ok()
            },
            TenantRecord {
                root_principal: vec![0xa1; 15],
                ..ok()
            },
            TenantRecord {
                root_principal: vec![0; 16],
                ..ok()
            },
            TenantRecord { state: 0, ..ok() },
            TenantRecord { state: 4, ..ok() },
            TenantRecord {
                state_generation: 0,
                ..ok()
            },
            // P9 9b-3: the name is required and canonical; uppercase is refused, never folded
            TenantRecord {
                name: String::new(),
                ..ok()
            },
            TenantRecord {
                name: "Acme".into(),
                ..ok()
            },
            TenantRecord {
                name: "xn--acme".into(),
                ..ok()
            },
        ];
        for r in bads {
            assert!(encode_body(&r).is_err(), "{r:?}");
            let raw = prost::Message::encode_to_vec(&r);
            assert!(decode_body::<TenantRecord>(&raw).is_err(), "{r:?}");
        }
        // R4: the same fields out of tag order are not the canonical encoding
        let canonical = encode_body(&ok()).unwrap();
        let mut swapped = Vec::new();
        swapped.extend([0x12, 16]);
        swapped.extend([0xa1; 16]);
        swapped.extend([0x0a, 16]);
        swapped.extend([0x61; 16]);
        swapped.extend([0x18, 1, 0x20, 3, 0x2a, 4]);
        swapped.extend(*b"acme");
        assert_ne!(swapped, canonical);
        assert!(decode_body::<TenantRecord>(&swapped).is_err());
    }
}
