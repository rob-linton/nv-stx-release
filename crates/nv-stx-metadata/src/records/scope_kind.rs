//! (S4.19 T3 user grant; nv-stx5's SEAM-03 conditions 2 and 3) The ONE SEAM-21 §3.3 `scope_kind` code table. The
//! LimitsConfig `0x09` key (`records::limits_config`), the escrow keys and bodies (`authority::QuotaScope`, the
//! UsageCounterShard `0x61` and QuotaReservation `0x60` rows) and the `limits.changed` event data
//! (`records::limits_changed`) all take their codes from here, so one code can never mean two scopes.
//!
//! | Code | SEAM-21 §3.3 scope | `scope_id` |
//! |---|---|---|
//! | `0x01` | System | none |
//! | `0x02` | Tenant | `tenant_id` |
//! | `0x03` | Namespace | `namespace_id` |
//! | `0x04` | Bucket | `bucket_id` |
//! | `0x05` | Principal | `principal_id` (the 0x04 PrincipalEnvelope's scope) |
//! | `0x06` | PrincipalInNamespace | `principal_id`, the namespace implied by the key's namespace header |
//!
//! Before S4.19 T3 the code used `0x02`-`0x04` only: both `0x05` and `0x06` were free in the LimitsConfig and the
//! quota tables. The user grant takes `0x06` for the principal-in-namespace escrow shards and its `limits.changed`;
//! `0x05` is NOT skipped for want of space: it is SEAM-21 §3.3's Principal scope (the user-level envelope), whose
//! configured document is ERR_FEATURE_PLANNED in this slice (a user-level ceiling in the body is refused), so nothing
//! keys it yet. A LimitsConfig `0x06` document is not written in this slice either: the frozen `0x09` tuple
//! `(scope_kind:u8, scope_id:id128)` (SEAM-03 §3.4.6, `key-layout.v1.toml`) carries one 16-byte ID, which cannot name
//! both the namespace and the principal; the PrincipalNamespaceGrant `0x02` is the per-namespace record instead.

/// SEAM-21 §3.3 System.
pub const SCOPE_KIND_SYSTEM: u8 = 0x01;
/// SEAM-21 §3.3 Tenant: `scope_id` is the tenant ID.
pub const SCOPE_KIND_TENANT: u8 = 0x02;
/// SEAM-21 §3.3 Namespace: `scope_id` is the namespace ID.
pub const SCOPE_KIND_NAMESPACE: u8 = 0x03;
/// SEAM-21 §3.3 Bucket: `scope_id` is the bucket ID.
pub const SCOPE_KIND_BUCKET: u8 = 0x04;
/// SEAM-21 §3.3 Principal (the user-level envelope): reserved, keyed by nothing in this release.
pub const SCOPE_KIND_PRINCIPAL: u8 = 0x05;
/// SEAM-21 §3.3 PrincipalInNamespace: `scope_id` is the principal ID, the namespace the key header's.
pub const SCOPE_KIND_PRINCIPAL_IN_NAMESPACE: u8 = 0x06;

#[cfg(test)]
mod tests {
    use super::*;

    /// The table is SEAM-21 §3.3's, one code per scope, and the users of a code share it: the LimitsConfig kinds and
    /// the `limits.changed` kinds are these values.
    #[test]
    fn s419_t3_one_scope_kind_table() {
        let all = [
            SCOPE_KIND_SYSTEM,
            SCOPE_KIND_TENANT,
            SCOPE_KIND_NAMESPACE,
            SCOPE_KIND_BUCKET,
            SCOPE_KIND_PRINCIPAL,
            SCOPE_KIND_PRINCIPAL_IN_NAMESPACE,
        ];
        assert_eq!(all, [1, 2, 3, 4, 5, 6]);
        assert_eq!(
            crate::records::limits_config::LIMITS_SCOPE_TENANT,
            SCOPE_KIND_TENANT
        );
        assert_eq!(
            crate::records::limits_config::LIMITS_SCOPE_NAMESPACE,
            SCOPE_KIND_NAMESPACE
        );
        assert_eq!(
            crate::records::limits_changed::LIMITS_SCOPE_NAMESPACE,
            u32::from(SCOPE_KIND_NAMESPACE)
        );
        assert_eq!(
            crate::records::limits_changed::LIMITS_SCOPE_PRINCIPAL_IN_NAMESPACE,
            u32::from(SCOPE_KIND_PRINCIPAL_IN_NAMESPACE)
        );
        assert_eq!(
            crate::records::quota::SCOPE_KIND_BUCKET,
            u32::from(SCOPE_KIND_BUCKET)
        );
    }
}
