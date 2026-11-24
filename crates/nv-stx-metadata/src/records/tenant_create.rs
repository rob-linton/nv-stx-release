//! The shared tenant-create rows (P9 9b-3; agreed with nv-stx3 for S1.18, nv-stx5's SEAM-03 ruling and nv-stx's
//! 0x0339 conditions of 13 November 2026): one pure builder of a new tenant's three administrative rows, so the
//! first-tenant bootstrap (T1) and a later tenant-create route write the same bytes. No I/O: CP-019's `insert_tenant`
//! writes them, insert-if-absent, in the caller's transaction.
//!
//! - TenantRecord `0x01` (0x0332), at the tenant's administrative scope: Active, `state_generation` 1, `name`.
//! - TenantNameIndex `0x02` (0x0339), at system scope, keyed by the canonical name: `{tenant_id}`.
//! - The root's Principal `0x04` (0x0331), homed `Tenant(t)` (nv-stx8, 13 November 2026: never System): a local user,
//!   Active, `state_generation` 1.
//!
//! The tenant is the caller's verified one; the key encoders still take it from the scope, never from these rows.
//!
//! (S3.6 MAJOR, tenancy) [`local_user_principal`] is the one definition of a new tenant-homed local user's Principal
//! `0x04` body: the root's row above, and the row `tenants.users.create` writes for the user it creates (CP-019
//! `principal_admin::create_tenant_user`), are the same bytes for the same (tenant, principal).

use nv_stx_types::id::{PrincipalId, TenantId};
use nv_stx_types::name::TenantName;

use super::cluster_session::PrincipalRecord;
use super::tenant_name_index::TenantNameIndex;
use super::tenant_record::{TENANT_ACTIVE, TenantRecord};

/// SEAM-02 §3.6 `PrincipalKind::LocalUser`, the root's kind (`PrincipalRecord.kind`).
pub const ROOT_KIND_LOCAL_USER: u32 = 1;
/// A Principal's `Active` state (`PrincipalRecord.state`).
pub const PRINCIPAL_ACTIVE: u32 = 1;

/// What a tenant create names: the tenant (from verified authority), its canonical name and its root's ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantCreate {
    pub tenant: TenantId,
    pub name: TenantName,
    pub root: PrincipalId,
}

/// A new tenant's three rows, with what their keys need.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantRows {
    pub tenant: TenantId,
    pub name: TenantName,
    pub root: PrincipalId,
    pub record: TenantRecord,
    pub name_index: TenantNameIndex,
    pub principal: PrincipalRecord,
}

/// A new local user's Principal `0x04` (0x0331), homed `Tenant(tenant)` (never System): kind `LocalUser`, `Active`,
/// `state_generation` 1. Pure; the one builder of that row for every writer (module docs).
pub fn local_user_principal(tenant: TenantId, principal: PrincipalId) -> PrincipalRecord {
    PrincipalRecord {
        principal_id: principal.as_bytes().to_vec(),
        kind: ROOT_KIND_LOCAL_USER,
        home_tenant_id: tenant.as_bytes().to_vec(),
        state: PRINCIPAL_ACTIVE,
        state_generation: 1,
    }
}

/// The rows of `c` (module docs). Pure: the same input gives the same bytes on every caller.
pub fn tenant_create_rows(c: &TenantCreate) -> TenantRows {
    let tenant = c.tenant.as_bytes().to_vec();
    TenantRows {
        tenant: c.tenant,
        name: c.name.clone(),
        root: c.root,
        record: TenantRecord {
            tenant_id: tenant.clone(),
            root_principal: c.root.as_bytes().to_vec(),
            state: TENANT_ACTIVE,
            state_generation: 1,
            name: c.name.as_str().to_owned(),
        },
        name_index: TenantNameIndex { tenant_id: tenant },
        principal: local_user_principal(c.tenant, c.root),
    }
}
