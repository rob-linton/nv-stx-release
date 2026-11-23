//! `nv-stx-cp-023-admin`: CP-023 provider (process); implements SEAM-17.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! Bodies arrive with the work packages that own this crate. WP-M0-18 task 7 adds [`billing::model`], the pure
//! rating-v1 core (SEAM-25 §3.16). S1.18 slice 1 adds [`provider`], the process's `nvpv/1` side (environment,
//! socket-activation name, accept loop); KMS 2e (ii-a2) adds [`security_profile`], the namespace security-profile
//! route's handler core; S2.7 task 3 slice 1 adds [`plugin_binding`], the bucket owner's binding create, and [`tenant_installation`], the tenant root's
//! installation create; `main` adopts the socket unit's listener through
//! `nv_stx_provider_sdk::activation::listener` (SEAM-16 OD-EXT-36 (a)) and serves it.
#![forbid(unsafe_code)]

pub mod billing;
// S4.19 T3: the owner-only bucket ownership transfer
pub mod bucket_ownership;
// q143 PR 3: one bucket's integrity setting (`get`, `update`)
pub mod bucket_integrity;
// S4.14 keys-list e2e: the cluster key routes' KMS hop (field gate, bounds, the outbound mTLS relay client)
pub mod kms_admin;
// S5.8 slice 1 part F: the ingress-group reads (`get`, `frontend_config`)
pub mod ingress_groups;
// S3.9 slice 5: the namespace job request (`POST /v1/namespaces/{namespace_id}/jobs`)
/// S4.10 P2 (b): `POST /v1/tenants/{tenant_id}/users/{user_id}/credential-resets`, a one-time credential reset of a
/// tenant user (storage and CP-019 decide and write it).
pub mod credential_reset_issue;
pub mod jobs;
/// S4.3 slices (a)+(b): `POST /v1/namespaces/{namespace_id}/keys/{key_id}/rewrap`, one bounded rewrap step (CP-019
/// decides and runs it).
pub mod keys_rewrap;
// (SEAM-06 §3.15.5) the cluster trusted-time policy read and change
pub mod limits;
/// S6.23 M9-2: the cluster-membership routes' handlers (`S/membership`, GET and declare).
pub mod membership;
/// S4.19 task 1 slice 2: a namespace's bucket reads (`namespaces.buckets.get`, `.list`), decided by CP-019.
pub mod namespace_buckets;
pub mod plugin_binding;
pub mod provider;
pub mod role_bindings;
pub mod security_profile;
/// S4.2-C: `POST /v1/system/role-bindings`, one System `system.super-admin` binding (CP-019 decides and writes it).
pub mod system_role_bindings;
/// S3.6 slice 1a: `POST /v1/tenants`, one new tenant and its root (CP-019 decides and writes it).
pub mod tenant_create;
pub mod tenant_installation;
/// S3.6 slice 1b: `POST /v1/tenants/{tenant_id}/namespaces`, one new namespace in the path's tenant (CP-019 decides and
/// writes it).
pub mod tenant_namespace_create;
/// S4.19 task 1 slice 4: a tenant's namespaces (`tenants.namespaces.list`, `namespaces.get`), decided by CP-019.
pub mod tenant_namespaces;
/// S3.6 slice 4: `POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials/{credential_id}/revoke`, the revoke of one
/// S3 key of a tenant user (storage and CP-019 write it).
pub mod tenant_user_credential_revoke;
/// S3.6 slice 3: `POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials`, one more S3 key of an existing tenant
/// user (storage and CP-019 write it).
pub mod tenant_user_credentials;
/// S4.19 task 1 slice 3: the tenant user reads (`tenants.users.get`, `.list`), decided by CP-019.
pub mod tenant_user_reads;
/// S3.6 slice 2: `POST /v1/tenants/{tenant_id}/users`, a tenant user and its first S3 key (storage and CP-019 write it).
pub mod tenant_users;
/// S4.19 task 1: the tenant reads (`tenants.get`, `tenants.list`), decided by CP-019.
pub mod tenants;
pub mod time_policy;

pub use provider::serve_listener;
