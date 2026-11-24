//! The action and built-in role catalogues (SEAM-14 §3.9), hand-written for S4.7 slice S1 (WP-D3-07) from
//! `schemas/records/auz/actions.v1.json` and `schemas/records/auz/roles-builtin.v1.json`; the SEAM-17 `xtask codegen`
//! writes them later (OD-AUZ-09: `mgmt:` + the SEAM-17 operation name, never hand-spelled once codegen exists).
//! `tests/auz_catalogue.rs` holds these tables equal to the two files, row for row.
//!
//! Both catalogues are append-only: a row is never renumbered, renamed or reused (a retired row stays, marked).
//!
//! One action and one role today, the ones the namespace security-profile route needs (SEAM-17 ruling (e), 14
//! November 2026): `mgmt:namespaces.security_profile.update`, held by the built-in `namespace.key-admin` at its
//! reserved [`ROLE_NAMESPACE_KEY_ADMIN`]. That role holds only that action (and, S4.14, the namespace key list
//! [`ACTION_NAMESPACE_KEYS_LIST`], key item [`ACTION_NAMESPACE_KEYS_GET`], rotation [`ACTION_NAMESPACE_KEYS_ROTATE`],
//! revocation [`ACTION_NAMESPACE_KEYS_REVOKE`]; S4.10, security-domain registration
//! [`ACTION_NAMESPACE_KEYS_SECURITY_DOMAINS_REGISTER`]; S4.3, the key-rewrap step [`ACTION_NAMESPACE_KEYS_REWRAP`])
//! and is never combined with `namespace.admin`
//! in a preset (SEAM-14 §3.9 role table; [ARCH] storage and key administrators separate, MVP §18 L1321).

use nv_stx_types::id::RoleId;

/// (S4.7 slice 3) The bucket limits read on the S3 path (`GetBucketLimits`, SEAM-21 slice 1).
pub const ACTION_GET_BUCKET_LIMITS: &str = "nvstx:GetBucketLimits";
/// (S4.7 slice 3) The bucket limits change on the S3 path (`PutBucketLimits`, SEAM-21 slice 1).
pub const ACTION_PUT_BUCKET_LIMITS: &str = "nvstx:PutBucketLimits";

/// The namespace security-profile update route's action: `mgmt:` + SEAM-17 `namespaces.security_profile.update`.
pub const ACTION_NAMESPACE_SECURITY_PROFILE_UPDATE: &str =
    "mgmt:namespaces.security_profile.update";

/// (S4.3 slices (a)+(b); nv-stx7's SEAM-14 owner conditions) One key-rewrap step of a namespace's key,
/// `POST /v1/namespaces/{namespace_id}/keys/{key_id}/rewrap`: `mgmt:` + SEAM-17 `namespaces.keys.rewrap`. Scope
/// namespace, not system-only, no reason or separation of duties, never a data action. Held by the built-in
/// `namespace.key-admin` only (never `namespace.admin`, never a system role); the tenant's Active root passes CP-019's
/// owner check without a binding.
pub const ACTION_NAMESPACE_KEYS_REWRAP: &str = "mgmt:namespaces.keys.rewrap";

/// (S4.21; nv-stx7's SEAM-14 owner ruling of 15 November 2026) The namespace rack-telemetry snapshot read:
/// `mgmt:` + SEAM-17 `namespaces.observability.racks.read`. Held by the built-in `namespace.admin` only (never
/// `namespace.key-admin`, never a system role), and today only a `namespace.admin` binding on the namespace grants it:
/// the evaluator knows the built-in roles only (no custom-role record exists yet), so a binding to any other role ID
/// grants nothing. A tenant reader holding it through a custom role bound on the namespace is OWED until custom-role
/// records exist.
pub const ACTION_NAMESPACE_RACKS_READ: &str = "mgmt:namespaces.observability.racks.read";

/// (S4.14 keys-list e2e) The namespace key list: `mgmt:` + SEAM-17 `namespaces.keys.list`, the cluster route
/// `GET /v1/namespaces/{namespace_id}/keys` that reaches nv-stx-kms's op 0x0228 (ListKeys) through CP-023. Held by the
/// built-in `namespace.key-admin` only, the role the KMS requires of the assertion (SEAM-22 §3.19 op table; never
/// `namespace.admin`: storage and key administrators stay separate, INV-AUZ-47).
pub const ACTION_NAMESPACE_KEYS_LIST: &str = "mgmt:namespaces.keys.list";

/// (S4.22 task 2 slices 2-3) The namespace metrics read, `GET /v1/namespaces/{namespace_id}/observability/metrics`:
/// `mgmt:` + SEAM-17 `namespaces.observability.metrics.get`. The racks read's twin: the same row fields, held by the
/// built-in `namespace.admin` only (never `namespace.key-admin`, never a system role), granted only by a
/// `namespace.admin` binding on the namespace, decided by the same `internal.auz.evaluate`.
pub const ACTION_NAMESPACE_METRICS_GET: &str = "mgmt:namespaces.observability.metrics.get";

/// (S3.9 slice 5b review HIGH; nv-stx7's SEAM-14 owner ruling of 19 November 2026) The namespace job request, `POST
/// /v1/namespaces/{namespace_id}/jobs`: `mgmt:` + SEAM-17 `namespaces.jobs.create`. Held by the built-in
/// `namespace.admin` only (never `namespace.key-admin`, never a system role); decided in CP-019's job-request
/// transaction after the source's concealed visibility check and before the covering-grant check.
pub const ACTION_NAMESPACE_JOBS_CREATE: &str = "mgmt:namespaces.jobs.create";

/// (S5.8 slice 1, SEAM-14 part I; nv-stx7's owner ruling of 15 November 2026; SEAM-14 §3.22 row
/// `S/ingress-groups/...`, `mgmt:system.ingress_groups.*`) The cluster's ingress-group reads (`GET
/// S/ingress-groups/{ingress_group_id}` and its `/frontend-config`): scope System, system-only. Held by the built-in
/// `system.infrastructure-admin` alone, through an Active System-scope binding. (S4.2-D; nv-stx7's SEAM-14 ruling of
/// 18 November 2026, superseding OD-AUZ-30 part I) The system-home root no longer holds it implicitly: its implicit set
/// is [`crate::rbac::SYSTEM_ROOT_IMPLICIT_ACTIONS`], the first grant only.
pub const ACTION_SYSTEM_INGRESS_GROUPS_READ: &str = "mgmt:system.ingress_groups.read";

/// (S4.19 T3; nv-stx7's SEAM-14 conditions of 18 November 2026) A bucket's ownership transfer within its namespace:
/// `mgmt:` + SEAM-17 `namespaces.buckets.ownership.transfer`. Held by the built-in `namespace.admin` (§3.9: "bucket
/// administration") and by the bucket's current owner (CP-019's owner check, not a binding); never by `tenant.admin`
/// alone, nor by `bucket.admin` ("owner actions except ownership transfer"). Ownership confers no data rights (§3.9).
pub const ACTION_NAMESPACE_BUCKET_OWNERSHIP_TRANSFER: &str =
    "mgmt:namespaces.buckets.ownership.transfer";
/// (S4.14) The namespace key item: `mgmt:` + SEAM-17 `namespaces.keys.get`, the cluster route
/// `GET /v1/namespaces/{namespace_id}/keys/{key_id}` that reaches nv-stx-kms's op 0x0228 (GetKey) through CP-023. Held
/// as the list is: by the built-in `namespace.key-admin` only (never `namespace.admin`, INV-AUZ-47).
pub const ACTION_NAMESPACE_KEYS_GET: &str = "mgmt:namespaces.keys.get";

/// (S4.14) A key lineage's rotation: `mgmt:` + SEAM-17 `namespaces.keys.rotate`, the cluster route
/// `POST /v1/namespaces/{namespace_id}/keys/{key_id}/rotate` that reaches nv-stx-kms's op 0x0220 (RotateKey) through
/// CP-023. Held by the built-in `namespace.key-admin` only (SEAM-22 §3.19 row 0x0220 "key-admin"; never
/// `namespace.admin`, INV-AUZ-47).
pub const ACTION_NAMESPACE_KEYS_ROTATE: &str = "mgmt:namespaces.keys.rotate";

/// (S4.14) A key version's revocation: `mgmt:` + SEAM-17 `namespaces.keys.revoke`, the cluster route
/// `POST /v1/namespaces/{namespace_id}/keys/{key_id}/revoke` that reaches nv-stx-kms's op 0x0222 (RevokeKey) through
/// CP-023. Held by the built-in `namespace.key-admin` only (SEAM-22 §3.19 row 0x0222 names `system.kms-admin` too; that
/// path is owed with the KMS's own, and never `namespace.admin`, INV-AUZ-47).
pub const ACTION_NAMESPACE_KEYS_REVOKE: &str = "mgmt:namespaces.keys.revoke";

/// (S4.10) A security domain's registration into the namespace's existing key domain: `mgmt:` + SEAM-17
/// `namespaces.keys.security_domains.register`, the cluster route
/// `POST /v1/namespaces/{namespace_id}/keys/security-domains` that reaches nv-stx-kms's op 0x0201
/// (RegisterSecurityDomain) through CP-023. It registers into an existing key domain only, never creates one. Held by
/// the built-in `namespace.key-admin` only (never `namespace.admin`, never a system role, INV-AUZ-47).
pub const ACTION_NAMESPACE_KEYS_SECURITY_DOMAINS_REGISTER: &str =
    "mgmt:namespaces.keys.security_domains.register";

/// (S5.8 slice 2; nv-stx7's SEAM-14 owner ruling, 16 November 2026: §3.9 L1372 "ingress", the §3.22 route row
/// `S/ingress-groups/...`, `mgmt:system.ingress_groups.*`) The cluster's ingress-group write (`PUT
/// S/ingress-groups/{ingress_group_id}`): scope System, system-only, held by the built-in `system.infrastructure-admin`
/// (ruling (a): never `system.read-only`, whose `*.get`/`*.list` it is not, nor any tenant or namespace role) and, by
/// SEAM-14 standing rule (a) (super-admin ⊇ infra-admin; XO ruling 19 Nov, nv-stx7 confirmed), `system.super-admin`. Its
/// write authority is the evaluator's sealed allow on a binding (`SystemWriteAllow`), so the system-home root's implicit
/// grant, which names no binding, never writes.
pub const ACTION_SYSTEM_INGRESS_GROUPS_WRITE: &str = "mgmt:system.ingress_groups.write";

/// (SEAM-06 §3.15.5 `GET S/time-policy`; nv-stx7's SEAM-14 owner ruling of 20 November 2026, item 3) The cluster's
/// trusted-time policy read: scope System, system-only. Held as the ingress-group read is, by the built-in
/// `system.infrastructure-admin` (and so implicitly by the system-home root), and by `system.super-admin`, who writes it
/// and needs its ETag. The ruling's third holder, `system.read-only`, is not a built-in role yet: it joins when that role
/// does.
pub const ACTION_SYSTEM_TIME_POLICY_READ: &str = "mgmt:system.time_policy.read";

/// (SEAM-06 §3.15.5 `PATCH S/time-policy`; nv-stx7's SEAM-14 owner ruling of 20 November 2026, items 1-2) The cluster's
/// trusted-time policy change: scope System, system-only, held by the built-in `system.super-admin` ALONE. The time
/// policy is trust (§3.9 row 1), not infrastructure: loosening it can shorten Object Lock retention, so
/// `system.infrastructure-admin` never holds it, and neither does the system-home root's implicit grant (which names no
/// binding, so it never seals a write). The holder list is this one row of [`BUILTIN_ROLES`].
pub const ACTION_SYSTEM_TIME_POLICY_UPDATE: &str = "mgmt:system.time_policy.update";

/// (S4.2-B, WP-D3-02 task 5; SEAM-21 §3.5 INV-ADM-19, SEAM-14 INV-AUZ-59: super administrators set tenant ceilings)
/// A tenant's limits change, `PATCH /v1/tenants/{tenant_id}/limits`: `mgmt:` + SEAM-17 `tenants.limits.update`. Scope
/// System, system-only (a tenant-home principal, its tenant's root included, never holds it, INV-AUZ-17). Held by the
/// built-in `system.super-admin` alone, through an Active System-scope binding; the system-home root's closed implicit
/// set does not hold it (S4.2-D).
pub const ACTION_TENANT_LIMITS_UPDATE: &str = "mgmt:tenants.limits.update";

/// (S3.6 task 1; SEAM-14 owner nv-stx7's conditions for get/list) One tenant installation read: `mgmt:` + SEAM-17
/// `tenants.plugin_installations.get`. Scope Tenant, not system-only, held by no role: only the tenant's Active root
/// holds it, implicitly ([`TENANT_ROOT_IMPLICIT_ACTIONS`]).
pub const ACTION_TENANT_PLUGIN_INSTALLATIONS_GET: &str = "mgmt:tenants.plugin_installations.get";
/// (S3.6 task 1) The tenant installation list: `mgmt:` + SEAM-17 `tenants.plugin_installations.list`, as the get.
pub const ACTION_TENANT_PLUGIN_INSTALLATIONS_LIST: &str = "mgmt:tenants.plugin_installations.list";
/// (S4.19 task 1; SEAM-14 owner nv-stx7's yes, conditions 1-7) One tenant's own record: `mgmt:` + SEAM-17
/// `tenants.get`. Scope Tenant, not system-only, held by no role: only the tenant's Active root holds it, implicitly
/// ([`TENANT_ROOT_IMPLICIT_ACTIONS`]). (S4.19 T1 slice 5; SEAM-14 §3.22, nv-stx7's yes of 18 November 2026,
/// conditions 1-6) On the System target exactly two built-in roles hold it, `system.super-admin` and
/// `system.read-only`, through an Active System-scope binding ([`SYSTEM_TENANT_READ_ACTIONS`]); no other role does.
pub const ACTION_TENANTS_GET: &str = "mgmt:tenants.get";
/// (S4.19 task 1) The tenant list: `mgmt:` + SEAM-17 `tenants.list`, as the get (a tenant caller's list is its own
/// home tenant only; (slice 5) a system caller's is every tenant).
pub const ACTION_TENANTS_LIST: &str = "mgmt:tenants.list";
/// (S4.19 T1 slice 5; SEAM-14 §3.22, nv-stx7's yes of 18 November 2026, closed action sets) The Tenant-scope actions a
/// System role may hold on the System target ([`crate::rbac::system_permission`]): the tenant reads, and nothing else.
/// Matched exactly; a new member is a SEAM-14 decision, never a code default. (S4.19 T1 slice 6; SEAM-14 §3.22,
/// nv-stx7's yes of 18 November 2026, condition 5) Plus the namespace reads `mgmt:tenants.namespaces.list` and
/// `mgmt:namespaces.get`.
pub static SYSTEM_TENANT_READ_ACTIONS: &[&str] = &[
    ACTION_TENANTS_GET,
    ACTION_TENANTS_LIST,
    ACTION_TENANT_NAMESPACES_LIST,
    ACTION_NAMESPACES_GET,
];
/// (S4.19 task 1 slice 2; SEAM-14 owner nv-stx7's yes, conditions 1-10) One bucket of a namespace: `mgmt:` + SEAM-17
/// `namespaces.buckets.get`. Scope Tenant (the decision is the namespace's tenant's root's), not system-only, held by
/// no role: only that tenant's Active root holds it, implicitly ([`TENANT_ROOT_IMPLICIT_ACTIONS`]); no System role
/// holds it either (it is not in [`SYSTEM_TENANT_READ_ACTIONS`]).
pub const ACTION_NAMESPACE_BUCKETS_GET: &str = "mgmt:namespaces.buckets.get";
/// (S4.19 task 1 slice 2) A namespace's bucket list: `mgmt:` + SEAM-17 `namespaces.buckets.list`, as the get.
pub const ACTION_NAMESPACE_BUCKETS_LIST: &str = "mgmt:namespaces.buckets.list";
/// (S4.19 task 1 slice 3; SEAM-14 owner nv-stx7's yes of 18 November 2026) One tenant-homed principal of a tenant:
/// `mgmt:` + SEAM-17 `tenants.users.get`. Scope Tenant, not system-only, held by no role: only the tenant's Active root
/// holds it, implicitly ([`TENANT_ROOT_IMPLICIT_ACTIONS`]); no System role holds it either (not in [`SYSTEM_TENANT_READ_ACTIONS`]).
pub const ACTION_TENANT_USERS_GET: &str = "mgmt:tenants.users.get";
/// (S4.19 task 1 slice 3) A tenant's user list: `mgmt:` + SEAM-17 `tenants.users.list`, as the get.
pub const ACTION_TENANT_USERS_LIST: &str = "mgmt:tenants.users.list";
/// (S4.19 task 1 slice 4; SEAM-14 owner nv-stx7's yes of 18 November 2026) A tenant's namespace list: `mgmt:` + SEAM-17
/// `tenants.namespaces.list`. Scope Tenant, not system-only: on a tenant target only the tenant's Active root holds it,
/// implicitly ([`TENANT_ROOT_IMPLICIT_ACTIONS`]). (S4.19 T1 slice 6; SEAM-14 §3.22, nv-stx7's yes of 18 November 2026,
/// condition 5) On the System target exactly `system.super-admin` and `system.read-only` hold it, through an Active
/// System-scope binding ([`SYSTEM_TENANT_READ_ACTIONS`]); no other role does.
pub const ACTION_TENANT_NAMESPACES_LIST: &str = "mgmt:tenants.namespaces.list";
/// (S4.19 task 1 slice 4) One namespace of the caller's tenant: `mgmt:` + SEAM-17 `namespaces.get`, as the list
/// ((slice 6) a system caller's is any namespace the catalog names, in its owner tenant).
pub const ACTION_NAMESPACES_GET: &str = "mgmt:namespaces.get";

/// (S3.6 task 1; nv-stx7's condition 2) The tenant root's closed implicit set, the tenant-scope twin of the system root's
/// implicit `system.infrastructure-admin` set: the actions the tenant's Active root holds with no binding, and the only
/// ones. Matched exactly ([`tenant_root_holds`]); no role holds them. The decision that the caller IS that root is
/// CP-019's owner check (the TenantRecord's `root_principal`, at the session's generation), never this table's.
/// (S4.19 task 1) Plus the tenant reads, (slice 2) the namespace bucket reads, (slice 3) the tenant user reads and
/// (slice 4) the namespace reads.
pub static TENANT_ROOT_IMPLICIT_ACTIONS: &[&str] = &[
    ACTION_TENANT_PLUGIN_INSTALLATIONS_GET,
    ACTION_TENANT_PLUGIN_INSTALLATIONS_LIST,
    ACTION_TENANTS_GET,
    ACTION_TENANTS_LIST,
    ACTION_NAMESPACE_BUCKETS_GET,
    ACTION_NAMESPACE_BUCKETS_LIST,
    ACTION_TENANT_USERS_GET,
    ACTION_TENANT_USERS_LIST,
    ACTION_TENANT_NAMESPACES_LIST,
    ACTION_NAMESPACES_GET,
];
/// (S3.6 slice 2, EN-D2-07; nv-stx7's SEAM-14 owner ruling of 20 November 2026) A tenant user's create with its first
/// S3 key, `POST /v1/tenants/{tenant_id}/users`: `mgmt:` + SEAM-17's generated `tenants.users.create` (the route
/// registry's row; `tests/auz_catalogue.rs` checks the spelling against it). Scope System, system-only, as
/// [`ACTION_TENANT_LIMITS_UPDATE`]: tenant administrator grant deferred (SEAM-14 line 3043); super administrator targets
/// it today. Held by the built-in `system.super-admin` alone, through an Active System-scope binding; a tenant-home
/// principal (its tenant's root included) never holds it (INV-AUZ-17), and the system-home root's closed implicit set
/// ([`crate::rbac::SYSTEM_ROOT_IMPLICIT_ACTIONS`]) does not hold it.
pub const ACTION_TENANTS_USERS_CREATE: &str = "mgmt:tenants.users.create";

/// (S3.6 slice 3; nv-stx7's SEAM-14 owner ruling Q2 of 20 November 2026) One more S3 key of an existing tenant user,
/// `POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials`: `mgmt:` + SEAM-17's generated
/// `tenants.users.s3_credentials.create` (the route registry's row; `tests/auz_catalogue.rs` checks the spelling against
/// it). Scope System, system-only, as [`ACTION_TENANTS_USERS_CREATE`]: tenant administrator, namespace.admin of the
/// credential's namespace and own-credential grants deferred (SEAM-14:3047); super administrator targets it today. Held
/// by the built-in `system.super-admin` alone, through an Active System-scope binding; a tenant-home principal (its
/// tenant's root included) never holds it (INV-AUZ-17), and the system-home root's closed implicit set
/// ([`crate::rbac::SYSTEM_ROOT_IMPLICIT_ACTIONS`]) does not hold it.
pub const ACTION_TENANTS_USERS_S3_CREDENTIALS_CREATE: &str =
    "mgmt:tenants.users.s3_credentials.create";

/// (S3.6 slice 4; nv-stx7's SEAM-14 owner ruling Q2 of 20 November 2026, R3) The revoke of one S3 key of a tenant user,
/// `POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials/{credential_id}/revoke`: `mgmt:` + SEAM-17's generated
/// `tenants.users.s3_credentials.revoke` (the route registry's row; `tests/auz_catalogue.rs` checks the spelling against
/// it). Scope System, system-only, as [`ACTION_TENANTS_USERS_S3_CREDENTIALS_CREATE`]: tenant administrator,
/// namespace.admin of the credential's namespace and own-credential grants deferred (SEAM-14:3047); super administrator
/// targets it today. Held by the built-in `system.super-admin` alone, through an Active System-scope binding; a
/// tenant-home principal (its tenant's root included) never holds it (INV-AUZ-17), and the system-home root's closed
/// implicit set ([`crate::rbac::SYSTEM_ROOT_IMPLICIT_ACTIONS`]) does not hold it.
pub const ACTION_TENANTS_USERS_S3_CREDENTIALS_REVOKE: &str =
    "mgmt:tenants.users.s3_credentials.revoke";

/// (S4.10 P2 (b); the XO's rulings of 23 November 2026, nv-stx7's conditions (a1)-(a3) and M2) A one-time credential
/// reset of a tenant user, `POST /v1/tenants/{tenant_id}/users/{user_id}/credential-resets`: `mgmt:` + SEAM-17's
/// generated `tenants.users.credential_resets.create` (the route registry's row; `tests/auz_catalogue.rs` checks the
/// spelling against it). Scope System, system-only. Held by the built-in `system.super-admin` alone, through an Active
/// System-scope binding; a tenant-home principal (its tenant's root included) never holds it (INV-AUZ-17), and the
/// system-home root's closed implicit set ([`crate::rbac::SYSTEM_ROOT_IMPLICIT_ACTIONS`]) does not hold it.
pub const ACTION_TENANTS_USERS_CREDENTIAL_RESETS_CREATE: &str =
    "mgmt:tenants.users.credential_resets.create";

/// (S4.20 P3; SEAM-25 §3.17 and §3.25) The draft of one namespace's invoice for a closed billing period, `POST
/// /v1/tenants/{tenant_id}/billing/invoices`: `mgmt:` + SEAM-17's generated `tenants.billing.invoices.create` (the route
/// registry's row; `tests/auz_catalogue.rs` checks the spelling against it). Scope System, system-only, as
/// [`ACTION_TENANTS_USERS_S3_CREDENTIALS_CREATE`]: `system.billing-admin` is later; super administrator targets it
/// today. Held by the built-in `system.super-admin` alone, through an Active System-scope binding; a tenant-home
/// principal (its tenant's root included) never holds it (INV-AUZ-17), and the system-home root's closed implicit set
/// ([`crate::rbac::SYSTEM_ROOT_IMPLICIT_ACTIONS`]) does not hold it.
pub const ACTION_TENANTS_BILLING_INVOICES_CREATE: &str = "mgmt:tenants.billing.invoices.create";

/// (S4.20 P3; SEAM-25 §3.17 and §3.25) The read of one invoice, `GET
/// /v1/tenants/{tenant_id}/billing/invoices/{invoice_id}`: `mgmt:` + SEAM-17's generated `tenants.billing.invoices.get`
/// (the route registry's row; `tests/auz_catalogue.rs` checks the spelling against it). Scope System, system-only, as
/// [`ACTION_TENANTS_BILLING_INVOICES_CREATE`]: `system.billing-admin` and the tenant's own billing reads are later;
/// super administrator targets it today. Held by the built-in `system.super-admin` alone, through an Active System-scope
/// binding; a tenant-home principal (its tenant's root included) never holds it (INV-AUZ-17), and the system-home root's
/// closed implicit set ([`crate::rbac::SYSTEM_ROOT_IMPLICIT_ACTIONS`]) does not hold it.
pub const ACTION_TENANTS_BILLING_INVOICES_GET: &str = "mgmt:tenants.billing.invoices.get";

/// (S4.20 P3; SEAM-25 §3.17 and §3.25) The finalization of one draft invoice, `POST
/// /v1/tenants/{tenant_id}/billing/invoices/{invoice_id}/finalize`: `mgmt:` + SEAM-17's generated
/// `tenants.billing.invoices.finalize` (the route registry's row; `tests/auz_catalogue.rs` checks the spelling against
/// it). Scope System, system-only, as [`ACTION_TENANTS_BILLING_INVOICES_CREATE`]: `system.billing-admin` is later;
/// super administrator targets it today. Held by the built-in `system.super-admin` alone, through an Active System-scope
/// binding; a tenant-home principal (its tenant's root included) never holds it (INV-AUZ-17), and the system-home root's
/// closed implicit set ([`crate::rbac::SYSTEM_ROOT_IMPLICIT_ACTIONS`]) does not hold it.
pub const ACTION_TENANTS_BILLING_INVOICES_FINALIZE: &str = "mgmt:tenants.billing.invoices.finalize";

/// (S4.20 P4a; SEAM-25 §3.17 and §3.25) The issue of one credit note against a finalized invoice, `POST
/// /v1/tenants/{tenant_id}/billing/credit-notes`: `mgmt:` + SEAM-17's generated `tenants.billing.credit_notes.create`
/// (the route registry's row; `tests/auz_catalogue.rs` checks the spelling against it). Scope System, system-only, as
/// [`ACTION_TENANTS_BILLING_INVOICES_CREATE`]: `system.billing-admin` is later; super administrator targets it today.
/// Held by the built-in `system.super-admin` alone, through an Active System-scope binding; a tenant-home principal
/// (its tenant's root included) never holds it (INV-AUZ-17), and the system-home root's closed implicit set
/// ([`crate::rbac::SYSTEM_ROOT_IMPLICIT_ACTIONS`]) does not hold it.
pub const ACTION_TENANTS_BILLING_CREDIT_NOTES_CREATE: &str =
    "mgmt:tenants.billing.credit_notes.create";

/// (S4.20 P4a; SEAM-25 §3.17 and §3.25) The read of one credit note, `GET
/// /v1/tenants/{tenant_id}/billing/credit-notes/{credit_note_id}`: `mgmt:` + SEAM-17's generated
/// `tenants.billing.credit_notes.get` (the route registry's row; `tests/auz_catalogue.rs` checks the spelling against
/// it). Scope System, system-only, as [`ACTION_TENANTS_BILLING_INVOICES_GET`]: `system.billing-admin` and the tenant's
/// own billing reads are later. Held by the built-in `system.super-admin` alone, through an Active System-scope
/// binding; a tenant-home principal (its tenant's root included) never holds it (INV-AUZ-17), and the system-home
/// root's closed implicit set ([`crate::rbac::SYSTEM_ROOT_IMPLICIT_ACTIONS`]) does not hold it.
pub const ACTION_TENANTS_BILLING_CREDIT_NOTES_GET: &str = "mgmt:tenants.billing.credit_notes.get";

/// (S4.20 P4a; SEAM-25 §3.17 and §3.25) The record of one payment, refund or reversal against a finalized invoice,
/// `POST /v1/tenants/{tenant_id}/billing/payment-records`: `mgmt:` + SEAM-17's generated
/// `tenants.billing.payment_records.create` (the route registry's row; `tests/auz_catalogue.rs` checks the spelling
/// against it). Scope System, system-only, as [`ACTION_TENANTS_BILLING_INVOICES_CREATE`]: `system.billing-admin` is
/// later; super administrator targets it today. Held by the built-in `system.super-admin` alone, through an Active
/// System-scope binding; a tenant-home principal (its tenant's root included) never holds it (INV-AUZ-17), and the
/// system-home root's closed implicit set ([`crate::rbac::SYSTEM_ROOT_IMPLICIT_ACTIONS`]) does not hold it.
pub const ACTION_TENANTS_BILLING_PAYMENT_RECORDS_CREATE: &str =
    "mgmt:tenants.billing.payment_records.create";

/// (S4.20 P4a; SEAM-25 §3.17 and §3.25) The read of one payment record, `GET
/// /v1/tenants/{tenant_id}/billing/payment-records/{payment_record_id}`: `mgmt:` + SEAM-17's generated
/// `tenants.billing.payment_records.get` (the route registry's row; `tests/auz_catalogue.rs` checks the spelling
/// against it). Scope System, system-only, as [`ACTION_TENANTS_BILLING_INVOICES_GET`]: `system.billing-admin` and the
/// tenant's own billing reads are later. Held by the built-in `system.super-admin` alone, through an Active
/// System-scope binding; a tenant-home principal (its tenant's root included) never holds it (INV-AUZ-17), and the
/// system-home root's closed implicit set ([`crate::rbac::SYSTEM_ROOT_IMPLICIT_ACTIONS`]) does not hold it.
pub const ACTION_TENANTS_BILLING_PAYMENT_RECORDS_GET: &str =
    "mgmt:tenants.billing.payment_records.get";

/// (S4.20 P4b1; SEAM-25 §3.17 and §3.25) The discard of one draft invoice, `POST
/// /v1/tenants/{tenant_id}/billing/invoices/{invoice_id}/discard`: `mgmt:` + SEAM-17's generated
/// `tenants.billing.invoices.discard` (the route registry's row; `tests/auz_catalogue.rs` checks the spelling against
/// it). Scope System, system-only, as [`ACTION_TENANTS_BILLING_INVOICES_FINALIZE`]: `system.billing-admin` is later.
/// Held by the built-in `system.super-admin` alone, through an Active System-scope binding; a tenant-home principal
/// (its tenant's root included) never holds it (INV-AUZ-17), and the system-home root's closed implicit set
/// ([`crate::rbac::SYSTEM_ROOT_IMPLICIT_ACTIONS`]) does not hold it.
pub const ACTION_TENANTS_BILLING_INVOICES_DISCARD: &str = "mgmt:tenants.billing.invoices.discard";

/// (S4.20 P4b2; SEAM-25 §3.18 and §3.25) An adjustment of one draft invoice, `POST
/// /v1/tenants/{tenant_id}/billing/adjustments`: `mgmt:` + SEAM-17's generated `tenants.billing.adjustments.create`.
/// Scope System, system-only, held by the built-in `system.super-admin` alone (as
/// [`ACTION_TENANTS_BILLING_INVOICES_DISCARD`]); a tenant-home principal never holds it (INV-AUZ-17).
pub const ACTION_TENANTS_BILLING_ADJUSTMENTS_CREATE: &str =
    "mgmt:tenants.billing.adjustments.create";
/// (S4.20 P4b2) One adjustment's read, `GET …/billing/adjustments/{adjustment_id}`; as
/// [`ACTION_TENANTS_BILLING_ADJUSTMENTS_CREATE`].
pub const ACTION_TENANTS_BILLING_ADJUSTMENTS_GET: &str = "mgmt:tenants.billing.adjustments.get";
/// (S4.20 P4b2; SEAM-25 §3.13 and §3.25) A usage reconciliation of one namespace, `POST
/// /v1/tenants/{tenant_id}/billing/reconciliations`; as [`ACTION_TENANTS_BILLING_ADJUSTMENTS_CREATE`].
pub const ACTION_TENANTS_BILLING_RECONCILIATIONS_CREATE: &str =
    "mgmt:tenants.billing.reconciliations.create";
/// (S4.20 P4b2) One reconciliation's read, `GET …/billing/reconciliations/{reconciliation_id}`.
pub const ACTION_TENANTS_BILLING_RECONCILIATIONS_GET: &str =
    "mgmt:tenants.billing.reconciliations.get";
/// (S4.20 P4b2) A reconciliation's accept, `POST …/billing/reconciliations/{reconciliation_id}/accept`.
pub const ACTION_TENANTS_BILLING_RECONCILIATIONS_ACCEPT: &str =
    "mgmt:tenants.billing.reconciliations.accept";

/// (S4.2-C; nv-stx7's SEAM-14 owner ruling of 18 November 2026, item 1) The System super-administrator grant, `POST
/// /v1/system/role-bindings`: `mgmt:` + SEAM-17's generated `system.role_bindings.create` (the route registry's row;
/// `tests/auz_catalogue.rs` checks the spelling against it). Scope System, system-only. Held by the built-in
/// `system.super-admin` alone, through an Active System-scope binding, and (S4.2-D; nv-stx7's SEAM-14 ruling of 18
/// November 2026) by the system-home root as the one member of its closed implicit set
/// ([`crate::rbac::SYSTEM_ROOT_IMPLICIT_ACTIONS`], [`crate::rbac::Grounds::ImplicitSystemRoot`]): its single-use first
/// grant, which CP-019 opens in the write's own transaction only while the SystemFirstGrant marker is absent.
pub const ACTION_SYSTEM_ROLE_BINDINGS_CREATE: &str = "mgmt:system.role_bindings.create";

/// (S3.6 slice 1a, EN-D2-07; nv-stx7's SEAM-14 owner ruling of 19 November 2026, condition 1: §3.9 row 1 "tenant
/// lifecycle", ADMIN §2 L87) A tenant's creation, `POST /v1/tenants`: `mgmt:` + SEAM-17's generated `tenants.create`.
/// Scope System, system-only (a tenant-home principal, any tenant's root included, never holds it, INV-AUZ-17). Held by
/// the built-in `system.super-admin` alone, through an Active System-scope binding; the system-home root's implicit
/// `system.infrastructure-admin` does NOT hold it. Evaluated as the System grant is: storage's `internal.auz.evaluate`
/// decision inside CP-019's write transaction, under the sealed grant the kernel's write mint consumes.
pub const ACTION_TENANTS_CREATE: &str = "mgmt:tenants.create";

/// (S4.19 T3 user grant; nv-stx7's SEAM-14 owner ruling and nv-stx3's SEAM-17 route ruling of 18 November 2026) A
/// tenant user's per-namespace grants, `PATCH /v1/tenants/{tenant_id}/users/{user_id}/limits`: `mgmt:` + SEAM-17
/// `tenants.users.limits.update`. Scope Tenant, not system-only. Held by the built-in `tenant.admin` alone (the tenant's
/// root holds it implicitly; `namespace.admin` never does). Never self (INV-AUZ-59). Tenant-scope bindings do not
/// resolve on this base yet, so today the route decides root-only.
pub const ACTION_TENANT_USERS_LIMITS_UPDATE: &str = "mgmt:tenants.users.limits.update";
/// (S3.6 slice 1b, EN-D2-07; XO ruling under the pilot of 19 November 2026, option (b), decided as
/// `mgmt:tenants.create` was) A namespace's creation in a tenant, `POST /v1/tenants/{tenant_id}/namespaces`: `mgmt:` +
/// SEAM-17's generated `tenants.namespaces.create`. Scope System, system-only (a tenant-home principal, the tenant's
/// own root and admin included, never holds it, INV-AUZ-17): the evaluator has no Tenant-scope decide today, so no new
/// evaluator path exists for it. The target tenant comes from the route path only, never a body field or header
/// (INV-AUZ-15). Held by the built-in `system.super-admin` alone, through an Active System-scope binding; the
/// system-home root's implicit `system.infrastructure-admin` does NOT hold it.
// SEAM-14 INV-AUZ-17: system-only, so a tenant-home principal is refused before any binding is read
// TODO(tenant.admin): the tenant.admin slice adds a Tenant-scope action with a new id; this System action stays super-admin only
pub const ACTION_TENANTS_NAMESPACES_CREATE: &str = "mgmt:tenants.namespaces.create";

/// SEAM-14 §3.9 `ScopeKind`: the kind of target an action applies to, and the kind of scope a role binds at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeKind {
    System,
    Tenant,
    Namespace,
    Bucket,
    Prefix,
    Object,
    Node,
    Console,
}

impl ScopeKind {
    /// The catalogue spelling (`"namespace"`, ...).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Tenant => "tenant",
            Self::Namespace => "namespace",
            Self::Bucket => "bucket",
            Self::Prefix => "prefix",
            Self::Object => "object",
            Self::Node => "node",
            Self::Console => "console",
        }
    }
}

/// One `actions.v1.json` row (SEAM-14 §3.9 `ActionDescriptor`, less the audit class, which SEAM-18 registers with the
/// route's audit kind).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActionRow {
    /// The `ActionId` text.
    pub id: &'static str,
    pub scope_kind: ScopeKind,
    /// Only System-home principals may hold it.
    pub system_only: bool,
    /// A reason must accompany its use.
    pub requires_reason: bool,
    /// The AAL required at use (a step-up when lower).
    pub min_assurance: u8,
    /// The approver must differ from the requester.
    pub separation_of_duties: bool,
    /// A data-plane action, never implied by a management role.
    pub data_access: bool,
}

/// The action catalogue.
pub static ACTIONS: &[ActionRow] = &[
    ActionRow {
        id: ACTION_NAMESPACE_SECURITY_PROFILE_UPDATE,
        scope_kind: ScopeKind::Namespace,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    // S4.3 slices (a)+(b): the key-rewrap step (SEAM-14 owner nv-stx7's condition 1: namespace scope, data_access false)
    ActionRow {
        id: ACTION_NAMESPACE_KEYS_REWRAP,
        scope_kind: ScopeKind::Namespace,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_GET_BUCKET_LIMITS,
        scope_kind: ScopeKind::Bucket,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_PUT_BUCKET_LIMITS,
        scope_kind: ScopeKind::Bucket,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_NAMESPACE_RACKS_READ,
        scope_kind: ScopeKind::Namespace,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_NAMESPACE_KEYS_LIST,
        scope_kind: ScopeKind::Namespace,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_NAMESPACE_KEYS_GET,
        scope_kind: ScopeKind::Namespace,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_NAMESPACE_KEYS_ROTATE,
        scope_kind: ScopeKind::Namespace,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_NAMESPACE_KEYS_REVOKE,
        scope_kind: ScopeKind::Namespace,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_NAMESPACE_KEYS_SECURITY_DOMAINS_REGISTER,
        scope_kind: ScopeKind::Namespace,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_SYSTEM_INGRESS_GROUPS_READ,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    // (S5.8 slice 2) the read's fields (no reason, assurance 1: nv-stx7's ruling (c), the evaluation stays as slice 1's)
    ActionRow {
        id: ACTION_SYSTEM_INGRESS_GROUPS_WRITE,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    // (SEAM-06 §3.15.5) the time policy's read and change: system-only, no reason ruled, assurance 1 (the ingress rows')
    ActionRow {
        id: ACTION_SYSTEM_TIME_POLICY_READ,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_SYSTEM_TIME_POLICY_UPDATE,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    // (S4.2-B) the request names its target tenant (ADMIN §2 L85: no reason required where none is ruled)
    ActionRow {
        id: ACTION_TENANT_LIMITS_UPDATE,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    // (S3.6 slice 2, nv-stx7's ruling of 20 November 2026) the limits update's fields: the request names its tenant
    ActionRow {
        id: ACTION_TENANTS_USERS_CREATE,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    // (S3.6 slice 3, nv-stx7's ruling Q2 of 20 November 2026) the user create's fields: the path names its tenant and user
    ActionRow {
        id: ACTION_TENANTS_USERS_S3_CREDENTIALS_CREATE,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    // (S3.6 slice 4, nv-stx7's ruling Q2 of 20 November 2026) the create's fields: the path names its tenant, user and
    // credential
    ActionRow {
        id: ACTION_TENANTS_USERS_S3_CREDENTIALS_REVOKE,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    // (S4.10 P2 (b)) the reset's fields: the path names its tenant and user, the body an optional login and lifetime
    ActionRow {
        id: ACTION_TENANTS_USERS_CREDENTIAL_RESETS_CREATE,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    // (S4.20 P3, SEAM-25 §3.25) the S3 key create's fields: the path names the tenant, the body the namespace
    ActionRow {
        id: ACTION_TENANTS_BILLING_INVOICES_CREATE,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    // (S4.20 P3) the same fields: the path names the tenant and invoice, the query the namespace
    ActionRow {
        id: ACTION_TENANTS_BILLING_INVOICES_GET,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    // (S4.20 P3) the same fields; no reason is ruled
    ActionRow {
        id: ACTION_TENANTS_BILLING_INVOICES_FINALIZE,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    // (S4.20 P4a, SEAM-25 §3.25) the invoice create's fields: the path names the tenant, the body the namespace and
    // invoice
    ActionRow {
        id: ACTION_TENANTS_BILLING_CREDIT_NOTES_CREATE,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    // (S4.20 P4a) the same fields: the path names the tenant and credit note, the query the namespace
    ActionRow {
        id: ACTION_TENANTS_BILLING_CREDIT_NOTES_GET,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    // (S4.20 P4a) the same fields: the path names the tenant, the body the namespace and invoice
    ActionRow {
        id: ACTION_TENANTS_BILLING_PAYMENT_RECORDS_CREATE,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    // (S4.20 P4a) the same fields: the path names the tenant and payment record, the query the namespace
    ActionRow {
        id: ACTION_TENANTS_BILLING_PAYMENT_RECORDS_GET,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    // (S4.20 P4b1) the finalize's fields: the path names the tenant and invoice, the query the namespace
    ActionRow {
        id: ACTION_TENANTS_BILLING_INVOICES_DISCARD,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    // (S4.20 P4b2) the adjustments of a draft invoice and the usage reconciliations, as the discard
    ActionRow {
        id: ACTION_TENANTS_BILLING_ADJUSTMENTS_CREATE,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_TENANTS_BILLING_ADJUSTMENTS_GET,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_TENANTS_BILLING_RECONCILIATIONS_CREATE,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_TENANTS_BILLING_RECONCILIATIONS_GET,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_TENANTS_BILLING_RECONCILIATIONS_ACCEPT,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    // (S4.2-C, nv-stx7's ruling item 1) the request names its subject and role; no reason is ruled
    ActionRow {
        id: ACTION_SYSTEM_ROLE_BINDINGS_CREATE,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    // (S4.19 T3 user grant) the request names its target tenant and user
    ActionRow {
        id: ACTION_TENANT_USERS_LIMITS_UPDATE,
        scope_kind: ScopeKind::Tenant,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_TENANT_PLUGIN_INSTALLATIONS_GET,
        scope_kind: ScopeKind::Tenant,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_TENANT_PLUGIN_INSTALLATIONS_LIST,
        scope_kind: ScopeKind::Tenant,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_TENANTS_GET,
        scope_kind: ScopeKind::Tenant,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_TENANTS_LIST,
        scope_kind: ScopeKind::Tenant,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_NAMESPACE_BUCKETS_GET,
        scope_kind: ScopeKind::Tenant,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_NAMESPACE_BUCKETS_LIST,
        scope_kind: ScopeKind::Tenant,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_NAMESPACE_METRICS_GET,
        scope_kind: ScopeKind::Namespace,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_NAMESPACE_BUCKET_OWNERSHIP_TRANSFER,
        scope_kind: ScopeKind::Bucket,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_TENANT_USERS_GET,
        scope_kind: ScopeKind::Tenant,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_TENANT_USERS_LIST,
        scope_kind: ScopeKind::Tenant,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_TENANT_NAMESPACES_LIST,
        scope_kind: ScopeKind::Tenant,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_NAMESPACES_GET,
        scope_kind: ScopeKind::Tenant,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    // (S3.6 slice 1a, nv-stx7's ruling condition 1) the request names the new tenant's name only; no reason is ruled
    ActionRow {
        id: ACTION_TENANTS_CREATE,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    ActionRow {
        id: ACTION_NAMESPACE_JOBS_CREATE,
        scope_kind: ScopeKind::Namespace,
        system_only: false,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
    // (S3.6 slice 1b, XO ruling of 19 November 2026, option (b)) the tenant is the route path's; no reason is ruled
    // TODO(tenant.admin): the tenant.admin slice adds a Tenant-scope action with a new id; this System action stays super-admin only
    ActionRow {
        id: ACTION_TENANTS_NAMESPACES_CREATE,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason: false,
        min_assurance: 1,
        separation_of_duties: false,
        data_access: false,
    },
];

/// The reserved RoleId of the built-in `namespace.key-admin`: fourteen zero bytes, then `01 0D`. Built-in roles take
/// IDs whose first fourteen bytes are zero, which a 128-bit CSPRNG draw (every custom RoleId, SEAM-02 §3.2) never
/// yields in practice; `0x010D` follows the SEAM-14 §3.9 role table's order and no other built-in ID is assigned yet.
pub const ROLE_NAMESPACE_KEY_ADMIN: [u8; 16] =
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x0D];

/// (S4.7 slice 3) The reserved RoleId of the built-in `namespace.admin`: fourteen zero bytes, then `01 0B` (row 11 of
/// the SEAM-14 §3.9 role table, as `namespace.key-admin` is row 13).
pub const ROLE_NAMESPACE_ADMIN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x0B];

/// (S5.8 slice 1, SEAM-14 part I) The reserved RoleId of the built-in `system.infrastructure-admin`: fourteen zero
/// bytes, then `01 03`, the 3rd role of the SEAM-14 §3.9 table (the ordinal convention of `0x010B` = 11th,
/// `namespace.admin`, and `0x010D` = 13th, `namespace.key-admin`).
pub const ROLE_SYSTEM_INFRASTRUCTURE_ADMIN: [u8; 16] =
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x03];

/// (S4.2-B) The reserved RoleId of the built-in `system.super-admin`, row 1 of the SEAM-14 §3.9 built-in role table (an
/// existing role, not a new one): fourteen zero bytes, then `01 01`, its ID taken from its table position as
/// `0x0103` (row 3, `system.infrastructure-admin`), `0x010B` (row 11) and `0x010D` (row 13) are (nv-stx7's SEAM-14
/// ruling C). It holds catalogue actions only, never a wildcard: today `mgmt:tenants.limits.update`, (S4.2-C)
/// `mgmt:system.role_bindings.create`, (S4.19 T1 slice 5) the tenant reads `mgmt:tenants.get` / `.list`, (slice 6)
/// the namespace reads `mgmt:tenants.namespaces.list` / `mgmt:namespaces.get`, (S5.8 slice 3)
/// `mgmt:system.ingress_groups.read` and `.write`, and (S3.6 slice 1a) `mgmt:tenants.create`, and (S3.6 slice 1b) `mgmt:tenants.namespaces.create`.
pub const ROLE_SYSTEM_SUPER_ADMIN: [u8; 16] =
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x01];

/// (S4.19 T3 user grant) The reserved RoleId of the built-in `tenant.admin`, row 7 of the SEAM-14 §3.9 built-in role
/// table: fourteen zero bytes, then `01 07` (the ordinal convention of `0x0101`, `0x0103`, `0x010B`, `0x010D`). It holds
/// catalogue actions only, never a wildcard: today `mgmt:tenants.users.limits.update`.
pub const ROLE_TENANT_ADMIN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x07];

/// (S4.19 T1 slice 5; SEAM-14 owner nv-stx7's yes of 18 November 2026) The reserved RoleId of the built-in
/// `system.read-only`, row 5 of the SEAM-14 §3.9 built-in role table: fourteen zero bytes, then `01 05` (the table-row
/// convention of `0x0101` and `0x0103`). It holds catalogue reads only, never a wildcard and never a write: today the
/// tenant reads `mgmt:tenants.get` / `.list` and (slice 6) the namespace reads `mgmt:tenants.namespaces.list` /
/// `mgmt:namespaces.get`; its other §3.9 `*.get` / `*.list` rows join route by route.
pub const ROLE_SYSTEM_READ_ONLY: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x05];

/// One `roles-builtin.v1.json` row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuiltinRole {
    /// The reserved RoleId bytes.
    pub id: [u8; 16],
    pub name: &'static str,
    /// The scope kind the role is defined at (a binding may sit at a scope that contains it).
    pub scope_kind: ScopeKind,
    /// Only System-home principals may hold it.
    pub system_only: bool,
    /// Its action set.
    pub actions: &'static [&'static str],
    /// Roles a preset never combines it with.
    pub never_combined_with: &'static [&'static str],
}

impl BuiltinRole {
    /// Whether the role's action set holds `action`.
    #[must_use]
    pub fn allows(&self, action: &str) -> bool {
        self.actions.contains(&action)
    }
}

/// The built-in role catalogue.
pub static BUILTIN_ROLES: &[BuiltinRole] = &[
    BuiltinRole {
        id: ROLE_NAMESPACE_KEY_ADMIN,
        name: "namespace.key-admin",
        scope_kind: ScopeKind::Namespace,
        system_only: false,
        // (S4.14) plus the namespace key list and item, rotation and revocation: the KMS's ListKeys and GetKey,
        // RotateKey and RevokeKey (SEAM-22 §3.19 "key-admin"); (S4.10) security-domain registration, the KMS's
        // RegisterSecurityDomain (op 0x0201)
        actions: &[
            ACTION_NAMESPACE_SECURITY_PROFILE_UPDATE,
            ACTION_NAMESPACE_KEYS_LIST,
            ACTION_NAMESPACE_KEYS_GET,
            ACTION_NAMESPACE_KEYS_ROTATE,
            ACTION_NAMESPACE_KEYS_REVOKE,
            ACTION_NAMESPACE_KEYS_SECURITY_DOMAINS_REGISTER,
            ACTION_NAMESPACE_KEYS_REWRAP,
        ],
        never_combined_with: &["namespace.admin"],
    },
    // S4.7 slice 3: the bucket-administration actions a live route decides through bindings today (the bucket limits);
    // the set grows route by route, never with a data action (§3.9: management roles imply no data rights)
    BuiltinRole {
        id: ROLE_NAMESPACE_ADMIN,
        name: "namespace.admin",
        scope_kind: ScopeKind::Namespace,
        system_only: false,
        // (S4.21) plus the namespace rack-telemetry snapshot read (nv-stx7's ruling of 15 November 2026); (S4.22 task 2
        // slices 2-3) plus the namespace metrics read, the racks read's twin
        // (S4.19 T3) plus the bucket ownership transfer (nv-stx7's conditions of 18 November 2026)
        actions: &[
            ACTION_GET_BUCKET_LIMITS,
            ACTION_PUT_BUCKET_LIMITS,
            ACTION_NAMESPACE_RACKS_READ,
            ACTION_NAMESPACE_METRICS_GET,
            // (S3.9 slice 5b review HIGH, nv-stx7's ruling of 19 November 2026) the namespace job request
            ACTION_NAMESPACE_JOBS_CREATE,
            ACTION_NAMESPACE_BUCKET_OWNERSHIP_TRANSFER,
        ],
        never_combined_with: &["namespace.key-admin"],
    },
    // (S5.8 slice 1, SEAM-14 part I; nv-stx7's ruling) the ingress-group reads only, for now; the role's other §3.9
    // areas (nodes, racks, pools, upgrades, NVIDIA adapters) join route by route
    BuiltinRole {
        id: ROLE_SYSTEM_INFRASTRUCTURE_ADMIN,
        name: "system.infrastructure-admin",
        scope_kind: ScopeKind::System,
        system_only: true,
        // (S5.8 slice 2) plus the ingress-group write (nv-stx7's ruling (a)); super-admin holds it too (slice 3)
        // (SEAM-06 §3.15.5) plus the time policy's read, never its change (nv-stx7's ruling: time policy is trust)
        actions: &[
            ACTION_SYSTEM_INGRESS_GROUPS_READ,
            ACTION_SYSTEM_INGRESS_GROUPS_WRITE,
            ACTION_SYSTEM_TIME_POLICY_READ,
        ],
        never_combined_with: &[],
    },
    // (S4.2-B) the tenant limits change only, for now; the role's other §3.9 areas join route by route. Management only:
    // no data action (§3.9: management roles imply no data rights). (S4.2-C) plus the System super-admin grant; (S5.8
    // slice 3) plus every system.infrastructure-admin action, so a super administrator grants that role (may_grant rule 6)
    BuiltinRole {
        id: ROLE_SYSTEM_SUPER_ADMIN,
        name: "system.super-admin",
        scope_kind: ScopeKind::System,
        system_only: true,
        // (S4.19 T1 slice 5) plus the SEAM-14 §3.22 tenant reads, every tenant; (slice 6) and the namespace reads;
        // (slice 6) and the namespace reads; (S3.6 slice 1a) the tenant create; (S3.6 slice 1b) the namespace create in a tenant;
        // (SEAM-06 §3.15.5) plus the time policy's read and change, the change to this role alone (nv-stx7's ruling)
        actions: &[
            ACTION_TENANT_LIMITS_UPDATE,
            ACTION_SYSTEM_ROLE_BINDINGS_CREATE,
            ACTION_TENANTS_GET,
            ACTION_TENANTS_LIST,
            ACTION_TENANT_NAMESPACES_LIST,
            ACTION_NAMESPACES_GET,
            // (S3.6 slice 2) the tenant user's create; a tenant administrator's grant is deferred (SEAM-14 line 3043)
            ACTION_TENANTS_USERS_CREATE,
            // (S3.6 slice 3) one more S3 key of a tenant user; the tenant administrator's, namespace.admin's and the
            // user's own grants are deferred (SEAM-14:3047)
            ACTION_TENANTS_USERS_S3_CREDENTIALS_CREATE,
            // (S3.6 slice 4) the revoke of one S3 key of a tenant user; the same grants are deferred (SEAM-14:3047)
            ACTION_TENANTS_USERS_S3_CREDENTIALS_REVOKE,
            // (S4.10 P2 (b)) a one-time credential reset of a tenant user (a root's first login included)
            ACTION_TENANTS_USERS_CREDENTIAL_RESETS_CREATE,
            // (S4.20 P3, SEAM-25 §3.25) a namespace's invoice draft, read and finalize; system.billing-admin is later
            ACTION_TENANTS_BILLING_INVOICES_CREATE,
            ACTION_TENANTS_BILLING_INVOICES_GET,
            ACTION_TENANTS_BILLING_INVOICES_FINALIZE,
            // (S4.20 P4a, SEAM-25 §3.25) a finalized invoice's credit notes and payment records, issue and read
            ACTION_TENANTS_BILLING_CREDIT_NOTES_CREATE,
            ACTION_TENANTS_BILLING_CREDIT_NOTES_GET,
            ACTION_TENANTS_BILLING_PAYMENT_RECORDS_CREATE,
            ACTION_TENANTS_BILLING_PAYMENT_RECORDS_GET,
            // (S4.20 P4b1, SEAM-25 §3.17) a draft invoice's discard
            ACTION_TENANTS_BILLING_INVOICES_DISCARD,
            // (S4.20 P4b2, SEAM-25 §3.13, §3.18) a draft's adjustments and a namespace's usage reconciliations
            ACTION_TENANTS_BILLING_ADJUSTMENTS_CREATE,
            ACTION_TENANTS_BILLING_ADJUSTMENTS_GET,
            ACTION_TENANTS_BILLING_RECONCILIATIONS_CREATE,
            ACTION_TENANTS_BILLING_RECONCILIATIONS_GET,
            ACTION_TENANTS_BILLING_RECONCILIATIONS_ACCEPT,
            // SEAM-14 INV-AUZ-17: super-admin holds infra-admin's §3.9 row-1 actions (ADMIN §2 L87; nv-stx7, 19 Nov)
            ACTION_SYSTEM_INGRESS_GROUPS_READ,
            ACTION_SYSTEM_INGRESS_GROUPS_WRITE,
            ACTION_SYSTEM_TIME_POLICY_READ,
            ACTION_SYSTEM_TIME_POLICY_UPDATE,
            ACTION_TENANTS_CREATE,
            ACTION_TENANTS_NAMESPACES_CREATE,
        ],
        never_combined_with: &[],
    },
    // (S4.19 T3 user grant) the tenant user limits change only, for now; the role's other §3.9 areas join route by
    // route. Management only: no data action (§3.9: management roles imply no data rights)
    BuiltinRole {
        id: ROLE_TENANT_ADMIN,
        name: "tenant.admin",
        scope_kind: ScopeKind::Tenant,
        system_only: false,
        actions: &[ACTION_TENANT_USERS_LIMITS_UPDATE],
        never_combined_with: &[],
    },
    // (S4.19 T1 slice 5; nv-stx7's yes of 18 November 2026) reads only: the tenant reads, for now; its other §3.9
    // `*.get` / `*.list` rows join route by route, never a write, a secret reference or raw evidence; (slice 6) plus the
    // namespace reads
    BuiltinRole {
        id: ROLE_SYSTEM_READ_ONLY,
        name: "system.read-only",
        scope_kind: ScopeKind::System,
        system_only: true,
        actions: &[
            ACTION_TENANTS_GET,
            ACTION_TENANTS_LIST,
            ACTION_TENANT_NAMESPACES_LIST,
            ACTION_NAMESPACES_GET,
        ],
        never_combined_with: &[],
    },
];

/// The catalogue row of `id`, if any.
#[must_use]
pub fn action(id: &str) -> Option<&'static ActionRow> {
    ACTIONS.iter().find(|a| a.id == id)
}

/// (S3.6 task 1) Whether the tenant's Active root holds `action` implicitly: exactly one of
/// [`TENANT_ROOT_IMPLICIT_ACTIONS`], and a Tenant-scope, non-system-only catalogue row. Anything else, a prefix, a case
/// variant or another tenant action included, is `false`.
// SEAM-14 INV-AUZ-17: the tenant root's implicit set is closed and never holds a system action
#[must_use]
pub fn tenant_root_holds(action_id: &str) -> bool {
    TENANT_ROOT_IMPLICIT_ACTIONS.contains(&action_id)
        && action(action_id).is_some_and(|r| r.scope_kind == ScopeKind::Tenant && !r.system_only)
}

/// The built-in role `id`, if any.
#[must_use]
pub fn builtin_role(id: &RoleId) -> Option<&'static BuiltinRole> {
    BUILTIN_ROLES.iter().find(|r| &r.id == id.as_bytes())
}
