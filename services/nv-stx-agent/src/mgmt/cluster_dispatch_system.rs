//! S5.8 slice 1 part H (WP-D4-08 task 1): the agent's `[System(cluster)]` chain for the cluster's system rows,
//! `system.ingress_groups.get` and `system.ingress_groups.frontend_config` (nv-stx3's SEAM-17 rulings of 15 and 16
//! November 2026; nv-stx7's SEAM-14 part I ruling; CP-023's handler is `nv_stx_cp_023_admin::ingress_groups`).
//!
//! - **Who.** A session of another audience than `ClusterMgmt` is misdirected, 421 `MGT_AUTHORITY_MISMATCH`, the
//!   established answer for a route of the other authority (SEAM-17 INV-MGT-03). Only a system principal is served: a
//!   tenant-home principal is `AUZ_DENIED` with nothing sent. The tenant and namespace rows keep their own
//!   system-principal deny ([`super::outer_request`]).
//! - **Target.** The chain is exactly `[System(cluster)]` (`ScopeKind::System`), the cluster of the session's
//!   `Audience::ClusterMgmt`, never a path or body value.
//! - **Params.** Field 6 is exactly `ingress_group_id`, whose text must parse as an `ig_` ID and round-trip to the very
//!   text sent: anything else is the concealed not-found with nothing sent. A row matched with any other path
//!   parameter is 501 `ERR_FEATURE_PLANNED`. Field 7 is the row's query, checked against the row's query schema (the
//!   registry's `openapi.query`: `frontend_config` takes exactly `frontend`, a SEAM-12 `Token`; `get` takes none), then
//!   [`dispatch::check_params`]: a violation is `MGT_FIELD_INVALID` naming [`ParamsField::path`], never the value, with
//!   nothing sent.
//! - **Authorization.** Storage's `internal.auz.evaluate` for `mgmt:system.ingress_groups.read` on the System target
//!   ([`evaluate::authorize_system`]); its request carries no path parameter and no query. Only an explicit `ALLOW`
//!   whose echo matched dispatches. `CONCEALED` is rendered exactly as the tenant-principal deny, the same
//!   `AUZ_DENIED` 403 problem byte for byte (nv-stx7's addition (b)): the log row keeps the real cause, never the
//!   client. `STALE` re-resolves the session once and asks once more; a second comes after the re-resolve validated the
//!   token again, so it is a generation race, not a token fault: 409 `AUZ_POLICY_CHANGED`, and the token stays usable
//!   (nv-stx7's SEAM-14 owner ruling of 18 November 2026, as #2923's tenant row); `UNAVAILABLE` is its 503.
//! - **(S4.2-B) The tenant limits change.** `tenants.limits.update` ([`is_system_tenant_row`]) is a tenant row a
//!   system principal acts on: the outer `DISPATCH` is the tenant row's ([`super::outer_request_acting`]: `If-Match`,
//!   key, body bound, the chain `[the path's tenant]`, field 9 bound to the system actor), then storage's evaluate for
//!   `mgmt:tenants.limits.update` on the System target, refused and re-resolved as here, except that a second `STALE`
//!   is 409 `AUZ_POLICY_CHANGED` (nv-stx7's ruling F), never the 401; field 14 is the generation the `ALLOW` answered
//!   for. The decision is a pre-check: CP-019 decides again on the System rows it locks in the write's
//!   own transaction.
//! - **(S3.6 slice 2) The tenant user create.** `tenants.users.create` (`POST T/users`, [`is_system_tenant_row`]) takes
//!   the same path: the tenant row's outer `DISPATCH` (the key required, the body bound, the chain `[the path's tenant]`,
//!   field 9 bound to the system actor), then storage's evaluate for `mgmt:tenants.users.create` on the System target
//!   (the super administrator's alone today; the tenant administrator grant is deferred, SEAM-14 line 3043), a second
//!   `STALE` 409 `AUZ_POLICY_CHANGED`; a tenant-home principal, its tenant's root included, is `AUZ_DENIED` with
//!   nothing sent. Storage decides again before it mints anything. The 201 holds the user's secret: the agent relays
//!   it once and never logs a body.
//! - **(S3.6 slice 3) The tenant user's added S3 key.** `tenants.users.s3_credentials.create` (`POST
//!   T/users/{user_id}/s3-credentials`, [`is_system_tenant_row`]) takes the same path for
//!   `mgmt:tenants.users.s3_credentials.create`; its `{user_id}` (a `PrincipalId` text, else `AUZ_DENIED` with nothing
//!   sent) rides to CP-023 as path parameter [`PARAM_USER_ID`] in its canonical text, never in the target chain (it is
//!   no scope). Storage decides before the user is looked up, so an unauthorized caller only ever gets the deny.
//! - **(S3.6 slice 4) The tenant user's S3 key revoke.** `tenants.users.s3_credentials.revoke` (`POST
//!   T/users/{user_id}/s3-credentials/{credential_id}/revoke`, [`is_system_tenant_row`]) takes the same path for
//!   `mgmt:tenants.users.s3_credentials.revoke`; its `{credential_id}` (a `CredentialId` text, else `AUZ_DENIED` with
//!   nothing sent) rides after the user as path parameter [`PARAM_CREDENTIAL_ID`], never in the chain. Storage decides
//!   before the credential is looked up, so an unauthorized caller gets the deny whether or not it exists.
//! - **(S4.20 P3) The tenant's invoices.** `tenants.billing.invoices.create`, `.get` and `.finalize` (`POST
//!   T/billing/invoices`, `GET T/billing/invoices/{invoice_id}`, `POST T/billing/invoices/{invoice_id}/finalize`,
//!   [`is_system_tenant_row`]) take the same path for `mgmt:tenants.billing.invoices.{create,get,finalize}`, which only
//!   `system.super-admin` holds (the XO's tenancy ruling of 23 November 2026; `system.billing-admin` is later). The
//!   chain is `[the path's tenant, the namespace]`: the create body's `namespace_id`, or the get's and finalize's
//!   `namespace_id` query word (the only one); `{invoice_id}` (an `InvoiceId` text) rides as path parameter
//!   [`PARAM_INVOICE_ID`]; an unparseable tenant, namespace or invoice is `AUZ_DENIED` with nothing sent. A tenant-home
//!   principal never reaches them: on its own tenant's path `AUZ_DENIED`, on another tenant's the concealed not-found,
//!   nothing sent. The `PrincipalContext` storage sees carries no roles, so this mapping is the one super-admin gate
//!   (storage's `route_tenant_ok` still refuses another tenant's home). The create is lent one InvoiceId
//!   ([`super::ROUTE_LEND`]).
//! - **(S4.20 P4a) The tenant's credit notes and payment records.** `tenants.billing.credit_notes.create` and `.get`,
//!   `tenants.billing.payment_records.create` and `.get` (`POST T/billing/credit-notes`, `GET
//!   T/billing/credit-notes/{credit_note_id}`, `POST T/billing/payment-records`, `GET
//!   T/billing/payment-records/{payment_record_id}`) take the invoices' path for their `mgmt:` actions, which only
//!   `system.super-admin` holds: the same chain (the create body's `namespace_id`, the get's query word), the ID as path
//!   parameter [`PARAM_CREDIT_NOTE_ID`] or [`PARAM_PAYMENT_RECORD_ID`], the same refusals of a tenant-home principal. A
//!   credit-note create is lent three CreditNoteIds (one per attempt of CP-023's `MD_CONFLICT` retry; one note lands), a
//!   payment-record create one PaymentRecordId ([`super::ROUTE_LEND`]); the relay names the outer operation in each
//!   nested forward's origin, which storage ties the commit to. (S4.20 P4b1) A document is keyed per invoice, so a
//!   document get also takes the `invoice_id` query word (required, an `ix_` ID in its canonical text, carried in
//!   field 7); anything else is `AUZ_DENIED` with nothing sent.
//! - **(S4.20 P4b1) The draft's discard and the invoice's pages.** `tenants.billing.invoices.discard` (`POST
//!   T/billing/invoices/{invoice_id}/discard`) takes the finalize's path for `mgmt:tenants.billing.invoices.discard`
//!   (`system.super-admin` alone; `If-Match` and `Idempotency-Key` required, no lend). The invoice get takes an optional
//!   `page` query word ([`QUERY_PAGE`], a canonical decimal below 100, carried in field 7; CP-023 bounds it by the
//!   invoice's pages); another or a repeated word is `MGT_FIELD_INVALID` naming the query.
//! - **(S4.2-C) The System super-admin grant.** `system.role_bindings.create` ([`is_system_grant_row`],
//!   `POST /v1/system/role-bindings`) is a System row a system principal writes: the outer `DISPATCH` is built by
//!   [`super::outer_request_acting`] (`Acting::SystemGrant`): the key and body bound, the chain `[System(cluster)]` of
//!   the session's audience, field 9 bound to the system actor, field 14 the session's generation; a tenant-home
//!   principal is `AUZ_DENIED` with nothing sent. Storage is NOT asked first: the root's single-use first grant holds no
//!   binding of the action, so an evaluate would conceal it; CP-019 decides the grant (a super administrator's, or the
//!   root's first) on the System rows and the first-grant marker it locks in the write's own transaction (nv-stx7's
//!   SEAM-14 owner ruling of 18 November 2026).
//! - **(S4.19 T1 slice 5) The system tenant reads.** `tenants.get` and `tenants.list` for a system principal
//!   ([`is_system_tenants_row`]; SEAM-14 §3.22, nv-stx7's yes of 18 November 2026): storage's evaluate for the row's
//!   action over `[System(cluster)]` first, before any tenant row is read. Only an Active System-scope
//!   `system.super-admin` or `system.read-only` binding allows it (`rbac::system_permission`'s closed set). Then one
//!   read `DISPATCH` to CP-023 on the `[System(cluster)]` chain, the get with its canonical `tenant_id` (a malformed one
//!   is the plain 404 `AUZ_NOT_FOUND`, nothing sent), forwarded to CP-019's `metadata.system_tenants.*`. Every refusal
//!   of the decision is the system deny 403 `AUZ_DENIED`: `CONCEALED` (no binding, a revoked, expired or not-yet-active
//!   one, another system role), a second `STALE` (the stale session), a restricted session and a session of another
//!   audience (a node-only caller). SEAM-18 (nv-stx3 as owner): each allowed read writes `auz.system_read.allowed`
//!   (binding, the get's tenant or the list's count) to this node's J1 stream before the 200, durable, or the read is
//!   refused 503 `ERR_DEPENDENCY_UNAVAILABLE` and nothing is served; each such deny writes `auz.system_read.denied` with
//!   its real reason before the 403 (a failed write is logged, the deny still answered). Tenant callers are unchanged.
//! - **(S4.19 T1 slice 6) The system namespace reads.** `tenants.namespaces.list` and `namespaces.get` for a system
//!   principal take the same path (SEAM-14 §3.22, nv-stx7's yes of 18 November 2026, conditions 5-10; SEAM-03 owner
//!   nv-stx5's yes, purpose 44 reused): the decision for the row's own action first, then CP-023 on the
//!   `[System(cluster)]` chain with the list's canonical `tenant_id` or the get's canonical `namespace_id` (a malformed
//!   one is the plain 404, nothing sent), forwarded to CP-019's `metadata.system_tenant_namespaces.list` /
//!   `metadata.system_namespaces.get`. The allowed record names the list's tenant and count (action 129) or the get's
//!   owner tenant, read from the 200 it answers, and namespace (action 130).
//! - **(S3.6 slice 1a) The tenant create.** `tenants.create` (`POST /v1/tenants`, also [`is_system_grant_row`]) is built
//!   the same way: `Acting::SystemGrant`, the chain `[System(cluster)]`, a tenant-home principal (any tenant's root
//!   included) `AUZ_DENIED` with nothing sent. Storage decides `mgmt:tenants.create` (super administrators only) on the
//!   System rows CP-019 locks in the create's own transaction, where the tenant and its root are written with its T2
//!   event; the agent asks no evaluate first.
//! - **(S3.6 slice 1b) The tenant namespace create.** `tenants.namespaces.create`
//!   (`POST /v1/tenants/{tenant_id}/namespaces`, also [`is_system_grant_row`]) is built the same way
//!   (`Acting::SystemGrant`, field 9 bound to the system actor, no evaluate first: CP-019 decides
//!   `mgmt:tenants.namespaces.create` on the System rows it locks in the create's own transaction), except its target:
//!   the path parameters must be exactly `tenant_id`, whose text must parse as a `tn_` ID and round-trip to the very
//!   text sent (anything else is the concealed not-found with nothing sent), and the chain is `[Tenant(the path's
//!   tenant)]`, never a body value. A tenant-home principal (its own tenant or another) is `AUZ_DENIED` with nothing
//!   sent, before the path is read.
//! - **Dispatch.** Then one `DISPATCH` to CP-023, a read: field 3 the cluster authority, field 4 the principal, field 14
//!   the state generation the `ALLOW` answered for, no idempotency binding, no `If-Match`, no body. CP-023's nested
//!   `metadata.dispatch` is relayed under the same inner-hop check as every cluster row.
//! - **(S5.8 slice 2) The write.** `system.ingress_groups.update` (`PUT S/ingress-groups/{ingress_group_id}`,
//!   [`is_system_write_row`]) takes the checks above (no query), then the row's own refusals before storage is asked
//!   ([`super::outer_request_acting`] with `Acting::SystemRow`): a body over 16384 bytes is 413; no `If-Match` is 428
//!   `ERR_PRECONDITION_REQUIRED` with nothing sent, `"0"` or `"r0"` is create-only (field 5 `0`), `"r<n>"` replaces at
//!   record revision `n`, any other tag 412; no `Idempotency-Key` is 400 `ERR_IDEMPOTENCY_KEY_REQUIRED`; field 9 binds the
//!   system actor, the exact `If-Match` and the body. Then storage's evaluate for `mgmt:system.ingress_groups.write`
//!   (nv-stx7's ruling (a): `system.infrastructure-admin` only), refused and re-resolved as above, except that a
//!   second `STALE` is 409 `AUZ_POLICY_CHANGED` (a mutation, as the tenant limits change). The decision is the edge
//!   gate: storage evaluates again and seals its allow on the granting binding, and CP-019 locks that binding and the
//!   principal in the write's own transaction. Field 14 is the generation the `ALLOW` answered for.
//! - **(SEAM-06 §3.15.5) The time policy.** `system.time_policy.get` (`GET S/time-policy`) and
//!   `system.time_policy.update` (`PATCH S/time-policy`) are System rows with no path parameter (any is 501, as above)
//!   and no query. The read is decided as the ingress-group read, for `mgmt:system.time_policy.read`; the change as
//!   the ingress-group write (body bound, `If-Match` required: none is 428, `"0"`/`"r0"` expects no policy, `"r<n>"`
//!   generation `n`; `Idempotency-Key` required), for `mgmt:system.time_policy.update`, which only `system.super-admin`
//!   holds (nv-stx7's ruling: time policy is trust, not infrastructure). Storage evaluates the change again, enforces
//!   the NTS-only, two-operator bar (422) and CP-019 compares the generation (412) in the change's own transaction.

use nv_stx_auth::catalogue::{
    ACTION_NAMESPACES_GET, ACTION_SYSTEM_INGRESS_GROUPS_READ, ACTION_SYSTEM_INGRESS_GROUPS_WRITE,
    ACTION_SYSTEM_TIME_POLICY_READ, ACTION_SYSTEM_TIME_POLICY_UPDATE, ACTION_TENANT_LIMITS_UPDATE,
    ACTION_TENANT_NAMESPACES_LIST, ACTION_TENANTS_BILLING_ADJUSTMENTS_CREATE,
    ACTION_TENANTS_BILLING_ADJUSTMENTS_GET, ACTION_TENANTS_BILLING_CREDIT_NOTES_CREATE,
    ACTION_TENANTS_BILLING_CREDIT_NOTES_GET, ACTION_TENANTS_BILLING_INVOICES_CREATE,
    ACTION_TENANTS_BILLING_INVOICES_DISCARD, ACTION_TENANTS_BILLING_INVOICES_FINALIZE,
    ACTION_TENANTS_BILLING_INVOICES_GET, ACTION_TENANTS_BILLING_PAYMENT_RECORDS_CREATE,
    ACTION_TENANTS_BILLING_PAYMENT_RECORDS_GET, ACTION_TENANTS_BILLING_RECONCILIATIONS_ACCEPT,
    ACTION_TENANTS_BILLING_RECONCILIATIONS_CREATE, ACTION_TENANTS_BILLING_RECONCILIATIONS_GET,
    ACTION_TENANTS_GET, ACTION_TENANTS_LIST, ACTION_TENANTS_USERS_CREATE,
    ACTION_TENANTS_USERS_CREDENTIAL_RESETS_CREATE, ACTION_TENANTS_USERS_S3_CREDENTIALS_CREATE,
    ACTION_TENANTS_USERS_S3_CREDENTIALS_REVOKE,
};
use nv_stx_mgmt_api::dispatch::{ParamsField, PathParam};
use nv_stx_types::action::ActionId;
use nv_stx_types::id::{IngressGroupId, NamespaceId};

use super::super::cluster_session::evaluate::{self, SystemPermit, SystemRefused};
use super::super::system_read_audit::{self as read_audit, Denial, ReadOutcome, SystemRead};
use super::*;

/// `GET S/ingress-groups/{ingress_group_id}` (CP-023's `ingress_groups::OP_GET`).
pub(crate) const OP_GET: &str = "system.ingress_groups.get";
/// `GET S/ingress-groups/{ingress_group_id}/frontend-config?frontend=<fe>` (CP-023's
/// `ingress_groups::OP_FRONTEND_CONFIG`).
pub(crate) const OP_FRONTEND_CONFIG: &str = "system.ingress_groups.frontend_config";
/// (S5.8 slice 2) `PUT S/ingress-groups/{ingress_group_id}` (CP-023's `ingress_groups::OP_UPDATE`).
pub(crate) const OP_UPDATE: &str = "system.ingress_groups.update";
/// (SEAM-06 §3.15.5) `GET S/time-policy` (CP-023's `time_policy::OP_GET`).
pub(crate) const OP_TIME_POLICY_GET: &str = "system.time_policy.get";
/// (SEAM-06 §3.15.5) `PATCH S/time-policy` (CP-023's `time_policy::OP_UPDATE`).
pub(crate) const OP_TIME_POLICY_UPDATE: &str = "system.time_policy.update";
/// The System rows' one path parameter (CP-023's `PARAM_INGRESS_GROUP_ID`).
pub(crate) const PARAM_INGRESS_GROUP_ID: &str = "ingress_group_id";
/// `frontend_config`'s one query parameter (CP-023's `QUERY_FRONTEND`).
pub(crate) const QUERY_FRONTEND: &str = "frontend";

/// A System row's query schema (the registry row's `openapi.query`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QueryRule {
    /// No query parameter.
    Empty,
    /// Exactly `frontend=<Token>` (SEAM-12 `Token`: 1-32 bytes, `^[a-z][a-z0-9_-]{0,31}$`).
    Frontend,
}

/// The query rule of a System row, `None` for any other row.
fn query_rule(operation: &str) -> Option<QueryRule> {
    match operation {
        OP_GET | OP_UPDATE | OP_TIME_POLICY_GET | OP_TIME_POLICY_UPDATE => Some(QueryRule::Empty),
        OP_FRONTEND_CONFIG => Some(QueryRule::Frontend),
        _ => None,
    }
}

/// Whether `row` is a System row this module serves.
pub(crate) fn is_system_row(row: &RouteSpec) -> bool {
    query_rule(row.operation.0).is_some()
}

/// (S5.8 slice 2) Whether `row` is a System row that writes (module docs, "The write").
pub(crate) fn is_system_write_row(row: &RouteSpec) -> bool {
    matches!(row.operation.0, OP_UPDATE | OP_TIME_POLICY_UPDATE)
}

/// The SEAM-14 action storage decides a System row by (module docs, "Authorization", "The time policy").
fn system_action(operation: &str) -> &'static str {
    match operation {
        OP_TIME_POLICY_GET => ACTION_SYSTEM_TIME_POLICY_READ,
        OP_TIME_POLICY_UPDATE => ACTION_SYSTEM_TIME_POLICY_UPDATE,
        OP_UPDATE => ACTION_SYSTEM_INGRESS_GROUPS_WRITE,
        _ => ACTION_SYSTEM_INGRESS_GROUPS_READ,
    }
}

/// `PATCH T/limits` (CP-023's `limits::OP_TENANT_UPDATE`): the one tenant row a system principal acts on (S4.2-B).
pub(crate) const OP_TENANT_LIMITS_UPDATE: &str = "tenants.limits.update";

/// (S3.6 slice 2) `POST T/users` (CP-023's `tenant_users::OPERATION`): a tenant user and its first S3 key.
pub(crate) const OP_TENANT_USERS_CREATE: &str = "tenants.users.create";

/// (S3.6 slice 3) `POST T/users/{user_id}/s3-credentials` (CP-023's `tenant_user_credentials::OPERATION`): one more S3
/// key of an existing tenant user, whose ID rides as path parameter [`PARAM_USER_ID`].
pub(crate) const OP_TENANT_USERS_S3_CREDENTIALS_CREATE: &str =
    "tenants.users.s3_credentials.create";

/// (S3.6 slice 3) The user row's one path parameter below the tenant (CP-023's `tenant_user_credentials::PARAM_USER_ID`).
pub(crate) const PARAM_USER_ID: &str = "user_id";

/// (S3.6 slice 4) `POST T/users/{user_id}/s3-credentials/{credential_id}/revoke` (CP-023's
/// `tenant_user_credential_revoke::OPERATION`): the revoke of one S3 key of a tenant user, whose user and credential IDs
/// ride as path parameters [`PARAM_USER_ID`] and [`PARAM_CREDENTIAL_ID`].
pub(crate) const OP_TENANT_USERS_S3_CREDENTIALS_REVOKE: &str =
    "tenants.users.s3_credentials.revoke";

/// (S4.10 P2 (b)) `POST T/users/{user_id}/credential-resets` (CP-023's `credential_reset_issue::OPERATION`): a one-time
/// credential reset of a tenant user (a root's first login included), whose ID rides as path parameter
/// [`PARAM_USER_ID`]. A system principal's tenant row, as the S3 key's: storage evaluates the row's action first, and
/// CP-019 decides the super administrator again on the System rows it locks in the issue's own transaction. The 201
/// holds the token: the agent relays it once and never logs a body.
pub(crate) const OP_TENANT_USERS_CREDENTIAL_RESETS_CREATE: &str =
    "tenants.users.credential_resets.create";

/// (S3.6 slice 4) The credential row's path parameter below the user (CP-023's
/// `tenant_user_credential_revoke::PARAM_CREDENTIAL_ID`).
pub(crate) const PARAM_CREDENTIAL_ID: &str = "credential_id";

/// Whether `row` is a tenant row a system principal acts on (module docs, "The tenant limits change" and "The tenant
/// user create").
pub(crate) fn is_system_tenant_row(row: &RouteSpec) -> bool {
    system_tenant_action(row).is_some()
}

/// The System action storage evaluates for a tenant row a system principal acts on, `None` for any other row.
fn system_tenant_action(row: &RouteSpec) -> Option<&'static str> {
    match row.operation.0 {
        OP_TENANT_LIMITS_UPDATE => Some(ACTION_TENANT_LIMITS_UPDATE),
        OP_TENANT_USERS_CREATE => Some(ACTION_TENANTS_USERS_CREATE),
        OP_TENANT_USERS_S3_CREDENTIALS_CREATE => Some(ACTION_TENANTS_USERS_S3_CREDENTIALS_CREATE),
        OP_TENANT_USERS_S3_CREDENTIALS_REVOKE => Some(ACTION_TENANTS_USERS_S3_CREDENTIALS_REVOKE),
        // SEAM-14 INV-AUZ-17: (S4.10 P2 (b)) a credential reset is a super administrator's only
        OP_TENANT_USERS_CREDENTIAL_RESETS_CREATE => {
            Some(ACTION_TENANTS_USERS_CREDENTIAL_RESETS_CREATE)
        }
        // SEAM-14 INV-AUZ-17: (S4.20 P3, the XO's tenancy ruling of 23 November 2026) a tenant's invoices are a super
        // administrator's only: no tenant-home principal reaches them (`outer_request_acting`), and storage's System
        // evaluate allows these actions to `system.super-admin` alone
        OP_TENANT_BILLING_INVOICES_CREATE => Some(ACTION_TENANTS_BILLING_INVOICES_CREATE),
        OP_TENANT_BILLING_INVOICES_GET => Some(ACTION_TENANTS_BILLING_INVOICES_GET),
        OP_TENANT_BILLING_INVOICES_FINALIZE => Some(ACTION_TENANTS_BILLING_INVOICES_FINALIZE),
        // SEAM-14 INV-AUZ-17: (S4.20 P4b1) a draft's discard the same: `system.super-admin` alone
        OP_TENANT_BILLING_INVOICES_DISCARD => Some(ACTION_TENANTS_BILLING_INVOICES_DISCARD),
        // SEAM-14 INV-AUZ-17: (S4.20 P4a) credit notes and payment records the same: `system.super-admin` alone
        OP_TENANT_BILLING_CREDIT_NOTES_CREATE => Some(ACTION_TENANTS_BILLING_CREDIT_NOTES_CREATE),
        OP_TENANT_BILLING_CREDIT_NOTES_GET => Some(ACTION_TENANTS_BILLING_CREDIT_NOTES_GET),
        OP_TENANT_BILLING_PAYMENT_RECORDS_CREATE => {
            Some(ACTION_TENANTS_BILLING_PAYMENT_RECORDS_CREATE)
        }
        OP_TENANT_BILLING_PAYMENT_RECORDS_GET => Some(ACTION_TENANTS_BILLING_PAYMENT_RECORDS_GET),
        // SEAM-14 INV-AUZ-17: (S4.20 P4b2) a draft's adjustments and the usage reconciliations the same
        OP_TENANT_BILLING_ADJUSTMENTS_CREATE => Some(ACTION_TENANTS_BILLING_ADJUSTMENTS_CREATE),
        OP_TENANT_BILLING_ADJUSTMENTS_GET => Some(ACTION_TENANTS_BILLING_ADJUSTMENTS_GET),
        OP_TENANT_BILLING_RECONCILIATIONS_CREATE => {
            Some(ACTION_TENANTS_BILLING_RECONCILIATIONS_CREATE)
        }
        OP_TENANT_BILLING_RECONCILIATIONS_GET => Some(ACTION_TENANTS_BILLING_RECONCILIATIONS_GET),
        OP_TENANT_BILLING_RECONCILIATIONS_ACCEPT => {
            Some(ACTION_TENANTS_BILLING_RECONCILIATIONS_ACCEPT)
        }
        _ => None,
    }
}

/// (S4.20 P3) `POST T/billing/invoices` (CP-023's `invoice_route::CREATE_OPERATION`): a namespace's draft invoice; the
/// agent lends it one InvoiceId ([`super::ROUTE_LEND`]).
pub(crate) const OP_TENANT_BILLING_INVOICES_CREATE: &str = "tenants.billing.invoices.create";
/// (S4.20 P3) `GET T/billing/invoices/{invoice_id}` (CP-023's `invoice_route::GET_OPERATION`).
pub(crate) const OP_TENANT_BILLING_INVOICES_GET: &str = "tenants.billing.invoices.get";
/// (S4.20 P3) `POST T/billing/invoices/{invoice_id}/finalize` (CP-023's `invoice_route::FINALIZE_OPERATION`).
pub(crate) const OP_TENANT_BILLING_INVOICES_FINALIZE: &str = "tenants.billing.invoices.finalize";
/// (S4.20 P4b1) `POST T/billing/invoices/{invoice_id}/discard` (CP-023's `invoice_route::DISCARD_OPERATION`).
pub(crate) const OP_TENANT_BILLING_INVOICES_DISCARD: &str = "tenants.billing.invoices.discard";
/// (S4.20 P3) The invoice rows' path parameter below the tenant (CP-023's `invoice_route::PARAM_INVOICE_ID`).
pub(crate) const PARAM_INVOICE_ID: &str = "invoice_id";
/// (S4.20 P4b1) The invoice get's optional query word: the page of its lines (CP-023's `invoice_route::QUERY_PAGE`).
pub(crate) const QUERY_PAGE: &str = "page";

/// (S4.20 P3) Whether `row` is one of the four invoice rows ((S4.20 P4b1) the discard included).
pub(crate) fn is_invoice_row(row: &RouteSpec) -> bool {
    matches!(
        row.operation.0,
        OP_TENANT_BILLING_INVOICES_CREATE
            | OP_TENANT_BILLING_INVOICES_GET
            | OP_TENANT_BILLING_INVOICES_FINALIZE
            | OP_TENANT_BILLING_INVOICES_DISCARD
    )
}

/// (S4.20 P4a) `POST T/billing/credit-notes` (CP-023's `document_route::CREDIT_NOTE_CREATE`): a credit note against a
/// finalized invoice; the agent lends it three CreditNoteIds, one per retry attempt ([`super::ROUTE_LEND`]).
pub(crate) const OP_TENANT_BILLING_CREDIT_NOTES_CREATE: &str =
    "tenants.billing.credit_notes.create";
/// (S4.20 P4a) `GET T/billing/credit-notes/{credit_note_id}`.
pub(crate) const OP_TENANT_BILLING_CREDIT_NOTES_GET: &str = "tenants.billing.credit_notes.get";
/// (S4.20 P4a) `POST T/billing/payment-records` (CP-023's `document_route::PAYMENT_CREATE`); one lent PaymentRecordId.
pub(crate) const OP_TENANT_BILLING_PAYMENT_RECORDS_CREATE: &str =
    "tenants.billing.payment_records.create";
/// (S4.20 P4a) `GET T/billing/payment-records/{payment_record_id}`.
pub(crate) const OP_TENANT_BILLING_PAYMENT_RECORDS_GET: &str =
    "tenants.billing.payment_records.get";
/// (S4.20 P4a) The credit-note get's path parameter below the tenant.
pub(crate) const PARAM_CREDIT_NOTE_ID: &str = "credit_note_id";
/// (S4.20 P4a) The payment-record get's path parameter below the tenant.
pub(crate) const PARAM_PAYMENT_RECORD_ID: &str = "payment_record_id";
/// (S4.20 P4b2) `POST T/billing/adjustments` (CP-023's `adjustment_route::ADJUSTMENT_CREATE`): an adjustment of a draft
/// invoice; the agent lends it one AdjustmentId ([`super::ROUTE_LEND`]).
pub(crate) const OP_TENANT_BILLING_ADJUSTMENTS_CREATE: &str = "tenants.billing.adjustments.create";
/// (S4.20 P4b2) `GET T/billing/adjustments/{adjustment_id}`.
pub(crate) const OP_TENANT_BILLING_ADJUSTMENTS_GET: &str = "tenants.billing.adjustments.get";
/// (S4.20 P4b2) `POST T/billing/reconciliations` (CP-023's `reconcile_route::RECONCILIATION_CREATE`); one lent
/// ReconciliationId.
pub(crate) const OP_TENANT_BILLING_RECONCILIATIONS_CREATE: &str =
    "tenants.billing.reconciliations.create";
/// (S4.20 P4b2) `GET T/billing/reconciliations/{reconciliation_id}`.
pub(crate) const OP_TENANT_BILLING_RECONCILIATIONS_GET: &str =
    "tenants.billing.reconciliations.get";
/// (S4.20 P4b2) `POST T/billing/reconciliations/{reconciliation_id}/accept`; sixteen lent UsageCorrectionIds.
pub(crate) const OP_TENANT_BILLING_RECONCILIATIONS_ACCEPT: &str =
    "tenants.billing.reconciliations.accept";
/// (S4.20 P4b2) The adjustment get's path parameter below the tenant.
pub(crate) const PARAM_ADJUSTMENT_ID: &str = "adjustment_id";
/// (S4.20 P4b2) The reconciliation rows' path parameter below the tenant.
pub(crate) const PARAM_RECONCILIATION_ID: &str = "reconciliation_id";

/// (S4.20 P4a) Whether `row` is one of the billing rows a super administrator alone acts on (the invoices, the credit
/// notes and the payment records, (S4.20 P4b2) the adjustments and the reconciliations): each chains `[tenant,
/// namespace]`.
pub(crate) fn is_billing_row(row: &RouteSpec) -> bool {
    is_invoice_row(row)
        || matches!(
            row.operation.0,
            OP_TENANT_BILLING_CREDIT_NOTES_CREATE
                | OP_TENANT_BILLING_CREDIT_NOTES_GET
                | OP_TENANT_BILLING_PAYMENT_RECORDS_CREATE
                | OP_TENANT_BILLING_PAYMENT_RECORDS_GET
                | OP_TENANT_BILLING_ADJUSTMENTS_CREATE
                | OP_TENANT_BILLING_ADJUSTMENTS_GET
                | OP_TENANT_BILLING_RECONCILIATIONS_CREATE
                | OP_TENANT_BILLING_RECONCILIATIONS_GET
                | OP_TENANT_BILLING_RECONCILIATIONS_ACCEPT
        )
}

/// (S4.20 P4a) Whether billing `row` is a create (no resource ID in its path; its namespace in the body).
pub(crate) fn is_billing_create(row: &RouteSpec) -> bool {
    matches!(
        row.operation.0,
        OP_TENANT_BILLING_INVOICES_CREATE
            | OP_TENANT_BILLING_CREDIT_NOTES_CREATE
            | OP_TENANT_BILLING_PAYMENT_RECORDS_CREATE
            | OP_TENANT_BILLING_ADJUSTMENTS_CREATE
            | OP_TENANT_BILLING_RECONCILIATIONS_CREATE
    )
}

/// `POST S/role-bindings` (CP-023's `system_role_bindings::OPERATION`): the System super-admin grant (S4.2-C).
pub(crate) const OP_SYSTEM_ROLE_BINDINGS_CREATE: &str = "system.role_bindings.create";

/// `POST /v1/tenants` (CP-023's `tenant_create::OPERATION`): a super administrator's tenant create (S3.6 slice 1a).
pub(crate) const OP_TENANTS_CREATE: &str = "tenants.create";

/// `POST /v1/tenants/{tenant_id}/namespaces` (CP-023's `tenant_namespace_create::OPERATION`): a super administrator's
/// namespace create in the path's tenant (S3.6 slice 1b).
pub(crate) const OP_TENANTS_NAMESPACES_CREATE: &str = "tenants.namespaces.create";

/// Whether `row` is a System row a system principal writes and CP-019 alone decides (module docs, "The System
/// super-admin grant", "The tenant create" and "The tenant namespace create").
pub(crate) fn is_system_grant_row(row: &RouteSpec) -> bool {
    matches!(
        row.operation.0,
        OP_SYSTEM_ROLE_BINDINGS_CREATE | OP_TENANTS_CREATE | OP_TENANTS_NAMESPACES_CREATE
    )
}

/// `GET /v1/tenants/{tenant_id}` and `GET /v1/tenants` (CP-023's `tenants::GET_OPERATION` / `LIST_OPERATION`): a
/// system principal's tenant reads (S4.19 T1 slice 5, module docs "The system tenant reads").
pub(crate) const OP_TENANTS_GET: &str = "tenants.get";
pub(crate) const OP_TENANTS_LIST: &str = "tenants.list";
/// The get's path parameter (CP-023's `tenants::PARAM_TENANT_ID`).
pub(crate) const PARAM_TENANT_ID: &str = "tenant_id";

/// (S4.19 T1 slice 6) `GET /v1/tenants/{tenant_id}/namespaces` and `GET /v1/namespaces/{namespace_id}` (CP-023's
/// `tenant_namespaces::LIST_OPERATION` / `GET_OPERATION`): a system principal's namespace reads (module docs, "The system
/// namespace reads").
pub(crate) const OP_TENANT_NAMESPACES_LIST: &str = "tenants.namespaces.list";
pub(crate) const OP_NAMESPACES_GET: &str = "namespaces.get";
/// The namespace get's path parameter (CP-023's `tenant_namespaces::PARAM_NAMESPACE_ID`).
pub(crate) const PARAM_NAMESPACE_ID: &str = "namespace_id";

/// Whether `row` is one of the system tenant reads (module docs, "The system tenant reads"), or (S4.19 T1 slice 6) one
/// of the system namespace reads ("The system namespace reads").
pub(crate) fn is_system_tenants_row(row: &RouteSpec) -> bool {
    system_read_route(row).is_some()
}

/// What the path parameter of a system read names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Named {
    Tenant,
    Namespace,
}

/// One system read route: the decision's action, the record's action, the path parameter it reads after the decision
/// (and what it names), and the array its 200 lists (`None`: a get).
#[derive(Clone, Copy, Debug)]
struct SystemReadRoute {
    action: &'static str,
    audit_action: u32,
    param: Option<(&'static str, Named)>,
    listed: Option<&'static str>,
}

/// The system read `row` is, if it is one (a closed set: SEAM-14 §3.22's `SYSTEM_TENANT_READ_ACTIONS`).
fn system_read_route(row: &RouteSpec) -> Option<SystemReadRoute> {
    let (action, audit_action, param, listed) = match row.operation.0 {
        OP_TENANTS_GET => (
            ACTION_TENANTS_GET,
            read_audit::ACTION_TENANTS_GET,
            Some((PARAM_TENANT_ID, Named::Tenant)),
            None,
        ),
        OP_TENANTS_LIST => (
            ACTION_TENANTS_LIST,
            read_audit::ACTION_TENANTS_LIST,
            None,
            Some("tenants"),
        ),
        OP_TENANT_NAMESPACES_LIST => (
            ACTION_TENANT_NAMESPACES_LIST,
            read_audit::ACTION_TENANTS_NAMESPACES_LIST,
            Some((PARAM_TENANT_ID, Named::Tenant)),
            Some("namespaces"),
        ),
        OP_NAMESPACES_GET => (
            ACTION_NAMESPACES_GET,
            read_audit::ACTION_NAMESPACES_GET,
            Some((PARAM_NAMESPACE_ID, Named::Namespace)),
            None,
        ),
        _ => return None,
    };
    Some(SystemReadRoute {
        action,
        audit_action,
        param,
        listed,
    })
}

/// The canonical ID `text` names as `named`, its 16 bytes; `None` for text that does not parse or not canonically.
fn canonical_id(named: Named, text: &str) -> Option<[u8; 16]> {
    match named {
        Named::Tenant => TenantId::parse_text(text)
            .ok()
            .filter(|t| t.to_text() == text)
            .map(|t| *t.as_bytes()),
        Named::Namespace => NamespaceId::parse_text(text)
            .ok()
            .filter(|n| n.to_text() == text)
            .map(|n| *n.as_bytes()),
    }
}

/// What a System request checked before anything is sent.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SystemCall {
    /// The `[System]` target: the session's cluster.
    pub(crate) cluster: nv_stx_types::id::ClusterId,
    /// Field 6.
    pub(crate) path_params: Vec<PathParam>,
    /// Field 7.
    pub(crate) query: Vec<PathParam>,
}

/// The query string's parameters checked against `rule` (module docs, "Params").
fn query_params(raw: Option<&str>, rule: QueryRule) -> Result<Vec<PathParam>, Refused> {
    let invalid = || Refused::Field(ParamsField::Query.path());
    let mut out = Vec::new();
    for seg in raw
        .filter(|q| !q.is_empty())
        .into_iter()
        .flat_map(|q| q.split('&'))
    {
        // never more than the field's bound is collected, whatever the query holds
        if out.len() >= dispatch::MAX_PARAMS {
            return Err(invalid());
        }
        let (name, value) = seg.split_once('=').ok_or_else(invalid)?;
        out.push(PathParam {
            name: name.to_owned(),
            value: value.to_owned(),
        });
    }
    let ok = match rule {
        QueryRule::Empty => out.is_empty(),
        QueryRule::Frontend => matches!(
            out.as_slice(),
            [p] if p.name == QUERY_FRONTEND && nv_stx_net::haproxy::Token::new(&p.value).is_some()
        ),
    };
    if ok { Ok(out) } else { Err(invalid()) }
}

/// The checks of a System row before anything is sent (module docs: who, target, params).
///
/// # Errors
/// [`Refused`]: 412 (several `If-Match`), 421, `AUZ_DENIED`, the concealed not-found, 501, `MGT_FIELD_INVALID`.
pub(crate) fn system_call(
    session: &VerifiedClusterSession,
    input: &RouteInput<'_>,
) -> Result<SystemCall, Refused> {
    let rule = query_rule(input.row.operation.0).ok_or(Refused::Code(err::ERR_FEATURE_PLANNED))?;
    // SEAM-17 INV-MGT-11: several tags are 412 on every row; the row has no revision rule, so a single one is not read
    if input.if_match.is_err() {
        return Err(Refused::Code(err::ERR_REVISION_CONFLICT));
    }
    // SEAM-17 INV-MGT-03: a session of the other authority is misdirected (the established 421)
    let Audience::ClusterMgmt(cluster) = session.audience else {
        tracing::info!("cluster dispatch: a non-cluster session on a system row; misdirected");
        return Err(Refused::Code(nv_stx_errors::mgt::MGT_AUTHORITY_MISMATCH));
    };
    // SEAM-14 INV-AUZ-17: the cluster's system scope is never a tenant's (nv-stx3's ruling: system principals only)
    if session.principal_home != PrincipalHome::System {
        tracing::info!(
            cause = "tenant_principal",
            code = %auz::AUZ_DENIED,
            "cluster dispatch: a tenant principal on a system row; refused"
        );
        return Err(Refused::Code(auz::AUZ_DENIED));
    }
    // SEAM-17 INV-MGT-34: (SEAM-06 §3.15.5) the time-policy rows take no path parameter; any is planned, never ignored
    if matches!(
        input.row.operation.0,
        OP_TIME_POLICY_GET | OP_TIME_POLICY_UPDATE
    ) {
        if !input.params.is_empty() {
            return Err(Refused::Code(err::ERR_FEATURE_PLANNED));
        }
        let query = query_params(input.query, rule)?;
        dispatch::check_params(&[], &query).map_err(|f| Refused::Field(f.path()))?;
        return Ok(SystemCall {
            cluster,
            path_params: Vec::new(),
            query,
        });
    }
    // SEAM-17 INV-MGT-34: exactly the group's ID; any other path parameter is planned, never ignored
    let group = match input.params {
        [(PARAM_INGRESS_GROUP_ID, text)] => IngressGroupId::parse_text(text)
            .ok()
            .filter(|g| g.to_text() == *text)
            // SEAM-20 INV-ERR-06: an unparseable or non-canonical ID answers as an unknown group does
            .ok_or(Refused::Code(err::ERR_CONCEALED_NOT_FOUND))?,
        _ => return Err(Refused::Code(err::ERR_FEATURE_PLANNED)),
    };
    let path_params = vec![PathParam {
        name: PARAM_INGRESS_GROUP_ID.to_owned(),
        value: group.to_text(),
    }];
    let query = query_params(input.query, rule)?;
    dispatch::check_params(&path_params, &query).map_err(|f| Refused::Field(f.path()))?;
    Ok(SystemCall {
        cluster,
        path_params,
        query,
    })
}

impl ClusterDispatch {
    /// A System row for the verified `session` (module docs); `reresolve` verifies the session again after a `STALE`.
    ///
    /// # Errors
    /// [`Refused`].
    pub(super) fn run_system(
        &self,
        session: &VerifiedClusterSession,
        reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
        input: &RouteInput<'_>,
        request: &RequestId,
    ) -> Result<Routed, Refused> {
        let call = system_call(session, input)?;
        if is_system_write_row(input.row) {
            return self.run_system_write(session, reresolve, input, request, call);
        }
        let permit = self.system_permit(
            session,
            reresolve,
            system_action(input.row.operation.0),
            call.cluster,
            request,
            // SEAM-14 INV-AUZ-22: (nv-stx7's owner ruling, 18 November 2026) a second STALE follows a re-resolve that
            // validated the token again: a generation race, 409 AUZ_POLICY_CHANGED, never the token's 401
            Refused::Code(auz::AUZ_POLICY_CHANGED),
        )?;
        tracing::debug!(
            snapshot_ts = permit.snapshot_ts(),
            "cluster dispatch: storage allowed the system row; dispatching to CP-023"
        );
        let authority = AuthorityScope::Cluster(call.cluster);
        let generation = CredentialGeneration::new(CLUSTER_SESSION_CREDENTIAL_GENERATION)
            .ok_or(Refused::Code(err::ERR_INTERNAL))?;
        let principal = PrincipalContext {
            principal: session.principal_id,
            kind: session.principal_kind,
            home: session.principal_home,
            credential: CredentialRef {
                id: session.session_id,
                generation,
            },
            authority,
        };
        let outer = DispatchRequest {
            request_id: request.as_bytes().to_vec(),
            operation: input.row.operation.0.to_owned(),
            target_chain: vec![ScopeRef {
                kind: ScopeKind::System as i32,
                id: call.cluster.as_bytes().to_vec(),
            }],
            authority: Some(dispatch::AuthorityScope::from_domain(&authority)),
            principal: Some(dispatch::PrincipalContext::from_domain(&principal)),
            if_match: None,
            idempotency: None,
            body: Vec::new(),
            // the agent has no wall clock (XO ruling TT-A1): the handler's and storage's own caps bound it
            deadline_unix_ms: DEADLINE_NO_WALL_CLOCK,
            development_epoch: self.development_epoch(),
            principal_state_generation: permit.principal_state_generation(),
            path_params: call.path_params,
            query: call.query,
            // S4.14: the KMS hop rides only on the namespace key routes (keys_dispatch), never on a System row
            kms_admin: None,
            lent_ids: Vec::new(),
        };
        if dispatch::check_request(&outer).is_err() {
            tracing::error!(
                "cluster dispatch: the system row's dispatch breaks its own schema; refused"
            );
            return Err(Refused::Code(err::ERR_INTERNAL));
        }
        self.send(session, input.row, &outer)
    }
}

impl ClusterDispatch {
    /// (S5.8 slice 2) A System write row for the verified `session` (module docs, "The write"), after `call`'s checks.
    ///
    /// # Errors
    /// [`Refused`].
    fn run_system_write(
        &self,
        session: &VerifiedClusterSession,
        reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
        input: &RouteInput<'_>,
        request: &RequestId,
        call: SystemCall,
    ) -> Result<Routed, Refused> {
        // the row's own refusals (body bound, If-Match, key) before storage is asked
        let mut outer = outer_request_acting(
            session,
            input,
            request,
            self.development_epoch(),
            Acting::SystemRow,
        )?;
        let permit = self.system_permit(
            session,
            reresolve,
            system_action(input.row.operation.0),
            call.cluster,
            request,
            // a mutation: the principal moved under the write is 409 AUZ_POLICY_CHANGED, retried fresh
            Refused::Code(auz::AUZ_POLICY_CHANGED),
        )?;
        tracing::debug!(
            snapshot_ts = permit.snapshot_ts(),
            "cluster dispatch: storage allowed the system write; dispatching to CP-023"
        );
        outer.path_params = call.path_params;
        outer.query = call.query;
        // field 14: the generation the ALLOW answered for (the re-resolved session's after a STALE)
        outer.principal_state_generation = permit.principal_state_generation();
        if dispatch::check_request(&outer).is_err() {
            tracing::error!(
                "cluster dispatch: the system write's dispatch breaks its own schema; refused"
            );
            return Err(Refused::Code(err::ERR_INTERNAL));
        }
        self.send(session, input.row, &outer)
    }

    /// Storage's System decision for `action` over `[System(cluster)]` (module docs, "Authorization"); a second
    /// `STALE` is answered `stale`.
    ///
    /// # Errors
    /// [`Refused`]: `AUZ_DENIED` for `CONCEALED`, `stale`, a session refusal's 401, a 503.
    fn system_permit(
        &self,
        session: &VerifiedClusterSession,
        reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
        action: &str,
        cluster: nv_stx_types::id::ClusterId,
        request: &RequestId,
        stale: Refused,
    ) -> Result<SystemPermit, Refused> {
        let action: ActionId = action
            .parse()
            .map_err(|_| Refused::Code(err::ERR_INTERNAL))?;
        // SEAM-14 INV-AUZ-22: only storage's explicit ALLOW, its echo checked, is permission; nothing goes to CP-023
        // before it
        match evaluate::authorize_system(
            &*self.storage,
            request,
            session,
            reresolve,
            &action,
            cluster,
        ) {
            Ok(p) => Ok(p),
            Err(SystemRefused::Concealed) => {
                // nv-stx7's addition (b): the client sees the tenant-principal deny byte for byte; the cause stays here
                tracing::info!(
                    cause = "evaluate_concealed",
                    evaluate_outcome = "CONCEALED",
                    action = %action.as_str(),
                    code = %auz::AUZ_DENIED,
                    "cluster dispatch: storage refused the system row; answered as the deny"
                );
                Err(Refused::Code(auz::AUZ_DENIED))
            }
            Err(SystemRefused::Stale) => {
                tracing::info!(
                    action = %action.as_str(),
                    "cluster dispatch: the principal moved twice during the system decision"
                );
                Err(stale)
            }
            Err(SystemRefused::Code(code)) if is_session_refusal(code) => {
                Err(Refused::Unauthenticated(code))
            }
            Err(SystemRefused::Code(code)) => Err(Refused::Code(code)),
        }
    }

    /// (S4.2-B) The tenant limits change for a system-principal `session` (module docs, "The tenant limits change");
    /// `reresolve` verifies the session again after a `STALE`.
    ///
    /// # Errors
    /// [`Refused`].
    pub(super) fn run_system_on_tenant(
        &self,
        session: &VerifiedClusterSession,
        reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
        input: &RouteInput<'_>,
        request: &RequestId,
    ) -> Result<Routed, Refused> {
        // the tenant row's own refusals (If-Match, key, body, the path's tenant) before storage is asked
        let mut outer = outer_request_acting(
            session,
            input,
            request,
            self.development_epoch(),
            Acting::SystemOnTenantRow,
        )?;
        let Audience::ClusterMgmt(cluster) = session.audience else {
            return Err(Refused::Code(auz::AUZ_DENIED));
        };
        // the row's own System action (never chosen by the request)
        let Some(action) = system_tenant_action(input.row) else {
            return Err(Refused::Code(auz::AUZ_DENIED));
        };
        let permit = self.system_permit(
            session,
            reresolve,
            action,
            cluster,
            request,
            // (S4.2-B, nv-stx7's ruling F) the principal moved under the change: 409 AUZ_POLICY_CHANGED, retried fresh
            Refused::Code(auz::AUZ_POLICY_CHANGED),
        )?;
        tracing::debug!(
            snapshot_ts = permit.snapshot_ts(),
            action,
            "cluster dispatch: storage allowed the system principal's tenant row; dispatching to CP-023"
        );
        // field 14: the generation the ALLOW answered for (the re-resolved session's after a STALE)
        outer.principal_state_generation = permit.principal_state_generation();
        self.send(session, input.row, &outer)
    }
}

impl ClusterDispatch {
    /// (S4.19 task 1; SEAM-14 owner nv-stx7's condition 5) A system principal's tenant-scope read
    /// ([`super::TENANT_READS`], except `tenants.get` and `.list`, which are [`Self::system_tenants_read`]'s since S4.19
    /// T1 slice 5, and `tenants.namespaces.list` and `namespaces.get`, its since slice 6): storage's System evaluate for
    /// the row's action, then the answer; nothing is ever sent to CP-023. (S4.19 task 1 slice 2) For
    /// `namespaces.buckets.get` and `.list`: their namespace and bucket IDs are never read. (Slice 3) And for
    /// `tenants.users.get` and `.list`: their tenant and principal IDs are never read.
    ///
    /// - Storage's explicit `ALLOW`: `ERR_FEATURE_PLANNED` (501). No System role holds these Tenant-scope actions
    ///   (`rbac::system_permission`'s closed set holds only the tenant and namespace reads), so storage answers every
    ///   system principal `CONCEALED`.
    /// - `CONCEALED`: the system deny `AUZ_DENIED`, the same 403 a refused System row gets; never the concealed
    ///   not-found. `STALE` and `UNAVAILABLE` as [`Self::run_system`] answers them.
    /// - Several `If-Match` tags (412), a session of another audience and a restricted session (`AUZ_DENIED`) are refused
    ///   before storage is asked.
    pub(super) fn system_tenant_read(
        &self,
        session: &VerifiedClusterSession,
        reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
        input: &RouteInput<'_>,
        request: &RequestId,
    ) -> Refused {
        // SEAM-17 INV-MGT-11: several tags are 412 on every row; the row has no revision rule
        if input.if_match.is_err() {
            return Refused::Code(err::ERR_REVISION_CONFLICT);
        }
        let Audience::ClusterMgmt(cluster) = session.audience else {
            return Refused::Code(auz::AUZ_DENIED);
        };
        // nv-stx7's R6 (SEAM-14 §3.8 check 6): a restricted session's restriction never admits a product row
        if session.restriction != Restriction::None {
            return Refused::Code(auz::AUZ_DENIED);
        }
        // (S4.19 T1 slice 5) `tenants.get` and `.list` are [`Self::system_tenants_read`]'s, and (slice 6)
        // `tenants.namespaces.list` and `namespaces.get`
        let action = match input.row.operation.0 {
            // (S4.19 task 1 slice 2) the namespace bucket reads: the path's namespace and bucket IDs are never read
            "namespaces.buckets.get" => nv_stx_auth::catalogue::ACTION_NAMESPACE_BUCKETS_GET,
            "namespaces.buckets.list" => nv_stx_auth::catalogue::ACTION_NAMESPACE_BUCKETS_LIST,
            // (S4.19 task 1 slice 3) the tenant user reads: the path's tenant and principal IDs are never read
            "tenants.users.get" => nv_stx_auth::catalogue::ACTION_TENANT_USERS_GET,
            "tenants.users.list" => nv_stx_auth::catalogue::ACTION_TENANT_USERS_LIST,
            _ => return Refused::Code(err::ERR_INTERNAL),
        };
        let Ok(action) = action.parse::<ActionId>() else {
            return Refused::Code(err::ERR_INTERNAL);
        };
        // SEAM-14 INV-AUZ-22: only storage's explicit ALLOW, its echo checked, is permission
        match evaluate::authorize_system(
            &*self.storage,
            request,
            session,
            reresolve,
            &action,
            cluster,
        ) {
            Ok(_) => {
                // SEAM-17 INV-MGT-34: (nv-stx7's condition 5) the super administrator's answer is planned, never a 404
                tracing::info!(
                    action = %action.as_str(),
                    code = %err::ERR_FEATURE_PLANNED,
                    "cluster dispatch: an authorized system principal's tenant read; the system-scope scan is planned"
                );
                Refused::Code(err::ERR_FEATURE_PLANNED)
            }
            Err(SystemRefused::Concealed) => {
                tracing::info!(
                    cause = "evaluate_concealed",
                    action = %action.as_str(),
                    code = %auz::AUZ_DENIED,
                    "cluster dispatch: storage refused a system principal's tenant read; answered as the system deny"
                );
                Refused::Code(auz::AUZ_DENIED)
            }
            Err(SystemRefused::Stale) => {
                // a second STALE on a read: the session's 401, as the system reads' system_permit answers it
                tracing::info!(
                    action = %action.as_str(),
                    "cluster dispatch: the principal moved twice during a system principal's tenant read"
                );
                Refused::Unauthenticated(auz::AUZ_TOKEN_INVALID)
            }
            Err(SystemRefused::Code(code)) if is_session_refusal(code) => {
                Refused::Unauthenticated(code)
            }
            Err(SystemRefused::Code(code)) => Refused::Code(code),
        }
    }
}

impl ClusterDispatch {
    /// (S4.19 T1 slice 5) A system principal's `tenants.get` or `tenants.list` (module docs, "The system tenant
    /// reads"); (slice 6) and its `tenants.namespaces.list` or `namespaces.get` ("The system namespace reads").
    /// `reresolve` verifies the session again after a `STALE`.
    ///
    /// # Errors
    /// [`Refused`]: 412, the system deny `AUZ_DENIED`, a session refusal's 401, `MGT_FIELD_INVALID` for a query, the
    /// plain `AUZ_NOT_FOUND` for a malformed tenant or namespace ID, 503 (storage, or an allowed read's record not
    /// written).
    pub(super) fn system_tenants_read(
        &self,
        session: &VerifiedClusterSession,
        reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
        input: &RouteInput<'_>,
        request: &RequestId,
    ) -> Result<Routed, Refused> {
        let Some(route) = system_read_route(input.row) else {
            return Err(Refused::Code(err::ERR_INTERNAL));
        };
        let (action, audit_action) = (route.action, route.audit_action);
        let record = |outcome: ReadOutcome| SystemRead {
            principal: *session.principal_id.as_bytes(),
            session: *session.session_id.as_bytes(),
            action: audit_action,
            request_id: *request.as_bytes(),
            outcome,
        };
        // (SEAM-18, nv-stx3 as owner) every system deny of these reads is recorded with its real reason before the
        // answer; a record that is not written is logged and the deny still answered
        let deny = |why: Denial| -> Refused {
            tracing::info!(
                reason = ?why,
                action = %action,
                code = %auz::AUZ_DENIED,
                "cluster dispatch: a system tenant read refused"
            );
            if (self.system_read_audit)(&record(ReadOutcome::Denied(why))).is_err() {
                tracing::warn!("cluster dispatch: the system read's denied record was not written");
            }
            Refused::Code(auz::AUZ_DENIED)
        };
        // SEAM-17 INV-MGT-11: several tags are 412 on every row; the row has no revision rule
        if input.if_match.is_err() {
            return Err(Refused::Code(err::ERR_REVISION_CONFLICT));
        }
        // SEAM-17 INV-MGT-03: a session that is not the cluster's (a node-only caller) gets the system deny
        let Audience::ClusterMgmt(cluster) = session.audience else {
            return Err(deny(Denial::OtherAudience));
        };
        // nv-stx7's R6 (SEAM-14 §3.8 check 6): a restricted session's restriction never admits a product row
        if session.restriction != Restriction::None {
            return Err(deny(Denial::RestrictedSession));
        }
        // the routes take no query parameter: any query is refused, never ignored
        if input.query.is_some_and(|q| !q.is_empty()) {
            return Err(Refused::Field(ParamsField::Query.path()));
        }
        let parsed: ActionId = action
            .parse()
            .map_err(|_| Refused::Code(err::ERR_INTERNAL))?;
        // SEAM-14 INV-AUZ-22: only storage's explicit ALLOW, its echo checked, is permission; it runs before any tenant
        // row is read or anything is sent to CP-023
        let permit = match evaluate::authorize_system(
            &*self.storage,
            request,
            session,
            reresolve,
            &parsed,
            cluster,
        ) {
            Ok(p) => p,
            // nv-stx7's addition (b): the client sees the deny byte for byte; the cause stays in the log and the record
            Err(SystemRefused::Concealed) => return Err(deny(Denial::NoGrant)),
            // a re-resolved session no longer a system principal is the same deny
            Err(SystemRefused::Code(code)) if code == auz::AUZ_DENIED => {
                return Err(deny(Denial::NoGrant));
            }
            // (SEAM-14 §3.22, the stale session) a second STALE is the system deny
            Err(SystemRefused::Stale) => return Err(deny(Denial::StaleSession)),
            Err(SystemRefused::Code(code)) if is_session_refusal(code) => {
                return Err(Refused::Unauthenticated(code));
            }
            Err(SystemRefused::Code(code)) => return Err(Refused::Code(code)),
        };
        // only a binding grants a tenant read (the system root's implicit role holds none): an allow without one is a
        // broken answer, never served unaudited
        let Some(binding) = permit.binding() else {
            tracing::error!(
                "cluster dispatch: a system tenant read allowed with no granting binding"
            );
            return Err(Refused::Code(err::ERR_INTERNAL));
        };
        // the path's tenant or namespace ID is read only after the decision; a malformed one is a tenant or namespace
        // that does not exist: the plain 404, nothing sent (nv-stx7's condition 7)
        let named = match route.param {
            Some((name, kind)) => {
                let [(p, text)] = input.params else {
                    return Err(Refused::Code(err::ERR_FEATURE_PLANNED));
                };
                if *p != name {
                    return Err(Refused::Code(err::ERR_FEATURE_PLANNED));
                }
                let Some(id) = canonical_id(kind, text) else {
                    return Err(Refused::Code(auz::AUZ_NOT_FOUND));
                };
                Some((name, kind, id, (*text).to_owned()))
            }
            None => None,
        };
        let authority = AuthorityScope::Cluster(cluster);
        let generation = CredentialGeneration::new(CLUSTER_SESSION_CREDENTIAL_GENERATION)
            .ok_or(Refused::Code(err::ERR_INTERNAL))?;
        let principal = PrincipalContext {
            principal: session.principal_id,
            kind: session.principal_kind,
            home: session.principal_home,
            credential: CredentialRef {
                id: session.session_id,
                generation,
            },
            authority,
        };
        let outer = DispatchRequest {
            request_id: request.as_bytes().to_vec(),
            operation: input.row.operation.0.to_owned(),
            target_chain: vec![ScopeRef {
                kind: ScopeKind::System as i32,
                id: cluster.as_bytes().to_vec(),
            }],
            authority: Some(dispatch::AuthorityScope::from_domain(&authority)),
            principal: Some(dispatch::PrincipalContext::from_domain(&principal)),
            if_match: None,
            idempotency: None,
            body: Vec::new(),
            // the agent has no wall clock (XO ruling TT-A1): the handler's and storage's own caps bound it
            deadline_unix_ms: DEADLINE_NO_WALL_CLOCK,
            development_epoch: self.development_epoch(),
            principal_state_generation: permit.principal_state_generation(),
            path_params: named
                .as_ref()
                .map(|(name, _, _, text)| {
                    vec![PathParam {
                        name: (*name).to_owned(),
                        // the path's own text, canonical (checked above)
                        value: text.clone(),
                    }]
                })
                .unwrap_or_default(),
            query: Vec::new(),
            kms_admin: None,
            lent_ids: Vec::new(),
        };
        if dispatch::check_request(&outer).is_err() {
            tracing::error!(
                "cluster dispatch: the system read's dispatch breaks its own schema; refused"
            );
            return Err(Refused::Code(err::ERR_INTERNAL));
        }
        let routed = self.send(session, input.row, &outer)?;
        let Routed::Ok(_, body, _) = &routed else {
            // a refusal by CP-023 or CP-019 (the plain 404, the cap's MD_BOUND_EXCEEDED, a 503) answers as it is
            return Ok(routed);
        };
        let answered = serde_json::from_slice::<serde_json::Value>(body).ok();
        let returned = match route.listed {
            None => None,
            Some(key) => {
                // the count the 200 answers: the list's own body, never a guess
                let n = answered
                    .as_ref()
                    .and_then(|v| v.get(key).and_then(|t| t.as_array()).map(Vec::len))
                    .and_then(|n| u32::try_from(n).ok());
                let Some(n) = n else {
                    tracing::error!(
                        action = %action,
                        "cluster dispatch: a system list answered no array of its rows"
                    );
                    return Err(Refused::Code(err::ERR_INTERNAL));
                };
                Some(n)
            }
        };
        let (tenant, namespace) = match named {
            None => (None, None),
            Some((_, Named::Tenant, t, _)) => (Some(t), None),
            Some((_, Named::Namespace, n, _)) => {
                // (S4.19 T1 slice 6, condition 9) the namespace get's record names its owner tenant: the 200's own
                // view, which must be of the namespace asked, never a guess
                let view = |field: &str, kind: Named| {
                    answered
                        .as_ref()
                        .and_then(|v| v.get(field))
                        .and_then(serde_json::Value::as_str)
                        .and_then(|t| canonical_id(kind, t))
                };
                let (Some(owner), Some(seen)) = (
                    view("tenant_id", Named::Tenant),
                    view("namespace_id", Named::Namespace),
                ) else {
                    tracing::error!(
                        "cluster dispatch: a system namespace get answered no view; refused"
                    );
                    return Err(Refused::Code(err::ERR_INTERNAL));
                };
                if seen != n {
                    tracing::error!(
                        "cluster dispatch: a system namespace get answered another namespace; refused"
                    );
                    return Err(Refused::Code(err::ERR_INTERNAL));
                }
                (Some(owner), Some(n))
            }
        };
        // (SEAM-18, nv-stx3 as owner) the allowed record is durable before the 200, or nothing is served
        let allowed = record(ReadOutcome::Allowed {
            binding,
            tenant,
            returned,
            namespace,
        });
        if (self.system_read_audit)(&allowed).is_err() {
            tracing::warn!(
                action = %action,
                "cluster dispatch: a system read's allowed record was not written; refused"
            );
            return Err(Refused::Code(err::ERR_DEPENDENCY_UNAVAILABLE));
        }
        Ok(routed)
    }
}

/// A re-resolve's refusal of the session, or a second `STALE`: the 401 of its code, as the session check's own.
fn is_session_refusal(code: ErrorCode) -> bool {
    [
        auz::AUZ_TOKEN_INVALID,
        auz::AUZ_TOKEN_EXPIRED,
        auz::AUZ_SESSION_REVOKED,
        auz::AUZ_PRINCIPAL_INACTIVE,
    ]
    .contains(&code)
}

#[cfg(test)]
#[path = "cluster_dispatch_system_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "cluster_dispatch_system_tenants_tests.rs"]
mod tenants_tests;

#[cfg(test)]
#[path = "cluster_dispatch_system_namespaces_tests.rs"]
mod namespaces_tests;

#[cfg(test)]
#[path = "cluster_dispatch_system_invoices_tests.rs"]
mod invoices_tests;

#[cfg(test)]
#[path = "cluster_dispatch_system_billing_docs_tests.rs"]
mod billing_docs_tests;
