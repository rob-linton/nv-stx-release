//! KMS 2e (ii-a2) pieces 4 and 5: the agent's dispatch of a verified cluster session's ProductDispatch route to its
//! product handler (CP-023, `nv-stx.mgmt-handler.v1` on CP-023's `nvpv/1` session), and the relay of the handler's one
//! host method, `0x0101` `metadata.dispatch`, to storage over the SCC (SEAM-16 §3.19.5; SEAM-17 §3.2.1).
//!
//! - **Outer `DISPATCH`.** The agent fills what only it knows, from the verified session and nothing else: field 3
//!   the cluster authority, field 4 the principal (kind and home from the `0x04` row the session check read; its
//!   credential is the session, see [`CLUSTER_SESSION_CREDENTIAL_GENERATION`]), field 9 the idempotency binding
//!   (SEAM-20 §3.16 key fingerprint and binding digest, and `actor_key_digest` = SHA-256(principal ID ‖ key), the
//!   SEAM-18 `idempotency_digest`), field 13 this node's `DevelopmentEpoch` when it is in development mode (0 in
//!   production; S4.18 B4 step 7), field 14 the Principal `0x04` state generation the session was verified at. The
//!   target chain is `[the principal's home tenant, the path's namespace]`: a system principal has no tenant and is
//!   refused `AUZ_DENIED` before anything is sent; a namespace of another tenant fails storage's grant (the concealed
//!   not-found). The If-Match is the route's `"r<revision>"` entity tag. (WP-D3-19 task 2, owner nv-stx8's conditions
//!   (a)-(e) of 14 November 2026) The registry row decides what is read: `If-Match` only on an `IfMatchRequired` row,
//!   `Idempotency-Key` only on a row whose rule is not `NotApplicable`, never the HTTP method. A `{tenant_id}` row's
//!   chain is `[tenant]`, built only when the path's tenant is the session's home tenant: a foreign, unparseable or
//!   missing one is `AUZ_DENIED`, the same answer. (S5.8 slice 1 part H) The cluster's System rows take the chain
//!   `[System(cluster)]` instead, for system principals only, after storage's evaluate allowed them ([`system`]).
//!   (S6.23 M9-2, owner rulings R17-R21 of 16 November 2026) The `/v1/system/membership*` rows alone
//!   ([`MEMBERSHIP_OPERATIONS`]) take a system principal and only one: their chain is `[Cluster(the session's
//!   cluster)]`, the binding's actor scope is the system, `If-Match: "r0"` names no record, and the declare's dispatch
//!   body names the path's node; a tenant principal there is `AUZ_DENIED` with nothing sent.
//!   (S4.2-B) `PATCH /v1/tenants/{tenant_id}/limits` is the one tenant row a system principal acts on: the chain is
//!   `[the path's tenant]`, after storage's System `ALLOW` for `mgmt:tenants.limits.update`, field 9's actor scope the
//!   system's; a tenant-home principal on it is `AUZ_DENIED` before anything is sent.
//!   (S4.20 P1b-3c1) `GET /v1/tenants/{tenant_id}/billing/usage?namespace_id=…` is the one tenant row whose chain is
//!   `[the path's tenant, the query's namespace]` (records.read's ROUTE origin needs exactly that chain); its other
//!   query words ride as field 7 ([`billing_usage_target`]).
//!   (S4.2-C) `POST /v1/system/role-bindings` takes a system principal only: the chain `[System(the session's
//!   cluster)]`, field 9's actor scope the system's, no storage pre-check (CP-019 decides the grant in its own
//!   transaction, [`system`]); a tenant-home principal on it is `AUZ_DENIED` with nothing sent.
//!   (S3.6 slice 1b) `POST /v1/tenants/{tenant_id}/namespaces` is built the same way, its chain `[Tenant(the path's
//!   tenant)]` (canonical `tn_` text only, else the concealed not-found with nothing sent), never a body value.
//!   (S4.20 P3) The three invoice rows take a system principal only, after storage's System `ALLOW`: the chain
//!   `[the path's tenant, the namespace]` ([`invoice_target`]); a tenant-home principal is `AUZ_DENIED` on its own
//!   tenant's path and the concealed not-found on another's, nothing sent. The draft is lent one InvoiceId
//!   ([`ROUTE_LEND`], field 16), checked again at the relay. (S4.20 P4a) The four credit-note and payment-record rows
//!   are built the same way ({credit_note_id} or {payment_record_id} as field 6); an issue is lent three
//!   CreditNoteIds (one per retry attempt), a payment record one PaymentRecordId; the relay names the outer route
//!   operation in the forward's origin (`ProviderOrigin.route_operation`).
//! - **Inner hop.** The handler's nested request must carry fields 4, 9 and 14 byte for byte as this `DISPATCH`
//!   carried them (and the same request ID, and no field 3): anything else is a protocol violation, the session is
//!   closed and nothing is forwarded (the coordinator's ruling (2), nv-stx7's ruling D). A match is relayed byte for
//!   byte to storage's Metadata role under origin `(0x0101, <the role's instance>, the session's admitted release
//!   digest)`: `cp-023` for a `product_admin` row, `cp-005` for a `backup` row (S4.18 B4; [`instance_of`]).
//!   Storage's answer goes back as the `RESPONSE`; a relay that sent nothing answers `ERR_DEPENDENCY_UNAVAILABLE`, one
//!   whose outcome is unknown `ERR_OUTCOME_UNKNOWN`.
//! - **Non-mutating rows** (S4.18 B3a, the verify row: idempotency `not_applicable`). No field 9 is filled (no key is
//!   read or bound), the inner hop carries none either, the 2xx needs no `audit_ref`, and an unanswered dispatch is
//!   `ERR_DEPENDENCY_UNAVAILABLE` (nothing to reconcile). A path parameter outside the chain (`policy_id`) rides as field
//!   6. A restricted session dispatches nothing (`AUZ_DENIED`; SEAM-14 §3.8 check 6). Inside the verify, CP-005's scope
//!   is exactly `0x0101` `metadata.backup_policy.get` and `0x0102` `repository.get`; inside CP-005's policy get (S4.18
//!   B5, a GET row) exactly that `0x0101` read, with no `0x0102`. Another `0x0101` operation inside either, or that read
//!   outside both, is a violation and nothing is relayed (nv-stx's verify-ids ruling, condition 3).
//! - **Answer.** A 2xx carries the handler's body and the `"r<revision>"` ETag. A keyed row's (idempotency required:
//!   the registry's mutating rows) must carry an `audit_ref` (SEAM-17 INV-MGT-12): a 2xx without one is
//!   `ERR_OUTCOME_UNKNOWN`. A read (a GET, audited or not) needs none, and one whose answer never came is
//!   `ERR_DEPENDENCY_UNAVAILABLE` (it wrote nothing; there is no key to reconcile by). Any other status is the handler's problem
//!   document as it is. A dispatch that never left is 503 `EXT_PROVIDER_UNAVAILABLE`; one whose effect is unknown is
//!   `ERR_OUTCOME_UNKNOWN`, reconciled by the key fingerprint.

use std::sync::Arc;

use nv_stx_auth::cluster_session::VerifiedClusterSession;
use nv_stx_auth::realm::Audience;
use nv_stx_auth::session::Restriction;
use nv_stx_errors::idempotency::{ActorScope, AuthorityScope as BindingAuthority, BindingTuple};
use nv_stx_errors::map::problem::ProblemReconcile;
use nv_stx_errors::{ErrorCode, auz, err, ext};
use nv_stx_extension_api::provider_channel::host::{NestedAnswer, NestedRequest};
use nv_stx_mgmt_api::discovery::ProviderRole;
use nv_stx_mgmt_api::dispatch::{
    self, DEADLINE_NO_WALL_CLOCK, DispatchRequest, DispatchResponse, IdempotencyBinding, ScopeKind,
    ScopeRef,
};
use nv_stx_mgmt_api::route::{BodyKind, IdempotencyRule, RevisionRule, RouteClass, RouteSpec};
use nv_stx_mgmt_api::scc::{
    HOST_METHOD_METADATA_DISPATCH, HOST_METHOD_REPOSITORY_GET, HandlerRole, ProviderOrigin,
};
use nv_stx_package::sha256;
use nv_stx_types::generation::{CredentialGeneration, DevelopmentEpoch};
use nv_stx_types::id::{
    BindingId, BucketId, CredentialId, InstallationId, NamespaceId, PrincipalId, RequestId,
    TenantId,
};
use nv_stx_types::principal::{AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome};
use prost::Message as _;

use super::cluster_session::{SccFailure, StorageScc};
use super::provider_tick::Lend;

/// SEAM-14 (nv-stx7's ruling of 14 November 2026): field 4's credential for a cluster session is the session itself,
/// at this constant generation. It is a placeholder, not a credential generation: a session ID is not a `0x08`
/// credential, so no consumer may bind `Credential(c)` (the §3.12 re-read) for this context. The real binding is
/// field 14, the Principal `0x04` state generation the session was verified at (`Principal(p)`).
pub(crate) const CLUSTER_SESSION_CREDENTIAL_GENERATION: u64 = 1;

/// The provider instance that serves the `ProductDispatch` rows of `role` on this host, and so the instance the relay's
/// origin names (storage's allowlist keys on it): CP-023 for `product_admin`, CP-005 for `backup` (S4.18 B4); `None`
/// for a role no hosted provider serves here (the row is planned).
pub(crate) fn instance_of(role: ProviderRole) -> Option<&'static str> {
    match role {
        ProviderRole::ProductAdmin => Some("cp-023"),
        ProviderRole::Backup => Some("cp-005"),
        // S4.21: the racks rows are served by `racks_dispatch` (before this one is reached); the instance is named so a
        // read audit row relayed here still resolves its provider
        ProviderRole::RackTelemetry => Some("cp-020"),
        _ => None,
    }
}

/// (S2.7 task 3 slice 3) The plugin binding routes' path parameter (`route-registry.v1.json` `path_params`), carried
/// under the same name in field 6.
pub(crate) const PLUGIN_BINDING_ID: &str = "plugin_binding_id";

/// (S2.7 task 3 lend) The tenant installation routes' path parameter (`route-registry.v1.json` `path_params`), carried
/// under the same name in field 6.
pub(crate) const INSTALLATION_ID: &str = "installation_id";

/// (S2.9 G3) The config options route's field parameter (`route-registry.v1.json` `path_params`), carried after the
/// binding under the same name in field 6.
pub(crate) const FIELD_ID: &str = "field_id";

/// (S4.20 P3; the tick's lend, `provider_tick` "Lent IDs") The static route lend table: a route operation and the IDs
/// the agent's kernel draws fresh for each of its dispatches, carried as `DispatchRequest` field 16 `lent_ids`. A row is
/// static agent code (SEAM-16 INV-EXT-14: no request, manifest or provider field raises it). The relay refuses, on
/// EVERY route dispatch, a nested `records.commit` insert of a row's family whose key component is not an ID THIS
/// dispatch was lent for that row, or names one twice in the commit, or (S4.20 P4a) more than one lent ID of a kind in
/// one commit, or one an earlier relayed commit of the dispatch carried (`EXT_CAPABILITY_DENIED`, nothing forwarded); a compare-and-set of an existing row names an ID already
/// written and is storage's to check. An ID is consumed at the first commit relayed with it, whatever its outcome; an
/// unused ID is dropped with the dispatch, never carried over. A nested request carrying field 16 is a violation.
pub(crate) const ROUTE_LEND: [(&str, Lend); 6] = [
    (
        system::OP_TENANT_BILLING_INVOICES_CREATE,
        // one InvoiceId (SEAM-02 0x0095) per draft, the only invoice_id a nested insert of family 0x1C may carry
        Lend {
            kind: <nv_stx_types::id::InvoiceKind as nv_stx_types::id::IdKind>::KIND_CODE,
            count: 1,
            family: 0x1C,
            component: "invoice_id",
        },
    ),
    (
        system::OP_TENANT_BILLING_CREDIT_NOTES_CREATE,
        // (S4.20 P4a) three CreditNoteIds (SEAM-02 0x0097) per issue dispatch, the only doc_ids a nested insert of family
        // 0x1E may carry inside it: one per attempt of CP-023's in-dispatch MD_CONFLICT retry (`MAX_ISSUE_ATTEMPTS`, a
        // concurrent issue moved the INV-CN counter), each used once, at most one per commit; one note lands
        Lend {
            kind: <nv_stx_types::id::CreditNoteKind as nv_stx_types::id::IdKind>::KIND_CODE,
            count: 3,
            family: 0x1E,
            component: "doc_id",
        },
    ),
    (
        system::OP_TENANT_BILLING_PAYMENT_RECORDS_CREATE,
        // (S4.20 P4a) one PaymentRecordId (SEAM-02 0x0098) per record, the only doc_id a nested insert of family 0x1E
        // may carry inside a payment-record dispatch
        Lend {
            kind: <nv_stx_types::id::PaymentRecordKind as nv_stx_types::id::IdKind>::KIND_CODE,
            count: 1,
            family: 0x1E,
            component: "doc_id",
        },
    ),
    // (S4.20 P4b2; XO ruling 24 Nov (mint 0x0096/0x009A/0x009C route)) the same shape and guards as the three above
    (
        system::OP_TENANT_BILLING_ADJUSTMENTS_CREATE,
        // one AdjustmentId (SEAM-02 0x0096) per adjustment create, the only doc_id a nested 0x1E insert may carry
        Lend {
            kind: <nv_stx_types::id::AdjustmentKind as nv_stx_types::id::IdKind>::KIND_CODE,
            count: 1,
            family: 0x1E,
            component: "doc_id",
        },
    ),
    (
        system::OP_TENANT_BILLING_RECONCILIATIONS_CREATE,
        // one ReconciliationId (SEAM-02 0x009A) per reconciliation create
        Lend {
            kind: <nv_stx_types::id::ReconciliationKind as nv_stx_types::id::IdKind>::KIND_CODE,
            count: 1,
            family: 0x1E,
            component: "doc_id",
        },
    ),
    (
        system::OP_TENANT_BILLING_RECONCILIATIONS_ACCEPT,
        // up to 16 UsageCorrectionIds (SEAM-02 0x009C) per accept, the only correction_ids a nested 0x1B insert may
        // carry inside it, all in its one commit ([`per_commit`])
        RECONCILIATION_ACCEPT_LEND,
    ),
];

/// (S4.20 P5a, nv-stx6's LOW on #4107) The reconciliation accept's lend row: the one row whose lent IDs all ride one
/// commit ([`per_commit`]).
const RECONCILIATION_ACCEPT_LEND: Lend = Lend {
    kind: <nv_stx_types::id::UsageCorrectionKind as nv_stx_types::id::IdKind>::KIND_CODE,
    count: ACCEPT_CORRECTIONS,
    family: 0x1B,
    component: "correction_id",
};

/// (S4.20 P4b2; the XO's ruling of 24 November 2026) How many lent IDs of the dispatch's lend `row` one relayed commit
/// may use: (S4.20 P5a, nv-stx6's LOW on #4107) the reconciliation accept's row ([`RECONCILIATION_ACCEPT_LEND`]: its
/// kind, count, family and key component, all four) all of its at most 16, every other row one. Keyed on the route's
/// row, not on the ID kind, so another row lending the same kind (a tick's, a later route's) still writes one per commit.
fn per_commit(row: &Lend) -> usize {
    if *row == RECONCILIATION_ACCEPT_LEND {
        ACCEPT_CORRECTIONS
    } else {
        1
    }
}

/// (S4.20 P4b2; the XO's ruling of 24 November 2026) The UsageCorrectionIds lent to one reconciliation accept, so the
/// most corrections it writes (CP-023's `reconcile_route::MAX_ACCEPT_CORRECTIONS`).
pub(crate) const ACCEPT_CORRECTIONS: usize = 16;

/// The lend rows of route `operation` ([`ROUTE_LEND`]).
fn route_lend_of(operation: &str) -> impl Iterator<Item = &'static Lend> + '_ {
    ROUTE_LEND
        .iter()
        .filter(move |(op, _)| *op == operation)
        .map(|(_, l)| l)
}

/// (S4.20 P3) The relay's lend check of one nested `records.commit` `body` (module docs of [`ROUTE_LEND`]): `Ok` holds
/// the `(kind, ID)`s the commit uses, for the caller to consume once the commit is relayed.
fn check_route_lent(
    body: &[u8],
    lent: &[(Lend, std::collections::BTreeSet<[u8; 16]>)],
    consumed: &std::collections::BTreeSet<(u16, [u8; 16])>,
) -> Result<std::collections::BTreeSet<(u16, [u8; 16])>, &'static str> {
    use nv_stx_mgmt_api::provider_records::{RecordsCommit, WriteKind, unhex};
    let commit: RecordsCommit =
        serde_json::from_slice(body).map_err(|_| "a commit body that does not decode")?;
    let mut used = std::collections::BTreeSet::new();
    for w in &commit.writes {
        // a compare-and-set names a row already written; every other kind of a lent family needs a lent ID
        if w.kind == WriteKind::Replace || !ROUTE_LEND.iter().any(|(_, l)| l.family == w.family) {
            continue;
        }
        let key = unhex(&w.key).ok_or("a key that is not hex")?;
        let found = lent.iter().find_map(|(row, ids)| {
            (row.family == w.family)
                .then(|| {
                    nv_stx_metadata::families::tuple_id(&key, row.component)
                        .ok()
                        .flatten()
                })
                .flatten()
                .filter(|id| ids.contains(id))
                .map(|id| ((row.kind, id), row))
        });
        let Some((k, row)) = found else {
            return Err("an ID this dispatch did not lend");
        };
        // SEAM-16 INV-EXT-14: a lent ID is written once per dispatch
        if consumed.contains(&k) {
            return Err("a lent ID already used this dispatch");
        }
        if !used.insert(k) {
            return Err("a lent ID written twice in one commit");
        }
        // SEAM-16 INV-EXT-14: (S4.20 P4a) a route creates one row per commit: a dispatch lent several IDs of a kind
        // (one per retry) still writes at most one of them in any one commit; (S4.20 P4b2) a reconciliation accept's
        // UsageCorrectionIds are the one exception, all of them in its one commit ([`per_commit`])
        if used.iter().filter(|(kind, _)| *kind == k.0).count() > per_commit(row) {
            return Err("more lent IDs of a kind in one commit than its row admits");
        }
    }
    Ok(used)
}

/// What became of one dispatch to the product handler.
#[derive(Debug)]
pub(crate) enum RouteFailure {
    /// Nothing was sent: no session, the family not negotiated, or the request refused before it left.
    NotSent,
    /// The `DISPATCH` was sent and no answer came: the handler may have acted.
    Unknown,
    /// The handler answered a status instead of a body (nothing served).
    Refused(ErrorCode),
}

/// The product handlers' sessions (CP-023, CP-005): one routed `DISPATCH` on the session of the provider serving
/// `role` ([`instance_of`]), its nested host methods served by `relay`, which gets the session's admitted release
/// digest with each nested request.
pub(crate) trait RouteHandler: Send + Sync {
    /// Dispatches `request` to the provider serving `role`.
    ///
    /// # Errors
    /// [`RouteFailure`].
    fn dispatch(
        &self,
        role: ProviderRole,
        request: &DispatchRequest,
        relay: &mut dyn FnMut(&[u8; 32], NestedRequest<'_>) -> NestedAnswer,
    ) -> Result<DispatchResponse, RouteFailure>;
}

/// The host methods one routed `DISPATCH` lists (S4.18 B3a): on CP-005's session (role `backup`) inside a
/// `namespaces.backup_policies.verify` dispatch, `0x0101` `metadata.dispatch` for the one operation
/// [`nested_metadata_op_ok`] admits and `0x0102` `repository.get` (nv-stx's CP-005 verify-ids ruling, condition
/// 3); `0x0101` alone for every other dispatch, the policy get's (S4.18 B5) included. A method not listed is answered
/// `ERR_UNSUPPORTED` by the session and nothing is sent.
pub(crate) fn host_methods_for(role: ProviderRole, operation: &str) -> &'static [u16] {
    // SEAM-16 INV-EXT-80: the repository read exists only for CP-005's open verify (the B3a plan item 2)
    if role == ProviderRole::Backup && operation == dispatch::OPERATION_BACKUP_POLICY_VERIFY {
        &[
            dispatch::METHOD_METADATA_DISPATCH,
            dispatch::METHOD_REPOSITORY_GET,
        ]
    } else {
        &[dispatch::METHOD_METADATA_DISPATCH]
    }
}

/// Whether a dispatch of `operation` on role `role` opens CP-005's policy-read scope: its
/// `namespaces.backup_policies.verify` (S4.18 B3a) or `namespaces.backup_policies.get` (S4.18 B5), and no other
/// operation or role.
pub(crate) fn policy_read_open(role: ProviderRole, operation: &str) -> bool {
    role == ProviderRole::Backup
        && (operation == dispatch::OPERATION_BACKUP_POLICY_VERIFY
            || operation == dispatch::OPERATION_BACKUP_POLICY_GET_ROUTE)
}

/// Whether a nested `metadata.dispatch` naming `operation` may be relayed inside an open dispatch of `outer`
/// (`dispatch::BOUND_INNER_OPERATIONS`): nv-stx's CP-005 verify-ids ruling, condition 3 (inside an open verify or, S4.18
/// B5, a policy get only `metadata.backup_policy.get`, and that operation nowhere else), and the same binding for S4.18
/// T2-1d-3b's `metadata.backup.open` (only inside `namespaces.backups.create`) and `metadata.backup.get` (only inside
/// `namespaces.backups.get`), and S4.18 T5-1's `metadata.backup.export` and `metadata.backup.export_get` (only inside
/// `namespaces.backups.export` and `.exports.get`); every other operation is the allowlists' to judge, as before. A bound inner operation is
/// relayed only on CP-005's session (role `backup`), whatever the outer row says (the policy-read scope's role check,
/// kept explicit rather than implied by the registry).
pub(crate) fn nested_metadata_op_ok(role: ProviderRole, outer: &str, operation: &str) -> bool {
    let bound_inner = dispatch::BOUND_INNER_OPERATIONS
        .iter()
        .any(|(_, inner)| *inner == operation);
    dispatch::inner_operation_allowed(outer, operation)
        && (!bound_inner || role == ProviderRole::Backup)
}

/// Whether `key` has the shape of a SEAM-24 §3.10.1 repository-relative key, checked before anything is sent: 1 to
/// [`dispatch::REPOSITORY_GET_MAX_KEY_BYTES`] bytes of printable ASCII, no leading or trailing `/`, no empty, `.` or
/// `..` segment and no `\`. Storage holds the table itself and the kernel the byte-exact repository prefix; this is
/// the agent's first stop only.
pub(crate) fn repository_key_ok(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= dispatch::REPOSITORY_GET_MAX_KEY_BYTES
        && key.bytes().all(|c| c.is_ascii_graphic() && c != b'\\')
        && key
            .split('/')
            .all(|s| !s.is_empty() && s != "." && s != "..")
}

/// The B3a checks of a nested `repository.get` past the caller fields, before anything is sent: the chain is the open
/// dispatch's byte for byte (else a protocol violation, the session closed); the request is `backup.repository.get`
/// (else a violation); its body names a 32-hex `dest_id`, a `RepositoryId` and a key of §3.10.1's shape (else
/// `ERR_MALFORMED_MESSAGE`, nothing sent). `None` when it may be relayed.
/// Whether the nested request `body` carries `own_chain`, the open dispatch's verified target chain, byte for byte.
fn same_chain(body: &[u8], own_chain: &[Vec<u8>]) -> bool {
    dispatch::target_chain_fields(body).is_ok_and(|c| {
        c.len() == own_chain.len() && c.iter().zip(own_chain).all(|(a, b)| *a == b.as_slice())
    })
}

fn repository_get_refusal(body: &[u8], own_chain: &[Vec<u8>]) -> Option<NestedAnswer> {
    // the B3a inner-hop ruling: target_chain must equal the outer's byte for byte
    if !same_chain(body, own_chain) {
        tracing::warn!("cluster dispatch: a repository read for another target; session closed");
        return Some(NestedAnswer::Violation(
            "a nested repository read for another target",
        ));
    }
    let Ok(request) = dispatch::decode_request(body) else {
        return Some(NestedAnswer::Violation(
            "a repository read that does not decode",
        ));
    };
    if request.operation != dispatch::OPERATION_REPOSITORY_GET {
        return Some(NestedAnswer::Violation(
            "repository.get naming another operation",
        ));
    }
    // SEAM-16 INV-EXT-14: (S4.20 P4a, nv-stx6's SEAM-16 L2 on #4059) only the agent lends: a nested repository read
    // naming lent IDs (field 16) broke the method's contract, as a nested metadata.dispatch does
    if !request.lent_ids.is_empty() {
        tracing::warn!("cluster dispatch: a repository read carrying lent IDs; session closed");
        return Some(NestedAnswer::Violation(
            "a nested repository read carrying lent IDs",
        ));
    }
    let shape_ok = serde_json::from_slice::<RepositoryGetBody>(&request.body).is_ok_and(|b| {
        b.dest_id.len() == 32
            && b.dest_id
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            && nv_stx_types::id::RepositoryId::parse_text(&b.repository_id).is_ok()
            && repository_key_ok(&b.key)
    });
    if !shape_ok {
        tracing::info!("cluster dispatch: a repository read with a malformed body; nothing sent");
        return Some(NestedAnswer::Respond(Err("ERR_MALFORMED_MESSAGE")));
    }
    None
}

/// The `repository.get` body (B3a plan item 1): the Destination, the repository and the repository-relative key.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RepositoryGetBody {
    dest_id: String,
    repository_id: String,
    key: String,
}

/// How long the agent waits for one routed `DISPATCH_RESULT` (SEAM-17 §3.2.1's default 30 s deadline).
pub(crate) const ROUTE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// One routed request on `s` (the production supervisor's held CP-023 session, or a test's): the family's index, the
/// `DISPATCH` with `relay` serving its nested `metadata.dispatch`, and the answer decoded.
///
/// # Errors
/// [`RouteFailure`].
#[cfg_attr(not(test), allow(dead_code))] // production callers name their method (dispatch_on_method)
pub(crate) fn dispatch_on(
    s: &mut nv_stx_extension_api::provider_channel::host::HostSession,
    digest: &[u8; 32],
    role: ProviderRole,
    request: &DispatchRequest,
    relay: &mut dyn FnMut(&[u8; 32], NestedRequest<'_>) -> NestedAnswer,
) -> Result<DispatchResponse, RouteFailure> {
    dispatch_on_method(s, digest, role, dispatch::METHOD_ROUTE, request, relay)
}

/// [`dispatch_on`] on `method` of the family: [`dispatch::METHOD_ROUTE`] for a routed request, or (S5.8 slice 9) the
/// closed internal [`dispatch::METHOD_FRONTEND_CONFIG_INTERNAL`] of the agent's own frontend reconciler.
///
/// # Errors
/// [`RouteFailure`].
pub(crate) fn dispatch_on_method(
    s: &mut nv_stx_extension_api::provider_channel::host::HostSession,
    digest: &[u8; 32],
    role: ProviderRole,
    method: u16,
    request: &DispatchRequest,
    relay: &mut dyn FnMut(&[u8; 32], NestedRequest<'_>) -> NestedAnswer,
) -> Result<DispatchResponse, RouteFailure> {
    use nv_stx_extension_api::provider_channel::host::{ChannelError, DispatchIds, HostMethods};
    let family = s
        .family_index(dispatch::FAMILY_ID, dispatch::FAMILY_MAJOR)
        .ok_or(RouteFailure::NotSent)?;
    let id =
        <[u8; 16]>::try_from(request.request_id.as_slice()).map_err(|_| RouteFailure::NotSent)?;
    // the correlation is the request ID (an effect-unknown answer names the key fingerprint to reconcile by)
    let ids = DispatchIds::new(
        nv_stx_errors::ReconcileRef::Operation {
            operation_id: u128::from_be_bytes(id),
        },
        [0; 32],
    )
    .map_err(|_| RouteFailure::NotSent)?;
    let methods: Vec<(u16, u16)> = host_methods_for(role, &request.operation)
        .iter()
        .map(|m| (family, *m))
        .collect();
    let mut serve = |n: NestedRequest<'_>| relay(digest, n);
    let host_methods = HostMethods {
        methods: &methods,
        serve: &mut serve,
    };
    match s.dispatch_serving(
        family,
        method,
        &request.encode_to_vec(),
        ROUTE_DEADLINE,
        &ids,
        host_methods,
    ) {
        Ok(r) => match r.status_code() {
            None => dispatch::decode_response(&r.body).map_err(|_| {
                tracing::warn!("cluster dispatch: the handler's answer does not decode");
                RouteFailure::Unknown
            }),
            Some(code) => Err(RouteFailure::Refused(code)),
        },
        Err(e @ ChannelError::Interrupted { .. }) => {
            tracing::warn!(error = ?e, "cluster dispatch: the handler session failed after the dispatch");
            Err(RouteFailure::Unknown)
        }
        Err(e) => {
            tracing::warn!(error = ?e, "cluster dispatch: not sent to the handler");
            Err(RouteFailure::NotSent)
        }
    }
}

/// The route's request, as the listener read it.
pub(crate) struct RouteInput<'a> {
    /// The registry row.
    pub(crate) row: &'static RouteSpec,
    /// The request path, without its query.
    pub(crate) path: &'a str,
    /// The path's parameters.
    pub(crate) params: &'a [(&'static str, &'a str)],
    /// The one `If-Match` value, if exactly one was sent (`Err` for several).
    pub(crate) if_match: Result<Option<&'a str>, ()>,
    /// The one `Idempotency-Key` value, if exactly one was sent (`Err` for several).
    pub(crate) idempotency_key: Result<Option<&'a str>, ()>,
    /// The body.
    pub(crate) body: &'a [u8],
    /// (S5.8 slice 1 part H) The request target's query string, without its `?`; read only by a System row
    /// ([`system`]), whose query schema checks it, and (S4.20 P1b-3c1) the billing usage read
    /// ([`OP_TENANT_BILLING_USAGE_GET`]).
    pub(crate) query: Option<&'a str>,
}

/// Why the route refused before anything was dispatched, or how its dispatch failed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// A problem of this code.
    Code(ErrorCode),
    /// A problem of this code with this status.
    Status(ErrorCode, u16),
    /// `ERR_OUTCOME_UNKNOWN`, reconciled by this key fingerprint.
    Unknown([u8; 8]),
    /// (S5.8 slice 1 part H) `MGT_FIELD_INVALID` naming this field (never the value).
    Field(&'static str),
    /// (S5.8 slice 1 part H) A re-resolve that refused the session, or a second `STALE`: the 401 of this code.
    Unauthenticated(ErrorCode),
}

/// The routed answer.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Routed {
    /// A 2xx: status, body, and the revision its ETag names.
    Ok(u16, Vec<u8>, Option<u64>),
    /// The handler's problem document, as it is.
    Problem(u16, Vec<u8>),
    /// (S4.18 T2-1d-3b) A 2xx with its `Location`: status, body and the URL.
    Located(u16, Vec<u8>, String),
}

/// This node's development epoch when it is in development mode, `None` in production (S4.18 B4 step 7): the agent's
/// own persisted mode state (`crate::devmode`), read at each dispatch.
pub(crate) type DevelopmentSource = Arc<dyn Fn() -> Option<DevelopmentEpoch> + Send + Sync>;

/// The agent's side of every cluster ProductDispatch route: the product handler's session and storage's SCC.
pub(crate) struct ClusterDispatch {
    handler: Arc<dyn RouteHandler>,
    storage: Arc<dyn StorageScc>,
    development: DevelopmentSource,
    /// (S4.19 T1 slice 5) Where a system-role caller's tenant read is recorded (SEAM-18 `auz.system_read.*`); until
    /// [`Self::with_system_read_audit`] names the journal, every allowed one is refused (fail closed).
    system_read_audit: super::system_read_audit::SystemReadAudit,
}

impl ClusterDispatch {
    /// A dispatch that states production (field 13 = 0) until [`Self::with_development`] names the mode source.
    pub(crate) fn new(handler: Arc<dyn RouteHandler>, storage: Arc<dyn StorageScc>) -> Self {
        Self {
            handler,
            storage,
            development: Arc::new(|| None),
            system_read_audit: super::system_read_audit::refusing_sink(),
        }
    }

    /// (S4.19 T1 slice 5) The sink a system-role caller's tenant read is recorded through (the agent's J1 journal door
    /// in production wiring, [`super::system_read_audit::journal_sink`]).
    #[must_use]
    pub(crate) fn with_system_read_audit(
        mut self,
        audit: super::system_read_audit::SystemReadAudit,
    ) -> Self {
        self.system_read_audit = audit;
        self
    }

    /// The mode source field 13 is filled from (the agent's `DevMode` state in production wiring).
    #[must_use]
    pub(crate) fn with_development(mut self, development: DevelopmentSource) -> Self {
        self.development = development;
        self
    }

    /// Runs `input` for the verified `session` as request `request` (module docs); a System row ([`system`]) is
    /// authorized by storage's evaluate first, and `reresolve` verifies the session again after a `STALE` answer.
    /// Blocking.
    ///
    /// # Errors
    /// [`Refused`].
    pub(crate) fn run(
        &self,
        session: &VerifiedClusterSession,
        reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
        input: &RouteInput<'_>,
        request: &RequestId,
    ) -> Result<Routed, Refused> {
        if system::is_system_row(input.row) {
            return self.run_system(session, reresolve, input, request);
        }
        // (S4.19 T1 slice 5; SEAM-14 §3.22) a system principal's tenant get and list, and (slice 6) its namespace list
        // of one tenant and namespace get: storage's evaluate, then the system read, audited ([`system`])
        if system::is_system_tenants_row(input.row)
            && session.principal_home == PrincipalHome::System
        {
            return self.system_tenants_read(session, reresolve, input, request);
        }
        // (S4.2-C) the System super-admin grant: built for a system principal only, decided by CP-019 ([`system`])
        if system::is_system_grant_row(input.row) {
            let outer = outer_request_acting(
                session,
                input,
                request,
                self.development_epoch(),
                Acting::SystemGrant,
            )?;
            return self.send(session, input.row, &outer);
        }
        // (S4.2-B) a system principal's tenant limits change: storage's System ALLOW first ([`system`])
        if system::is_system_tenant_row(input.row)
            && session.principal_home == PrincipalHome::System
        {
            return self.run_system_on_tenant(session, reresolve, input, request);
        }
        // (S4.19 task 1, nv-stx7's condition 5) a system principal's tenant read is decided by storage's evaluate
        if TENANT_READS.contains(&input.row.operation.0)
            && session.principal_home == PrincipalHome::System
        {
            return Err(self.system_tenant_read(session, reresolve, input, request));
        }
        let outer = outer_request(session, input, request, self.development_epoch())?;
        let routed = self.send(session, input.row, &outer)?;
        located(input, &outer, routed)
    }

    /// Field 13: the agent's own persisted mode (SEAM-17 INV-MGT-23: never a request field), 0 = production.
    pub(super) fn development_epoch(&self) -> u64 {
        (self.development)().map_or(0, DevelopmentEpoch::get)
    }

    /// Sends the checked `outer` dispatch of `row` to the product handler, relaying its nested requests under the
    /// inner-hop check, and reads the answer (module docs).
    fn send(
        &self,
        session: &VerifiedClusterSession,
        row: &'static RouteSpec,
        outer: &DispatchRequest,
    ) -> Result<Routed, Refused> {
        // SEAM-17 INV-MGT-34: a row whose role no hosted provider serves here is planned, before anything is built
        let RouteClass::ProductDispatch { role } = row.class else {
            return Err(Refused::Code(err::ERR_FEATURE_PLANNED));
        };
        let instance = instance_of(role).ok_or(Refused::Code(err::ERR_FEATURE_PLANNED))?;
        // nv-stx7's R6 (SEAM-14 §3.8 check 6): a restricted session's restriction never admits a product dispatch (the
        // session check already refuses a restricted cluster row; this holds it on the dispatch path too)
        if session.restriction != Restriction::None {
            tracing::info!("cluster dispatch: a restricted session on a product route; refused");
            return Err(Refused::Code(auz::AUZ_DENIED));
        }
        // SEAM-17 INV-MGT-12: the registry's keyed rows are its mutations (a ProductDispatch POST, PUT, PATCH or DELETE
        // needs idempotency required, a GET not_applicable: the generator's method rule, the XO's ruling of 15 November
        // 2026); each needs its key and its audit row. An audited GET (a read audit) is a read: no key, no audit_ref
        let mutating = row.idempotency == IdempotencyRule::Required;
        let fingerprint = outer
            .idempotency
            .as_ref()
            .and_then(IdempotencyBinding::fingerprint);
        if mutating && fingerprint.is_none() {
            return Err(Refused::Code(err::ERR_INTERNAL));
        }
        // SEAM-02 INV-DM-24: (S4.20 P3) the row's lent IDs, drawn fresh by the agent's kernel for this dispatch alone
        // ([`ROUTE_LEND`]); a failed draw sends nothing
        let lend: Vec<Lend> = route_lend_of(&outer.operation).copied().collect();
        let lent_outer;
        let (outer, lent) = if lend.is_empty() {
            (outer, Vec::new())
        } else {
            let lent = super::provider_tick::draw_lent(&lend, &mut super::provider_tick::os_lend)
                .ok_or_else(|| {
                tracing::error!("cluster dispatch: no ID drawn for the route's lend; nothing sent");
                Refused::Code(err::ERR_INTERNAL)
            })?;
            let mut o = outer.clone();
            o.lent_ids = lent
                .iter()
                .map(|(row, ids)| dispatch::LentIds {
                    kind: u32::from(row.kind),
                    ids: ids.iter().map(|i| i.to_vec()).collect(),
                })
                .collect();
            lent_outer = o;
            (
                &lent_outer,
                lent.into_iter()
                    .map(|(row, ids)| (row, ids.into_iter().collect()))
                    .collect(),
            )
        };
        let mut consumed = std::collections::BTreeSet::new();
        let encoded = outer.encode_to_vec();
        let own =
            dispatch::inner_hop_fields(&encoded).map_err(|_| Refused::Code(err::ERR_INTERNAL))?;
        let (own_id, own_principal, own_idempotency, own_generation) = (
            own.request_id.to_vec(),
            own.principal.to_vec(),
            own.idempotency.to_vec(),
            own.principal_state_generation,
        );
        // S4.18 B3a: the open dispatch's chain, raw, for the repository read's byte-for-byte comparison
        let own_chain: Vec<Vec<u8>> = dispatch::target_chain_fields(&encoded)
            .map_err(|_| Refused::Code(err::ERR_INTERNAL))?
            .into_iter()
            .map(<[u8]>::to_vec)
            .collect();
        let verify_open =
            host_methods_for(role, &outer.operation).contains(&dispatch::METHOD_REPOSITORY_GET);
        let outer_operation = outer.operation.clone();
        // S4.18 B5: the policy read's scope is the verify's and the policy get's
        let policy_scope = policy_read_open(role, &outer.operation);
        let storage = Arc::clone(&self.storage);
        let mut relay = move |digest: &[u8; 32], n: NestedRequest<'_>| -> NestedAnswer {
            let repository_get = n.method == dispatch::METHOD_REPOSITORY_GET;
            // SEAM-16 INV-EXT-80: the read exists only on CP-005's session inside an open verify (never listed
            // otherwise; a session that sends it anyway broke the method's contract)
            if repository_get && !verify_open {
                tracing::warn!(
                    "cluster dispatch: repository.get outside an open verify; session closed"
                );
                return NestedAnswer::Violation("repository.get outside a verify dispatch");
            }
            // The SEAM-16 §3.19.5 inner hop (coordinator ruling (2), nv-stx7's ruling D): before any byte goes out
            let Ok(f) = dispatch::inner_hop_fields(n.body) else {
                tracing::warn!("cluster dispatch: the handler's nested request does not decode");
                return NestedAnswer::Violation("a nested request that does not decode");
            };
            // (WP-D3-19 task 2) a read (a GET, audited or not) carries no field 9, so its nested request carries none; every
            // other comparison is unchanged
            if f.principal.is_empty()
                || (mutating && f.idempotency.is_empty())
                || f.principal != own_principal.as_slice()
                || f.idempotency != own_idempotency.as_slice()
                || f.principal_state_generation != own_generation
                || f.request_id != own_id.as_slice()
                || !f.authority.is_empty()
                // S4.14 (R1b (3)): a nested request never carries the KMS hop; only the agent's key handler sets it
                || f.kms_admin.is_some()
            {
                tracing::warn!(
                    "cluster dispatch: the nested request does not carry the open dispatch's caller; session closed"
                );
                return NestedAnswer::Violation("a nested request for another caller");
            }
            let Ok(id) = <[u8; 16]>::try_from(f.request_id) else {
                return NestedAnswer::Violation("a nested request without its ID");
            };
            if repository_get && let Some(answer) = repository_get_refusal(n.body, &own_chain) {
                return answer;
            }
            // SEAM-17 INV-MGT-08: (S4.20 P1b-3b; SEAM-03 owner nv-stx5's C5) a routed metadata.dispatch carries the open
            // dispatch's verified target chain byte for byte, as repository.get does: a handler never names another
            // tenant or namespace than the route's. A host tick is exempt (its own relay, provider_tick.rs: the tick
            // has no chain and storage checks its served set)
            if !repository_get && !same_chain(n.body, &own_chain) {
                tracing::warn!(
                    "cluster dispatch: a metadata.dispatch for another target; session closed"
                );
                return NestedAnswer::Violation("a nested metadata.dispatch for another target");
            }
            // nv-stx's CP-005 verify-ids ruling, condition 3 (S4.18 B5): inside a verify or a policy get the scope is
            // the one policy read (and, in a verify only, 0x0102); that read exists nowhere else. (S4.18 T2-1d-3b) The
            // backup routes bind their own inner operation the same way. Anything else broke the method's contract:
            // nothing is relayed
            if !repository_get {
                let nested = dispatch::decode_request(n.body).ok();
                let op_ok = nested
                    .as_ref()
                    .is_some_and(|r| nested_metadata_op_ok(role, &outer_operation, &r.operation));
                if !op_ok {
                    tracing::warn!(
                        policy_scope,
                        "cluster dispatch: a metadata.dispatch outside the open dispatch's scope; session closed"
                    );
                    return NestedAnswer::Violation(
                        "a metadata.dispatch outside the open dispatch's scope",
                    );
                }
                if let Some(r) = nested {
                    // SEAM-16 INV-EXT-14: (S4.20 P3) only the agent lends: a nested request naming lent IDs broke the
                    // method's contract
                    if !r.lent_ids.is_empty() {
                        tracing::warn!(
                            "cluster dispatch: a nested request carrying lent IDs; session closed"
                        );
                        return NestedAnswer::Violation("a nested request carrying lent IDs");
                    }
                    // SEAM-16 INV-EXT-14: (S4.20 P3) a nested insert of a lent family names an ID this dispatch lent, once
                    if r.operation == nv_stx_mgmt_api::provider_records::OPERATION_RECORDS_COMMIT {
                        match check_route_lent(&r.body, &lent, &consumed) {
                            Ok(used) => consumed.extend(used),
                            Err(why) => {
                                tracing::warn!(
                                    reason = why,
                                    "cluster dispatch: a nested commit outside the dispatch's lent IDs; refused, nothing forwarded"
                                );
                                return NestedAnswer::Respond(Err(
                                    super::provider_tick::CAPABILITY_DENIED,
                                ));
                            }
                        }
                    }
                }
            }
            let origin = ProviderOrigin {
                provider_code: if repository_get {
                    HOST_METHOD_REPOSITORY_GET
                } else {
                    HOST_METHOD_METADATA_DISPATCH
                },
                provider: instance.to_owned(),
                release_digest: digest.to_vec(),
                // SEAM-25 INV-BIL-08: (S4.20 P4a, P3's storage MED) storage ties a route commit's transition to the
                // outer route operation, named here by the agent from the DISPATCH it built, never by the provider
                route_operation: if repository_get {
                    String::new()
                } else {
                    outer_operation.clone()
                },
            };
            match storage.forward(HandlerRole::Metadata, &id, n.body, origin) {
                // B3a plan item 1: an object over the reply bound is refused, never truncated
                Ok(answer)
                    if repository_get
                        && answer.body.len() > dispatch::REPOSITORY_GET_MAX_REPLY_BYTES =>
                {
                    tracing::warn!(
                        "cluster dispatch: a repository object over the reply bound; refused"
                    );
                    NestedAnswer::Respond(Err("ERR_LIMIT_EXCEEDED"))
                }
                Ok(answer) => NestedAnswer::Respond(Ok(answer.encode_to_vec())),
                Err(SccFailure::Busy | SccFailure::NotSent) => {
                    NestedAnswer::Respond(Err("ERR_DEPENDENCY_UNAVAILABLE"))
                }
                Err(SccFailure::Unknown) => NestedAnswer::Respond(Err("ERR_OUTCOME_UNKNOWN")),
            }
        };
        match self.handler.dispatch(role, outer, &mut relay) {
            Ok(r) if (200..300).contains(&r.status) => {
                // SEAM-17 INV-MGT-12: a committed mutation carries its audit reference, or it is not a success
                if let (true, Some(fp)) = (r.audit_ref.is_empty(), fingerprint.filter(|_| mutating))
                {
                    tracing::error!(
                        status = r.status,
                        "cluster dispatch: a 2xx without an audit reference; answered outcome unknown"
                    );
                    return Err(Refused::Unknown(fp));
                }
                Ok(Routed::Ok(
                    u16::try_from(r.status).unwrap_or(500),
                    r.body,
                    r.etag_revision,
                ))
            }
            Ok(r) => Ok(Routed::Problem(
                u16::try_from(r.status).unwrap_or(500),
                r.body,
            )),
            Err(RouteFailure::NotSent) => Err(Refused::Code(ext::EXT_PROVIDER_UNAVAILABLE)),
            Err(RouteFailure::Unknown) => match fingerprint.filter(|_| mutating) {
                Some(fp) => Err(Refused::Unknown(fp)),
                // a read wrote nothing whatever became of it: retry
                None => Err(Refused::Code(err::ERR_DEPENDENCY_UNAVAILABLE)),
            },
            Err(RouteFailure::Refused(code)) => Err(Refused::Code(code)),
        }
    }
}

/// (S4.18 T2-1d-3b) The `POST N/backups` 202 with its `Location`, the opened checkpoint's URL under the request's own
/// path; every other answer as it is. A 202 naming no `CheckpointId` committed something the caller cannot find:
/// outcome unknown, reconciled by the key fingerprint (SEAM-20 INV-ERR-13), never a 202 without its `Location`.
/// (S4.18 T5-1) The `POST N/backups/{checkpoint_id}/export` 202 the same way: the opened export's URL,
/// `…/backups/{checkpoint_id}/exports/{export_id}`, from the request's own path and the answer's `ExportId`.
/// (S4.18 T4-1c) The same for `POST N/restores`: its 202 names the `RestoreId`, the `Location` the restore's URL.
/// (S4.18 T5-2) The `POST N/imports` 202 likewise: the admitted import's URL, `…/imports/{import_id}`.
fn located(
    input: &RouteInput<'_>,
    outer: &DispatchRequest,
    routed: Routed,
) -> Result<Routed, Refused> {
    #[derive(serde::Deserialize)]
    struct Opened {
        checkpoint_id: String,
    }
    #[derive(serde::Deserialize)]
    struct Planned {
        restore_id: String,
    }
    #[derive(serde::Deserialize)]
    struct ExportOpened {
        export_id: String,
    }
    #[derive(serde::Deserialize)]
    struct Admitted {
        import_id: String,
    }
    let operation = input.row.operation.0;
    match routed {
        Routed::Ok(202, body, _)
            if operation == dispatch::OPERATION_BACKUPS_CREATE
                || operation == dispatch::OPERATION_RESTORES_CREATE
                || operation == dispatch::OPERATION_BACKUPS_EXPORT
                || operation == dispatch::OPERATION_IMPORTS_CREATE =>
        {
            let path = input.path.trim_end_matches('/');
            let url = if operation == dispatch::OPERATION_BACKUPS_CREATE {
                serde_json::from_slice::<Opened>(&body)
                    .ok()
                    .and_then(|o| nv_stx_types::id::CheckpointId::parse_text(&o.checkpoint_id).ok())
                    .map(|ck| format!("{path}/{}", ck.to_text()))
            } else if operation == dispatch::OPERATION_IMPORTS_CREATE {
                // (S4.18 T5-2) the admitted import's URL under the request's own path
                serde_json::from_slice::<Admitted>(&body)
                    .ok()
                    .and_then(|a| nv_stx_types::id::ImportId::parse_text(&a.import_id).ok())
                    .map(|im| format!("{path}/{}", im.to_text()))
            } else if operation == dispatch::OPERATION_RESTORES_CREATE {
                serde_json::from_slice::<Planned>(&body).ok().and_then(|p| {
                    nv_stx_types::id::RestoreId::parse_text(&p.restore_id)
                        .ok()
                        .map(|r| format!("{path}/{}", r.to_text()))
                })
            } else {
                let xp = serde_json::from_slice::<ExportOpened>(&body)
                    .ok()
                    .and_then(|o| nv_stx_types::id::ExportId::parse_text(&o.export_id).ok());
                match (path.strip_suffix("/export"), xp) {
                    (Some(base), Some(xp)) => Some(format!("{base}/exports/{}", xp.to_text())),
                    _ => None,
                }
            };
            match url {
                Some(url) => Ok(Routed::Located(202, body, url)),
                None => {
                    tracing::error!(
                        operation,
                        "cluster dispatch: a create 202 naming no resource; answered outcome unknown"
                    );
                    match outer
                        .idempotency
                        .as_ref()
                        .and_then(IdempotencyBinding::fingerprint)
                    {
                        Some(fp) => Err(Refused::Unknown(fp)),
                        None => Err(Refused::Code(err::ERR_INTERNAL)),
                    }
                }
            }
        }
        other => Ok(other),
    }
}

impl Refused {
    /// The reconcile reference of an unknown outcome.
    pub(crate) fn reconcile(fingerprint: &[u8; 8]) -> ProblemReconcile {
        ProblemReconcile::idempotency(fingerprint)
    }
}

/// The `"r<revision>"` entity tag's revision (SEAM-17 §3.3); `None` for any other value.
fn revision_of(tag: &str) -> Option<u64> {
    let inner = tag.strip_prefix("\"r")?.strip_suffix('"')?;
    nv_stx_mgmt_api::meta::Revision::parse(inner)
        .ok()
        .map(nv_stx_mgmt_api::meta::Revision::get)
}

/// SHA-256(principal ID ‖ key): field 9's `actor_key_digest`, the SEAM-18 `idempotency_digest` (exactly 32 bytes).
pub(crate) fn actor_key_digest(principal: &[u8; 16], key: &str) -> [u8; 32] {
    let mut input = Vec::with_capacity(16 + key.len());
    input.extend_from_slice(principal);
    input.extend_from_slice(key.as_bytes());
    sha256(&input)
}

/// The outer `DISPATCH` of `input` for `session` (module docs).
///
/// # Errors
/// [`Refused`]: the route's own refusals (no or several keys or tags, a body over the route's bound, a path the row
/// cannot target) before anything is sent.
pub(crate) fn outer_request(
    session: &VerifiedClusterSession,
    input: &RouteInput<'_>,
    request: &RequestId,
    development_epoch: u64,
) -> Result<DispatchRequest, Refused> {
    outer_request_acting(session, input, request, development_epoch, Acting::Home)
}

/// Whose tenant an outer `DISPATCH` acts in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Acting {
    /// The session's home tenant (every tenant and namespace row of a tenant-home principal), or a membership row's
    /// cluster.
    Home,
    /// (S4.2-B) The path's tenant, for a system principal on [`system::is_system_tenant_row`] only, after storage's
    /// System `ALLOW` ([`ClusterDispatch::run_system_on_tenant`]).
    SystemOnTenantRow,
    /// (S5.8 slice 2) The cluster's `[System(cluster)]` target, for a system principal on a System write row
    /// ([`system::is_system_write_row`]) only, after [`system::system_call`]'s checks ([`ClusterDispatch::run_system`]).
    SystemRow,
    /// (S4.2-C) The cluster's System scope, for a system principal on [`system::is_system_grant_row`] only; (S3.6
    /// slice 1b) the path's tenant on the tenant namespace create.
    SystemGrant,
}

/// [`outer_request`], acting as `acting` says.
///
/// # Errors
/// [`Refused`], as [`outer_request`].
pub(crate) fn outer_request_acting(
    session: &VerifiedClusterSession,
    input: &RouteInput<'_>,
    request: &RequestId,
    development_epoch: u64,
    acting: Acting,
) -> Result<DispatchRequest, Refused> {
    let row = input.row;
    if let BodyKind::Json { max_bytes } = row.body
        && input.body.len() > max_bytes as usize
    {
        return Err(Refused::Status(err::ERR_LIMIT_EXCEEDED, 413));
    }
    // SEAM-17 INV-MGT-11: a revision-guarded mutation without If-Match is 428, never applied blind; several tags are 412
    // on every row; (S4.7 slice 5, WP-D3-19 task 2) a row with no revision rule carries none, whatever single tag the
    // request sent (the registry decides, never the method); (S2.7 task 3; SEAM-17 owners, 14 November 2026) a create
    // has no revision yet: an If-Match sent names a revision no resource has, so it fails as a stale one would (412),
    // never ignored; the required Idempotency-Key below makes the retry safe instead
    let if_match_text = match (row.revision, input.if_match) {
        (_, Err(())) => return Err(Refused::Code(err::ERR_REVISION_CONFLICT)),
        (RevisionRule::None, Ok(_)) => None,
        (RevisionRule::Create, Ok(None)) => None,
        (RevisionRule::Create, Ok(Some(_))) => {
            return Err(Refused::Code(err::ERR_REVISION_CONFLICT));
        }
        (RevisionRule::IfMatchRequired, Ok(Some(t))) => Some(t),
        (RevisionRule::IfMatchRequired, Ok(None)) => {
            return Err(Refused::Code(err::ERR_PRECONDITION_REQUIRED));
        }
    };
    // S6.23 M9-2 (R17): the `S/membership` rows, the only system-scope cluster rows
    let membership = MEMBERSHIP_OPERATIONS.contains(&row.operation.0);
    // (R19 as amended) on the declare row "r0" names no record yet; every other row's revisions start at 1 (M9-2b, R28:
    // a drain or remove needs an existing record, so its "r0" is 412 with nothing sent)
    let declare = row.operation.0 == MEMBERSHIP_DECLARE;
    // (S5.8 slice 2, nv-stx3's ruling) an ingress group's PUT: "0" (or the ETag form "r0") creates only, "r<n>" replaces
    // record revision n; CP-019 maps 0 to "expected absent"
    let create_only = acting == Acting::SystemRow && system::is_system_write_row(row);
    let if_match = if_match_text
        .map(|t| {
            if (declare && t == "\"r0\"") || (create_only && matches!(t, "\"0\"" | "\"r0\"")) {
                Some(0)
            } else {
                revision_of(t)
            }
            .ok_or(Refused::Code(err::ERR_REVISION_CONFLICT))
        })
        .transpose()?;
    // SEAM-20 INV-ERR-24: the key is required on this route and judged before anything runs (§3.16); a row whose rule
    // is NotApplicable reads none
    let key = match (row.idempotency, input.idempotency_key) {
        (IdempotencyRule::NotApplicable, _) | (IdempotencyRule::Optional, Ok(None)) => None,
        (_, Ok(Some(k))) => Some(k),
        (IdempotencyRule::Required, Ok(None)) => {
            return Err(Refused::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED));
        }
        (_, Err(())) => return Err(Refused::Code(err::ERR_IDEMPOTENCY_KEY_INVALID)),
    };
    let key_fingerprint = key
        .map(|k| {
            nv_stx_errors::idempotency::key_fingerprint_input(k.as_bytes())
                .map(|i| nv_stx_errors::idempotency::key_fingerprint(&sha256(&i)))
                .ok_or(Refused::Code(err::ERR_IDEMPOTENCY_KEY_INVALID))
        })
        .transpose()?;
    let Audience::ClusterMgmt(cluster) = session.audience else {
        return Err(Refused::Code(auz::AUZ_DENIED));
    };
    let mut query = Vec::new();
    let (target_chain, path_params, actor_scope, body) = if membership {
        let (chain, body) = membership_target(session, &cluster, input)?;
        (chain, Vec::new(), ActorScope::System, body)
    } else if acting == Acting::SystemOnTenantRow && system::is_billing_row(row) {
        // (S4.20 P3) an invoice row's chain names its namespace too; `{invoice_id}` rides as field 6; (S4.20 P4a) and a
        // credit-note or payment-record row's the same, its ID as field 6
        // (S4.20 P4b1) and its query words past `namespace_id` (a document get's `invoice_id`, the invoice get's
        // `page`) as field 7
        let (chain, path_params, words) = invoice_target(session, input)?;
        query = words;
        (chain, path_params, ActorScope::System, input.body.to_vec())
    } else if acting == Acting::SystemOnTenantRow {
        // (S3.6 slice 3) a user row's `{user_id}` rides as field 6, never in the chain
        let (chain, path_params) = system_tenant_target(session, input)?;
        (chain, path_params, ActorScope::System, input.body.to_vec())
    } else if acting == Acting::SystemRow {
        // SEAM-17 INV-MGT-08: (S5.8 slice 2) the session's own cluster, never a path, header or body field; the caller
        // checked the principal is system-home and fills the path parameters ([`system::system_call`])
        if session.principal_home != PrincipalHome::System {
            return Err(Refused::Code(auz::AUZ_DENIED));
        }
        let chain = vec![ScopeRef {
            kind: ScopeKind::System as i32,
            id: cluster.as_bytes().to_vec(),
        }];
        (chain, Vec::new(), ActorScope::System, input.body.to_vec())
    } else if acting == Acting::SystemGrant {
        let chain = system_grant_target(session, &cluster, input)?;
        (chain, Vec::new(), ActorScope::System, input.body.to_vec())
    } else {
        // SEAM-14 INV-AUZ-17: (S4.2-B) a tenant's ceilings are a super administrator's; a tenant-home principal, its
        // tenant's root included, never sets them; (S4.2-C) nor does it ever reach the System grant
        if system::is_system_tenant_row(row) || system::is_system_grant_row(row) {
            tracing::info!(
                "cluster dispatch: a tenant principal on a super administrator's row; refused"
            );
            // SEAM-03 INV-MD-02: (S4.20 P3) another tenant's invoices are never a hint that they exist: concealed
            if system::is_billing_row(row) && !path_tenant_is_home(session, input) {
                return Err(Refused::Code(err::ERR_CONCEALED_NOT_FOUND));
            }
            return Err(Refused::Code(auz::AUZ_DENIED));
        }
        let (chain, path_params) = if input.row.operation.0 == OP_TENANT_BILLING_USAGE_GET {
            let (chain, rest) = billing_usage_target(session, input)?;
            query = rest;
            (chain, Vec::new())
        } else {
            tenant_target(session, input)?
        };
        (
            chain,
            path_params,
            match session.principal_home {
                PrincipalHome::Tenant(t) => ActorScope::Tenant(*t.as_bytes()),
                PrincipalHome::System => return Err(Refused::Code(auz::AUZ_DENIED)),
            },
            input.body.to_vec(),
        )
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
    // SEAM-17 INV-MGT-10: the binding is the authority, the actor, the operation, the target, the exact If-Match and
    // the body (SEAM-20 §3.16); a row read without a key has none
    let idempotency = match (key, key_fingerprint) {
        (Some(key), Some(key_fingerprint)) => {
            let binding = BindingTuple {
                authority_scope: BindingAuthority::Cluster,
                authority_id: *cluster.as_bytes(),
                actor_scope,
                actor: *session.principal_id.as_bytes(),
                operation_id: row.operation.0,
                target: input.path,
                if_match: if_match_text.map(str::as_bytes),
                schema_digest: None,
                body_digest: super::idempotency::body_digest(input.body),
            }
            .digest_input()
            .map_err(|_| Refused::Code(err::ERR_INTERNAL))?;
            Some(IdempotencyBinding {
                key_fingerprint: key_fingerprint.to_vec(),
                binding_digest: sha256(&binding).to_vec(),
                actor_key_digest: actor_key_digest(session.principal_id.as_bytes(), key).to_vec(),
            })
        }
        _ => None,
    };
    Ok(DispatchRequest {
        request_id: request.as_bytes().to_vec(),
        operation: row.operation.0.to_owned(),
        target_chain,
        path_params,
        authority: Some(dispatch::AuthorityScope::from_domain(&authority)),
        principal: Some(dispatch::PrincipalContext::from_domain(&principal)),
        if_match,
        idempotency,
        body,
        // the agent has no wall clock (XO ruling TT-A1): the handler's and storage's own caps bound it
        deadline_unix_ms: DEADLINE_NO_WALL_CLOCK,
        development_epoch,
        principal_state_generation: session.principal_state_generation.get(),
        // S4.14: the KMS hop rides only on the key routes' own handler (keys_dispatch), never on a generic dispatch
        kms_admin: None,
        // S5.8 slice 1: no tenant, namespace or membership row takes a query (only a System row fills one, in
        // [`system`]); (S4.20 P1b-3c1) except the billing usage read, whose words past `namespace_id` CP-023 checks
        query,
        // (S4.20 P3) drawn in `send`, for a [`ROUTE_LEND`] row only
        lent_ids: Vec::new(),
    })
}

/// (S4.20 P1b-3c1) `GET /v1/tenants/{tenant_id}/billing/usage?namespace_id=…` (CP-023's `usage_route::OPERATION`).
pub(crate) const OP_TENANT_BILLING_USAGE_GET: &str = "tenants.billing.usage.get";
/// The billing usage read's query word that names the chain's namespace.
const QUERY_NAMESPACE_ID: &str = "namespace_id";

/// (S4.20 P1b-3c1; SEAM-03 owner nv-stx5's C5, the SEAM-17 co-owner's condition 7) The billing usage read's target
/// chain, exactly `[tenant, namespace]`: the tenant is the path's, only when it is the session's home tenant (a
/// foreign, unparseable or system one is `AUZ_DENIED`, as the limits read), the namespace the `namespace_id` query
/// word's. The other query words ride as field 7, in request order, for CP-023 to check against the row's schema.
///
/// # Errors
/// `AUZ_DENIED` (above); `MGT_FIELD_INVALID` naming the query for a missing or repeated `namespace_id`, a word that is
/// not `name=value` or more words than field 7 holds; the concealed not-found for a `namespace_id` that does not parse
/// (a namespace of another tenant is storage's concealed not-found).
fn billing_usage_target(
    session: &VerifiedClusterSession,
    input: &RouteInput<'_>,
) -> Result<(Vec<ScopeRef>, Vec<dispatch::PathParam>), Refused> {
    let PrincipalHome::Tenant(tenant) = session.principal_home else {
        tracing::info!("cluster dispatch: a system principal on the billing usage read; refused");
        return Err(Refused::Code(auz::AUZ_DENIED));
    };
    // SEAM-03 INV-MD-02: only the caller's own home tenant; any other tenant ID is never a hint that it exists
    let [("tenant_id", t)] = input.params else {
        return Err(Refused::Code(err::ERR_FEATURE_PLANNED));
    };
    if TenantId::parse_text(t).ok() != Some(tenant) {
        tracing::info!("cluster dispatch: the billing usage read for another tenant; refused");
        return Err(Refused::Code(auz::AUZ_DENIED));
    }
    let invalid = || Refused::Field(dispatch::ParamsField::Query.path());
    let mut namespace = None;
    let mut rest = Vec::new();
    for seg in input
        .query
        .filter(|q| !q.is_empty())
        .into_iter()
        .flat_map(|q| q.split('&'))
    {
        let (name, value) = seg.split_once('=').ok_or_else(invalid)?;
        if name == QUERY_NAMESPACE_ID {
            if namespace.replace(value).is_some() {
                return Err(invalid());
            }
            continue;
        }
        // never more than field 7's bound is collected, whatever the query holds
        if rest.len() >= dispatch::MAX_PARAMS {
            return Err(invalid());
        }
        rest.push(dispatch::PathParam {
            name: name.to_owned(),
            value: value.to_owned(),
        });
    }
    let ns = namespace.ok_or_else(invalid)?;
    let ns =
        NamespaceId::parse_text(ns).map_err(|_| Refused::Code(err::ERR_CONCEALED_NOT_FOUND))?;
    dispatch::check_params(&[], &rest).map_err(|f| Refused::Field(f.path()))?;
    Ok((
        vec![
            ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: tenant.as_bytes().to_vec(),
            },
            ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: ns.as_bytes().to_vec(),
            },
        ],
        rest,
    ))
}

/// The declare row's registry operation.
const MEMBERSHIP_DECLARE: &str = "system.membership.members.declare";
/// S6.23 M9-2b: the drain row's registry operation.
const MEMBERSHIP_DRAIN: &str = "system.membership.members.drain";
/// S6.23 M9-2b: the remove row's registry operation.
const MEMBERSHIP_REMOVE: &str = "system.membership.members.remove";

/// S6.23 M9-2 (M9-2b: drain and remove): the registry operations of the `/v1/system/membership*` rows (R17, R28).
pub(crate) const MEMBERSHIP_OPERATIONS: [&str; 4] = [
    "system.membership.get",
    MEMBERSHIP_DECLARE,
    MEMBERSHIP_DRAIN,
    MEMBERSHIP_REMOVE,
];

/// Whether `body` is the empty JSON object.
fn empty_object(body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .is_some_and(|v| v.as_object().is_some_and(serde_json::Map::is_empty))
}

/// S6.23 M9-2 (R17, nv-stx3, 16 November 2026; M9-2b, R28): an `S/membership` row's target chain `[Cluster(the
/// session's cluster)]` and the dispatch body: none for the GET; for a node's declare, drain or remove, the dispatch
/// body names the path's node, `{"node_id":"nd_…"}` (the binding digest stays over the client's body). The client's
/// declare body must be the empty JSON object, and so must its drain body; a remove's body is ignored, never parsed.
///
/// # Errors
/// `AUZ_DENIED` for a principal that is not a system principal (nothing sent); `ERR_CONCEALED_NOT_FOUND` for a node ID
/// that does not parse; `ERR_MALFORMED_MESSAGE` for a declare body other than `{}`; `MGT_FIELD_INVALID` (422) for a drain
/// body other than `{}` (R28).
fn membership_target(
    session: &VerifiedClusterSession,
    cluster: &nv_stx_types::id::ClusterId,
    input: &RouteInput<'_>,
) -> Result<(Vec<ScopeRef>, Vec<u8>), Refused> {
    // SEAM-17 INV-MGT-08: (R17) the system-principal refusal opens for these rows only, and only for a system
    // principal: the target is the session's own cluster, never a path, header or body field; a tenant principal is
    // AUZ_DENIED with nothing sent (R18: CP-019 then checks it is Active at its session's generation)
    if !matches!(session.principal_home, PrincipalHome::System) {
        tracing::info!(
            "cluster dispatch: a tenant principal on a system membership route; refused"
        );
        return Err(Refused::Code(auz::AUZ_DENIED));
    }
    let chain = vec![ScopeRef {
        kind: ScopeKind::Cluster as i32,
        id: cluster.as_bytes().to_vec(),
    }];
    let body = match input.params {
        [] => Vec::new(),
        [("node_id", n)] => {
            let node = nv_stx_types::id::NodeId::parse_text(n)
                .map_err(|_| Refused::Code(err::ERR_CONCEALED_NOT_FOUND))?;
            match input.row.operation.0 {
                MEMBERSHIP_DECLARE if !empty_object(input.body) => {
                    return Err(Refused::Code(err::ERR_MALFORMED_MESSAGE));
                }
                // (R28) the drain's body is exactly {}, a field error otherwise
                MEMBERSHIP_DRAIN if !empty_object(input.body) => {
                    return Err(Refused::Code(nv_stx_errors::mgt::MGT_FIELD_INVALID));
                }
                // (R28) the remove's body is ignored, never parsed
                MEMBERSHIP_DECLARE | MEMBERSHIP_DRAIN | MEMBERSHIP_REMOVE => {}
                // SEAM-17 INV-MGT-34: no other membership target is built yet
                _ => return Err(Refused::Code(err::ERR_FEATURE_PLANNED)),
            }
            serde_json::json!({ "node_id": node.to_text() })
                .to_string()
                .into_bytes()
        }
        // SEAM-17 INV-MGT-34: no other membership target is built yet
        _ => return Err(Refused::Code(err::ERR_FEATURE_PLANNED)),
    };
    Ok((chain, body))
}

/// (S4.2-B) The tenant limits change's chain for a system principal: `[the path's tenant]`, only on
/// [`system::is_system_tenant_row`] and only for a system-home session (module docs). (S3.6 slice 3) A user row's
/// `{user_id}` is no scope: it is returned as path parameter [`system::PARAM_USER_ID`] in its canonical
/// `PrincipalId` text (field 6), and every other row carries none. (S3.6 slice 4) A credential row's
/// `{credential_id}` follows it as path parameter [`system::PARAM_CREDENTIAL_ID`] in its canonical `CredentialId` text.
///
/// # Errors
/// `AUZ_DENIED` for any other row or principal and for an unparseable or missing tenant, user or credential (the same
/// answer).
fn system_tenant_target(
    session: &VerifiedClusterSession,
    input: &RouteInput<'_>,
) -> Result<(Vec<ScopeRef>, Vec<dispatch::PathParam>), Refused> {
    // SEAM-03 INV-MD-02: the path's tenant, only after storage's System ALLOW for this row; an unparseable or missing
    // tenant is the same AUZ_DENIED. CP-019 decides again in the write's own transaction
    if session.principal_home != PrincipalHome::System || !system::is_system_tenant_row(input.row) {
        tracing::info!(
            "cluster dispatch: not a system principal on a system principal's tenant row; refused"
        );
        return Err(Refused::Code(auz::AUZ_DENIED));
    }
    let (t, user, credential) = match input.params {
        [("tenant_id", t)] => (*t, None, None),
        // SEAM-14 INV-AUZ-15: (S3.6 slice 3) the user is a sub-resource of the tenant, never a scope of the chain
        [("tenant_id", t), (system::PARAM_USER_ID, u)] => (*t, Some(*u), None),
        // (S3.6 slice 4) and the user's credential a sub-resource of the user, never a scope either
        [
            ("tenant_id", t),
            (system::PARAM_USER_ID, u),
            (system::PARAM_CREDENTIAL_ID, c),
        ] => (*t, Some(*u), Some(*c)),
        _ => return Err(Refused::Code(auz::AUZ_DENIED)),
    };
    let t =
        nv_stx_types::id::TenantId::parse_text(t).map_err(|_| Refused::Code(auz::AUZ_DENIED))?;
    let mut path_params = Vec::new();
    // the canonical text of a PrincipalId, re-parsed by the handler; a text that is none is the same AUZ_DENIED
    if let Some(u) = user {
        path_params.push(dispatch::PathParam {
            name: system::PARAM_USER_ID.to_owned(),
            value: PrincipalId::parse_text(u)
                .map_err(|_| Refused::Code(auz::AUZ_DENIED))?
                .to_text(),
        });
    }
    // (S3.6 slice 4) the canonical text of a CredentialId, the same way
    if let Some(c) = credential {
        path_params.push(dispatch::PathParam {
            name: system::PARAM_CREDENTIAL_ID.to_owned(),
            value: CredentialId::parse_text(c)
                .map_err(|_| Refused::Code(auz::AUZ_DENIED))?
                .to_text(),
        });
    }
    Ok((
        vec![ScopeRef {
            kind: ScopeKind::Tenant as i32,
            id: t.as_bytes().to_vec(),
        }],
        path_params,
    ))
}

/// (S4.20 P3) Whether the path's `{tenant_id}` is the session's home tenant (a system principal has none).
fn path_tenant_is_home(session: &VerifiedClusterSession, input: &RouteInput<'_>) -> bool {
    let PrincipalHome::Tenant(home) = session.principal_home else {
        return false;
    };
    matches!(input.params.first(), Some(("tenant_id", t)) if TenantId::parse_text(t).ok() == Some(home))
}

/// (S4.20 P3) An invoice row's chain for a system principal (module docs of [`system`], "The tenant's invoices"):
/// `[the path's tenant, the namespace]`, the namespace the create body's `namespace_id` or the get's and finalize's
/// `namespace_id` query word, and `{invoice_id}` as path parameter [`system::PARAM_INVOICE_ID`] in its canonical text.
/// (S4.20 P4b1) Its third item is field 7, the row's query words past `namespace_id`: a document get's required
/// `invoice_id` (canonical text; a text that is no InvoiceId is `AUZ_DENIED`), the invoice get's optional `page`.
///
/// # Errors
/// `AUZ_DENIED` for a principal that is not system-home, or an unparseable or missing tenant, namespace or invoice (the
/// same answer, before storage is asked); `MGT_FIELD_INVALID` naming the query for another or a repeated query word.
#[allow(clippy::type_complexity)]
fn invoice_target(
    session: &VerifiedClusterSession,
    input: &RouteInput<'_>,
) -> Result<
    (
        Vec<ScopeRef>,
        Vec<dispatch::PathParam>,
        Vec<dispatch::PathParam>,
    ),
    Refused,
> {
    let denied = || Refused::Code(auz::AUZ_DENIED);
    if session.principal_home != PrincipalHome::System {
        return Err(denied());
    }
    let create = system::is_billing_create(input.row);
    // (S4.20 P4a) the row's resource parameter: an invoice's, a credit note's or a payment record's
    let id_param = match input.row.operation.0 {
        system::OP_TENANT_BILLING_CREDIT_NOTES_GET => system::PARAM_CREDIT_NOTE_ID,
        system::OP_TENANT_BILLING_PAYMENT_RECORDS_GET => system::PARAM_PAYMENT_RECORD_ID,
        // (S4.20 P4b2)
        system::OP_TENANT_BILLING_ADJUSTMENTS_GET => system::PARAM_ADJUSTMENT_ID,
        system::OP_TENANT_BILLING_RECONCILIATIONS_GET
        | system::OP_TENANT_BILLING_RECONCILIATIONS_ACCEPT => system::PARAM_RECONCILIATION_ID,
        _ => system::PARAM_INVOICE_ID,
    };
    let (t, invoice) = match (create, input.params) {
        (true, [("tenant_id", t)]) => (*t, None),
        (false, [("tenant_id", t), (p, i)]) if *p == id_param => (*t, Some(*i)),
        _ => return Err(denied()),
    };
    let tenant = TenantId::parse_text(t).map_err(|_| denied())?;
    // SEAM-03 INV-MD-02: the namespace is named by the request, never trusted: storage's grant conceals a namespace of
    // another tenant, and CP-023 checks the stored invoice names this one
    // (S4.20 P4b1) the row's other query word: a document get's `invoice_id` (required: a document is keyed per
    // invoice) or the invoice get's `page` (optional)
    let document_get = matches!(
        input.row.operation.0,
        system::OP_TENANT_BILLING_CREDIT_NOTES_GET
            | system::OP_TENANT_BILLING_PAYMENT_RECORDS_GET
            | system::OP_TENANT_BILLING_ADJUSTMENTS_GET
    );
    let invoice_get = input.row.operation.0 == system::OP_TENANT_BILLING_INVOICES_GET;
    let mut words = Vec::new();
    let ns_text = if create {
        serde_json::from_slice::<serde_json::Value>(input.body)
            .ok()
            .and_then(|v| v.get(QUERY_NAMESPACE_ID)?.as_str().map(str::to_owned))
    } else {
        let invalid = || Refused::Field(dispatch::ParamsField::Query.path());
        let mut ns = None;
        let mut invoice_word = None;
        let mut page = None;
        for seg in input
            .query
            .filter(|q| !q.is_empty())
            .into_iter()
            .flat_map(|q| q.split('&'))
        {
            match seg.split_once('=') {
                Some((QUERY_NAMESPACE_ID, v)) if ns.is_none() => ns = Some(v.to_owned()),
                Some((system::PARAM_INVOICE_ID, v)) if document_get && invoice_word.is_none() => {
                    invoice_word = Some(v.to_owned());
                }
                Some((system::QUERY_PAGE, v)) if invoice_get && page.is_none() => {
                    // a canonical decimal below 100 (CP-023 bounds it by the invoice's own pages)
                    let canonical = (1..=2).contains(&v.len())
                        && v.bytes().all(|c| c.is_ascii_digit())
                        && (v == "0" || !v.starts_with('0'));
                    if !canonical {
                        return Err(invalid());
                    }
                    page = Some(v.to_owned());
                }
                _ => return Err(invalid()),
            }
        }
        if document_get {
            // SEAM-03 INV-MD-02: the invoice is named by the request, never trusted: CP-023 reads the document under
            // its own key, the chain tenant's, and conceals one of another invoice
            let i = invoice_word
                .and_then(|i| nv_stx_types::id::InvoiceId::parse_text(&i).ok())
                .ok_or_else(denied)?;
            words.push(dispatch::PathParam {
                name: system::PARAM_INVOICE_ID.to_owned(),
                value: i.to_text(),
            });
        }
        if let Some(p) = page {
            words.push(dispatch::PathParam {
                name: system::QUERY_PAGE.to_owned(),
                value: p,
            });
        }
        ns
    };
    let ns = ns_text
        .and_then(|n| NamespaceId::parse_text(&n).ok())
        .ok_or_else(denied)?;
    let path_params = match invoice {
        Some(i) => {
            // the ID's canonical text, of the row's own kind (another kind's text is denied, nothing sent)
            let value = match id_param {
                system::PARAM_CREDIT_NOTE_ID => nv_stx_types::id::CreditNoteId::parse_text(i)
                    .map_err(|_| denied())?
                    .to_text(),
                system::PARAM_PAYMENT_RECORD_ID => nv_stx_types::id::PaymentRecordId::parse_text(i)
                    .map_err(|_| denied())?
                    .to_text(),
                // (S4.20 P4b2)
                system::PARAM_ADJUSTMENT_ID => nv_stx_types::id::AdjustmentId::parse_text(i)
                    .map_err(|_| denied())?
                    .to_text(),
                system::PARAM_RECONCILIATION_ID => {
                    nv_stx_types::id::ReconciliationId::parse_text(i)
                        .map_err(|_| denied())?
                        .to_text()
                }
                _ => nv_stx_types::id::InvoiceId::parse_text(i)
                    .map_err(|_| denied())?
                    .to_text(),
            };
            vec![dispatch::PathParam {
                name: id_param.to_owned(),
                value,
            }]
        }
        None => Vec::new(),
    };
    Ok((
        vec![
            ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: tenant.as_bytes().to_vec(),
            },
            ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: ns.as_bytes().to_vec(),
            },
        ],
        path_params,
        words,
    ))
}

/// (S3.6 task 1; SEAM-14 owner nv-stx7's condition 1) The tenant reads whose resource another tenant's caller or a
/// system principal must see as absent (the concealed not-found an unknown installation gets), never as forbidden.
/// (S4.19 task 1, nv-stx7's conditions 1 and 5) The tenant get joins them for another tenant's caller only: a system
/// principal never reaches [`tenant_target`] on it ([`TENANT_READS`]). (S4.19 task 1 slice 3) So do the tenant user
/// get and list: their tenant is in the path, so another tenant's caller sees what a missing tenant gets on both.
/// (Slice 4) So does the tenant namespace list (SEAM-14 owner nv-stx7's condition 1: B on A's path is a missing tenant).
const CONCEALED_TENANT_READS: [&str; 6] = [
    "tenants.plugin_installations.get",
    "tenants.plugin_installations.list",
    "tenants.get",
    "tenants.users.get",
    "tenants.users.list",
    "tenants.namespaces.list",
];

/// (S4.19 task 1; SEAM-14 owner nv-stx7's condition 5) The tenant reads `GET /v1/tenants/{tenant_id}` and
/// `GET /v1/tenants`. A system principal on either is authorized by storage's System evaluate for the row's action
/// first ([`system`]): an `ALLOW` (the §3.22 super administrator, once SEAM-14 grants it) is `ERR_FEATURE_PLANNED`, since
/// the system-scope tenant scan does not exist; anything else is the system deny `AUZ_DENIED`. Never the concealed
/// not-found: a super administrator is never told a real tenant is missing. A tenant principal's get targets its own
/// home tenant only (another's, an unknown and a malformed ID are the concealed not-found); its list is `[its home
/// tenant]`, the one tenant it is admitted to. (S4.19 task 1 slice 2, nv-stx7's condition 5 one level down) The
/// namespace bucket reads `GET /v1/namespaces/{namespace_id}/buckets/{bucket_id}` and
/// `GET /v1/namespaces/{namespace_id}/buckets` take the same system path (the system-scope bucket scan does not exist
/// either); a tenant principal's target is `[its home tenant, namespace]` (and the bucket), and a namespace of another
/// tenant, an unknown one and a malformed ID are the concealed not-found (storage's kernel grant refuses the first two).
/// (S4.19 task 1 slice 3) The tenant user reads `GET /v1/tenants/{tenant_id}/users/{user_id}` and
/// `GET /v1/tenants/{tenant_id}/users` take the same system path (no system-scope user scan exists); a tenant
/// principal's target is `[its home tenant]`, and another tenant's, an unknown or a malformed tenant ID and a malformed
/// principal ID are the concealed not-found. (S4.19 task 1 slice 4) The namespace reads
/// `GET /v1/tenants/{tenant_id}/namespaces` and `GET /v1/namespaces/{namespace_id}` take the same system path (no
/// system-scope namespace scan exists); a tenant principal's list targets `[its home tenant]` (another tenant's, an
/// unknown or a malformed tenant ID are the concealed not-found) and its get `[its home tenant, namespace]` (a
/// namespace of another tenant and an unknown one are refused by storage exactly as a missing one, a malformed ID here).
/// (S4.19 T1 slices 5 and 6, SEAM-14 §3.22) An allowed system principal's tenant get and list and namespace list and
/// get are served, audited, by [`ClusterDispatch::system_tenants_read`]; the other rows here keep the planned answer.
pub(crate) const TENANT_READS: [&str; 8] = [
    "tenants.get",
    "tenants.list",
    "namespaces.buckets.get",
    "namespaces.buckets.list",
    "tenants.users.get",
    "tenants.users.list",
    "tenants.namespaces.list",
    "namespaces.get",
];

/// (S4.2-C) The System grant's chain: `[System(the session's cluster)]`, only on [`system::is_system_grant_row`], only
/// for a system-home session, and only with no path parameter. (S3.6 slice 1b) The tenant namespace create's chain is
/// `[Tenant(the path's tenant)]` instead, its only path parameter `tenant_id` in canonical `tn_` text.
///
/// # Errors
/// `AUZ_DENIED` for any other row or principal (nothing sent); `ERR_FEATURE_PLANNED` for a path parameter;
/// `ERR_CONCEALED_NOT_FOUND` for the namespace create's missing, unparseable or non-canonical tenant (nothing sent).
fn system_grant_target(
    session: &VerifiedClusterSession,
    cluster: &nv_stx_types::id::ClusterId,
    input: &RouteInput<'_>,
) -> Result<Vec<ScopeRef>, Refused> {
    // SEAM-14 INV-AUZ-17: a system role is never a tenant-home principal's, its tenant's root included; the System
    // scope is the session's own cluster, never a path, header or body value
    if session.principal_home != PrincipalHome::System || !system::is_system_grant_row(input.row) {
        tracing::info!("cluster dispatch: a tenant principal on the System grant; refused");
        return Err(Refused::Code(auz::AUZ_DENIED));
    }
    // SEAM-14 INV-AUZ-15: (S3.6 slice 1b) the namespace create's tenant is the path's, never a body value; CP-019
    // looks it up under the System rows it locks, and an unknown tenant is its concealed not-found
    if input.row.operation.0 == system::OP_TENANTS_NAMESPACES_CREATE {
        let tenant = match input.params {
            [("tenant_id", text)] => TenantId::parse_text(text)
                .ok()
                .filter(|t| t.to_text() == *text),
            _ => None,
        };
        // SEAM-20 INV-ERR-06: a missing, unparseable or non-canonical tenant answers as an unknown one does
        let Some(tenant) = tenant else {
            tracing::info!(
                "cluster dispatch: a namespace create naming no canonical tenant; refused"
            );
            return Err(Refused::Code(err::ERR_CONCEALED_NOT_FOUND));
        };
        return Ok(vec![ScopeRef {
            kind: ScopeKind::Tenant as i32,
            id: tenant.as_bytes().to_vec(),
        }]);
    }
    // SEAM-17 INV-MGT-34: the row has no path parameter
    if !input.params.is_empty() {
        return Err(Refused::Code(err::ERR_FEATURE_PLANNED));
    }
    Ok(vec![ScopeRef {
        kind: ScopeKind::System as i32,
        id: cluster.as_bytes().to_vec(),
    }])
}

/// (S4.19 T3, XO ruling (a)) The bucket ownership transfer's operation: its `[namespace_id, bucket_id]` row keeps the
/// namespace's chain with `{bucket_id}` as field 6, where every other bucket row's chain ends in the bucket.
const OP_BUCKET_OWNERSHIP_TRANSFER: &str = "namespaces.buckets.ownership.transfer";

/// A tenant or namespace row's target chain (module docs): `[home tenant, namespace]` or `[home tenant]`, and the
/// path parameters outside the chain (S4.18 B3a: the verify row's `policy_id`, field 6; S4.3: the rewrap row's
/// `key_id`, field 6).
///
/// # Errors
/// `AUZ_DENIED` for a system principal (it has no tenant to act in) and for a foreign tenant (the concealed not-found on
/// a create row and on [`CONCEALED_TENANT_READS`]); the concealed not-found for a namespace, policy, installation or key
/// ID that does not parse; `ERR_FEATURE_PLANNED` for any other target.
fn tenant_target(
    session: &VerifiedClusterSession,
    input: &RouteInput<'_>,
) -> Result<(Vec<ScopeRef>, Vec<dispatch::PathParam>), Refused> {
    // the target chain: a system principal has no tenant to act in (never inferred from the target)
    // (S2.7 task 3; SEAM-14 owner nv-stx7's ruling) a create route's resource is the tenant's: a system principal or
    // another tenant's sees it as absent, never as a forbidden one; (S3.6 task 1, nv-stx7's condition 1) so do the
    // tenant installation reads, the very answer an unknown installation gets
    let conceals = input.row.revision == RevisionRule::Create
        || CONCEALED_TENANT_READS.contains(&input.row.operation.0);
    let refusal = if conceals {
        err::ERR_CONCEALED_NOT_FOUND
    } else {
        auz::AUZ_DENIED
    };
    let PrincipalHome::Tenant(tenant) = session.principal_home else {
        tracing::info!("cluster dispatch: a system principal on a tenant route; refused");
        // (S4.19 task 1, nv-stx7's condition 5) the tenant reads' system deny is never the concealed not-found
        if TENANT_READS.contains(&input.row.operation.0) {
            return Err(Refused::Code(auz::AUZ_DENIED));
        }
        // (slice 3, main) a bucket's resource is concealed too, a binding's enable and disable included; (S2.7 task 3
        // lend) and so is a tenant installation's enable and disable
        let resource_route = input
            .params
            .iter()
            .any(|(n, _)| *n == "bucket_id" || *n == INSTALLATION_ID);
        return Err(Refused::Code(if conceals || resource_route {
            err::ERR_CONCEALED_NOT_FOUND
        } else {
            refusal
        }));
    };
    // the chain is the namespace's; (S4.18 B3a, B5) the verify and get rows' `{policy_id}` rides as field 6: a text that is no
    // BackupPolicyId is the concealed not-found here, and a policy of another namespace is the handler's
    let namespace_chain = |ns: &str| {
        let ns =
            NamespaceId::parse_text(ns).map_err(|_| Refused::Code(err::ERR_CONCEALED_NOT_FOUND))?;
        Ok::<_, Refused>(vec![
            ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: tenant.as_bytes().to_vec(),
            },
            ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: ns.as_bytes().to_vec(),
            },
        ])
    };
    // (S2.7 task 3) a bucket route: [tenant, namespace, bucket], the bucket looked up only under that namespace
    // (CP-019); a malformed ID is the concealed not-found, as for the namespace
    let bucket_chain = |ns: &str, bk: &str| {
        let mut chain = namespace_chain(ns)?;
        let bk =
            BucketId::parse_text(bk).map_err(|_| Refused::Code(err::ERR_CONCEALED_NOT_FOUND))?;
        chain.push(ScopeRef {
            kind: ScopeKind::Bucket as i32,
            id: bk.as_bytes().to_vec(),
        });
        Ok::<_, Refused>(chain)
    };
    // (S2.7 task 3 slice 3; nv-stx3's SEAM-17 ruling of 16 November 2026) the path's IDs below the bucket ride as field
    // 6 too, never in the target chain, which is the authorization resource chain (SEAM-14 INV-AUZ-15) and ends at the
    // bucket
    let (target_chain, rest) = match input.params {
        // (S4.19 task 1) the tenant list: [the caller's home tenant], from the session, never from the request
        [] if input.row.operation.0 == "tenants.list" => (
            vec![ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: tenant.as_bytes().to_vec(),
            }],
            None,
        ),
        // (S2.7 task 3 slice 1) a tenant route: [tenant], only the caller's own home tenant; any other tenant ID,
        // malformed or not, is never a hint that it exists: a create route answers the concealed not-found, and (WP-D3-19
        // task 2, SEAM-03 INV-MD-02) the limits and usage rows the same AUZ_DENIED as a system principal gets
        [("tenant_id", t)] => {
            if TenantId::parse_text(t).ok() != Some(tenant) {
                tracing::info!("cluster dispatch: a tenant route for another tenant; refused");
                return Err(Refused::Code(refusal));
            }
            (
                vec![ScopeRef {
                    kind: ScopeKind::Tenant as i32,
                    id: tenant.as_bytes().to_vec(),
                }],
                None,
            )
        }
        // SEAM-14 INV-AUZ-17: (S4.19 T3 user grant, nv-stx7's ruling 2) a tenant user row acts on the session's own home
        // tenant only; another tenant's or an unparseable tenant, and an unparseable user, are the one concealed
        // not-found CP-019 answers for an unknown or inactive user (never a hint of which tenants or users exist); the
        // user rides as field 6, in its canonical text
        [("tenant_id", t), ("user_id", u)]
            if input.row.operation.0.starts_with("tenants.users.limits.") =>
        {
            if nv_stx_types::id::TenantId::parse_text(t).ok() != Some(tenant) {
                tracing::info!(
                    "cluster dispatch: a tenant user route for another tenant; concealed"
                );
                return Err(Refused::Code(err::ERR_CONCEALED_NOT_FOUND));
            }
            let u = nv_stx_types::id::PrincipalId::parse_text(u)
                .map_err(|_| Refused::Code(err::ERR_CONCEALED_NOT_FOUND))?;
            (
                vec![ScopeRef {
                    kind: ScopeKind::Tenant as i32,
                    id: tenant.as_bytes().to_vec(),
                }],
                Some(("user_id", u.to_text())),
            )
        }
        // (S3.6 task 1) one tenant installation: [tenant] as above, its `{installation_id}` riding as field 6; another
        // tenant and an ID that is not a canonical InstallationId are the concealed not-found, like an unknown one.
        // (S2.7 task 3 lend) The installation's enable and disable take this arm too, looked up only under that tenant
        // (CP-019): another tenant's ID is the concealed not-found on them as well (never AUZ_DENIED), before anything
        // is sent
        [("tenant_id", t), (INSTALLATION_ID, i)] => {
            if TenantId::parse_text(t).ok() != Some(tenant) {
                tracing::info!("cluster dispatch: a tenant route for another tenant; refused");
                return Err(Refused::Code(err::ERR_CONCEALED_NOT_FOUND));
            }
            let install = InstallationId::parse_text(i)
                .ok()
                .filter(|x| x.to_text() == *i)
                .ok_or(Refused::Code(err::ERR_CONCEALED_NOT_FOUND))?;
            (
                vec![ScopeRef {
                    kind: ScopeKind::Tenant as i32,
                    id: tenant.as_bytes().to_vec(),
                }],
                Some((INSTALLATION_ID, install.to_text())),
            )
        }
        // (S4.19 task 1 slice 3) one tenant user: [tenant] as above, its `{user_id}` (a PrincipalId) riding as field 6; another
        // tenant and an ID that is not a canonical PrincipalId are the concealed not-found, like an unknown user
        [("tenant_id", t), ("user_id", p)] => {
            if TenantId::parse_text(t).ok() != Some(tenant) {
                tracing::info!("cluster dispatch: a tenant route for another tenant; refused");
                return Err(Refused::Code(refusal));
            }
            let user = nv_stx_types::id::PrincipalId::parse_text(p)
                .ok()
                .filter(|x| x.to_text() == *p)
                .ok_or(Refused::Code(err::ERR_CONCEALED_NOT_FOUND))?;
            (
                vec![ScopeRef {
                    kind: ScopeKind::Tenant as i32,
                    id: tenant.as_bytes().to_vec(),
                }],
                Some(("user_id", user.to_text())),
            )
        }
        [("namespace_id", ns)] => (namespace_chain(ns)?, None),
        [("namespace_id", ns), ("policy_id", p)] => {
            let chain = namespace_chain(ns)?;
            let p = nv_stx_types::id::BackupPolicyId::parse_text(p)
                .map_err(|_| Refused::Code(err::ERR_CONCEALED_NOT_FOUND))?;
            (chain, Some(("policy_id", p.to_text())))
        }
        // (S4.19 T3, XO ruling (a) of 19 November 2026) the bucket ownership transfer keeps the namespace's chain and
        // its `{bucket_id}` rides as field 6, which CP-019 resolves under the namespace (another namespace's bucket is
        // its same not-found); a malformed ID is the concealed not-found; moving it onto the Bucket chain is deferred
        [("namespace_id", ns), ("bucket_id", bk)]
            if input.row.operation.0 == OP_BUCKET_OWNERSHIP_TRANSFER =>
        {
            let chain = namespace_chain(ns)?;
            let bk = BucketId::parse_text(bk)
                .map_err(|_| Refused::Code(err::ERR_CONCEALED_NOT_FOUND))?;
            (chain, Some(("bucket_id", bk.to_text())))
        }
        // (S4.3 slices (a)+(b)) the rewrap row's `{key_id}` rides as field 6, as the policy ID does: a text that is no
        // KeyId is the concealed not-found here, and a key of another namespace is CP-019's
        [("namespace_id", ns), ("key_id", k)] => {
            let chain = namespace_chain(ns)?;
            let k = nv_stx_types::id::KeyId::parse_text(k)
                .map_err(|_| Refused::Code(err::ERR_CONCEALED_NOT_FOUND))?;
            (chain, Some(("key_id", k.to_text())))
        }
        // (S4.18 T2-1d-3b) the backup GET's `{checkpoint_id}` rides as field 6 the same way: a text that is no
        // CheckpointId is the concealed not-found, a checkpoint of another namespace is the handler's
        [("namespace_id", ns), ("checkpoint_id", c)] => {
            let chain = namespace_chain(ns)?;
            let c = nv_stx_types::id::CheckpointId::parse_text(c)
                .map_err(|_| Refused::Code(err::ERR_CONCEALED_NOT_FOUND))?;
            (chain, Some(("checkpoint_id", c.to_text())))
        }
        // (S4.18 T4-1c) the restore GET's and abort's `{restore_id}` rides as field 6 the same way: a text that is no
        // RestoreId is the concealed not-found, a restore of another namespace is the handler's
        [("namespace_id", ns), ("restore_id", r)] => {
            let chain = namespace_chain(ns)?;
            let r = nv_stx_types::id::RestoreId::parse_text(r)
                .map_err(|_| Refused::Code(err::ERR_CONCEALED_NOT_FOUND))?;
            (chain, Some(("restore_id", r.to_text())))
        }
        // (S4.18 T5-1) the export GET rides `{checkpoint_id}` and `{export_id}` as field 6, in that order, the same way:
        // a text that is no CheckpointId or ExportId is the concealed not-found here, an export of another namespace or
        // checkpoint is the handler's
        [("namespace_id", ns), ("checkpoint_id", c), ("export_id", x)] => {
            let chain = namespace_chain(ns)?;
            let c = nv_stx_types::id::CheckpointId::parse_text(c)
                .map_err(|_| Refused::Code(err::ERR_CONCEALED_NOT_FOUND))?;
            let x = nv_stx_types::id::ExportId::parse_text(x)
                .map_err(|_| Refused::Code(err::ERR_CONCEALED_NOT_FOUND))?;
            let params = [("checkpoint_id", c.to_text()), ("export_id", x.to_text())]
                .into_iter()
                .map(|(name, value)| dispatch::PathParam {
                    name: name.to_owned(),
                    value,
                })
                .collect();
            return Ok((chain, params));
        }
        // (S4.18 T5-2) the import GET's `{import_id}` the same way: a text that is no ImportId is the concealed
        // not-found, an import of another namespace is the handler's
        [("namespace_id", ns), ("import_id", i)] => {
            let chain = namespace_chain(ns)?;
            let i = nv_stx_types::id::ImportId::parse_text(i)
                .map_err(|_| Refused::Code(err::ERR_CONCEALED_NOT_FOUND))?;
            (chain, Some(("import_id", i.to_text())))
        }
        // (q143 PR 3) the bucket-integrity rows keep the chain [tenant, namespace] and ride `{bucket_id}` as field 6 (their
        // handler reads the bucket from field 6, not from a bucket scope): a text that is no BucketId is the concealed
        // not-found here, and a bucket of another namespace is CP-019's (concealed in its read). Placed before the
        // generic bucket route below, which it shares its path parameters with, and told apart by the row's template
        [("namespace_id", ns), ("bucket_id", b)]
            if input
                .row
                .path_template
                .ends_with("/buckets/{bucket_id}/integrity") =>
        {
            let chain = namespace_chain(ns)?;
            let b = nv_stx_types::id::BucketId::parse_text(b)
                .map_err(|_| Refused::Code(err::ERR_CONCEALED_NOT_FOUND))?;
            (chain, Some(("bucket_id", b.to_text())))
        }
        [("namespace_id", ns), ("bucket_id", bk)] => (bucket_chain(ns, bk)?, None),
        // (S2.7 task 3 slice 3) a plugin binding's route: the chain [tenant, namespace, bucket], and the binding as
        // path parameter plugin_binding_id in its canonical text, looked up only under that bucket (CP-019); a
        // malformed ID is the concealed not-found before anything is sent, as for the bucket
        [
            ("namespace_id", ns),
            ("bucket_id", bk),
            (PLUGIN_BINDING_ID, bd),
        ] => {
            let chain = bucket_chain(ns, bk)?;
            let bd = BindingId::parse_text(bd)
                .map_err(|_| Refused::Code(err::ERR_CONCEALED_NOT_FOUND))?;
            (chain, Some((PLUGIN_BINDING_ID, bd.to_text())))
        }
        // (S2.9 G3) the binding's config options query: the binding's chain and field 6 as above, then `{field_id}` as
        // sent (its bounds and declaration are the handler's to judge against the pinned descriptor)
        [
            ("namespace_id", ns),
            ("bucket_id", bk),
            (PLUGIN_BINDING_ID, bd),
            (FIELD_ID, field),
        ] => {
            let chain = bucket_chain(ns, bk)?;
            let bd = BindingId::parse_text(bd)
                .map_err(|_| Refused::Code(err::ERR_CONCEALED_NOT_FOUND))?;
            let path_params = vec![
                dispatch::PathParam {
                    name: PLUGIN_BINDING_ID.to_owned(),
                    value: bd.to_text(),
                },
                dispatch::PathParam {
                    name: FIELD_ID.to_owned(),
                    value: (*field).to_owned(),
                },
            ];
            return Ok((chain, path_params));
        }
        // SEAM-17 INV-MGT-34: no other cluster target is built yet
        _ => return Err(Refused::Code(err::ERR_FEATURE_PLANNED)),
    };
    let path_params: Vec<dispatch::PathParam> = rest
        .into_iter()
        .map(|(name, value)| dispatch::PathParam {
            name: name.to_owned(),
            value,
        })
        .collect();
    Ok((target_chain, path_params))
}

#[path = "cluster_dispatch_system.rs"]
pub(crate) mod system;

#[cfg(test)]
#[path = "cluster_dispatch_tests.rs"]
mod tests;
