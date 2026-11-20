//! S4.19 T3 user grant: CP-019's answers to CP-023's forwarded `tenants.users.limits.get` / `.update`
//! (`GET`/`PATCH /v1/tenants/{tenant_id}/users/{user_id}/limits`; SEAM-21 PrincipalNamespaceGrant `0x02` under its
//! PrincipalEnvelope `0x04`), behind the same supervisor-channel checks and allowlist as the tenant limits operations.
//!
//! - Both: `target_chain` exactly `[tenant]`, `path_params` the route's `tenant_id` and `user_id` (nothing else, no
//!   query); fields 4 and 14 (and 9 for the PATCH). An unparseable or non-canonical `user_id` answers exactly as an
//!   unknown user does (`ERR_CONCEALED_NOT_FOUND`). The writer scope is a kernel-minted TenantUser `LimitsAdminGrant`.
//! - `metadata.user_limits.update` (`If-Match` required: the generation every changing entry's grant is at, 0 for
//!   none; one `If-Match` covers the whole body): the body
//!   `{"namespaces":[{"namespace_id":"<text>","limits":<LimitsPatch JSON>}, ...]}` is validated before anything is
//!   read: a top-level user-level `limits` is `ERR_FEATURE_PLANNED`; zero entries, more than
//!   [`MAX_USER_LIMITS_ENTRIES`] (64) or a duplicate namespace `MGT_FIELD_INVALID`; anything else malformed
//!   `ADM_LIMIT_ENCODING_INVALID`. CP-019 then decides the caller (the tenant's Active root; tenant-scope `tenant.admin`
//!   bindings do not resolve on this base: ROOT ONLY; never self) and the target (concealed) BEFORE the body's
//!   namespaces are checked, so a caller who may not write learns nothing of which namespaces exist; then EVERY entry's
//!   namespace is checked (no short cut, whatever its position) and an unknown, malformed or another tenant's
//!   `namespace_id` in any entry is ONE identical `MGT_FIELD_INVALID` with no entry index. The steps' scopes are
//!   kernel-minted: one kind-0x02 `BudgetGrantAdminGrant` per namespace, all joined into ONE batch issue scope (one
//!   issue transaction, all or nothing), and per entry a kind-0x02 accept scope and the install's namespace
//!   `LimitsAdminGrant` of the user. The 2xx carries the changed grants' generation as its ETag, per entry its
//!   `grant_generation`, `enforced_generation` (the grant's once installed, `"0"` while its install is pending),
//!   `apply_state` and `installed` (whether its install completed), and the T2 `AuditRef` of the last of its `mgt.tenant.limits_updated` events (action 126, one per
//!   namespace entry: actor, root, namespace, user, old and new amounts). A no-op entry (equal amounts) issues and
//!   installs nothing new but still has its T2 event (old = new), as a one-entry no-op always has.
//! - `metadata.user_limits.get`: the tenant's root, or the user itself; each of the tenant's namespaces (the verified
//!   catalog's, at most [`super::TENANT_USAGE_NAMESPACES_MAX`]) is read by point get under its own kind-0x02 scope.
//!   Not audited. Per namespace, `enforced_generation` is the grant's generation once Accepted (its instance is
//!   installed), and `apply_state` `pending` (nothing charges principal shards yet), as the PATCH reports them.
//!
//! Limits are not access: a grant confers no membership, data right or S3 credential.

use nv_stx_admission::DimensionRegistry;
use nv_stx_admission::LimitValue;
use nv_stx_admission::bucket::LimitsPatch;
use nv_stx_cp_019_tikv_metadata::budget_grant::IssueAuditContext;
use nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileIdempotency;
use nv_stx_cp_019_tikv_metadata::user_limits::{
    EnforceUser, EnforceUserEntry, MAX_USER_LIMITS_ENTRIES, PutUserLimitsRequest, UserGrantChange,
    UserGrantEntry, UserGrantView, UserLimitsCaller, UserLimitsWritten, authorize_user_limits_read,
    authorize_user_limits_write, put_user_limits, read_user_grant,
};
use nv_stx_errors::{ErrorCode, err, mgt};
use nv_stx_metadata::records::budget_grant::{
    GRANT_KIND_PRINCIPAL_NAMESPACE, GRANT_STATE_ACCEPTED, GrantAmount,
};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_types::id::{NamespaceId, PrincipalId, TenantId};
use prost::Message as _;

use super::super::{Caller, ProductHandler, boot_epoch_of, caller_of, deadline_of};
use super::{TenantLive, mint_commit, problem, tenant_of, tenant_t2_stream};

/// A user's limits read.
pub(crate) const OP_USER_LIMITS_GET: &str = "metadata.user_limits.get";
/// A user's per-namespace grant change.
pub(crate) const OP_USER_LIMITS_UPDATE: &str = "metadata.user_limits.update";
/// The route's registry operation (SEAM-17), recorded in the AdminIdempotency record.
pub(crate) const USER_LIMITS_OPERATION: &str = "tenants.users.limits.update";
/// The route's registry `audit_code` (nv-stx3's ledger; the T2 event's `action`).
pub(crate) const USER_LIMITS_ACTION: u32 = 126;
/// The route's path parameters.
const PARAM_TENANT_ID: &str = "tenant_id";
const PARAM_USER_ID: &str = "user_id";
/// The JSON key of a user-level ceiling (planned, nv-stx8's ruling).
const KEY_USER_LEVEL: &str = "limits";

/// The `[tenant]` target and the `user_id` the route names. `ERR_MALFORMED_MESSAGE` for another chain, parameter set or
/// any query (CP-023 builds the request); `ERR_CONCEALED_NOT_FOUND` for a `user_id` that is not the canonical text of a
/// PrincipalId (answered exactly as an unknown user is).
fn target(request: &DispatchRequest) -> Result<(TenantId, PrincipalId), ErrorCode> {
    let tenant = tenant_of(&request.target_chain).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    if !request.query.is_empty()
        || request
            .path_params
            .iter()
            .any(|p| p.name != PARAM_TENANT_ID && p.name != PARAM_USER_ID)
    {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    let users: Vec<_> = request
        .path_params
        .iter()
        .filter(|p| p.name == PARAM_USER_ID)
        .collect();
    let [user] = users.as_slice() else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    let user = PrincipalId::parse_text(&user.value)
        .ok()
        .filter(|u| u.to_text() == user.value)
        .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
    Ok((tenant, user))
}

/// One body entry: the namespace as sent (`None`: not the canonical text of a NamespaceId, reported only after the
/// caller's decision), and its patch.
#[derive(Debug)]
pub(super) struct BodyEntry {
    pub(super) namespace: Option<NamespaceId>,
    pub(super) patch: LimitsPatch,
}

/// The PATCH body's rules (module docs), checked before anything is read.
pub(super) fn parse_body(body: &[u8]) -> Result<Vec<BodyEntry>, ErrorCode> {
    let malformed = nv_stx_errors::adm::ADM_LIMIT_ENCODING_INVALID;
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|_| malformed)?;
    let obj = v.as_object().ok_or(malformed)?;
    // a user-level ceiling (the PrincipalEnvelope's own) is planned (SEAM-21), never silently ignored (nv-stx8)
    if obj.contains_key(KEY_USER_LEVEL) {
        return Err(err::ERR_FEATURE_PLANNED);
    }
    if obj.keys().any(|k| k != "namespaces") {
        return Err(malformed);
    }
    let entries = obj
        .get("namespaces")
        .and_then(serde_json::Value::as_array)
        .ok_or(mgt::MGT_FIELD_INVALID)?;
    // nv-stx7's ruling (a): the entry count is a validation error before any authority or namespace read, identical
    // whatever the named namespaces are (no count-path oracle)
    if entries.is_empty() || entries.len() > MAX_USER_LIMITS_ENTRIES {
        return Err(mgt::MGT_FIELD_INVALID);
    }
    let mut out: Vec<BodyEntry> = Vec::with_capacity(entries.len());
    let mut texts: Vec<&str> = Vec::with_capacity(entries.len());
    for e in entries {
        let e = e.as_object().ok_or(malformed)?;
        if e.len() != 2 {
            return Err(malformed);
        }
        let text = e
            .get("namespace_id")
            .and_then(serde_json::Value::as_str)
            .ok_or(malformed)?;
        let limits = e.get("limits").filter(|l| l.is_object()).ok_or(malformed)?;
        if texts.contains(&text) {
            return Err(mgt::MGT_FIELD_INVALID);
        }
        texts.push(text);
        let bytes = serde_json::to_vec(limits).map_err(|_| malformed)?;
        let patch = LimitsPatch::from_json(&bytes)
            .map_err(|e| nv_stx_cp_019_tikv_metadata::bucket_limits::patch_error(e).code())?;
        out.push(BodyEntry {
            namespace: NamespaceId::parse_text(text)
                .ok()
                .filter(|n| n.to_text() == text),
            patch,
        });
    }
    Ok(out)
}

/// A user limits change's request, checked before anything is granted, read or written.
#[derive(Debug)]
pub(super) struct UserUpdateInput {
    pub(super) tenant: TenantId,
    pub(super) user: PrincipalId,
    pub(super) caller: Caller,
    pub(super) if_match: u64,
    pub(super) entries: Vec<BodyEntry>,
}

/// `request`'s [`UserUpdateInput`].
pub(super) fn user_update_input(request: &DispatchRequest) -> Result<UserUpdateInput, ErrorCode> {
    let (tenant, user) = target(request)?;
    let caller = caller_of(request).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let if_match = request.if_match.ok_or(err::ERR_PRECONDITION_REQUIRED)?;
    let entries = parse_body(&request.body)?;
    Ok(UserUpdateInput {
        tenant,
        user,
        caller,
        if_match,
        entries,
    })
}

/// The ceiling text of a grant amount, for the audit diff and the view.
fn value_json(a: &GrantAmount) -> serde_json::Value {
    LimitValue::decode(&a.amount)
        .ok()
        .and_then(|v| serde_json::to_value(v).ok())
        .unwrap_or(serde_json::Value::Null)
}

fn dimension_name(code: u32) -> String {
    u16::try_from(code)
        .ok()
        .and_then(|c| nv_stx_admission::DimensionCode(c).row())
        .map_or_else(|| format!("0x{code:04x}"), |r| r.name.to_string())
}

fn amounts_json(amounts: &[GrantAmount]) -> serde_json::Value {
    serde_json::Value::Array(
        amounts
            .iter()
            .map(|a| {
                serde_json::json!({
                    "dimension": dimension_name(a.dimension),
                    "ceiling": value_json(a),
                })
            })
            .collect(),
    )
}

/// Everything of a user grant change's `mgt.tenant.limits_updated` event (kind 0x00070018, T2, the tenant's stream)
/// but the change itself, which only the transaction reads.
#[derive(Clone, Copy, Debug)]
pub(super) struct UserLimitsEvent {
    pub(super) event_id: [u8; 16],
    pub(super) node: [u8; 16],
    pub(super) boot_epoch: u32,
    pub(super) tenant: TenantId,
    pub(super) actor: [u8; 16],
    pub(super) request_id: [u8; 16],
    pub(super) occurred_unix_ns: i64,
    pub(super) idempotency_digest: Option<[u8; 32]>,
}

impl UserLimitsEvent {
    /// The unencoded event of `change`: the target the user in the grant's namespace; the grant generations in field
    /// 16; the old and new amounts in the redacted diff (ceilings, never a secret); the decision (root) in field 18.
    pub(super) fn event(
        &self,
        change: &UserGrantChange,
    ) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_outcome::Outcome, audit_source::Source,
            mode_stamp::Mode,
        };
        let diff = serde_json::json!({
            "namespace_id": change.namespace.to_text(),
            "user_id": change.user.to_text(),
            "old": amounts_json(&change.old),
            "new": amounts_json(&change.new),
        });
        proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.event_id.to_vec(),
            kind_code: nv_stx_telemetry::audit::kinds::MGT_TENANT_LIMITS_UPDATED,
            stream: Some(tenant_t2_stream(self.tenant)),
            occurred_unix_ns: self.occurred_unix_ns,
            clock: Some(proto::ClockQualityStamp {
                state: proto::ClockState::Unqualified as i32,
                uncertainty_ns: None,
                policy_generation: 0,
            }),
            source: Some(proto::AuditSource {
                source: Some(Source::Live(proto::LiveSource {
                    node_id: self.node.to_vec(),
                    service: "storage".into(),
                    boot_epoch: u64::from(self.boot_epoch),
                    console_id: Vec::new(),
                })),
            }),
            actor: Some(proto::Actor {
                actor: Some(ActorForm::Principal(proto::PrincipalActor {
                    principal_id: self.actor.to_vec(),
                    ..Default::default()
                })),
            }),
            target: Some(proto::AuditTarget {
                scope: Some(proto::TelemetryScope {
                    kind: proto::ScopeKind::Namespace as i32,
                    tenant_id: self.tenant.as_bytes().to_vec(),
                    namespace_id: change.namespace.as_bytes().to_vec(),
                    ..Default::default()
                }),
                resource_kind: "user".into(),
                resource_id: change.user.as_bytes().to_vec(),
            }),
            action: USER_LIMITS_ACTION,
            outcome: Some(proto::AuditOutcome {
                outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
            }),
            request_id: self.request_id.to_vec(),
            idempotency_digest: self
                .idempotency_digest
                .map_or_else(Vec::new, |d| d.to_vec()),
            revisions: Some(proto::Revisions {
                old_revision: change.old_generation,
                new_revision: change.new_generation,
            }),
            diff: Some(proto::RedactedDiff {
                redacted_json: diff.to_string(),
            }),
            // the grounds: the tenant's root (tenant-scope tenant.admin bindings do not resolve on this base)
            effective_permissions: Some(proto::PermissionSummary {
                action: nv_stx_auth::catalogue::ACTION_TENANT_USERS_LIMITS_UPDATE.into(),
                policy_generation: 0,
                decision: "root".into(),
            }),
            mode: Some(proto::ModeStamp {
                mode: Some(Mode::Production(proto::Production {})),
            }),
            ..Default::default()
        }
    }

    /// The T2 draft carrying the encoded event of `change`, and its ID.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the SEAM-18 codec refuses the event: nothing commits without its audit event.
    pub(super) fn draft(
        self,
        change: &UserGrantChange,
    ) -> Result<
        (
            nv_stx_cp_019_tikv_metadata::audit_t2::AdminAuditDraft,
            [u8; 16],
        ),
        nv_stx_errors::NvStxError,
    > {
        let data = nv_stx_telemetry::audit::encode(&self.event(change)).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                "SCC user limits update: the audit event was refused by its codec; nothing commits"
            );
            nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build()
        })?;
        Ok((
            nv_stx_cp_019_tikv_metadata::audit_t2::AdminAuditDraft::new(data),
            self.event_id,
        ))
    }
}

/// One namespace grant's `enforced_generation` and `apply_state`, the same for the PATCH's entries and the GET's
/// namespaces: the grant's generation once installed (Accepted), `"0"` while its install is pending; `apply_state`
/// `pending` either way (nothing charges principal shards yet, SEAM-21 OD-ADM-10).
fn enforced_of(generation: u64, installed: bool) -> (String, &'static str) {
    let enforced = if installed { generation } else { 0 };
    (enforced.to_string(), "pending")
}

/// The 2xx body of a committed (or replayed) change: `LimitsWritten`'s fields for the changed grants' generation (CP-023
/// sets `etag` to the route revision) and, per entry, its grant's generation, `enforced_generation`, `apply_state` and
/// `installed` (whether this request's install of that grant completed; `false`: it stays Issued, pending).
pub(super) fn user_written_body(w: &UserLimitsWritten) -> Vec<u8> {
    let namespaces: Vec<serde_json::Value> = w
        .entries
        .iter()
        .map(|e| {
            let (enforced, apply_state) = enforced_of(e.generation, e.installed);
            serde_json::json!({
                "namespace_id": e.namespace.to_text(),
                "grant_generation": e.generation.to_string(),
                "enforced_generation": enforced,
                "apply_state": apply_state,
                "installed": e.installed,
            })
        })
        .collect();
    serde_json::json!({
        "configured_generation": w.generation.to_string(),
        "enforced_generation": "0",
        "apply_state": "pending",
        "etag": format!("\"lim-{}\"", w.generation),
        "namespaces": namespaces,
    })
    .to_string()
    .into_bytes()
}

/// The 2xx of a committed (or replayed) change: the generation as ETag, [`user_written_body`] and, when the change
/// wrote, the T2 `AuditRef`; `MD_AMBIGUOUS_COMMIT` carries the writer's CommitId; any other refusal is its problem
/// document.
pub(super) fn user_limits_answer(
    result: Result<UserLimitsWritten, nv_stx_errors::NvStxError>,
    tenant: TenantId,
    id: &[u8; 16],
    commit: nv_stx_types::id::CommitId,
) -> DispatchResponse {
    use nv_stx_telemetry::audit::proto::{AuditRef, HeadPosition, audit_ref::Position};
    match result {
        Ok(w) => {
            tracing::info!(
                grant_generation = w.generation,
                replayed = w.replayed,
                audited = w.audit.is_some(),
                entries = w.entries.len(),
                pending = w.entries.iter().filter(|e| !e.installed).count(),
                "SCC user limits update: the user's namespace grants committed"
            );
            DispatchResponse {
                status: 200,
                body: user_written_body(&w),
                etag_revision: Some(w.generation),
                audit_ref: w.audit.map_or_else(Vec::new, |(seq, event_id)| {
                    AuditRef {
                        stream: Some(tenant_t2_stream(tenant)),
                        event_id: event_id.to_vec(),
                        position: Some(Position::Head(HeadPosition { seq })),
                    }
                    .encode_to_vec()
                }),
            }
        }
        Err(e) if e.code() == nv_stx_errors::md::MD_AMBIGUOUS_COMMIT => {
            let reconcile = nv_stx_errors::map::problem::ProblemReconcile {
                kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
                id: commit.to_text(),
            };
            dispatch::problem_response_reconciled(e.code(), id, Some(reconcile))
                .unwrap_or_else(|| problem(err::ERR_INTERNAL, id))
        }
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC user limits update refused by CP-019");
            problem(e.code(), id)
        }
    }
}

/// The GET view: the user's grants in the tenant's namespaces.
pub(super) fn user_view(tenant: TenantId, user: PrincipalId, grants: &[UserGrantView]) -> Vec<u8> {
    let namespaces: Vec<serde_json::Value> = grants
        .iter()
        .map(|g| {
            let (enforced, apply_state) =
                enforced_of(g.generation, g.state == GRANT_STATE_ACCEPTED);
            serde_json::json!({
                "namespace_id": g.namespace.to_text(),
                "grant_generation": g.generation.to_string(),
                "enforced_generation": enforced,
                "apply_state": apply_state,
                "limits": amounts_json(&g.amounts),
            })
        })
        .collect();
    serde_json::json!({
        "tenant_id": tenant.to_text(),
        "user_id": user.to_text(),
        "namespaces": namespaces,
    })
    .to_string()
    .into_bytes()
}

/// A namespace check's refusal as the body's field error: an unknown, malformed or another tenant's `namespace_id`
/// answers ONE identical `MGT_FIELD_INVALID` (nv-stx7's ruling 2); a dependency failure stays itself.
fn field_error(code: ErrorCode) -> ErrorCode {
    if code == err::ERR_CONCEALED_NOT_FOUND {
        mgt::MGT_FIELD_INVALID
    } else {
        code
    }
}

/// Every body entry's namespace checked by `check` (the kernel's live namespace check and grant mint), EVERY entry
/// whatever an earlier one answered, so the work and the answer do not depend on where a bad entry sits: a malformed
/// `namespace_id` or a concealed refusal in ANY entry is ONE `MGT_FIELD_INVALID` (no entry index, nv-stx7's ruling 2);
/// otherwise the first other refusal (a dependency failure stays itself); otherwise each entry's checked value, in order.
pub(super) fn check_namespaces<T>(
    entries: &[BodyEntry],
    mut check: impl FnMut(NamespaceId) -> Result<T, ErrorCode>,
) -> Result<Vec<T>, ErrorCode> {
    let results: Vec<Result<T, ErrorCode>> = entries
        .iter()
        .map(|e| match e.namespace {
            Some(n) => check(n).map_err(field_error),
            None => Err(mgt::MGT_FIELD_INVALID),
        })
        .collect();
    if results
        .iter()
        .any(|r| matches!(r, Err(c) if *c == mgt::MGT_FIELD_INVALID))
    {
        return Err(mgt::MGT_FIELD_INVALID);
    }
    results.into_iter().collect()
}

impl ProductHandler {
    /// The TenantUser writer scope of `(tenant, user)` for `actor`, from the kernel's grant over this instance's
    /// admission.
    fn user_writer_scope(
        &self,
        tenant: TenantId,
        user: PrincipalId,
        actor: PrincipalId,
        deadline_unix_ms: u64,
    ) -> Result<
        (
            nv_stx_metadata::authority::MetadataScope,
            nv_stx_types::id::CommitId,
        ),
        ErrorCode,
    > {
        let deadline = deadline_of(deadline_unix_ms, nv_stx_kernel_clock::read())?;
        let live = TenantLive {
            local: self.local,
            admission: self.admission_now()?,
        };
        // SEAM-03 INV-MD-02: the scope comes from the kernel's grant, never from the request alone
        let grant = match nv_stx_kernel::authority::mint_user_limits_admin_grant(
            &live,
            &self.local,
            tenant,
            None,
            user,
            deadline,
        ) {
            Ok(g) => g,
            Err(nv_stx_types::DomainError::ScopeMismatch) => {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            }
            Err(e) => {
                tracing::warn!(refusal = ?e, "SCC user limits: grant refused");
                return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
            }
        };
        let commit = mint_commit()?;
        Ok((
            nv_stx_metadata::authority::MetadataScope::for_limits_admin(grant, commit, actor),
            commit,
        ))
    }

    /// A kind-0x02 `BudgetGrantAdmin` scope of `(namespace, user)` for `actor`: `ERR_CONCEALED_NOT_FOUND` for a
    /// namespace that is not live under `tenant`.
    fn user_budget_scope(
        &self,
        tenant: TenantId,
        namespace: NamespaceId,
        user: PrincipalId,
        actor: PrincipalId,
        deadline: nv_stx_errors::Deadline,
    ) -> Result<(nv_stx_metadata::authority::MetadataScope, u64), ErrorCode> {
        let (grant, policy) = self.user_budget_grant(tenant, namespace, user, deadline)?;
        let commit = mint_commit()?;
        Ok((
            nv_stx_metadata::authority::MetadataScope::for_budget_grant_admin(grant, actor, commit),
            policy,
        ))
    }

    /// The kernel's kind-0x02 `BudgetGrantAdminGrant` of `(namespace, user)` and the namespace's policy generation:
    /// `ERR_CONCEALED_NOT_FOUND` for a namespace that is not live under `tenant` (unknown or another tenant's alike).
    fn user_budget_grant(
        &self,
        tenant: TenantId,
        namespace: NamespaceId,
        user: PrincipalId,
        deadline: nv_stx_errors::Deadline,
    ) -> Result<(nv_stx_types::context::BudgetGrantAdminGrant, u64), ErrorCode> {
        let live = self.live(nv_stx_types::NamespaceScope { tenant, namespace })?;
        let policy = live
            .namespace
            .as_ref()
            .map_or(0, |n| n.policy_generation.get());
        let grant = match nv_stx_kernel::authority::mint_budget_grant_admin_grant(
            &live,
            &self.local,
            tenant,
            namespace,
            GRANT_KIND_PRINCIPAL_NAMESPACE,
            Some(user),
            deadline,
        ) {
            Ok(g) => g,
            Err(nv_stx_types::DomainError::ScopeMismatch) => {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            }
            Err(e) => {
                tracing::warn!(refusal = ?e, "SCC user limits: budget grant refused");
                return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
            }
        };
        Ok((grant, policy))
    }

    /// `metadata.user_limits.get` (module docs).
    pub(in crate::scc_metadata) fn user_limits_get(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        let (tenant, user) = match target(request) {
            Ok(t) => t,
            Err(code) => return problem(code, id),
        };
        let (actor, generation) = match Self::usage_caller(request) {
            Ok(c) => c,
            Err(code) => return problem(code, id),
        };
        let (writer, _) =
            match self.user_writer_scope(tenant, user, actor, request.deadline_unix_ms) {
                Ok(s) => s,
                Err(code) => return problem(code, id),
            };
        // SEAM-14 INV-AUZ-59: the root, or the user itself; anyone else AUZ_DENIED; then the target, concealed
        match self.rt.block_on(authorize_user_limits_read(
            self.authority.authority(),
            &writer,
            generation,
        )) {
            Ok(UserLimitsCaller::Root | UserLimitsCaller::OwnUser) => {}
            Err(e) => {
                tracing::info!(code = %e.code(), "SCC user limits read refused by CP-019");
                return problem(e.code(), id);
            }
        }
        let Some(namespaces) = self.stand_ins.tenant_namespaces(&tenant) else {
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        };
        // SEAM-20 INV-ERR-01: over the bound is an explicit refusal, never a short answer
        if namespaces.len() > super::TENANT_USAGE_NAMESPACES_MAX {
            return problem(nv_stx_errors::md::MD_BOUND_EXCEEDED, id);
        }
        let deadline = match deadline_of(request.deadline_unix_ms, nv_stx_kernel_clock::read()) {
            Ok(d) => d,
            Err(code) => return problem(code, id),
        };
        let mut grants = Vec::new();
        for namespace in namespaces {
            let read = self
                .user_budget_scope(tenant, namespace, user, actor, deadline)
                .and_then(|(scope, _)| {
                    self.rt
                        .block_on(read_user_grant(self.authority.authority(), &scope))
                        .map_err(|e| e.code())
                });
            match read {
                Ok(Some(g)) => grants.push(g),
                Ok(None) => {}
                // SEAM-20 INV-ERR-01: never a silently short view
                Err(code) => {
                    tracing::warn!(code = %code, "SCC user limits read: a namespace was not read");
                    return problem(code, id);
                }
            }
        }
        DispatchResponse {
            status: 200,
            body: user_view(tenant, user, &grants),
            etag_revision: None,
            audit_ref: Vec::new(),
        }
    }

    /// `metadata.user_limits.update` (module docs).
    pub(in crate::scc_metadata) fn user_limits_update(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        let input = match user_update_input(request) {
            Ok(i) => i,
            Err(code) => return problem(code, id),
        };
        let Some(boot_epoch) = boot_epoch_of(self.boot_epoch) else {
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        };
        let actor = input.caller.principal;
        let (writer, commit) =
            match self.user_writer_scope(input.tenant, input.user, actor, request.deadline_unix_ms)
            {
                Ok(s) => s,
                Err(code) => return problem(code, id),
            };
        // SEAM-14 INV-AUZ-59: the caller and the target are decided BEFORE the body's namespace is looked at
        if let Err(e) = self.rt.block_on(authorize_user_limits_write(
            self.authority.authority(),
            &writer,
            input.caller.principal_state_generation,
        )) {
            tracing::info!(code = %e.code(), "SCC user limits update refused by CP-019");
            return problem(e.code(), id);
        }
        // nv-stx7's ruling 2: an unknown, malformed or another tenant's namespace_id in ANY entry is ONE field error
        let steps = match self.user_steps(&input, id, request, boot_epoch) {
            Ok(s) => s,
            Err(code) => return problem(code, id),
        };
        let occurred_unix_ns = crate::exec::audit_s1::wall_ns();
        let events: Vec<UserLimitsEvent> = steps
            .entries
            .iter()
            .map(|e| UserLimitsEvent {
                event_id: *e.t2_event_id.as_bytes(),
                node: *self.local.issuer.node.as_bytes(),
                boot_epoch,
                tenant: input.tenant,
                actor: *actor.as_bytes(),
                request_id: *id,
                occurred_unix_ns,
                idempotency_digest: input.caller.actor_key_digest,
            })
            .collect();
        let idem = ProfileIdempotency {
            actor,
            key_fingerprint: input.caller.fingerprint,
            binding_digest: input.caller.digest,
            operation: USER_LIMITS_OPERATION.into(),
            committed_unix_ms: crate::exec::audit_s1::wall_ns()
                .div_euclid(1_000_000)
                .max(1),
            principal_state_generation: input.caller.principal_state_generation,
        };
        // one If-Match covers the whole body: every entry carries it
        let entries: Vec<UserGrantEntry<'_>> = input
            .entries
            .iter()
            .zip(&steps.entries)
            .map(|(b, s)| UserGrantEntry {
                namespace: s.namespace,
                expected_generation: input.if_match,
                patch: &b.patch,
            })
            .collect();
        let enforce_entries = steps.enforce_entries();
        let registry = DimensionRegistry::production();
        let result = self.rt.block_on(put_user_limits(
            self.authority.authority(),
            &PutUserLimitsRequest {
                scope: &writer,
                entries: &entries,
                registry: &registry,
                idem: &idem,
            },
            &EnforceUser {
                issue_scope: &steps.issue,
                envelope_id: steps.envelope_id,
                entries: &enforce_entries,
            },
            move |i, c| match events.get(i) {
                Some(event) => event.draft(c),
                None => Err(nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build()),
            },
        ));
        user_limits_answer(result, input.tenant, id, commit)
    }

    /// One body namespace's kernel grants from ONE live read: the issue's and the acceptance's kind-0x02
    /// `BudgetGrantAdminGrant`s and the install's namespace `LimitsAdminGrant` of the user, with the namespace's policy
    /// generation; `ERR_CONCEALED_NOT_FOUND` for a namespace that is not live under `tenant` (unknown or another
    /// tenant's alike).
    fn user_entry_grants(
        &self,
        tenant: TenantId,
        namespace: NamespaceId,
        user: PrincipalId,
        deadline: nv_stx_errors::Deadline,
    ) -> Result<EntryGrants, ErrorCode> {
        let live = self.live(nv_stx_types::NamespaceScope { tenant, namespace })?;
        let policy_generation = live
            .namespace
            .as_ref()
            .map_or(0, |n| n.policy_generation.get());
        let refused = |e: nv_stx_types::DomainError| {
            if matches!(e, nv_stx_types::DomainError::ScopeMismatch) {
                err::ERR_CONCEALED_NOT_FOUND
            } else {
                tracing::warn!(refusal = ?e, "SCC user limits: a step's grant refused");
                err::ERR_DEPENDENCY_UNAVAILABLE
            }
        };
        let budget = || {
            nv_stx_kernel::authority::mint_budget_grant_admin_grant(
                &live,
                &self.local,
                tenant,
                namespace,
                GRANT_KIND_PRINCIPAL_NAMESPACE,
                Some(user),
                deadline,
            )
            .map_err(refused)
        };
        let (issue, accept) = (budget()?, budget()?);
        let install = nv_stx_kernel::authority::mint_user_limits_admin_grant(
            &live,
            &self.local,
            tenant,
            Some(namespace),
            user,
            deadline,
        )
        .map_err(refused)?;
        Ok(EntryGrants {
            namespace,
            issue,
            accept,
            install,
            policy_generation,
        })
    }

    /// The steps' kernel-minted scopes and fresh identities (CommitId, GrantId, AuditEventId and OutboxEventId are the
    /// storage kernel's to mint, SEAM-02): every body namespace checked ([`check_namespaces`]: one field error for any
    /// refused one), then ONE batch issue scope over all of them and per entry its accept and install scopes and IDs.
    fn user_steps(
        &self,
        input: &UserUpdateInput,
        id: &[u8; 16],
        request: &DispatchRequest,
        boot_epoch: u32,
    ) -> Result<UserSteps, ErrorCode> {
        let deadline = deadline_of(request.deadline_unix_ms, nv_stx_kernel_clock::read())?;
        let actor = input.caller.principal;
        let grants = check_namespaces(&input.entries, |namespace| {
            self.user_entry_grants(input.tenant, namespace, input.user, deadline)
        })?;
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        let drawn = |what: &str| {
            tracing::error!(what, "SCC user limits update: no fresh ID drawn");
            err::ERR_INTERNAL
        };
        let envelope_id = nv_stx_kernel::ids::mint::<
            nv_stx_kernel::ids::Storage,
            nv_stx_types::id::GrantKind,
        >(&mut entropy)
        .map_err(|_| drawn("GrantId"))?;
        let occurred_ns = crate::exec::audit_s1::wall_ns();
        let mut issue_grants = Vec::with_capacity(grants.len());
        let mut entries = Vec::with_capacity(grants.len());
        for g in grants {
            issue_grants.push(g.issue);
            entries.push(UserEntrySteps {
                namespace: g.namespace,
                install: nv_stx_metadata::authority::MetadataScope::for_limits_admin(
                    g.install,
                    mint_commit()?,
                    actor,
                ),
                accept: nv_stx_metadata::authority::MetadataScope::for_budget_grant_admin(
                    g.accept,
                    actor,
                    mint_commit()?,
                ),
                grant_id: nv_stx_kernel::ids::mint::<
                    nv_stx_kernel::ids::Storage,
                    nv_stx_types::id::GrantKind,
                >(&mut entropy)
                .map_err(|_| drawn("GrantId"))?,
                limits_event_id: nv_stx_kernel::ids::mint::<
                    nv_stx_kernel::ids::Storage,
                    nv_stx_types::id::OutboxEventKind,
                >(&mut entropy)
                .map_err(|_| drawn("OutboxEventId"))?,
                t2_event_id: nv_stx_kernel::ids::mint::<
                    nv_stx_kernel::ids::Storage,
                    nv_stx_types::id::AuditEventKind,
                >(&mut entropy)
                .map_err(|_| drawn("AuditEventId"))?,
                policy_generation: g.policy_generation,
                audit: IssueAuditContext {
                    event_id: nv_stx_kernel::ids::mint::<
                        nv_stx_kernel::ids::Storage,
                        nv_stx_types::id::AuditEventKind,
                    >(&mut entropy)
                    .map_err(|_| drawn("AuditEventId"))?,
                    occurred_ns,
                    node: *self.local.issuer.node.as_bytes(),
                    boot_epoch,
                    request_id: *id,
                    idempotency_digest: input.caller.actor_key_digest,
                },
            });
        }
        // SEAM-03 INV-MD-02: ONE issue scope joined from the kernel's per-namespace grants (all or nothing)
        let issue = nv_stx_metadata::authority::MetadataScope::for_user_budget_grant_issue(
            issue_grants,
            actor,
            mint_commit()?,
        )
        .map_err(|e| {
            tracing::error!(code = %e.code(), "SCC user limits update: the issue scope was refused");
            e.code()
        })?;
        Ok(UserSteps {
            issue,
            envelope_id,
            entries,
        })
    }
}

/// One body namespace's kernel grants ([`ProductHandler::user_entry_grants`]).
struct EntryGrants {
    namespace: NamespaceId,
    issue: nv_stx_types::context::BudgetGrantAdminGrant,
    accept: nv_stx_types::context::BudgetGrantAdminGrant,
    install: nv_stx_types::context::LimitsAdminGrant,
    policy_generation: u64,
}

/// One entry's owned scopes and identities.
struct UserEntrySteps {
    namespace: NamespaceId,
    install: nv_stx_metadata::authority::MetadataScope,
    accept: nv_stx_metadata::authority::MetadataScope,
    grant_id: nv_stx_types::id::GrantId,
    limits_event_id: nv_stx_types::id::OutboxEventId,
    t2_event_id: nv_stx_types::id::AuditEventId,
    policy_generation: u64,
    audit: IssueAuditContext,
}

/// The owned scopes and identities of a user grant change's steps.
struct UserSteps {
    issue: nv_stx_metadata::authority::MetadataScope,
    envelope_id: nv_stx_types::id::GrantId,
    entries: Vec<UserEntrySteps>,
}

impl UserSteps {
    fn enforce_entries(&self) -> Vec<EnforceUserEntry<'_>> {
        self.entries
            .iter()
            .map(|e| EnforceUserEntry {
                install_scope: &e.install,
                accept_scope: &e.accept,
                grant_id: e.grant_id,
                limits_event_id: e.limits_event_id,
                policy_generation: e.policy_generation,
                audit: e.audit,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;
