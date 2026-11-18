//! WP-D3-19 task 2 (S4.19 slice (b)): CP-019's answers to CP-023's forwarded tenant and namespace limits operations,
//! behind the same supervisor-channel checks and allowlist as the profile update ([`super::allowed`]).
//!
//! - `metadata.tenant_limits.get` (`target_chain` `[tenant]`) and `metadata.namespace_limits.get` (`[tenant,
//!   namespace]`): the configured document's `/limits` view (SEAM-21 §3.20; S4.19 T3: `enforced_generation` the
//!   namespace's accepted grant's generation, `"0"` with none and for a tenant, `apply_state` `"pending"`) with its
//!   generation as the ETag revision.
//! - (S4.19 T3, SEAM-21 §3.8.3) the update is applied enforced-first: this handler mints the issue and accept
//!   `BudgetGrantAdminGrant`s, a second `LimitsAdminGrant` for the install, a fresh CommitId per step, two fresh
//!   GrantIds and the issue record's AuditEventId (`enforce_steps`); CP-019 issues, installs and accepts the grant, then
//!   writes the document (`nv_stx_cp_019_tikv_metadata::budget_grant`). No reconciler issues or widens a grant.
//! - `metadata.namespace_limits.update` (`[tenant, namespace]`, `If-Match` required, fields 4, 9 and 14 required): the
//!   body is the PATCH JSON (`nv_stx_admission::bucket::LimitsPatch::from_json`). It names no role: CP-019 decides it,
//!   by the security-profile route's owner check in the write's own transaction (only the tenant's Active root, at the
//!   session's principal state generation; SEAM-14 INV-AUZ-62). The change, the actor's idempotency record and its T1
//!   `mgt.namespace.limits_updated` row commit in one CP-019 transaction (XO ruling R(1), 14 November 2026;
//!   `nv_stx_cp_019_tikv_metadata::scope_limits`), and the 2xx carries that row's `AuditRef`.
//! - (S4.2-B, WP-D3-02 task 5) `metadata.tenant_limits.update` (`[tenant]`, `If-Match` required, fields 4, 9 and 14
//!   required): the same PATCH JSON, for a SUPER ADMINISTRATOR only (SEAM-21 INV-ADM-19). It names no role either:
//!   CP-019's `put_tenant_limits` reads and LOCKS the actor's system-home `0x04` and System `0x06` bindings inside the
//!   write's own transaction and hands them to SEAM-14's system decision ([`crate::scc_session::evaluate_system`]'s
//!   `decide_on`, the one `internal.auz.evaluate` runs) for `mgmt:tenants.limits.update`; only its `ALLOW` sets the
//!   ceilings. `CONCEALED` (a tenant-home principal, the tenant's root included; no `system.super-admin` binding) is
//!   `AUZ_DENIED`; `STALE` (the principal moved since its session) `AUZ_POLICY_CHANGED`; a time-limited binding with no
//!   qualified time `AUZ_TIME_UNTRUSTED` (nv-stx7's rulings E and F). The change, the actor's AdminIdempotency record and its T2
//!   `mgt.tenant.limits_updated` event commit together, and the 2xx carries that event's T2 `AuditRef` (head seq).
//!   (S4.19 envelope refresh) This handler also mints the tenant envelope's `BudgetGrantAdminGrant` (kind 0x03, no
//!   namespace) with its own CommitId and record facts (`envelope_refresh`); CP-019 refreshes the envelope from the
//!   change first, in its own transaction, then writes the document.
//!
//! Every write and read runs under a `LimitsAdmin` scope of a kernel-minted `LimitsAdminGrant`: this instance admitted
//! now and, for a namespace, the namespace live, `Active` and of the named tenant (an unknown namespace or another
//! tenant's is concealed, `ERR_CONCEALED_NOT_FOUND`), with the dispatch's own deadline.

use nv_stx_admission::DimensionRegistry;
use nv_stx_admission::bucket::LimitsPatch;
use nv_stx_admission::scope::{LimitsScope, scope_view, usage_view};
use nv_stx_cp_019_tikv_metadata::budget_grant::{EnforceFirst, EnvelopeRefresh, IssueAuditContext};
use nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileIdempotency;
use nv_stx_cp_019_tikv_metadata::scope_limits::{
    NamespaceLimitsWritten, PutScopeLimitsRequest, TenantLimitsWritten, put_namespace_limits,
    put_tenant_limits, read_scope_limits,
};
use nv_stx_cp_019_tikv_metadata::scope_usage::{NamespaceUsage, read_namespace_usage};
use nv_stx_errors::{ErrorCode, err};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use prost::Message as _;

use super::{
    Caller, PROFILE_PARTITION, ProductHandler, boot_epoch_of, caller_of, chain_scope, deadline_of,
    namespace_scope, profile_stream,
};

/// A tenant's limits read.
pub(crate) const OP_TENANT_LIMITS_GET: &str = "metadata.tenant_limits.get";
/// A namespace's limits read.
pub(crate) const OP_NAMESPACE_LIMITS_GET: &str = "metadata.namespace_limits.get";
/// A namespace's limits change.
pub(crate) const OP_NAMESPACE_LIMITS_UPDATE: &str = "metadata.namespace_limits.update";
/// (S4.19 slice (c)) A namespace's usage read.
pub(crate) const OP_NAMESPACE_USAGE_GET: &str = "metadata.namespace_usage.get";
/// (S4.19 slice (c)) A tenant's usage read: the sum of its namespaces'.
pub(crate) const OP_TENANT_USAGE_GET: &str = "metadata.tenant_usage.get";

/// (S4.2-B) A tenant's limits change, for a super administrator.
pub(crate) const OP_TENANT_LIMITS_UPDATE: &str = "metadata.tenant_limits.update";

/// The route's registry operation (SEAM-17), recorded in the idempotency record and the audit details.
const LIMITS_OPERATION: &str = "namespaces.limits.update";
/// The route's registry `audit_code` (SEAM-17; the event's `action`).
const LIMITS_ACTION: u32 = 101;
/// (S4.2-B) The tenant route's registry operation, recorded in the AdminIdempotency record.
const TENANT_LIMITS_OPERATION: &str = "tenants.limits.update";
/// (S4.2-B) The tenant route's registry `audit_code` (the T2 event's `action`).
const TENANT_LIMITS_ACTION: u32 = 100;

/// The `[tenant]` a request's `target_chain` names, or `None` for any other chain.
fn tenant_of(chain: &[dispatch::ScopeRef]) -> Option<nv_stx_types::id::TenantId> {
    use nv_stx_mgmt_api::dispatch::ScopeKind;
    let [t] = chain else { return None };
    if t.kind != ScopeKind::Tenant as i32 {
        return None;
    }
    let id = <[u8; 16]>::try_from(t.id.as_slice()).ok()?;
    nv_stx_types::id::TenantId::from_bytes(id).ok()
}

/// The live view of a tenant target: this instance's admission only (no tenant record exists on main to check; the
/// kernel's mint asks the view for nothing else).
struct TenantLive {
    local: nv_stx_kernel::authority::LocalService,
    admission: Option<nv_stx_types::context::AdmissionRef>,
}

impl nv_stx_kernel::authority::LiveAuthority for TenantLive {
    fn admission(
        &self,
        service: &nv_stx_types::topology::ServiceInstanceRef,
    ) -> Option<nv_stx_types::context::AdmissionRef> {
        // SEAM-13 INV-ID-09: this request's own probe, never the instance's echoed admission
        (*service == self.local.issuer)
            .then_some(self.admission)
            .flatten()
    }
    fn namespace(
        &self,
        _: &nv_stx_types::NamespaceScope,
    ) -> Option<nv_stx_kernel::authority::LiveNamespace> {
        None
    }
    fn endpoint(
        &self,
        _: &nv_stx_types::NamespaceScope,
        _: nv_stx_types::id::EndpointId,
    ) -> Option<nv_stx_types::generation::EndpointGeneration> {
        None
    }
    fn bucket(
        &self,
        _: &nv_stx_types::NamespaceScope,
        _: nv_stx_types::id::BucketId,
    ) -> Option<nv_stx_types::context::BucketContext> {
        None
    }
}

/// S4.19 T3: the owned scopes and identities of a namespace limits change's enforced-first steps.
struct EnforceSteps {
    issue: nv_stx_metadata::authority::MetadataScope,
    install: nv_stx_metadata::authority::MetadataScope,
    accept: nv_stx_metadata::authority::MetadataScope,
    grant_id: nv_stx_types::id::GrantId,
    envelope_id: nv_stx_types::id::GrantId,
    audit: IssueAuditContext,
}

impl EnforceSteps {
    fn enforce(&self) -> EnforceFirst<'_> {
        EnforceFirst {
            issue_scope: &self.issue,
            install_scope: &self.install,
            accept_scope: &self.accept,
            grant_id: self.grant_id,
            envelope_id: self.envelope_id,
            audit: self.audit,
        }
    }
}

/// The kernel's grant over `live`, with the error mapping of the profile update's (`super::grant_for`).
fn mint_grant(
    live: &dyn nv_stx_kernel::authority::LiveAuthority,
    local: &nv_stx_kernel::authority::LocalService,
    tenant: nv_stx_types::id::TenantId,
    namespace: Option<nv_stx_types::id::NamespaceId>,
    deadline: nv_stx_errors::Deadline,
) -> Result<nv_stx_types::context::LimitsAdminGrant, ErrorCode> {
    // SEAM-03 INV-MD-02: the scope comes from the kernel's grant over the live view, never from the request alone
    match nv_stx_kernel::authority::mint_limits_admin_grant(
        live, local, tenant, namespace, deadline,
    ) {
        Ok(g) => Ok(g),
        Err(nv_stx_types::DomainError::ScopeMismatch) => Err(err::ERR_CONCEALED_NOT_FOUND),
        Err(e) => {
            tracing::warn!(refusal = ?e, "SCC limits: grant refused");
            Err(err::ERR_DEPENDENCY_UNAVAILABLE)
        }
    }
}

fn problem(code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    dispatch::problem_response(code, id)
        .or_else(|| dispatch::problem_response(err::ERR_INTERNAL, id))
        .unwrap_or(DispatchResponse {
            status: 500,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        })
}

/// A storage-kernel CommitId (SEAM-02 kind 0x0013): a limits scope's reconcile identity, also for a read.
fn mint_commit() -> Result<nv_stx_types::id::CommitId, ErrorCode> {
    let mut entropy = crate::exec::entropy::OsEntropy::new();
    nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::CommitKind>(
        &mut entropy,
    )
    .map_err(|_| err::ERR_INTERNAL)
}

impl ProductHandler {
    /// This instance's admission as verified for this request (`None`: not admitted; the kernel refuses, concealed).
    fn admission_now(&self) -> Result<Option<nv_stx_types::context::AdmissionRef>, ErrorCode> {
        // SEAM-13 INV-ID-09: expired, revoked or invalid: the kernel refuses the grant (concealed); since #2325 a
        // stale feed is not a refusal of its own (the other dispatch arms read `admitted_now().ok()` the same way)
        Ok(self.own.admitted_now().ok())
    }

    /// The grant for a read or a write of `tenant`'s document (`namespace` `None`) or a namespace's.
    fn limits_grant(
        &self,
        tenant: nv_stx_types::id::TenantId,
        namespace: Option<nv_stx_types::id::NamespaceId>,
        deadline_unix_ms: u64,
    ) -> Result<(nv_stx_types::context::LimitsAdminGrant, u64), ErrorCode> {
        let deadline = deadline_of(deadline_unix_ms, nv_stx_kernel_clock::read())?;
        match namespace {
            Some(namespace) => {
                let scope = nv_stx_types::NamespaceScope { tenant, namespace };
                let live = self.live(scope)?;
                let policy = live
                    .namespace
                    .as_ref()
                    .map_or(0, |n| n.policy_generation.get());
                let g = mint_grant(&live, &self.local, tenant, Some(namespace), deadline)?;
                Ok((g, policy))
            }
            None => {
                let live = TenantLive {
                    local: self.local,
                    admission: self.admission_now()?,
                };
                Ok((mint_grant(&live, &self.local, tenant, None, deadline)?, 0))
            }
        }
    }

    /// `metadata.tenant_limits.get` / `metadata.namespace_limits.get` (module docs).
    pub(super) fn limits_get(&self, id: &[u8; 16], request: &DispatchRequest) -> DispatchResponse {
        let target = if request.operation == OP_TENANT_LIMITS_GET {
            tenant_of(&request.target_chain).map(|t| (t, None))
        } else {
            chain_scope(&request.target_chain).map(|s| (s.tenant, Some(s.namespace)))
        };
        let Some((tenant, namespace)) = target else {
            return problem(err::ERR_MALFORMED_MESSAGE, id);
        };
        // field 4: the actor the scope names, and field 14: the generation CP-019's owner check requires (the reads
        // serve the tenant's Active root only, XO ruling of 14 November 2026)
        let Some(actor) = request
            .principal
            .as_ref()
            .and_then(|p| p.to_domain())
            .map(|p| p.principal)
        else {
            return problem(err::ERR_MALFORMED_MESSAGE, id);
        };
        if request.principal_state_generation == 0 {
            return problem(err::ERR_MALFORMED_MESSAGE, id);
        }
        let (grant, _) = match self.limits_grant(tenant, namespace, request.deadline_unix_ms) {
            Ok(g) => g,
            Err(code) => return problem(code, id),
        };
        let commit = match mint_commit() {
            Ok(c) => c,
            Err(code) => return problem(code, id),
        };
        let md_scope =
            nv_stx_metadata::authority::MetadataScope::for_limits_admin(grant, commit, actor);
        let read = self.rt.block_on(read_scope_limits(
            self.authority.authority(),
            &md_scope,
            request.principal_state_generation,
        ));
        let limits = match read {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(code = %e.code(), "SCC limits read refused by CP-019");
                return problem(e.code(), id);
            }
        };
        let scope = if namespace.is_some() {
            LimitsScope::Namespace
        } else {
            LimitsScope::Tenant
        };
        match scope_view(
            scope,
            &DimensionRegistry::production(),
            limits.generation,
            &limits.configured,
            limits.enforced_generation,
            limits.apply_state,
        ) {
            Ok(body) => DispatchResponse {
                status: 200,
                body,
                etag_revision: Some(limits.generation),
                audit_ref: Vec::new(),
            },
            Err(_) => problem(err::ERR_INTERNAL, id),
        }
    }

    /// Fields 4 and 14, as the limits reads require them (CP-019's owner check): the caller and the principal state
    /// generation its session was verified at.
    fn usage_caller(
        request: &DispatchRequest,
    ) -> Result<(nv_stx_types::id::PrincipalId, u64), ErrorCode> {
        let actor = request
            .principal
            .as_ref()
            .and_then(|p| p.to_domain())
            .map(|p| p.principal)
            .ok_or(err::ERR_MALFORMED_MESSAGE)?;
        if request.principal_state_generation == 0 {
            return Err(err::ERR_MALFORMED_MESSAGE);
        }
        Ok((actor, request.principal_state_generation))
    }

    /// One namespace's usage, read by CP-019 in one transaction under the namespace's `LimitsAdmin` scope (owner check
    /// first).
    fn namespace_usage(
        &self,
        scope: nv_stx_types::NamespaceScope,
        actor: nv_stx_types::id::PrincipalId,
        principal_state_generation: u64,
        deadline_unix_ms: u64,
    ) -> Result<NamespaceUsage, ErrorCode> {
        let (grant, _) =
            self.limits_grant(scope.tenant, Some(scope.namespace), deadline_unix_ms)?;
        let commit = mint_commit()?;
        let md_scope =
            nv_stx_metadata::authority::MetadataScope::for_limits_admin(grant, commit, actor);
        self.rt
            .block_on(read_namespace_usage(
                self.authority.authority(),
                &md_scope,
                principal_state_generation,
            ))
            .map_err(|e| {
                tracing::warn!(code = %e.code(), "SCC usage read refused by CP-019");
                e.code()
            })
    }

    /// `metadata.namespace_usage.get` (S4.19 slice (c); module docs): the namespace's `/usage` view, read by CP-019 in
    /// one transaction under the namespace's `LimitsAdmin` scope, owner-only as the limits reads. No ETag: usage is
    /// server-owned and never a write precondition.
    pub(super) fn usage_get(&self, id: &[u8; 16], request: &DispatchRequest) -> DispatchResponse {
        let Some(scope) = chain_scope(&request.target_chain) else {
            return problem(err::ERR_MALFORMED_MESSAGE, id);
        };
        let (actor, generation) = match Self::usage_caller(request) {
            Ok(c) => c,
            Err(code) => return problem(code, id),
        };
        let usage = match self.namespace_usage(scope, actor, generation, request.deadline_unix_ms) {
            Ok(u) => u,
            Err(code) => return problem(code, id),
        };
        usage_answer(
            usage_view(
                LimitsScope::Namespace,
                usage.committed,
                usage.reserved,
                usage.uncounted_buckets,
                None,
            ),
            id,
        )
    }

    /// `metadata.tenant_usage.get` (S4.19 slice (c), the SEAM-21 owner's ruling (B) condition 4; module docs): the sum
    /// of the tenant's namespaces' usage. The owner check runs first at the tenant's own scope (CP-019's
    /// `read_scope_limits`), so a tenant with no namespace is owner-only too; the namespaces are the verified catalog's
    /// (none without one: `ERR_DEPENDENCY_UNAVAILABLE`, never an empty sum), at most [`TENANT_USAGE_NAMESPACES_MAX`];
    /// each is read in its own transaction ([`Self::namespace_usage`]), so the tenant view is not one snapshot across
    /// namespaces, and summed by [`sum_tenant`].
    pub(super) fn tenant_usage_get(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        let Some(tenant) = tenant_of(&request.target_chain) else {
            return problem(err::ERR_MALFORMED_MESSAGE, id);
        };
        let (actor, generation) = match Self::usage_caller(request) {
            Ok(c) => c,
            Err(code) => return problem(code, id),
        };
        // SEAM-14 INV-AUZ-62 OD-AUZ-30: owner-only before anything is enumerated (XO ruling, fail closed)
        let owner = self
            .limits_grant(tenant, None, request.deadline_unix_ms)
            .and_then(|(grant, _)| Ok((grant, mint_commit()?)))
            .and_then(|(grant, commit)| {
                let md_scope = nv_stx_metadata::authority::MetadataScope::for_limits_admin(
                    grant, commit, actor,
                );
                self.rt
                    .block_on(read_scope_limits(
                        self.authority.authority(),
                        &md_scope,
                        generation,
                    ))
                    .map(drop)
                    .map_err(|e| e.code())
            });
        if let Err(code) = owner {
            tracing::warn!(code = %code, "SCC tenant usage: the owner check refused");
            return problem(code, id);
        }
        let Some(namespaces) = self.stand_ins.tenant_namespaces(&tenant) else {
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        };
        // SEAM-20 INV-ERR-01: over the bound is an explicit refusal, never a silently short sum
        if namespaces.len() > TENANT_USAGE_NAMESPACES_MAX {
            return problem(nv_stx_errors::md::MD_BOUND_EXCEEDED, id);
        }
        let reads = namespaces.into_iter().map(|namespace| {
            self.namespace_usage(
                nv_stx_types::NamespaceScope { tenant, namespace },
                actor,
                generation,
                request.deadline_unix_ms,
            )
        });
        match sum_tenant(reads) {
            Ok(t) => usage_answer(
                usage_view(
                    LimitsScope::Tenant,
                    t.committed,
                    t.reserved,
                    t.uncounted_buckets,
                    Some(t.unreadable_namespaces),
                ),
                id,
            ),
            Err(code) => problem(code, id),
        }
    }

    /// `metadata.namespace_limits.update` (module docs).
    pub(super) fn limits_update(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        let input = match update_input(request) {
            Ok(i) => i,
            Err(code) => return problem(code, id),
        };
        // a live audit source names this process's real boot epoch, never 0; without one nothing is written
        let Some(boot_epoch) = boot_epoch_of(self.boot_epoch) else {
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        };
        let scope = input.scope;
        let (grant, policy_generation) = match self.limits_grant(
            scope.tenant,
            Some(scope.namespace),
            request.deadline_unix_ms,
        ) {
            Ok(g) => g,
            Err(code) => return problem(code, id),
        };
        // CommitId (0x0013), AuditEventId (0x00A3) and OutboxEventId (0x0022) are the storage kernel's to mint (SEAM-02)
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        let ids = (
            nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::CommitKind>(
                &mut entropy,
            ),
            nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::AuditEventKind>(
                &mut entropy,
            ),
            nv_stx_kernel::ids::mint::<
                nv_stx_kernel::ids::Storage,
                nv_stx_types::id::OutboxEventKind,
            >(&mut entropy),
        );
        let (Ok(commit), Ok(audit_event), Ok(outbox_event)) = ids else {
            tracing::error!("SCC limits update: no CommitId, AuditEventId or OutboxEventId drawn");
            return problem(err::ERR_INTERNAL, id);
        };
        let event = LimitsEvent {
            event_id: *audit_event.as_bytes(),
            outbox_event_id: outbox_event,
            commit,
            policy_generation,
            node: *self.local.issuer.node.as_bytes(),
            boot_epoch,
            scope,
            actor: *input.caller.principal.as_bytes(),
            request_id: *id,
            occurred_unix_ns: crate::exec::audit_s1::wall_ns(),
            key_fingerprint: input.caller.fingerprint,
            idempotency_digest: input.caller.actor_key_digest,
        };
        let md_scope = nv_stx_metadata::authority::MetadataScope::for_limits_admin(
            grant,
            commit,
            input.caller.principal,
        );
        // S4.19 T3 (SEAM-21 §3.8.3 enforced-first): the issue, install and accept steps' scopes and identities
        let steps =
            match self.enforce_steps(scope, &input, id, request.deadline_unix_ms, boot_epoch) {
                Ok(s) => s,
                Err(code) => return problem(code, id),
            };
        let idem = ProfileIdempotency {
            actor: input.caller.principal,
            key_fingerprint: input.caller.fingerprint,
            binding_digest: input.caller.digest,
            operation: LIMITS_OPERATION.into(),
            committed_unix_ms: crate::exec::audit_s1::wall_ns()
                .div_euclid(1_000_000)
                .max(1),
            principal_state_generation: input.caller.principal_state_generation,
        };
        let registry = DimensionRegistry::production();
        let result = self.rt.block_on(put_namespace_limits(
            self.authority.authority(),
            &PutScopeLimitsRequest {
                scope: &md_scope,
                expected_generation: input.if_match,
                patch: &input.patch,
                registry: &registry,
                idem: &idem,
            },
            &steps.enforce(),
            move |from, to| event.draft(from, to),
        ));
        limits_answer(result, scope, id, commit)
    }

    /// S4.19 T3: the enforced-first steps of a namespace limits change (SEAM-21 §3.8.3): two kernel-minted
    /// `BudgetGrantAdminGrant`s (issue, accept) and a second `LimitsAdminGrant` (install), each scope with its own fresh
    /// CommitId, a fresh GrantId for a first grant and another for a first envelope (storage pilot mint), and the issue
    /// record's facts as the T1 draft takes them (a fresh AuditEventId, this node, boot, the dispatch's request ID and
    /// actor key digest).
    fn enforce_steps(
        &self,
        scope: nv_stx_types::NamespaceScope,
        input: &UpdateInput,
        id: &[u8; 16],
        deadline_unix_ms: u64,
        boot_epoch: u32,
    ) -> Result<EnforceSteps, ErrorCode> {
        let deadline = deadline_of(deadline_unix_ms, nv_stx_kernel_clock::read())?;
        let live = self.live(scope)?;
        // SEAM-03 INV-MD-02: every step's scope comes from the kernel's grant over the live view
        let budget = || match nv_stx_kernel::authority::mint_budget_grant_admin_grant(
            &live,
            &self.local,
            scope.tenant,
            Some(scope.namespace),
            nv_stx_metadata::records::budget_grant::GRANT_KIND_NAMESPACE,
            deadline,
        ) {
            Ok(g) => Ok(g),
            Err(nv_stx_types::DomainError::ScopeMismatch) => Err(err::ERR_CONCEALED_NOT_FOUND),
            Err(e) => {
                tracing::warn!(refusal = ?e, "SCC limits: budget grant refused");
                Err(err::ERR_DEPENDENCY_UNAVAILABLE)
            }
        };
        let issue_grant = budget()?;
        let accept_grant = budget()?;
        let install_grant = mint_grant(
            &live,
            &self.local,
            scope.tenant,
            Some(scope.namespace),
            deadline,
        )?;
        // CommitId (0x0013), GrantId (0x00B1) and AuditEventId (0x00A3) are the storage kernel's to mint (SEAM-02)
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        let mut commit = || {
            nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::CommitKind>(
                &mut entropy,
            )
            .map_err(|_| err::ERR_INTERNAL)
        };
        let (issue_commit, install_commit, accept_commit) = (commit()?, commit()?, commit()?);
        let ids = (
            nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::GrantKind>(
                &mut entropy,
            ),
            nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::GrantKind>(
                &mut entropy,
            ),
            nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::AuditEventKind>(
                &mut entropy,
            ),
        );
        let (Ok(grant_id), Ok(envelope_id), Ok(event_id)) = ids else {
            tracing::error!("SCC limits update: no GrantId or AuditEventId drawn");
            return Err(err::ERR_INTERNAL);
        };
        let actor = input.caller.principal;
        Ok(EnforceSteps {
            issue: nv_stx_metadata::authority::MetadataScope::for_budget_grant_admin(
                issue_grant,
                actor,
                issue_commit,
            ),
            install: nv_stx_metadata::authority::MetadataScope::for_limits_admin(
                install_grant,
                install_commit,
                actor,
            ),
            accept: nv_stx_metadata::authority::MetadataScope::for_budget_grant_admin(
                accept_grant,
                actor,
                accept_commit,
            ),
            grant_id,
            envelope_id,
            audit: IssueAuditContext {
                event_id,
                occurred_ns: crate::exec::audit_s1::wall_ns(),
                node: *self.local.issuer.node.as_bytes(),
                boot_epoch,
                request_id: *id,
                idempotency_digest: input.caller.actor_key_digest,
            },
        })
    }

    /// (S4.2-B) `metadata.tenant_limits.update` (module docs): a super administrator's change of a tenant's limits.
    pub(super) fn tenant_limits_update(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        use crate::scc_session::SessionResolveDeps as _;
        let input = match tenant_update_input(request) {
            Ok(i) => i,
            Err(code) => return problem(code, id),
        };
        let Some(boot_epoch) = boot_epoch_of(self.boot_epoch) else {
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        };
        // the System target's cluster: this storage's own verified one (as `internal.auz.evaluate`'s), never a request's
        let Some(cluster) = self.cluster() else {
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        };
        let Some(generation) = nv_stx_types::generation::PrincipalStateGeneration::new(
            input.caller.principal_state_generation,
        ) else {
            return problem(err::ERR_MALFORMED_MESSAGE, id);
        };
        let Ok(action) = nv_stx_auth::catalogue::ACTION_TENANT_LIMITS_UPDATE
            .parse::<nv_stx_types::action::ActionId>()
        else {
            return problem(err::ERR_INTERNAL, id);
        };
        let (grant, _) = match self.limits_grant(input.tenant, None, request.deadline_unix_ms) {
            Ok(g) => g,
            Err(code) => return problem(code, id),
        };
        // CommitId (0x0013) and AuditEventId (0x00A3) are the storage kernel's to mint (SEAM-02)
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        let ids = (
            nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::CommitKind>(
                &mut entropy,
            ),
            nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::AuditEventKind>(
                &mut entropy,
            ),
        );
        let (Ok(commit), Ok(audit_event)) = ids else {
            tracing::error!("SCC tenant limits update: no CommitId or AuditEventId drawn");
            return problem(err::ERR_INTERNAL, id);
        };
        // S4.19 envelope refresh: the tenant envelope's own BudgetGrantAdmin scope, its own CommitId and record facts
        let (refresh_scope, refresh_audit) = match self.envelope_refresh(
            input.tenant,
            &input.caller,
            id,
            request.deadline_unix_ms,
            boot_epoch,
        ) {
            Ok(r) => r,
            Err(code) => return problem(code, id),
        };
        let event = TenantLimitsEvent {
            event_id: *audit_event.as_bytes(),
            node: *self.local.issuer.node.as_bytes(),
            boot_epoch,
            tenant: input.tenant,
            actor: *input.caller.principal.as_bytes(),
            request_id: *id,
            occurred_unix_ns: crate::exec::audit_s1::wall_ns(),
            idempotency_digest: input.caller.actor_key_digest,
        };
        let md_scope = nv_stx_metadata::authority::MetadataScope::for_limits_admin(
            grant,
            commit,
            input.caller.principal,
        );
        let idem = ProfileIdempotency {
            actor: input.caller.principal,
            key_fingerprint: input.caller.fingerprint,
            binding_digest: input.caller.digest,
            operation: TENANT_LIMITS_OPERATION.into(),
            committed_unix_ms: crate::exec::audit_s1::wall_ns()
                .div_euclid(1_000_000)
                .max(1),
            principal_state_generation: input.caller.principal_state_generation,
        };
        // SEAM-21 INV-ADM-19: the System decision `internal.auz.evaluate` takes, over the rows CP-019 locked in the write
        let rq = nv_stx_auth::authz_evaluate::SystemEvaluateRequest {
            request_id: *id,
            principal: input.caller.principal,
            principal_state_generation: generation,
            action,
            cluster,
        };
        // SEAM-14 OD-AUZ-05: (XO ruling TT-A1; nv-stx7's ruling E) only storage's qualified trusted time, the reading the
        // cluster sessions' expiry uses, decides a time-limited binding; none is AUZ_TIME_UNTRUSTED, never the local clock
        let now = self
            .time()
            .filter(|t| t.quality == nv_stx_auth::cluster_session::wire::QUALITY_QUALIFIED);
        let root = self.system_root();
        let decide = move |facts: &nv_stx_cp_019_tikv_metadata::system_authz::SystemAuthzFacts| {
            super_admin_answer(crate::scc_session::evaluate_system::decide_timed(
                &rq,
                facts,
                now.as_ref(),
                root,
            ))
        };
        let registry = DimensionRegistry::production();
        let result = self.rt.block_on(put_tenant_limits(
            self.authority.authority(),
            &PutScopeLimitsRequest {
                scope: &md_scope,
                expected_generation: input.if_match,
                patch: &input.patch,
                registry: &registry,
                idem: &idem,
            },
            &EnvelopeRefresh {
                scope: &refresh_scope,
                audit: refresh_audit,
            },
            decide,
            move |from, to| event.draft(from, to),
        ));
        tenant_limits_answer(result, input.tenant, id, commit)
    }

    /// S4.19 envelope refresh (SEAM-21 §3.8.3 enforced-first for a tenant limits change): a kernel-minted
    /// `BudgetGrantAdminGrant` of the tenant's envelope (kind 0x03, no namespace; this instance admitted now) with a
    /// fresh CommitId of its own, and the rewrite's `adm.budget_grant.issued` facts (a fresh AuditEventId, this node,
    /// boot, the dispatch's request ID and actor key digest).
    fn envelope_refresh(
        &self,
        tenant: nv_stx_types::id::TenantId,
        caller: &Caller,
        id: &[u8; 16],
        deadline_unix_ms: u64,
        boot_epoch: u32,
    ) -> Result<(nv_stx_metadata::authority::MetadataScope, IssueAuditContext), ErrorCode> {
        let deadline = deadline_of(deadline_unix_ms, nv_stx_kernel_clock::read())?;
        let live = TenantLive {
            local: self.local,
            admission: self.admission_now()?,
        };
        // SEAM-03 INV-MD-02: the refresh's scope comes from the kernel's grant over the live view
        let grant = match nv_stx_kernel::authority::mint_budget_grant_admin_grant(
            &live,
            &self.local,
            tenant,
            None,
            nv_stx_metadata::records::budget_grant::GRANT_KIND_TENANT_ENVELOPE,
            deadline,
        ) {
            Ok(g) => g,
            Err(nv_stx_types::DomainError::ScopeMismatch) => {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            }
            Err(e) => {
                tracing::warn!(refusal = ?e, "SCC tenant limits: envelope grant refused");
                return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
            }
        };
        // CommitId (0x0013) and AuditEventId (0x00A3) are the storage kernel's to mint (SEAM-02)
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        let ids = (
            nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::CommitKind>(
                &mut entropy,
            ),
            nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::AuditEventKind>(
                &mut entropy,
            ),
        );
        let (Ok(commit), Ok(event_id)) = ids else {
            tracing::error!("SCC tenant limits update: no envelope CommitId or AuditEventId drawn");
            return Err(err::ERR_INTERNAL);
        };
        Ok((
            nv_stx_metadata::authority::MetadataScope::for_budget_grant_admin(
                grant,
                caller.principal,
                commit,
            ),
            IssueAuditContext {
                event_id,
                occurred_ns: crate::exec::audit_s1::wall_ns(),
                node: *self.local.issuer.node.as_bytes(),
                boot_epoch,
                request_id: *id,
                idempotency_digest: caller.actor_key_digest,
            },
        ))
    }
}

/// (S4.2-B) SEAM-14's system answer as the tenant write's refusal: only `ALLOW` is a super administrator.
/// `CONCEALED` is `AUZ_DENIED` (the established deny, never a hint of which bindings exist); `STALE` (the principal moved,
/// or is no longer Active, between its session's validation and this commit) `AUZ_POLICY_CHANGED` (409, retried on a
/// fresh read; nv-stx7's ruling F); a time-limited binding that only qualified time could decide, with none,
/// `AUZ_TIME_UNTRUSTED` (503, never a deny and never the local clock; ruling E); quorum loss `MD_QUORUM_UNAVAILABLE`
/// and any other unavailability `AUZ_DEPENDENCY_UNAVAILABLE`.
pub(crate) fn super_admin_answer(
    answer: Result<
        nv_stx_auth::authz_evaluate::SystemAnswer,
        crate::scc_session::evaluate_system::TimeUntrusted,
    >,
) -> Result<(), ErrorCode> {
    use nv_stx_auth::authz_evaluate::{SystemAnswer, Unavailable};
    let Ok(answer) = answer else {
        return Err(nv_stx_errors::auz::AUZ_TIME_UNTRUSTED);
    };
    match answer {
        // SEAM-14 INV-AUZ-22: only an explicit allow grants
        SystemAnswer::Allow { .. } => Ok(()),
        SystemAnswer::Concealed => Err(nv_stx_errors::auz::AUZ_DENIED),
        SystemAnswer::Stale => Err(nv_stx_errors::auz::AUZ_POLICY_CHANGED),
        SystemAnswer::Unavailable(Unavailable::Quorum) => {
            Err(nv_stx_errors::md::MD_QUORUM_UNAVAILABLE)
        }
        SystemAnswer::Unavailable(_) => Err(nv_stx_errors::auz::AUZ_DEPENDENCY_UNAVAILABLE),
    }
}

/// (S4.2-B) A tenant limits change's request, checked before anything is granted, read or written.
struct TenantUpdateInput {
    tenant: nv_stx_types::id::TenantId,
    caller: Caller,
    if_match: u64,
    patch: LimitsPatch,
}

/// `request`'s [`TenantUpdateInput`].
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for a target chain other than `[tenant]` or an absent or malformed field 4, 9 or 14;
/// `ERR_PRECONDITION_REQUIRED` without `If-Match`; `ADM_LIMIT_ENCODING_INVALID` for a body the admission codec refuses.
fn tenant_update_input(request: &DispatchRequest) -> Result<TenantUpdateInput, ErrorCode> {
    let tenant = tenant_of(&request.target_chain).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let caller = caller_of(request).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let if_match = request.if_match.ok_or(err::ERR_PRECONDITION_REQUIRED)?;
    let patch = LimitsPatch::from_json(&request.body)
        .map_err(|e| nv_stx_cp_019_tikv_metadata::bucket_limits::patch_error(e).code())?;
    Ok(TenantUpdateInput {
        tenant,
        caller,
        if_match,
        patch,
    })
}

/// (S4.2-B) The tenant's T2 administrative stream: partition 0 of its Administrative scope (SEAM-18 §3.7).
fn tenant_t2_stream(
    tenant: nv_stx_types::id::TenantId,
) -> nv_stx_telemetry::audit::proto::AuditStreamRef {
    use nv_stx_telemetry::audit::proto;
    proto::AuditStreamRef {
        scope: Some(tenant_scope(tenant)),
        stream_kind: proto::StreamKind::T2 as i32,
        partition: nv_stx_metadata::admin_audit::T2_PARTITION
            .to_be_bytes()
            .to_vec(),
    }
}

fn tenant_scope(
    tenant: nv_stx_types::id::TenantId,
) -> nv_stx_telemetry::audit::proto::TelemetryScope {
    use nv_stx_telemetry::audit::proto;
    proto::TelemetryScope {
        kind: proto::ScopeKind::Tenant as i32,
        tenant_id: tenant.as_bytes().to_vec(),
        ..Default::default()
    }
}

/// (S4.2-B) Everything of the change's `mgt.tenant.limits_updated` event but its generations, which only the transaction
/// reads (kind 0x00070018, T2).
struct TenantLimitsEvent {
    event_id: [u8; 16],
    node: [u8; 16],
    /// The S1 spool's boot (>= 1), this process's audit `boot_epoch`.
    boot_epoch: u32,
    tenant: nv_stx_types::id::TenantId,
    actor: [u8; 16],
    request_id: [u8; 16],
    occurred_unix_ns: i64,
    /// The dispatch's `actor_key_digest`, the event's `idempotency_digest` (field 15) verbatim; `None` leaves it unset.
    idempotency_digest: Option<[u8; 32]>,
}

impl TenantLimitsEvent {
    /// The unencoded event of the generation change `from` → `to`: no details message, the generations in field 16.
    fn event(&self, from: u64, to: u64) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_outcome::Outcome, audit_source::Source,
            mode_stamp::Mode,
        };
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
                scope: Some(tenant_scope(self.tenant)),
                resource_kind: "tenant".into(),
                resource_id: self.tenant.as_bytes().to_vec(),
            }),
            action: TENANT_LIMITS_ACTION,
            outcome: Some(proto::AuditOutcome {
                outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
            }),
            request_id: self.request_id.to_vec(),
            idempotency_digest: self
                .idempotency_digest
                .map_or_else(Vec::new, |d| d.to_vec()),
            // SEAM-18 INV-TEL-43: the old and new generations; no limit value is recorded
            revisions: Some(proto::Revisions {
                old_revision: from,
                new_revision: to,
            }),
            mode: Some(proto::ModeStamp {
                mode: Some(Mode::Production(proto::Production {})),
            }),
            ..Default::default()
        }
    }

    /// The T2 draft carrying the encoded event of `from` → `to`, and its ID.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the SEAM-18 codec refuses the event (a wiring fault): nothing commits without its audit event.
    fn draft(
        self,
        from: u64,
        to: u64,
    ) -> Result<
        (
            nv_stx_cp_019_tikv_metadata::audit_t2::AdminAuditDraft,
            [u8; 16],
        ),
        nv_stx_errors::NvStxError,
    > {
        let data = nv_stx_telemetry::audit::encode(&self.event(from, to)).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                "SCC tenant limits update: the audit event was refused by its codec; nothing commits"
            );
            nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build()
        })?;
        Ok((
            nv_stx_cp_019_tikv_metadata::audit_t2::AdminAuditDraft::new(data),
            self.event_id,
        ))
    }
}

/// (S4.2-B) The dispatch answer to CP-019's tenant result: a commit or a replay is 200 with the generation, its ETag and
/// the encoded T2 `AuditRef` (the event's head seq in its tenant's stream); `MD_AMBIGUOUS_COMMIT` carries `commit`; any
/// other refusal is its registered problem document.
fn tenant_limits_answer(
    result: Result<TenantLimitsWritten, nv_stx_errors::NvStxError>,
    tenant: nv_stx_types::id::TenantId,
    id: &[u8; 16],
    commit: nv_stx_types::id::CommitId,
) -> DispatchResponse {
    use nv_stx_telemetry::audit::proto::{AuditRef, HeadPosition, audit_ref::Position};
    match result {
        Ok(w) => {
            tracing::info!(
                configured_generation = w.generation,
                replayed = w.replayed,
                audit.seq = w.audit_seq,
                "SCC tenant limits update: LimitsConfig committed with its T2 audit event and idempotency record"
            );
            DispatchResponse {
                status: 200,
                body: written_body(w.generation),
                etag_revision: Some(w.generation),
                audit_ref: AuditRef {
                    stream: Some(tenant_t2_stream(tenant)),
                    event_id: w.audit_event_id.to_vec(),
                    position: Some(Position::Head(HeadPosition { seq: w.audit_seq })),
                }
                .encode_to_vec(),
            }
        }
        // SEAM-20 INV-ERR-13: an unknown outcome carries the commit identity to reconcile by
        Err(e) if e.code() == nv_stx_errors::md::MD_AMBIGUOUS_COMMIT => {
            let reconcile = nv_stx_errors::map::problem::ProblemReconcile {
                kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
                id: commit.to_text(),
            };
            dispatch::problem_response_reconciled(e.code(), id, Some(reconcile))
                .unwrap_or_else(|| problem(err::ERR_INTERNAL, id))
        }
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC tenant limits update refused by CP-019");
            problem(e.code(), id)
        }
    }
}

/// A namespace limits change's request, checked before anything is granted, read or written.
struct UpdateInput {
    scope: nv_stx_types::NamespaceScope,
    caller: Caller,
    if_match: u64,
    patch: LimitsPatch,
}

/// `request`'s [`UpdateInput`].
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for a target chain other than `[tenant, namespace]`, or an absent or malformed principal
/// (field 4), idempotency binding (field 9) or principal state generation (field 14); `ERR_PRECONDITION_REQUIRED` without
/// `If-Match`; `ADM_LIMIT_ENCODING_INVALID` for a PATCH body `LimitsPatch::from_json` refuses.
fn update_input(request: &DispatchRequest) -> Result<UpdateInput, ErrorCode> {
    let scope = chain_scope(&request.target_chain).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    // fields 4, 9 and 14 (SEAM-17 §3.2.1): without them nothing is attributable, replayable or owner-checked
    let caller = caller_of(request).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let if_match = request.if_match.ok_or(err::ERR_PRECONDITION_REQUIRED)?;
    let patch = LimitsPatch::from_json(&request.body)
        .map_err(|e| nv_stx_cp_019_tikv_metadata::bucket_limits::patch_error(e).code())?;
    Ok(UpdateInput {
        scope,
        caller,
        if_match,
        patch,
    })
}

/// Everything of the change's `mgt.namespace.limits_updated` event but its generations, which only the transaction
/// reads (SEAM-18 owner ruling of 14 November 2026: kind 0x00070015).
struct LimitsEvent {
    event_id: [u8; 16],
    outbox_event_id: nv_stx_types::id::OutboxEventId,
    commit: nv_stx_types::id::CommitId,
    policy_generation: u64,
    node: [u8; 16],
    /// The S1 spool's boot (>= 1), this process's audit `boot_epoch`.
    boot_epoch: u32,
    scope: nv_stx_types::NamespaceScope,
    actor: [u8; 16],
    request_id: [u8; 16],
    occurred_unix_ns: i64,
    key_fingerprint: [u8; 8],
    /// The dispatch's `actor_key_digest`, the event's `idempotency_digest` (field 15) verbatim; `None` leaves it unset.
    idempotency_digest: Option<[u8; 32]>,
}

impl LimitsEvent {
    /// The unencoded event of the generation change `from` → `to`.
    fn event(&self, from: u64, to: u64) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
            audit_source::Source, mode_stamp::Mode,
        };
        proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.event_id.to_vec(),
            kind_code: nv_stx_telemetry::audit::kinds::MGT_NAMESPACE_LIMITS_UPDATED,
            stream: Some(profile_stream(self.scope)),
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
                scope: Some(namespace_scope(self.scope)),
                resource_kind: "namespace".into(),
                resource_id: self.scope.namespace.as_bytes().to_vec(),
            }),
            action: LIMITS_ACTION,
            outcome: Some(proto::AuditOutcome {
                outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
            }),
            // field 13 (trace_id) stays unset: no TraceContext reaches this path
            request_id: self.request_id.to_vec(),
            idempotency_digest: self
                .idempotency_digest
                .map_or_else(Vec::new, |d| d.to_vec()),
            mode: Some(proto::ModeStamp {
                mode: Some(Mode::Production(proto::Production {})),
            }),
            details: Some(proto::AuditDetails {
                details: Some(Details::MgtNamespaceLimitsUpdated(
                    proto::MgtNamespaceLimitsUpdated {
                        common: Some(proto::MgtCommon {
                            origin: proto::MgtOrigin::HttpCluster as i32,
                            operation_name: LIMITS_OPERATION.into(),
                            route_registry_version: u32::from(
                                nv_stx_mgmt_api::generated::routes::REGISTRY_VERSION,
                            ),
                            accepted_async: false,
                        }),
                        from_generation: from,
                        to_generation: to,
                        key_fingerprint: self.key_fingerprint.to_vec(),
                    },
                )),
            }),
            ..Default::default()
        }
    }

    /// The `audit.required` outbox draft (partition 0) carrying the encoded event of `from` → `to`, and its ID.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the SEAM-18 codec refuses the event (a wiring fault): nothing commits without its audit row.
    fn draft(
        self,
        from: u64,
        to: u64,
    ) -> Result<(nv_stx_metadata::authority::OutboxEventDraft, [u8; 16]), nv_stx_errors::NvStxError>
    {
        let data = nv_stx_telemetry::audit::encode(&self.event(from, to)).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                "SCC limits update: the audit event was refused by its codec; nothing commits"
            );
            nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build()
        })?;
        Ok((
            nv_stx_metadata::authority::OutboxEventDraft {
                event_id: self.outbox_event_id,
                class: nv_stx_metadata::outbox::EventClass::AuditRequired,
                partition: PROFILE_PARTITION,
                time_ns: self.occurred_unix_ns,
                commit_id: Some(self.commit),
                policy_generation: self.policy_generation,
                trace_id: None,
                data,
            },
            self.event_id,
        ))
    }
}

/// The answer body of a committed (or replayed) change: the generation pair and the ETag. Only the generation is
/// recorded with the outcome, so a replay's body is byte-identical; the document is a GET away.
fn written_body(generation: u64) -> Vec<u8> {
    format!(
        "{{\"configured_generation\":\"{generation}\",\"enforced_generation\":\"0\",\"apply_state\":\"pending\",\"etag\":\"\\\"lim-{generation}\\\"\"}}"
    )
    .into_bytes()
}

/// The dispatch answer to CP-019's result (as `super::profile_answer`): a commit or a replay is 200 with the
/// generation, its ETag and the encoded T1 AuditRef of the first commit's row; `MD_AMBIGUOUS_COMMIT` carries `commit` to
/// reconcile by; any other refusal is its registered problem document.
/// The most namespaces one tenant usage read sums.
pub(crate) const TENANT_USAGE_NAMESPACES_MAX: usize = 64;

/// A tenant's usage: its namespaces' sums, and how many of them could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TenantUsage {
    pub(crate) committed: u64,
    pub(crate) reserved: u64,
    pub(crate) uncounted_buckets: u64,
    pub(crate) unreadable_namespaces: u64,
}

/// Sums the tenant's namespace reads (the SEAM-21 owner's ruling (B), condition 4, as nv-stx8 ruled it for #2348): a
/// namespace whose records do not decode or are foreign-owned (`MD_VALUE_MALFORMED`, `MD_OWNERSHIP_MISMATCH`, a fault
/// confined to its records), or that is not Active (`ERR_CONCEALED_NOT_FOUND`: being deleted or suspended, still
/// holding bytes), is counted unreadable, never skipped as if empty, and makes the view partial. Any other
/// failure (`AUZ_DENIED`, a deadline, a dependency or store failure) refuses the whole read with that namespace's error:
/// the tenant view is never a partial answer to a failed read (condition 3).
///
/// # Errors
/// The first such namespace's error, as above; `ERR_INTERNAL` for a sum that overflows.
pub(crate) fn sum_tenant(
    reads: impl IntoIterator<Item = Result<NamespaceUsage, ErrorCode>>,
) -> Result<TenantUsage, ErrorCode> {
    let mut t = TenantUsage {
        committed: 0,
        reserved: 0,
        uncounted_buckets: 0,
        unreadable_namespaces: 0,
    };
    for read in reads {
        match read {
            Ok(u) => {
                t.committed = t
                    .committed
                    .checked_add(u.committed)
                    .ok_or(err::ERR_INTERNAL)?;
                t.reserved = t
                    .reserved
                    .checked_add(u.reserved)
                    .ok_or(err::ERR_INTERNAL)?;
                t.uncounted_buckets = t
                    .uncounted_buckets
                    .checked_add(u.uncounted_buckets)
                    .ok_or(err::ERR_INTERNAL)?;
            }
            // SEAM-21 INV-ADM-43: (owner ruling (B), condition 2 as nv-stx8 ruled for #2348) only a fault confined to
            // one namespace's records (a record that does not decode or is owned by another scope) makes it unreadable
            // and the view partial
            Err(code)
                if code == nv_stx_errors::md::MD_VALUE_MALFORMED
                    || code == nv_stx_errors::md::MD_OWNERSHIP_MISMATCH =>
            {
                tracing::warn!(code = %code, "SCC tenant usage: a namespace's records do not decode; counted unreadable");
                t.unreadable_namespaces = t.unreadable_namespaces.saturating_add(1);
            }
            // SEAM-21 INV-ADM-43: (nv-stx8's ruling on #2348) a namespace the catalog lists for this tenant that is not
            // Active (being deleted or suspended, so its grant is the concealed not-found) still holds bytes: counted
            // unreadable, never left out (a fabricated "complete") and never refusing the tenant's whole read. Every
            // namespace summed here is one the catalog lists for this tenant, and the caller is its owner, so the count
            // conceals nothing
            Err(code) if code == err::ERR_CONCEALED_NOT_FOUND => {
                tracing::info!("SCC tenant usage: a namespace is not active; counted unreadable");
                t.unreadable_namespaces = t.unreadable_namespaces.saturating_add(1);
            }
            // SEAM-14 INV-AUZ-62: (and SEAM-21 condition 3) an owner refusal, and a deadline, dependency or store failure,
            // refuse the whole read with that namespace's error, never a partial answer
            Err(code) => return Err(code),
        }
    }
    Ok(t)
}

fn usage_answer<E>(view: Result<Vec<u8>, E>, id: &[u8; 16]) -> DispatchResponse {
    match view {
        Ok(body) => DispatchResponse {
            status: 200,
            body,
            etag_revision: None,
            audit_ref: Vec::new(),
        },
        Err(_) => problem(err::ERR_INTERNAL, id),
    }
}

fn limits_answer(
    result: Result<NamespaceLimitsWritten, nv_stx_errors::NvStxError>,
    scope: nv_stx_types::NamespaceScope,
    id: &[u8; 16],
    commit: nv_stx_types::id::CommitId,
) -> DispatchResponse {
    use nv_stx_telemetry::audit::proto::{AuditRef, OutboxPosition, audit_ref::Position};
    match result {
        Ok(w) => {
            tracing::info!(
                configured_generation = w.generation,
                replayed = w.replayed,
                audit.partition = w.audit.partition,
                audit.commit_order = w.audit.commit_order,
                "SCC limits update: LimitsConfig committed with its T1 audit row and idempotency record"
            );
            DispatchResponse {
                status: 200,
                body: written_body(w.generation),
                etag_revision: Some(w.generation),
                audit_ref: AuditRef {
                    stream: Some(profile_stream(scope)),
                    event_id: w.audit_event_id.to_vec(),
                    position: Some(Position::Outbox(OutboxPosition {
                        partition: u32::from(w.audit.partition),
                        commit_order: w.audit.commit_order,
                    })),
                }
                .encode_to_vec(),
            }
        }
        // SEAM-20 INV-ERR-13: an unknown outcome carries the commit identity to reconcile by
        Err(e) if e.code() == nv_stx_errors::md::MD_AMBIGUOUS_COMMIT => {
            let reconcile = nv_stx_errors::map::problem::ProblemReconcile {
                kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
                id: commit.to_text(),
            };
            dispatch::problem_response_reconciled(e.code(), id, Some(reconcile))
                .unwrap_or_else(|| problem(err::ERR_INTERNAL, id))
        }
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC limits update refused by CP-019");
            problem(e.code(), id)
        }
    }
}

#[cfg(test)]
mod tests;
