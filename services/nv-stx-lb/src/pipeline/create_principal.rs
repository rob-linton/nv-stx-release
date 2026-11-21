//! CreateTenantPrincipal past authentication (S1.14 task 3, pilot): `POST /?x-nv-stx-principals`.
//!
//! 1. The namespace decision ([`super::authz::decide_namespace`], one `ReadPolicyState` naming no bucket), then
//!    `nvstx:CreateTenantPrincipal` on the `Namespace` target, accepted by the kernel
//!    ([`super::authz::NamespaceDecided::accept_create_principal`]): only the namespace owner is allowed (SEAM-14
//!    OD-AUZ-30, the owner-only evaluator's `OWNER_NAMESPACE_ACTIONS`). A restricted credential is denied there too.
//! 2. The kernel mints the context (operation `CREATE_PRINCIPAL` 55, access `Admin`, no bucket, no object) and issues
//!    one kind 13 `BucketAdmin` token, target `CreatePrincipal`, for the session's storage worker.
//! 3. One unary EXEC `Dispatch` with the `Principal` target; storage re-verifies, mints the principal, its credential,
//!    the access key ID and the secret, and commits them in one CP-019 transaction (the secret sealed).
//! 4. CP-021 renders `200` with the `CreateTenantPrincipalResult` document and `Cache-Control: no-store`.

use nv_stx_errors::err;
use nv_stx_kernel::authority::capability::op as cap_op;
use nv_stx_kernel::authority::{
    AcceptedDecision, AuthenticatedNamespaceAuthority, LocalService, RequestParts,
    mint_request_context,
};
use nv_stx_locks::time::MonotonicClock;
use nv_stx_rpc::exec::PRINCIPAL_OPERATION_CREATE;
use nv_stx_rpc::proto::exec as px;
use nv_stx_s3::adapter::{
    CreatedPrincipalCredential, ParsedRequest, S3Error, S3ProtocolAdapter, S3Response,
    SuccessOutcome,
};
use nv_stx_s3::op::VerifiedRequestEvidence;
use nv_stx_types::Cbe as _;
use nv_stx_types::context::AccessClass;
use nv_stx_types::id::{PrincipalId, RequestId};
use zeroize::Zeroizing;

use super::Pipeline;
use super::authz::{self, NamespaceDecided};
use super::exec::{DispatchParts, ExecClient};
use super::relay::{domain, envelope_scope, evidence, exec_err, issue_bucket};
use crate::meta::MetaHeader;

/// What one CreateTenantPrincipal carries past its namespace decision.
pub(super) struct CreatePrincipal<'r, 'p> {
    /// The parsed request.
    pub(super) p: &'r ParsedRequest<'p>,
    /// The verified request.
    pub(super) ev: &'r VerifiedRequestEvidence,
    /// The namespace decision (action `nvstx:CreateTenantPrincipal`).
    pub(super) decided: &'r NamespaceDecided,
    /// The kernel's acceptance of the namespace-target decision ([`NamespaceDecided::accept_create_principal`]).
    pub(super) accepted: &'r AcceptedDecision,
    /// The request's META header (its scope is replaced by the decision's).
    pub(super) header: &'r MetaHeader,
}

fn internal(what: &str) -> S3Error {
    tracing::error!(what, "a CreateTenantPrincipal answer cannot be formed");
    S3Error::code(err::ERR_INTERNAL)
}

/// The generations a principal create pins (SEAM-08 §3.8): the decision's view; the bed has no bucket pipeline,
/// placement or binding counter for it (generation 1, as a CreateBucket's); the topology pin is the session's.
pub(super) fn pins(d: &NamespaceDecided, config: u64) -> px::PinnedGenerations {
    px::PinnedGenerations {
        bucket_pipeline: 1,
        provider_profile: d.view.storage_provider_profile_generation.get(),
        policy: d.view.policy_generation.get(),
        binding: 1,
        placement: 1,
        // SEAM-08 INV-RPC-24: a placeholder; `ExecClient::dispatch_routed` pins the topology generation of the session
        // the Dispatch goes on (storage's verified HELLO_ACK)
        topology: nv_stx_types::generation::TopologyGeneration::FIRST.get(),
        configuration: config,
        namespace_epoch: d.view.namespace_epoch.get(),
        lock_policy: None,
        writer_fence: Vec::new(),
    }
}

/// Renders storage's `PrincipalDone` as CP-021's one secret-bearing 2xx (SEAM-07 INV-S3-39, XO ruling (a)): the
/// principal's canonical text, the access key ID and the secret's 40-character text form, which is held in `Zeroizing`
/// until CP-021 frames it. Logs nothing of the three; a malformed outcome is `ERR_INTERNAL`, never a partial document.
///
/// # Errors
/// `ERR_INTERNAL` for a `PrincipalDone` outside its shape (`validate_completed` already checked it).
pub(super) fn render_created(
    adapter: &dyn S3ProtocolAdapter,
    done: &px::PrincipalDone,
    request_id: &RequestId,
) -> Result<S3Response, S3Error> {
    let principal = <[u8; 16]>::try_from(done.principal_id.as_slice())
        .ok()
        .and_then(|b| PrincipalId::from_bytes(b).ok())
        .ok_or_else(|| internal("the principal"))?;
    let access_key_id = core::str::from_utf8(&done.access_key_id)
        .ok()
        .filter(|a| nv_stx_auth::s3cred::is_record_access_key_id(a))
        .ok_or_else(|| internal("the access key ID"))?;
    let secret: Zeroizing<[u8; nv_stx_auth::s3cred::SECRET_LEN]> = Zeroizing::new(
        <[u8; nv_stx_auth::s3cred::SECRET_LEN]>::try_from(done.secret.as_slice())
            .map_err(|_| internal("the secret's length"))?,
    );
    let text = nv_stx_auth::s3cred::secret_text(&secret);
    let text = core::str::from_utf8(&*text).map_err(|_| internal("the secret's text"))?;
    let created = CreatedPrincipalCredential::new(
        principal.to_text(),
        access_key_id.to_owned(),
        Zeroizing::new(text.to_owned()),
    );
    Ok(adapter.render_success(
        SuccessOutcome::CreateTenantPrincipal { created: &created },
        request_id,
    ))
}

impl<C: MonotonicClock> Pipeline<C> {
    /// One CreateTenantPrincipal answer, in the endpoint's namespace.
    ///
    /// # Errors
    /// [`S3Error`]: the kernel's refusal or storage's (503 when the bed seals no new secret).
    pub(super) async fn create_principal(
        &self,
        exec: &ExecClient,
        c: CreatePrincipal<'_, '_>,
    ) -> Result<S3Response, S3Error> {
        let accepted = c.accepted;
        let authority = AuthenticatedNamespaceAuthority::from_s3(&c.decided.input, accepted)
            .map_err(|r| S3Error::code(authz::authority_code(r)))?;
        let peer = exec.peer();
        let scope = *authority.scope();
        let eh = MetaHeader {
            scope: envelope_scope(&scope, &c.decided.view),
            ..c.header.clone()
        };
        let local = LocalService {
            issuer: peer.own_admission.service,
            admission: peer.own_admission,
        };
        // SEAM-02 INV-DM-09: the context comes from the authority alone; a principal create names no bucket and no
        // object, and its access class is Admin, as a CreateBucket's
        let ctx = mint_request_context(
            &authority,
            &local,
            RequestParts {
                request_id: c.header.request_id,
                target_scope: scope,
                operation: cap_op::CREATE_PRINCIPAL,
                access: AccessClass::Admin,
                bucket: None,
                object: None,
                authorized_range: None,
                writer: None,
                placement: None,
                deadline: c.header.deadline,
            },
        )
        .map_err(domain)?;
        // SEAM-14 INV-AUZ-68: a kind 13 `BucketAdmin` token, target `CreatePrincipal`: the narrowest existing kind for a
        // namespace-scope admin write (its binding is scope, target, operation, worker and policy; verify step 5
        // compares the target and the operation, so no CreateBucket token passes for it); no name, so `b""`
        let (capability_id, token) = issue_bucket(&ctx, accepted, &authority, b"", peer)?;
        let parts = DispatchParts {
            // a Principal target's op is its S3OperationId (55), big-endian
            op: PRINCIPAL_OPERATION_CREATE.to_be_bytes().to_vec(),
            context: ctx.to_claim().to_cbe_vec(),
            capability: Zeroizing::new(token),
            capability_id: *capability_id.as_bytes(),
            evidence: evidence(c.p, c.ev),
            pins: pins(c.decided, c.header.config_generation.get()),
            // SEAM-14 INV-AUZ-68: the accepted decision's guard set, exactly as accepted
            policy_guards: accepted.guard_bytes().to_vec(),
            digest_alg: nv_stx_rpc::exec::DIGEST_SHA256,
        };
        let target = px::PrincipalTarget {
            op: px::PRINCIPAL_OP_CREATE,
        };
        let done = exec.principal(&eh, parts, target).await.map_err(exec_err)?;
        tracing::info!("lb: CreateTenantPrincipal committed");
        render_created(&self.adapter, &done, &c.header.request_id)
    }
}
