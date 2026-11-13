//! A bucket folder's security descriptor past authentication (S4.7, WP-D3-07; the XO's GO and format ruling of 13
//! November 2026): SEAM-03's FolderSecurity `0x40` and SecurityDescriptor `0x41` records as an nv-stx S3 extension.
//!
//! | Operation | Request | Answer |
//! |---|---|---|
//! | PutFolderSecurity (69) | `PUT /{b}?x-nv-stx-folder-security=<exact prefix>`, body: the descriptor | 200, no body |
//! | GetFolderSecurity (70) | `GET /{b}?x-nv-stx-folder-security=<exact prefix>` | 200, the bytes, or the concealed 404 |
//! | DeleteFolderSecurity (71) | `DELETE /{b}?x-nv-stx-folder-security=<exact prefix>` | 204, or the concealed 404 |
//!
//! 1. The namespace decision ([`super::authz::decide_namespace`], one `ReadPolicyState` naming no bucket), then the
//!    operation's `nvstx:*FolderSecurity` action on the `Namespace` target, accepted by the kernel
//!    ([`super::authz::NamespaceDecided::accept_folder_security`]): only the namespace owner is allowed (interim: owner;
//!    `namespace.security-admin` replaces it when namespace role bindings land). A restricted credential is denied.
//! 2. A put's body is read through CP-021's validator under the re-fetched grant, its named digest checked, then parsed
//!    by SEAM-14's codec (`SecurityDescriptor::from_self_relative`): a descriptor it refuses is 400
//!    `AUZ_DESCRIPTOR_UNSUPPORTED` before anything is minted, and only its `canonical()` bytes travel.
//! 3. The kernel mints the context (operation 69-71, access `Admin`, no bucket, no object) and issues one kind 13
//!    `BucketAdmin` token, target `FolderSecurity`, for the session's storage worker. The bucket NAME travels in the
//!    target and CP-019 resolves it inside the namespace scope: an absent bucket and an absent record are one concealed
//!    404.
//! 4. One unary EXEC `Dispatch` with the `FolderSecurity` target; storage re-verifies, parses the descriptor again and
//!    calls CP-019's `folder_admin` (it mints the commit and the descriptor ID).
//! 5. CP-021 renders the answer with `Cache-Control: no-store`.
//!
//! Bucket names, prefixes and descriptors are tenant data: nothing here logs them (SEAM-18 INV-TEL-10).

use nv_stx_auth::windows::SecurityDescriptor;
use nv_stx_cp_021_s3::folder::FolderSecurityArgs;
use nv_stx_errors::{auz, err};
use nv_stx_kernel::authority::capability::op as cap_op;
use nv_stx_kernel::authority::{
    AcceptedDecision, AuthenticatedNamespaceAuthority, LocalService, RequestParts,
    mint_request_context,
};
use nv_stx_locks::time::MonotonicClock;
use nv_stx_rpc::proto::exec as px;
use nv_stx_s3::adapter::{
    DescriptorBytes, ParsedRequest, S3Error, S3ProtocolAdapter, S3Response, SuccessOutcome,
};
use nv_stx_s3::op::{S3OperationId, VerifiedRequestEvidence};
use nv_stx_s3::sigv4::SigningKeyProvider;
use nv_stx_types::Cbe as _;
use nv_stx_types::context::{AccessClass, OperationCode};
use nv_stx_types::id::RequestId;
use tokio::io::AsyncBufRead;
use zeroize::Zeroizing;

use super::Pipeline;
use super::authz::{self, NamespaceDecided};
use super::create_bucket::read_body;
use super::create_principal::pins;
use super::exec::{DispatchParts, ExecClient};
use super::relay::{domain, envelope_scope, evidence, exec_err, issue_bucket};
use crate::meta::MetaHeader;

/// What one folder-security operation carries past its namespace decision.
pub(super) struct FolderSecurity<'r, 'p> {
    /// The parsed request.
    pub(super) p: &'r ParsedRequest<'p>,
    /// The verified request.
    pub(super) ev: &'r VerifiedRequestEvidence,
    /// CP-021's arguments (`folder::folder_security_args`).
    pub(super) args: &'r FolderSecurityArgs,
    /// The namespace decision (the operation's `nvstx:*FolderSecurity` action).
    pub(super) decided: &'r NamespaceDecided,
    /// The kernel's acceptance of the namespace-target decision ([`NamespaceDecided::accept_folder_security`]).
    pub(super) accepted: &'r AcceptedDecision,
    /// The request's META header (its scope is replaced by the decision's).
    pub(super) header: &'r MetaHeader,
    /// A put's re-fetched grant for the body validator (`authn::body_grant`); `None` for a get or delete.
    pub(super) key: Option<&'r dyn SigningKeyProvider>,
}

fn internal(what: &str) -> S3Error {
    tracing::error!(what, "a folder-security answer cannot be formed");
    S3Error::code(err::ERR_INTERNAL)
}

/// Whether `op` is one of the three folder-security operations.
pub(super) fn is_folder_op(op: S3OperationId) -> bool {
    matches!(
        op,
        S3OperationId::PutFolderSecurity
            | S3OperationId::GetFolderSecurity
            | S3OperationId::DeleteFolderSecurity
    )
}

/// The kernel's operation code, the `Dispatch.op` (its S3OperationId) and the target's op of a folder-security
/// operation.
fn codes(op: S3OperationId) -> Option<(OperationCode, u16, u32)> {
    Some(match op {
        S3OperationId::PutFolderSecurity => (
            cap_op::PUT_FOLDER_SECURITY,
            nv_stx_rpc::exec::FOLDER_SECURITY_OPERATION_PUT,
            px::FOLDER_SECURITY_OP_PUT,
        ),
        S3OperationId::GetFolderSecurity => (
            cap_op::GET_FOLDER_SECURITY,
            nv_stx_rpc::exec::FOLDER_SECURITY_OPERATION_GET,
            px::FOLDER_SECURITY_OP_GET,
        ),
        S3OperationId::DeleteFolderSecurity => (
            cap_op::DELETE_FOLDER_SECURITY,
            nv_stx_rpc::exec::FOLDER_SECURITY_OPERATION_DELETE,
            px::FOLDER_SECURITY_OP_DELETE,
        ),
        _ => return None,
    })
}

/// A put's descriptor as SEAM-14's codec accepts it: its canonical bytes.
///
/// # Errors
/// `AUZ_DESCRIPTOR_UNSUPPORTED` (400) for bytes the 0.23 codec refuses or past the 60 KiB bound; the bytes are not
/// changed.
pub(super) fn canonical(descriptor: &[u8]) -> Result<Vec<u8>, S3Error> {
    let bound = usize::try_from(nv_stx_cp_021_s3::folder::DESCRIPTOR_BODY_MAX).unwrap_or(0);
    if descriptor.is_empty() || descriptor.len() > bound {
        return Err(S3Error::code(auz::AUZ_DESCRIPTOR_UNSUPPORTED));
    }
    // SEAM-14 INV-AUZ-25: an unsupported form is refused losslessly, never stripped to make it parse
    let sd = SecurityDescriptor::from_self_relative(descriptor).map_err(|reason| {
        tracing::debug!(
            ?reason,
            "a PutFolderSecurity descriptor outside the 0.23 codec"
        );
        S3Error::code(auz::AUZ_DESCRIPTOR_UNSUPPORTED)
    })?;
    Ok(sd.canonical().to_vec())
}

/// Renders storage's `FolderSecurityDone` for `op` (CP-021's answers; a delete is 204).
///
/// # Errors
/// `ERR_INTERNAL` for an outcome outside the operation's shape.
pub(super) fn render(
    adapter: &dyn S3ProtocolAdapter,
    op: S3OperationId,
    done: &px::FolderSecurityDone,
    request_id: &RequestId,
) -> Result<S3Response, S3Error> {
    match op {
        S3OperationId::DeleteFolderSecurity => {
            if !done.descriptor.is_empty() || done.descriptor_generation != 0 {
                return Err(internal("a delete's record"));
            }
            Ok(adapter.render_success(SuccessOutcome::DeleteFolderSecurity, request_id))
        }
        S3OperationId::PutFolderSecurity | S3OperationId::GetFolderSecurity => {
            let get = op == S3OperationId::GetFolderSecurity;
            if get == done.descriptor.is_empty() || done.descriptor_generation == 0 {
                return Err(internal("the record"));
            }
            Ok(adapter.render_success(
                SuccessOutcome::FolderSecurity {
                    descriptor: get.then_some(DescriptorBytes(&done.descriptor)),
                    descriptor_generation: done.descriptor_generation,
                    guard_generation: done.guard_generation,
                },
                request_id,
            ))
        }
        _ => Err(internal("the operation")),
    }
}

impl<C: MonotonicClock> Pipeline<C> {
    /// One folder-security answer, in the endpoint's namespace.
    ///
    /// # Errors
    /// [`S3Error`]: the body's or the codec's refusal (400 `AUZ_DESCRIPTOR_UNSUPPORTED`), the kernel's, or storage's
    /// (the concealed 404 for an absent bucket or record).
    pub(super) async fn folder_security<R: AsyncBufRead + Unpin>(
        &self,
        exec: &ExecClient,
        c: FolderSecurity<'_, '_>,
        body: &mut R,
    ) -> Result<S3Response, S3Error> {
        let op = c.p.op();
        let (operation, wire_op, target_op) = codes(op).ok_or_else(|| internal("the operation"))?;
        let Some(bucket) = c.p.bucket() else {
            return Err(internal("a folder-security request without a bucket"));
        };
        // a put's descriptor first: a body or descriptor refusal is a 400 before anything is minted
        let descriptor = match (op, c.args.body.as_ref()) {
            (S3OperationId::PutFolderSecurity, Some(head)) => {
                let key = c
                    .key
                    .ok_or_else(|| internal("a put without its re-fetched grant"))?;
                let validator = self.adapter.body_validator(c.p, c.ev, key)?;
                let bytes = read_body(c.p, c.header, validator, body).await?;
                // SEAM-07 INV-S3-20: the digest the request named is checked over the whole body before it is parsed
                if let Some(digest) = &head.digest {
                    nv_stx_cp_021_s3::delete::check_digest(digest, &bytes)?;
                }
                canonical(&bytes)?
            }
            (S3OperationId::GetFolderSecurity | S3OperationId::DeleteFolderSecurity, None) => {
                Vec::new()
            }
            _ => return Err(internal("the arguments")),
        };
        let target = px::FolderSecurityTarget {
            op: target_op,
            bucket: bucket.to_vec(),
            prefix: c.args.prefix.clone(),
            descriptor,
        };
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
        // SEAM-02 INV-DM-09: the context comes from the authority alone; it names no bucket and no object (the
        // decision is the namespace owner's), and its access class is Admin, as an identity mapping's
        let ctx = mint_request_context(
            &authority,
            &local,
            RequestParts {
                request_id: c.header.request_id,
                target_scope: scope,
                operation,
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
        // SEAM-14 INV-AUZ-68: a kind 13 `BucketAdmin` token, target `FolderSecurity` (the kernel derives it from the
        // operation); its binding is scope, target, operation, worker and policy, so no other operation's token passes
        let (capability_id, token) = issue_bucket(&ctx, accepted, &authority, b"", peer)?;
        let parts = DispatchParts {
            // a FolderSecurity target's op is its S3OperationId (69-71), big-endian
            op: wire_op.to_be_bytes().to_vec(),
            context: ctx.to_claim().to_cbe_vec(),
            capability: Zeroizing::new(token),
            capability_id: *capability_id.as_bytes(),
            evidence: evidence(c.p, c.ev),
            pins: pins(c.decided, c.header.config_generation.get()),
            // SEAM-14 INV-AUZ-68: the accepted decision's guard set, exactly as accepted
            policy_guards: accepted.guard_bytes().to_vec(),
            digest_alg: nv_stx_rpc::exec::DIGEST_SHA256,
        };
        let done = exec
            .folder_security(&eh, parts, target)
            .await
            .map_err(exec_err)?;
        tracing::info!(op = ?op, "lb: a folder-security operation answered");
        render(&self.adapter, op, &done, &c.header.request_id)
    }
}
