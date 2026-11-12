//! The namespace identity mappings past authentication (S4.7, XO ruling (d)): the SEAM-14 §3.14 SID realm as an nv-stx
//! S3 extension.
//!
//! | Operation | Request | Answer |
//! |---|---|---|
//! | PutIdentityMapping (63) | `PUT /?x-nv-stx-identity-mapping=<subject>&x-nv-stx-sid=<S-1-...>` | 200 XML |
//! | GetIdentityMapping (64) | `GET /?x-nv-stx-identity-mapping=<subject>` | 200 XML, or the concealed 404 |
//! | DeleteIdentityMapping (65) | `DELETE /?x-nv-stx-identity-mapping=<subject>` | 204 |
//! | ListIdentityMappings (66) | `GET /?x-nv-stx-identity-mappings[&max-keys=N][&start-after=<subject>]` | 200 XML |
//!
//! A subject is `principal:<pr_ text>` or `group:<gr_ text>`.
//!
//! 1. The namespace decision ([`super::authz::decide_namespace`], one `ReadPolicyState` naming no bucket), then the
//!    operation's `nvstx:*IdentityMapping(s)` action on the `Namespace` target, accepted by the kernel
//!    ([`super::authz::NamespaceDecided::accept_identity_mapping`]): only the namespace owner is allowed (interim: owner;
//!    `namespace.security-admin` replaces it when namespace role bindings land). A restricted credential is denied.
//! 2. The kernel mints the context (operation 63-66, access `Admin`, no bucket, no object) and issues one kind 13
//!    `BucketAdmin` token, target `IdentityAdmin`, for the session's storage worker.
//! 3. One unary EXEC `Dispatch` with the `IdentityMapping` target; storage re-verifies and calls CP-019's
//!    `identity_admin` (it mints a write's commit and takes a put's validity from its own clock).
//! 4. CP-021 renders the answer with `Cache-Control: no-store`.
//!
//! Subjects and SIDs are tenant data: nothing here logs them (SEAM-18 INV-TEL-10).

use core::str::FromStr as _;

use nv_stx_auth::windows::Sid;
use nv_stx_cp_021_s3::identity::IdentityMappingArgs;
use nv_stx_errors::{dm, err};
use nv_stx_kernel::authority::capability::op as cap_op;
use nv_stx_kernel::authority::{
    AcceptedDecision, AuthenticatedNamespaceAuthority, LocalService, RequestParts,
    mint_request_context,
};
use nv_stx_locks::time::MonotonicClock;
use nv_stx_rpc::proto::exec as px;
use nv_stx_s3::adapter::{
    IdentityMappingView, IdentitySubject, ParsedRequest, S3Error, S3ProtocolAdapter, S3Response,
    SuccessOutcome,
};
use nv_stx_s3::op::{S3OperationId, VerifiedRequestEvidence};
use nv_stx_types::Cbe as _;
use nv_stx_types::context::{AccessClass, OperationCode};
use nv_stx_types::id::{GroupId, PrincipalId, RequestId};
use zeroize::Zeroizing;

use super::Pipeline;
use super::authz::{self, NamespaceDecided};
use super::create_principal::pins;
use super::exec::{DispatchParts, ExecClient};
use super::relay::{domain, envelope_scope, evidence, exec_err, issue_bucket};
use crate::meta::MetaHeader;

/// What one identity-mapping operation carries past its namespace decision.
pub(super) struct IdentityMapping<'r, 'p> {
    /// The parsed request.
    pub(super) p: &'r ParsedRequest<'p>,
    /// The verified request.
    pub(super) ev: &'r VerifiedRequestEvidence,
    /// CP-021's arguments (`identity::identity_mapping_args`).
    pub(super) args: &'r IdentityMappingArgs,
    /// The namespace decision (the operation's `nvstx:*IdentityMapping(s)` action).
    pub(super) decided: &'r NamespaceDecided,
    /// The kernel's acceptance of the namespace-target decision ([`NamespaceDecided::accept_identity_mapping`]).
    pub(super) accepted: &'r AcceptedDecision,
    /// The request's META header (its scope is replaced by the decision's).
    pub(super) header: &'r MetaHeader,
}

fn internal(what: &str) -> S3Error {
    tracing::error!(what, "an identity-mapping answer cannot be formed");
    S3Error::code(err::ERR_INTERNAL)
}

/// Whether `op` is one of the four identity-mapping operations.
pub(super) fn is_identity_op(op: S3OperationId) -> bool {
    matches!(
        op,
        S3OperationId::PutIdentityMapping
            | S3OperationId::GetIdentityMapping
            | S3OperationId::DeleteIdentityMapping
            | S3OperationId::ListIdentityMappings
    )
}

/// The kernel's operation code and the `Dispatch.op` (its S3OperationId) of an identity-mapping operation.
fn codes(op: S3OperationId) -> Option<(OperationCode, u16)> {
    Some(match op {
        S3OperationId::PutIdentityMapping => (
            cap_op::PUT_IDENTITY_MAPPING,
            nv_stx_rpc::exec::IDENTITY_MAPPING_OPERATION_PUT,
        ),
        S3OperationId::GetIdentityMapping => (
            cap_op::GET_IDENTITY_MAPPING,
            nv_stx_rpc::exec::IDENTITY_MAPPING_OPERATION_GET,
        ),
        S3OperationId::DeleteIdentityMapping => (
            cap_op::DELETE_IDENTITY_MAPPING,
            nv_stx_rpc::exec::IDENTITY_MAPPING_OPERATION_DELETE,
        ),
        S3OperationId::ListIdentityMappings => (
            cap_op::LIST_IDENTITY_MAPPINGS,
            nv_stx_rpc::exec::IDENTITY_MAPPING_OPERATION_LIST,
        ),
        _ => return None,
    })
}

/// A subject's wire kind and ID.
fn subject_wire(s: &IdentitySubject) -> (u32, Vec<u8>) {
    let kind = match s {
        IdentitySubject::Principal(_) => px::SUBJECT_KIND_PRINCIPAL,
        IdentitySubject::Group(_) => px::SUBJECT_KIND_GROUP,
    };
    (kind, s.id_bytes().to_vec())
}

/// A SID's canonical text as its MS-DTYP binary form (nv-stx-auth's `Sid`, the one SID codec). CP-021 checked the
/// grammar; a SID with no sub-authority is no stored SID (`is_binary_sid`), so it is refused here too.
///
/// # Errors
/// `DM_NON_CANONICAL_TEXT` (400 `InvalidArgument`) for text `Sid` does not take or a SID with no sub-authority.
fn sid_binary(text: &str) -> Result<Vec<u8>, S3Error> {
    let sid = Sid::from_str(text).map_err(|_| S3Error::code(dm::DM_NON_CANONICAL_TEXT))?;
    if sid.sub_authorities().is_empty() {
        return Err(S3Error::code(dm::DM_NON_CANONICAL_TEXT));
    }
    let mut out = Vec::with_capacity(8 + 4 * sid.sub_authorities().len());
    sid.encode_into(&mut out);
    Ok(out)
}

/// The `IdentityMapping` target CP-021's arguments name.
///
/// # Errors
/// As [`sid_binary`]; `ERR_INTERNAL` for arguments of another operation.
pub(super) fn target_of(
    op: S3OperationId,
    args: &IdentityMappingArgs,
) -> Result<px::IdentityMappingTarget, S3Error> {
    let none = px::IdentityMappingTarget {
        op: 0,
        subject_kind: 0,
        subject: Vec::new(),
        sid: Vec::new(),
        max_keys: 0,
    };
    Ok(match (op, args) {
        (S3OperationId::PutIdentityMapping, IdentityMappingArgs::Put { subject, sid }) => {
            let (subject_kind, subject) = subject_wire(subject);
            px::IdentityMappingTarget {
                op: px::IDENTITY_MAPPING_OP_PUT,
                subject_kind,
                subject,
                sid: sid_binary(sid)?,
                ..none
            }
        }
        (S3OperationId::GetIdentityMapping, IdentityMappingArgs::Get { subject }) => {
            let (subject_kind, subject) = subject_wire(subject);
            px::IdentityMappingTarget {
                op: px::IDENTITY_MAPPING_OP_GET,
                subject_kind,
                subject,
                ..none
            }
        }
        (S3OperationId::DeleteIdentityMapping, IdentityMappingArgs::Delete { subject }) => {
            let (subject_kind, subject) = subject_wire(subject);
            px::IdentityMappingTarget {
                op: px::IDENTITY_MAPPING_OP_DELETE,
                subject_kind,
                subject,
                ..none
            }
        }
        (
            S3OperationId::ListIdentityMappings,
            IdentityMappingArgs::List {
                max_keys,
                start_after,
            },
        ) => {
            let (subject_kind, subject) =
                start_after.as_ref().map_or((0, Vec::new()), subject_wire);
            px::IdentityMappingTarget {
                op: px::IDENTITY_MAPPING_OP_LIST,
                subject_kind,
                subject,
                max_keys: u32::from(*max_keys),
                ..none
            }
        }
        _ => return Err(internal("the arguments")),
    })
}

/// One stored entry as CP-021's view: the SID rendered from its MS-DTYP form by `Sid`'s `Display`.
///
/// # Errors
/// `ERR_INTERNAL` for an entry outside its shape (`validate_completed` already checked it).
fn view_of(e: &px::IdentityMappingEntry) -> Result<IdentityMappingView, S3Error> {
    let id = <[u8; 16]>::try_from(e.subject.as_slice()).map_err(|_| internal("the subject"))?;
    let subject = match e.subject_kind {
        px::SUBJECT_KIND_PRINCIPAL => PrincipalId::from_bytes(id)
            .ok()
            .map(IdentitySubject::Principal),
        px::SUBJECT_KIND_GROUP => GroupId::from_bytes(id).ok().map(IdentitySubject::Group),
        _ => None,
    }
    .ok_or_else(|| internal("the subject"))?;
    let sid = match Sid::decode(&e.sid) {
        Ok((sid, used)) if used == e.sid.len() && !sid.sub_authorities().is_empty() => sid,
        _ => return Err(internal("the SID")),
    };
    let admin = <[u8; 16]>::try_from(e.admin.as_slice())
        .ok()
        .and_then(|b| PrincipalId::from_bytes(b).ok())
        .ok_or_else(|| internal("the administrator"))?;
    Ok(IdentityMappingView {
        subject,
        sid: sid.to_string(),
        valid_from_ms: e.valid_from_ms,
        valid_until_ms: e.valid_until_ms,
        admin,
        generation: e.generation,
    })
}

/// Renders storage's `IdentityMappingDone` for `op` (CP-021's documents; a delete is 204).
///
/// # Errors
/// `ERR_INTERNAL` for an outcome outside the operation's shape.
pub(super) fn render(
    adapter: &dyn S3ProtocolAdapter,
    op: S3OperationId,
    args: &IdentityMappingArgs,
    done: &px::IdentityMappingDone,
    request_id: &RequestId,
) -> Result<S3Response, S3Error> {
    match (op, args) {
        (S3OperationId::DeleteIdentityMapping, _) => {
            if !done.mappings.is_empty() {
                return Err(internal("a delete's entries"));
            }
            Ok(adapter.render_success(SuccessOutcome::DeleteIdentityMapping, request_id))
        }
        (
            S3OperationId::ListIdentityMappings,
            IdentityMappingArgs::List {
                max_keys,
                start_after,
            },
        ) => {
            if done.mappings.len() > usize::from(*max_keys) {
                return Err(internal("a page above its size"));
            }
            let mappings = done
                .mappings
                .iter()
                .map(view_of)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(adapter.render_success(
                SuccessOutcome::ListIdentityMappings {
                    mappings: &mappings,
                    max_keys: *max_keys,
                    start_after: start_after.as_ref(),
                    truncated: done.truncated,
                },
                request_id,
            ))
        }
        (S3OperationId::PutIdentityMapping | S3OperationId::GetIdentityMapping, _) => {
            let [entry] = done.mappings.as_slice() else {
                return Err(internal("one entry"));
            };
            let mapping = view_of(entry)?;
            Ok(adapter.render_success(
                SuccessOutcome::IdentityMapping { mapping: &mapping },
                request_id,
            ))
        }
        _ => Err(internal("the operation")),
    }
}

impl<C: MonotonicClock> Pipeline<C> {
    /// One identity-mapping answer, in the endpoint's namespace.
    ///
    /// # Errors
    /// [`S3Error`]: the kernel's refusal or storage's (the concealed 404 for an unmapped subject, 409 for a SID in use).
    pub(super) async fn identity_mapping(
        &self,
        exec: &ExecClient,
        c: IdentityMapping<'_, '_>,
    ) -> Result<S3Response, S3Error> {
        let op = c.p.op();
        let (operation, wire_op) = codes(op).ok_or_else(|| internal("the operation"))?;
        // the target first: a SID `Sid` refuses is a 400 before anything is minted
        let target = target_of(op, c.args)?;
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
        // SEAM-02 INV-DM-09: the context comes from the authority alone; it names no bucket and no object, and its
        // access class is Admin, as a principal create's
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
        // SEAM-14 INV-AUZ-68: a kind 13 `BucketAdmin` token, target `IdentityAdmin` (the kernel derives it from the
        // operation); its binding is scope, target, operation, worker and policy, so no other operation's token passes
        let (capability_id, token) = issue_bucket(&ctx, accepted, &authority, b"", peer)?;
        let parts = DispatchParts {
            // an IdentityMapping target's op is its S3OperationId (63-66), big-endian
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
            .identity_mapping(&eh, parts, target)
            .await
            .map_err(exec_err)?;
        tracing::info!(op = ?op, "lb: an identity-mapping operation answered");
        render(&self.adapter, op, c.args, &done, &c.header.request_id)
    }
}
