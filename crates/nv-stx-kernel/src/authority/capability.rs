//! `kernel::authority::capability` (SEAM-14 §3.15 "Issuer (kernel `authority::capability::issue`)"; co-owned with
//! SEAM-05): the lb kernel's scoped-capability issuer, behind the kernel feature `capabilities` (SEAM-01
//! `[kernel-features]`, nv-stx-lb only).
//!
//! [`issue`] turns one kernel-minted [`RequestContext`] into one token for the storage worker the lb chose, over
//! [`nv_stx_auth::capability::mint`]. Every field the token binds about the object, scope, operation, principal, policy
//! generation and writer fence comes from the context, never from a caller field (SEAM-14 INV-AUZ-68). What the caller
//! supplies is only what the context cannot hold: the holder (from its verified `nvrpc/1` session), the kernel's
//! [`AcceptedDecision`] (the only source of the guard set and its digest, never recomputed here) with the
//! [`AuthenticatedNamespaceAuthority`] the context was minted from, the provider profile and plugin binding, the time,
//! the lifetime, the id, and a PUT's write generation.
//!
//! Before the rules K1-K8 (SEAM-14 §3.15), the acceptance is checked against the request (P5-3d-3a; R4-M2): the
//! accepted decision's principal and namespace are the authority's and the context's, and its target digest is the one
//! recomputed here from the context's bucket and key with `nv_stx_auth::decision::target_digest`. Every refusal is
//! `AUZ_CAPABILITY_INVALID` with nothing minted, and one `tracing::warn!` names the rule (never token, key or guard
//! bytes). A refusal here is an lb bug: the decision path has already allowed the request.
//!
//! An `IssueRequest` cannot be built from an accepted decision alone; it names the authority too:
//!
//! ```
//! use nv_stx_auth::capability::{CapKind, CapOps};
//! use nv_stx_kernel::authority::capability::{HolderFacts, IssueRequest};
//! use nv_stx_kernel::authority::{AcceptedDecision, AuthenticatedNamespaceAuthority};
//! use nv_stx_types::context::RequestContext;
//! use nv_stx_types::generation::ProviderProfileGeneration;
//! use nv_stx_types::handle::ByteRange;
//! use nv_stx_types::topology::InstanceRef;
//! fn request<'a>(
//!     ctx: &'a RequestContext,
//!     accepted: &'a AcceptedDecision,
//!     authority: &'a AuthenticatedNamespaceAuthority,
//!     holder: HolderFacts,
//!     issuer: InstanceRef,
//!     range: ByteRange,
//!     provider_profile: ProviderProfileGeneration,
//! ) -> IssueRequest<'a> {
//!     IssueRequest {
//!         ctx,
//!         accepted,
//!         authority,
//!         write_generation: None,
//!         read_generation: None,
//!         range,
//!         kind: CapKind::ObjectRead,
//!         ops: CapOps::READ,
//!         holder,
//!         issuer,
//!         provider_profile,
//!         plugin_binding: None,
//!         issued_at_ms: 0,
//!         ttl_ms: None,
//!         io: None,
//!     }
//! }
//! ```
//!
//! ```compile_fail
//! // SEAM-14 INV-AUZ-68: the compiling twin above differs only in naming the authority
//! use nv_stx_auth::capability::{CapKind, CapOps};
//! use nv_stx_kernel::authority::capability::{HolderFacts, IssueRequest};
//! use nv_stx_kernel::authority::AcceptedDecision;
//! use nv_stx_types::context::RequestContext;
//! use nv_stx_types::generation::ProviderProfileGeneration;
//! use nv_stx_types::handle::ByteRange;
//! use nv_stx_types::topology::InstanceRef;
//! fn request<'a>(
//!     ctx: &'a RequestContext,
//!     accepted: &'a AcceptedDecision,
//!     holder: HolderFacts,
//!     issuer: InstanceRef,
//!     range: ByteRange,
//!     provider_profile: ProviderProfileGeneration,
//! ) -> IssueRequest<'a> {
//!     IssueRequest {
//!         ctx,
//!         accepted,
//!         write_generation: None,
//!         read_generation: None,
//!         range,
//!         kind: CapKind::ObjectRead,
//!         ops: CapOps::READ,
//!         holder,
//!         issuer,
//!         provider_profile,
//!         plugin_binding: None,
//!         issued_at_ms: 0,
//!         ttl_ms: None,
//!         io: None,
//!     }
//! }
//! ```
//!
//! **No binding escapes.** The SEAM-02 `CapabilityBinding` the token binds is built and dropped inside [`issue`]; the
//! result holds only the id and the token bytes:
//!
//! ```
//! fn bytes(c: &nv_stx_kernel::authority::capability::IssuedCapability) -> &[u8] {
//!     c.token()
//! }
//! ```
//!
//! ```compile_fail
//! // SEAM-14 INV-AUZ-68: no accessor hands out the binding (the compiling twin above differs only in the accessor)
//! fn leak(
//!     c: &nv_stx_kernel::authority::capability::IssuedCapability,
//! ) -> &nv_stx_types::context::CapabilityBinding {
//!     c.binding()
//! }
//! ```
//!
//! Outside the kernel no `MintToken` exists (SEAM-02 0.27), so nv-stx-lb, which links `nv_stx_auth::capability::mint`
//! through this feature, cannot build a `CapabilityBinding` to mint with: a token value is not constructible, and the
//! lb has no `nv-stx-mint-seal` edge (SEAM-01 `[first-party.confined]`, `check-deps`):
//!
//! ```compile_fail
//! let _seal = nv_stx_types::MintToken { _private: () };
//! ```

use nv_stx_auth::capability::{
    BucketAdminBinding, BucketAdminTarget, BucketMintRequest, CapKind, CapOps, DEFAULT_TTL_MS,
    HolderBinding, MAX_TTL_MS, MintRequest, SessionCapKey, WriterLockBinding,
    WriterLockMintRequest, mint, mint_bucket_admin, mint_writer_lock,
};
use nv_stx_auth::decision::{AuthzTarget, target_digest};
use nv_stx_auth::error::AuthError;
use nv_stx_types::context::{
    AccessClass, AdmissionRef, CapabilityBinding, ObjectTarget, OperationCode, RequestContext,
};
use nv_stx_types::generation::{BindingGeneration, ProviderProfileGeneration};
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::{BindingId, InternalGenerationId, ScopedCapabilityId};
use nv_stx_types::scope::BucketScope;
use nv_stx_types::topology::{InstanceRef, ServiceInstanceRef, ServiceRole};
use nv_stx_types::version::{ObjectIdentity, ObjectVersionIdentity, PublicVersionSelector};

use super::{AcceptedDecision, AuthenticatedNamespaceAuthority, SEAL};

/// The SEAM-07 §3.9 operation codes the issuer admits (K2); defined ungated in [`super::op`] so the storage worker
/// binds a claim's operation to the same constants.
pub use super::op;

/// Which object target a kind needs (K1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetForm {
    /// A context resolved to one version (`RequestContext::with_resolved`); the token names that version.
    Resolved,
    /// An unresolved `{key, selector}` context; the token names the caller's fresh write generation for that key.
    Unresolved,
}

/// One row of the issuer's table (SEAM-14 §3.15 "Issuer", K1, K2, K8): the kind, the operation it serves, the exact
/// ops it carries, the access class the context must have and the target form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IssueRow {
    /// The token kind.
    pub kind: CapKind,
    /// The context's operation.
    pub operation: OperationCode,
    /// The token's ops, exactly.
    pub ops: CapOps,
    /// The context's access class.
    pub access: AccessClass,
    /// The context's object target.
    pub target: TargetForm,
}

/// The issuer's table, v1. A row is found by kind and operation together: `ObjectStage` serves a single-shot PUT and
/// three multipart steps (UploadPart, Create, Abort), `ObjectPublish` only CompleteMultipartUpload. A (kind, operation)
/// pair without a row is refused, and LIST has none (OD-AUZ-33).
// SEAM-14 INV-AUZ-68 OD-AUZ-33: LIST has no row in v1 (no prefix binding in CapabilityBinding); MetadataRead is HEAD only
pub const ISSUE_TABLE: [IssueRow; 14] = [
    IssueRow {
        kind: CapKind::ObjectRead,
        operation: op::GET_OBJECT,
        ops: CapOps::READ,
        access: AccessClass::Read,
        target: TargetForm::Resolved,
    },
    IssueRow {
        kind: CapKind::MetadataRead,
        operation: op::HEAD_OBJECT,
        ops: CapOps::HEAD,
        access: AccessClass::Read,
        target: TargetForm::Resolved,
    },
    IssueRow {
        kind: CapKind::ObjectStage,
        operation: op::PUT_OBJECT,
        ops: CapOps::STAGE.with(CapOps::PUBLISH),
        access: AccessClass::Write,
        target: TargetForm::Unresolved,
    },
    // SEAM-14 INV-AUZ-68 OD-AUZ-34: a DELETE token binds the resolved version (`versionId` = a token, `null`, or none,
    // XO ruling R2 of 6 November 2026); an unresolved DELETE is refused (K1)
    IssueRow {
        kind: CapKind::ObjectDelete,
        operation: op::DELETE_OBJECT,
        ops: CapOps::DELETE,
        access: AccessClass::Delete,
        target: TargetForm::Resolved,
    },
    // PILOT multipart (nv-stx6's storage table): every step binds the key and a generation the lb kernel draws for
    // that one call, as a PUT does. Storage ties the claim's operation to the target (UploadPart 31, Create 30,
    // Abort 34, Complete 33) and refuses a Complete whose token is not ObjectPublish
    IssueRow {
        kind: CapKind::ObjectStage,
        operation: op::UPLOAD_PART,
        ops: CapOps::STAGE.with(CapOps::PUBLISH),
        access: AccessClass::Write,
        target: TargetForm::Unresolved,
    },
    IssueRow {
        kind: CapKind::ObjectStage,
        operation: op::CREATE_MULTIPART_UPLOAD,
        ops: CapOps::STAGE.with(CapOps::PUBLISH),
        access: AccessClass::Write,
        target: TargetForm::Unresolved,
    },
    IssueRow {
        kind: CapKind::ObjectStage,
        operation: op::ABORT_MULTIPART_UPLOAD,
        ops: CapOps::STAGE.with(CapOps::PUBLISH),
        access: AccessClass::Write,
        target: TargetForm::Unresolved,
    },
    IssueRow {
        kind: CapKind::ObjectPublish,
        operation: op::COMPLETE_MULTIPART_UPLOAD,
        ops: CapOps::PUBLISH,
        access: AccessClass::Write,
        target: TargetForm::Unresolved,
    },
    // S4.6 tagging slice 2 (the SEAM-14 owner's OK of 8 November 2026): PutObjectTagging and DeleteObjectTagging bind
    // the current version the caller resolved, exactly `TAG`; a named version is refused in K1 (read_from_unresolved)
    IssueRow {
        kind: CapKind::ObjectMetadata,
        operation: op::PUT_OBJECT_TAGGING,
        ops: CapOps::TAG,
        access: AccessClass::Write,
        target: TargetForm::Resolved,
    },
    IssueRow {
        kind: CapKind::ObjectMetadata,
        operation: op::DELETE_OBJECT_TAGGING,
        ops: CapOps::TAG,
        access: AccessClass::Write,
        target: TargetForm::Resolved,
    },
    // S4.6 Object Lock slice 1 (the SEAM-14 owner's OK of 10 November 2026): PutObjectLegalHold binds the version the
    // caller resolved (`Current`, or by K1 a named `Id(t)` / `Null`), exactly `LEGAL_HOLD`; GetObjectLegalHold reads
    // through `ObjectRead`, never a `LEGAL_HOLD` token
    IssueRow {
        kind: CapKind::ObjectMetadata,
        operation: op::PUT_OBJECT_LEGAL_HOLD,
        ops: CapOps::LEGAL_HOLD,
        access: AccessClass::Write,
        target: TargetForm::Resolved,
    },
    IssueRow {
        kind: CapKind::ObjectRead,
        operation: op::GET_OBJECT_LEGAL_HOLD,
        ops: CapOps::READ,
        access: AccessClass::Read,
        target: TargetForm::Resolved,
    },
    // S4.6 Object Lock slice 2 (route A): PutObjectRetention binds the resolved version like a legal hold, exactly
    // `RETENTION` (K2 also takes `RETENTION | RETENTION_BYPASS` when the caller authorized the bypass and the request
    // carried the header); GetObjectRetention reads through `ObjectRead`
    IssueRow {
        kind: CapKind::ObjectMetadata,
        operation: op::PUT_OBJECT_RETENTION,
        ops: CapOps::RETENTION,
        access: AccessClass::Write,
        target: TargetForm::Resolved,
    },
    IssueRow {
        kind: CapKind::ObjectRead,
        operation: op::GET_OBJECT_RETENTION,
        ops: CapOps::READ,
        access: AccessClass::Read,
        target: TargetForm::Resolved,
    },
];

/// The row of `kind` serving `operation`, if any (K2).
pub fn issue_row(kind: CapKind, operation: OperationCode) -> Option<&'static IssueRow> {
    ISSUE_TABLE
        .iter()
        .find(|r| r.kind == kind && r.operation == operation)
}

/// The holder, from the lb's verified `nvrpc/1` session to the chosen storage worker (SEAM-08 HELLO_ACK; P5-3c-2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HolderFacts {
    /// The acceptor's SEAM-11 instance and generation (HELLO_ACK).
    pub instance: InstanceRef,
    /// Its service instance; must equal `admission.service` and be a storage worker.
    pub service: ServiceInstanceRef,
    /// Its current admission (HELLO_ACK `admission_ref`).
    pub admission: AdmissionRef,
    /// `nv_stx_auth::capability::device_context_digest` over its verified SEAM-13 service decision; never all zero.
    pub device_context_digest: [u8; 16],
}

/// One issuance (SEAM-14 §3.15 "Issuer"). It has no object, scope, operation, principal, policy or fence field: those
/// come from `ctx` (K1, K6, K8).
#[derive(Debug)]
pub struct IssueRequest<'a> {
    /// The kernel-minted context the decision allowed.
    pub ctx: &'a RequestContext,
    /// The kernel's acceptance of that decision (`accept_decision`): the only source of the guard set and its digest.
    pub accepted: &'a AcceptedDecision,
    /// The authority the context was minted from; the acceptance must name its principal and namespace.
    pub authority: &'a AuthenticatedNamespaceAuthority,
    /// A PUT's fresh write generation (`ids::mint::<Lb, InternalGenerationKind>`, the same bytes as SEAM-08
    /// `PutTarget.generation`, INV-AUZ-64); `None` for every resolved kind (K1).
    pub write_generation: Option<InternalGenerationId>,
    /// A GET's or DELETE's current version as the caller resolved it through C2 `ResolveRead` (the same bytes as
    /// SEAM-08 `ReadTarget.generation` or `DeleteTarget.generation`): the generation an `ObjectRead` or `ObjectDelete`
    /// token binds when it is issued from an unresolved `Current` context; `None` otherwise (K1). Pilot goal 1: storage
    /// admits an unresolved GET claim; XO ruling R2: and an unresolved `Current` DELETE claim.
    pub read_generation: Option<InternalGenerationId>,
    /// The range the token binds; within `ctx.authorized_range()` when that is set (K8).
    pub range: ByteRange,
    /// The token kind: a kind of [`ISSUE_TABLE`] (K2).
    pub kind: CapKind,
    /// The token's ops: exactly the kind's row (K2).
    pub ops: CapOps,
    /// The holder (K3).
    pub holder: HolderFacts,
    /// This lb kernel's SEAM-11 instance (the token header's issuer).
    pub issuer: InstanceRef,
    /// The namespace's provider profile for `ServiceRole::Storage` (SEAM-03 `PolicyStateAnswer.namespace_authority`
    /// field 9, `storage_provider_profile_generation`, read in the same snapshot as the accepted guards).
    pub provider_profile: ProviderProfileGeneration,
    /// The plugin binding; `None` in the zero-plugin core.
    pub plugin_binding: Option<(BindingId, BindingGeneration)>,
    /// The caller's SEAM-06 trusted time, else 0 (OD-AUZ-05); never a bed or system clock (K4).
    pub issued_at_ms: u64,
    /// The lifetime; `None` is the default 30 s (K4).
    pub ttl_ms: Option<u32>,
    /// SEAM-05 operation fields, at most 1,024 bytes.
    pub io: Option<&'a [u8]>,
}

/// An issued token: its id and bytes, for the SEAM-08 `Dispatch.capability`. No `Clone`; `Debug` prints the id and the
/// token length only (SEAM-14 INV-AUZ-42). Only [`issue`] builds one.
pub struct IssuedCapability {
    id: ScopedCapabilityId,
    token: Vec<u8>,
}

impl IssuedCapability {
    /// The token's id.
    pub fn id(&self) -> ScopedCapabilityId {
        self.id
    }

    /// The token bytes.
    pub fn token(&self) -> &[u8] {
        &self.token
    }

    /// The token bytes, owned.
    pub fn into_token(self) -> Vec<u8> {
        self.token
    }
}

impl core::fmt::Debug for IssuedCapability {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-14 INV-AUZ-42: the token never reaches a diagnostic, only its length
        f.debug_struct("IssuedCapability")
            .field("id", &self.id)
            .field("token_len", &self.token.len())
            .finish()
    }
}

/// A refusal: the rule (K1..K8) and a reason class, for the one log line.
struct Refused {
    rule: &'static str,
    reason: &'static str,
}

const fn refused(rule: &'static str, reason: &'static str) -> Refused {
    Refused { rule, reason }
}

/// Issues one token for `req` under the chosen session's `key` (SEAM-14 §3.15 "Issuer"). `capability_id` is drawn by
/// the caller with `ids::mint::<Lb, ScopedCapabilityKind>` (K5: the kernel funnel admits no draw here).
///
/// # Errors
/// `AUZ_CAPABILITY_INVALID`, with nothing minted, when a rule K1-K8 refuses the request or a field is outside
/// `mint`'s bounds (`io` above 1,024 bytes, a token above 4,096 bytes).
// SEAM-14 INV-AUZ-68: a capability is issued only by the kernel, from a kernel-minted context
pub fn issue(
    req: &IssueRequest<'_>,
    capability_id: ScopedCapabilityId,
    key: &SessionCapKey,
) -> Result<IssuedCapability, AuthError> {
    issue_checked(req, None, capability_id, key)
}

/// The SEAM-14 action of the GOVERNANCE bypass's second decision (S4.6 Object Lock slice 2).
pub const BYPASS_GOVERNANCE_ACTION: &str = "s3:BypassGovernanceRetention";

/// [`issue`] for a PutObjectRetention token that carries `RETENTION | RETENTION_BYPASS` (S4.6 Object Lock slice 2), or
/// a version DELETE's that carries `DELETE | RETENTION_BYPASS` (S4.6, SEAM-06 §3.14.2: its context names a version).
/// `bypass` is the kernel's acceptance of the second SEAM-14 decision, [`BYPASS_GOVERNANCE_ACTION`] on the same
/// principal, namespace and target as `req.accepted`, over the same guard set (equal digests). [`issue`] never sets
/// the bypass bit, so a caller that skipped the second decision cannot get it.
///
/// # Errors
/// `AUZ_CAPABILITY_INVALID`, with nothing minted, as [`issue`], and when `bypass` is not that decision or the ops are
/// not exactly `RETENTION | RETENTION_BYPASS` on the `RETENTION` row or `DELETE | RETENTION_BYPASS` on the `DELETE`
/// row for a named version.
// SEAM-14 INV-AUZ-68: the bypass bit is an authorisation grant, minted only with the accepted second decision
pub fn issue_governance_bypass(
    req: &IssueRequest<'_>,
    bypass: &AcceptedDecision,
    capability_id: ScopedCapabilityId,
    key: &SessionCapKey,
) -> Result<IssuedCapability, AuthError> {
    issue_checked(req, Some(bypass), capability_id, key)
}

fn issue_checked(
    req: &IssueRequest<'_>,
    bypass: Option<&AcceptedDecision>,
    capability_id: ScopedCapabilityId,
    key: &SessionCapKey,
) -> Result<IssuedCapability, AuthError> {
    let (ttl_ms, binding) = match check(req, bypass) {
        Ok(v) => v,
        Err(r) => {
            tracing::warn!(
                rule = r.rule,
                reason = r.reason,
                request_id = %req.ctx.request_id(),
                "SEAM-14 capability issuance refused"
            );
            return Err(AuthError::CapabilityInvalid);
        }
    };
    let ctx = req.ctx;
    let minted = mint(
        &MintRequest {
            kind: req.kind,
            // K6: renewal and attenuation are not in this version
            renewable: false,
            capability_id,
            issuer: req.issuer,
            holder: HolderBinding {
                instance: req.holder.instance,
                device_context_digest: req.holder.device_context_digest,
            },
            issued_at_ms: req.issued_at_ms,
            ttl_ms,
            binding: &binding,
            // SEAM-14 INV-AUZ-68: the principal is the context's (K6)
            principal: ctx.principal().principal,
            // SEAM-14 INV-AUZ-21: the digest computed once at acceptance, never recomputed or taken from a caller
            guard_digest: req.accepted.guard_digest(),
            // SEAM-14 INV-AUZ-34: the token carries the holder's admission reference
            admission: req.holder.admission,
            ops: req.ops,
            io: req.io,
        },
        key,
    );
    match minted {
        Ok(token) => Ok(IssuedCapability {
            id: capability_id,
            token,
        }),
        Err(e) => {
            tracing::warn!(
                rule = "mint",
                reason = "a field is outside the token's bounds",
                request_id = %ctx.request_id(),
                "SEAM-14 capability issuance refused"
            );
            Err(e)
        }
    }
}

/// The acceptance, then K1-K8, in a fixed order; the first failure refuses. Returns the lifetime and the binding.
fn check(
    req: &IssueRequest<'_>,
    bypass: Option<&AcceptedDecision>,
) -> Result<(u32, CapabilityBinding), Refused> {
    let ctx = req.ctx;
    accepted_for(ctx, req.accepted, req.authority)?;
    // K2: the kind has a row, and the ops and the operation are exactly that row's
    // SEAM-14 INV-AUZ-68 OD-AUZ-33: LIST is refused in v1, whichever kind asks for it
    if req.ops.contains(CapOps::LIST) || ctx.access() == AccessClass::List {
        return Err(refused("K2", "LIST is not issued in this version"));
    }
    if !ISSUE_TABLE.iter().any(|r| r.kind == req.kind) {
        return Err(refused("K2", "the kind has no issuance row"));
    }
    // SEAM-14 INV-AUZ-68: the token's operation is the context's, and it must be one the kind serves
    let Some(row) = issue_row(req.kind, ctx.operation()) else {
        return Err(refused("K2", "the context's operation is not the kind's"));
    };
    // S4.6 Object Lock slice 2: the one widening, a `RETENTION` row's token may also carry `RETENTION_BYPASS`, and
    // only with the accepted second decision for it (`issue_governance_bypass`); without one the ops are the row's
    match bypass {
        None if req.ops != row.ops => {
            return Err(refused("K2", "the ops are not the kind's"));
        }
        None => {}
        Some(b) => {
            // S4.6 (SEAM-06 §3.14.2): and a version DELETE's token, `DELETE | RETENTION_BYPASS`, only when the context
            // names a version (a key DELETE removes nothing a retention protects)
            let retention = row.ops == CapOps::RETENTION
                && req.ops == CapOps::RETENTION.with(CapOps::RETENTION_BYPASS);
            let version_delete = row.ops == CapOps::DELETE
                && req.ops == CapOps::DELETE.with(CapOps::RETENTION_BYPASS)
                && matches!(
                    ctx.selector(),
                    Some(PublicVersionSelector::Id(_) | PublicVersionSelector::Null)
                );
            if !retention && !version_delete {
                return Err(refused(
                    "K2",
                    "a bypass decision outside a RETENTION or version DELETE bypass issuance",
                ));
            }
            bypass_for(req, b)?;
        }
    }
    // K8: the access class matches the kind, and the context was minted by an lb kernel
    if ctx.access() != row.access {
        return Err(refused(
            "K8",
            "the context's access class is not the kind's",
        ));
    }
    // SEAM-14 INV-AUZ-68: SEAM-11 OD-TOP-24 (c) is closed, but the issuer cannot reach the Instance record linking
    // InstanceRef and ServiceInstanceRef, so the role is checked until RequestContext carries the lb's InstanceRef
    if ctx.issuer().role != ServiceRole::Lb {
        return Err(refused("K8", "the context was not minted by an lb kernel"));
    }
    check_holder(&req.holder)?;
    let ttl_ms = check_ttl(req.ttl_ms)?;
    // K8: the range lies within the context's authorized range (the `narrowed` rule, SEAM-02 INV-DM-09)
    // SEAM-14 INV-AUZ-68: a token never widens the context's range
    if ctx
        .authorized_range()
        .is_some_and(|authorized| !req.range.is_within(authorized))
    {
        return Err(refused(
            "K8",
            "the range is outside the context's authorized range",
        ));
    }
    let version = object_version(req, row)?;
    // K8: the writer fence is the context's, so a writer-locked context always yields a fenced token
    // SEAM-14 INV-AUZ-68: no caller fence field exists
    let fence = ctx.fencing().writer.map(|w| w.fencing_counter);
    // K6: the binding; every scope field from the context, the worker from the holder
    // SEAM-05 INV-IO-30: the token carries the full MVP §9 L613 scope, built here and never handed out
    let binding = match version {
        Bound::Version(version) => CapabilityBinding::new(
            &SEAL,
            version,
            req.range,
            ctx.operation(),
            req.holder.service,
            fence,
            req.provider_profile,
            req.plugin_binding,
            ctx.policy_generation(),
        ),
        Bound::UnresolvedCurrent(object) => CapabilityBinding::new_unresolved_read(
            &SEAL,
            object,
            req.range,
            ctx.operation(),
            req.holder.service,
            fence,
            req.provider_profile,
            req.plugin_binding,
            ctx.policy_generation(),
        ),
    };
    Ok((ttl_ms, binding))
}

/// K3: the holder is one admitted storage worker with a device context.
fn check_holder(holder: &HolderFacts) -> Result<(), Refused> {
    // SEAM-14 INV-AUZ-34: the holder's admission is its own service's
    if holder.service != holder.admission.service {
        return Err(refused(
            "K3",
            "the holder's admission names another service",
        ));
    }
    if holder.service.role != ServiceRole::Storage {
        return Err(refused("K3", "the holder is not a storage worker"));
    }
    // SEAM-14 INV-AUZ-31: the holder's device context is bound; an empty one binds nothing
    if holder.device_context_digest == [0u8; 16] {
        return Err(refused(
            "K3",
            "the holder's device context digest is all zero",
        ));
    }
    Ok(())
}

/// K4: the lifetime; `issued_at_ms` is passed through unchanged and no clock is read here.
fn check_ttl(ttl_ms: Option<u32>) -> Result<u32, Refused> {
    let ttl_ms = ttl_ms.unwrap_or(DEFAULT_TTL_MS);
    if ttl_ms == 0 || ttl_ms > MAX_TTL_MS {
        return Err(refused("K4", "the lifetime is outside 1..=300,000 ms"));
    }
    Ok(ttl_ms)
}

/// One `BucketAdmin` (kind 13) issuance (bucket ops PR2b): as [`IssueRequest`], with no object, range, generation,
/// provider profile or plugin binding (a bucket has none). The scope, operation, principal and policy come from `ctx`.
#[derive(Debug)]
pub struct BucketIssueRequest<'a> {
    /// The kernel-minted context the decision allowed (`CreateBucket`: no bucket and no object; `DeleteBucket`: the
    /// bucket and no object).
    pub ctx: &'a RequestContext,
    /// The kernel's acceptance of that decision: the only source of the guard set and its digest.
    pub accepted: &'a AcceptedDecision,
    /// The authority the context was minted from.
    pub authority: &'a AuthenticatedNamespaceAuthority,
    /// `CreateBucket`'s name from the request path, exactly as signed: the one field a context cannot hold (the
    /// bucket does not exist yet). The decision is on the namespace target, so the name confers nothing; the holder
    /// compares it with its own target and CP-019 checks the S3 name rule before any write. Empty for `DeleteBucket`,
    /// whose bucket comes from the context.
    pub name: &'a [u8],
    /// The holder (K3).
    pub holder: HolderFacts,
    /// This lb kernel's SEAM-11 instance.
    pub issuer: InstanceRef,
    /// The caller's SEAM-06 trusted time, else 0 (OD-AUZ-05).
    pub issued_at_ms: u64,
    /// The lifetime; `None` is the default 30 s (K4).
    pub ttl_ms: Option<u32>,
}

/// The checks of [`issue_bucket_admin`], in order; the first failure refuses. Returns the lifetime and the binding's
/// target, derived from the context (a delete's bucket) or the request (a create's name).
fn check_bucket(req: &BucketIssueRequest<'_>) -> Result<(u32, BucketAdminTarget), Refused> {
    let ctx = req.ctx;
    accepted_for(ctx, req.accepted, req.authority)?;
    // `delete`: the operation acts on an existing bucket, named by the context alone (WP-D0-17 PR-2: the bucket-policy
    // writes too; the binding's operation tells storage which)
    let principal = ctx.operation() == op::CREATE_PRINCIPAL;
    // S4.7: the four identity-mapping operations act on the namespace's SID realm, naming nothing in the token
    let identity = matches!(
        ctx.operation(),
        op::PUT_IDENTITY_MAPPING
            | op::GET_IDENTITY_MAPPING
            | op::DELETE_IDENTITY_MAPPING
            | op::LIST_IDENTITY_MAPPINGS
    );
    // S4.7 (WP-D3-07): the three folder-security operations act on the namespace's folder records, naming nothing in
    // the token (the bucket name and the exact prefix are the request's, resolved by CP-019 inside the namespace)
    let folder = matches!(
        ctx.operation(),
        op::PUT_FOLDER_SECURITY | op::GET_FOLDER_SECURITY | op::DELETE_FOLDER_SECURITY
    );
    // The SEAM-14 §3.10 action of each bucket-admin operation, the kernel's own table (never the caller's mapping)
    let (delete, action) = match ctx.operation() {
        op::CREATE_BUCKET => (false, "s3:CreateBucket"),
        // S1.14 task 3: CreateTenantPrincipal acts on the namespace, like a create (no bucket, no object)
        op::CREATE_PRINCIPAL => (false, "nvstx:CreateTenantPrincipal"),
        // S4.7 (XO ruling (d)): the identity-mapping operations act on the namespace, like a principal create
        op::PUT_IDENTITY_MAPPING => (false, "nvstx:PutIdentityMapping"),
        op::GET_IDENTITY_MAPPING => (false, "nvstx:GetIdentityMapping"),
        op::DELETE_IDENTITY_MAPPING => (false, "nvstx:DeleteIdentityMapping"),
        op::LIST_IDENTITY_MAPPINGS => (false, "nvstx:ListIdentityMappings"),
        // S4.7 (WP-D3-07; interim: owner): the folder-security operations act on the namespace, like a mapping
        op::PUT_FOLDER_SECURITY => (false, "nvstx:PutFolderSecurity"),
        op::GET_FOLDER_SECURITY => (false, "nvstx:GetFolderSecurity"),
        op::DELETE_FOLDER_SECURITY => (false, "nvstx:DeleteFolderSecurity"),
        op::DELETE_BUCKET => (true, "s3:DeleteBucket"),
        op::PUT_BUCKET_POLICY => (true, "s3:PutBucketPolicy"),
        op::DELETE_BUCKET_POLICY => (true, "s3:DeleteBucketPolicy"),
        op::PUT_BUCKET_VERSIONING => (true, "s3:PutBucketVersioning"),
        // S4.6 Object Lock slice 2: the bucket's Object Lock configuration, written and read on its bucket. The read is
        // a kind 13 token too (Admin access): only storage reads field 64, so the lb dispatches it like the write
        op::PUT_OBJECT_LOCK_CONFIGURATION => (true, "s3:PutBucketObjectLockConfiguration"),
        op::GET_OBJECT_LOCK_CONFIGURATION => (true, "s3:GetBucketObjectLockConfiguration"),
        // WP-D2-05 task 2 PR-2 (pilot, SEAM-14 §3.16): a destination grant acts on its bucket, owner only
        op::CREATE_DESTINATION_GRANT => (true, "nvstx:CreateDestinationGrant"),
        op::REVOKE_DESTINATION_GRANT => (true, "nvstx:RevokeDestinationGrant"),
        // Slice 1 of SEAM-21 (pilot): a bucket's limits are read and written on the bucket, owner only
        op::GET_BUCKET_LIMITS => (true, "nvstx:GetBucketLimits"),
        op::PUT_BUCKET_LIMITS => (true, "nvstx:PutBucketLimits"),
        _ => {
            return Err(refused(
                "K2",
                "the context's operation is not a bucket-admin operation",
            ));
        }
    };
    // SEAM-14 INV-AUZ-21: the decision was accepted for this operation's action. Operations sharing a target (the
    // namespace for CreateBucket and CreateTenantPrincipal, the bucket for the delete and the policy writes) have equal
    // target digests, so the action alone keeps an acceptance for one from issuing a token for another
    if req.accepted.action().as_str() != action {
        return Err(refused(
            "acceptance",
            "the accepted decision is for another action than the context's operation",
        ));
    }
    if ctx.access() != AccessClass::Admin {
        return Err(refused("K8", "the context's access class is not Admin"));
    }
    if ctx.object().is_some() {
        return Err(refused("K1", "a bucket context names an object"));
    }
    let target = match (delete, ctx.bucket()) {
        // SEAM-14 INV-AUZ-68: a CreateTenantPrincipal names nothing but its namespace: storage mints every ID, so a
        // request name is refused
        (false, None) if principal && req.name.is_empty() => BucketAdminTarget::CreatePrincipal,
        (false, None) if principal => {
            return Err(refused(
                "K1",
                "a CreateTenantPrincipal request carries a name",
            ));
        }
        // SEAM-14 INV-AUZ-68: an identity-mapping operation names nothing but its namespace in the token (the subject
        // and SID are the request's, resolved by CP-019 inside it), so a request name is refused
        (false, None) if identity && req.name.is_empty() => BucketAdminTarget::IdentityAdmin,
        (false, None) if identity => {
            return Err(refused("K1", "an identity-mapping request carries a name"));
        }
        // SEAM-14 INV-AUZ-68: a folder-security operation names nothing but its namespace in the token (the bucket name
        // and the exact prefix are the request's, resolved by CP-019 inside it), so a request name is refused
        (false, None) if folder && req.name.is_empty() => BucketAdminTarget::FolderSecurity,
        (false, None) if folder => {
            return Err(refused("K1", "a folder-security request carries a name"));
        }
        // SEAM-14 INV-AUZ-68: a create's context names no bucket (the target is the namespace); the name is the request's
        (false, None) => BucketAdminTarget::Create {
            name: req.name.to_vec(),
        },
        // SEAM-14 INV-AUZ-68: a delete's bucket comes only from the context (the decision's Bucket target); no name
        (true, Some(b)) if req.name.is_empty() => BucketAdminTarget::Delete { bucket: b.bucket },
        (false, Some(_)) => {
            return Err(refused("K1", "a CreateBucket context names a bucket"));
        }
        (true, None) => {
            return Err(refused("K1", "a DeleteBucket context names no bucket"));
        }
        (true, Some(_)) => {
            return Err(refused("K1", "a DeleteBucket request carries a name"));
        }
    };
    if ctx.issuer().role != ServiceRole::Lb {
        return Err(refused("K8", "the context was not minted by an lb kernel"));
    }
    check_holder(&req.holder)?;
    Ok((check_ttl(req.ttl_ms)?, target))
}

/// Issues one `BucketAdmin` token for `CreateBucket` or `DeleteBucket` (kind 13, ops exactly `BUCKET_ADMIN`), or (S1.14
/// task 3) for `CreateTenantPrincipal`, whose target is `CreatePrincipal` and whose request carries no name, or (S4.7)
/// for one of the four identity-mapping operations, whose target is `IdentityAdmin` and whose request carries no name,
/// or (S4.7, WP-D3-07) for one of the three folder-security operations, whose target is `FolderSecurity` and whose
/// request carries no name. The
/// rules, in order: the acceptance is this request's (its target recomputed from the context: the namespace for a
/// create, the bucket for a delete); K2 the context's operation is one of the two; K8 its access class is `Admin`; K1
/// it names no object, a create no bucket, a delete its bucket and no name; K8 it was minted by an lb kernel; K3 the
/// holder; K4 the lifetime.
///
/// # Errors
/// `AUZ_CAPABILITY_INVALID`, with nothing minted, when a rule refuses or a field is outside `mint_bucket_admin`'s
/// bounds (a name of 0 or more than 63 bytes).
// SEAM-14 INV-AUZ-68: a capability is issued only by the kernel, from a kernel-minted context
pub fn issue_bucket_admin(
    req: &BucketIssueRequest<'_>,
    capability_id: ScopedCapabilityId,
    key: &SessionCapKey,
) -> Result<IssuedCapability, AuthError> {
    let (ttl_ms, target) = match check_bucket(req) {
        Ok(t) => t,
        Err(r) => {
            tracing::warn!(
                rule = r.rule,
                reason = r.reason,
                request_id = %req.ctx.request_id(),
                "SEAM-14 capability issuance refused"
            );
            return Err(AuthError::CapabilityInvalid);
        }
    };
    let ctx = req.ctx;
    // K6: every scope field from the context, the worker from the holder, a create's name from the request
    let binding = BucketAdminBinding {
        scope: *ctx.scope(),
        target,
        operation: ctx.operation(),
        worker: req.holder.service,
        policy: ctx.policy_generation(),
    };
    let minted = mint_bucket_admin(
        &BucketMintRequest {
            capability_id,
            issuer: req.issuer,
            holder: HolderBinding {
                instance: req.holder.instance,
                device_context_digest: req.holder.device_context_digest,
            },
            issued_at_ms: req.issued_at_ms,
            ttl_ms,
            binding: &binding,
            principal: ctx.principal().principal,
            // SEAM-14 INV-AUZ-21: the digest computed once at acceptance, never recomputed or taken from a caller
            guard_digest: req.accepted.guard_digest(),
            admission: req.holder.admission,
        },
        key,
    );
    match minted {
        Ok(token) => Ok(IssuedCapability {
            id: capability_id,
            token,
        }),
        Err(e) => {
            tracing::warn!(
                rule = "mint",
                reason = "a field is outside the token's bounds",
                request_id = %ctx.request_id(),
                "SEAM-14 capability issuance refused"
            );
            Err(e)
        }
    }
}

/// One `WriterLock` (kind 15) issuance (S4.6 writer locks): as [`IssueRequest`], with no range, generation, provider
/// profile or plugin binding (the lock record is read by storage in its own transaction). The scope, bucket, key,
/// operation, principal and policy come from `ctx`.
#[derive(Debug)]
pub struct WriterLockIssue<'a> {
    /// The kernel-minted context the decision allowed: the bucket and an unresolved `Current` object (the exact key).
    pub ctx: &'a RequestContext,
    /// The kernel's acceptance of that decision: the only source of the guard set and its digest.
    pub accepted: &'a AcceptedDecision,
    /// The authority the context was minted from.
    pub authority: &'a AuthenticatedNamespaceAuthority,
    /// `nv_stx_locks::token::lock_token_fp` over the client's lock token bytes: `Some` for heartbeat, release and
    /// reconcile, `None` for acquire and break (the SEAM-14 owner's condition (b)). The fingerprint confers nothing:
    /// storage compares it with the token it receives before opening it.
    pub token_fp: Option<[u8; 32]>,
    /// The break's expected fencing counter from the client's signed header: `Some` (>= 1) for break, `None` for every
    /// other operation (the SEAM-14 owner's ruling of 9 November 2026). Storage compares it with the request and the
    /// record's counter.
    pub expected_fencing_counter: Option<u64>,
    /// The holder (K3).
    pub holder: HolderFacts,
    /// This lb kernel's SEAM-11 instance.
    pub issuer: InstanceRef,
    /// The caller's SEAM-06 trusted time, else 0 (OD-AUZ-05).
    pub issued_at_ms: u64,
    /// The lifetime; `None` is the default 30 s (K4).
    pub ttl_ms: Option<u32>,
}

/// The checks of [`issue_writer_lock`], in order; the first failure refuses. Returns the lifetime, the bucket and the
/// exact key, all from the context.
fn check_writer_lock(
    req: &WriterLockIssue<'_>,
) -> Result<(u32, nv_stx_types::id::BucketId, Vec<u8>), Refused> {
    let ctx = req.ctx;
    accepted_for(ctx, req.accepted, req.authority)?;
    // The SEAM-14 §3.13 action of each lock operation, the kernel's own table (never the caller's mapping); the
    // fingerprint's presence follows the operation
    let (action, needs_fp) = match ctx.operation() {
        op::WRITER_LOCK_ACQUIRE => ("nvstx:WriterLockAcquire", false),
        op::WRITER_LOCK_HEARTBEAT => ("nvstx:WriterLockHeartbeat", true),
        op::WRITER_LOCK_RELEASE => ("nvstx:WriterLockRelease", true),
        // S4.6 slice 3 (the SEAM-14 owner's names): reconcile presents the old token; break is the administrative
        // override that only a selected evaluator grants (the owner-only evaluator denies it for everyone)
        op::WRITER_LOCK_RECONCILE => ("nvstx:WriterLockReconcile", true),
        op::WRITER_LOCK_BREAK => ("nvstx:WriterLockBreak", false),
        _ => {
            return Err(refused(
                "K2",
                "the context's operation is not a writer-lock operation",
            ));
        }
    };
    // SEAM-14 INV-AUZ-21: the five operations share the object target, so the action keeps an acceptance for one
    // from issuing a token for another
    if req.accepted.action().as_str() != action {
        return Err(refused(
            "acceptance",
            "the accepted decision is for another action than the context's operation",
        ));
    }
    if req.token_fp.is_some() != needs_fp {
        return Err(refused(
            "K1",
            "the token fingerprint's presence does not match the lock operation",
        ));
    }
    let is_break = ctx.operation() == op::WRITER_LOCK_BREAK;
    if req.expected_fencing_counter.is_some() != is_break || req.expected_fencing_counter == Some(0)
    {
        return Err(refused(
            "K1",
            "the expected fencing counter is not present (>= 1) exactly for a break",
        ));
    }
    if ctx.access() != AccessClass::Write {
        return Err(refused("K8", "the context's access class is not Write"));
    }
    let Some(bucket) = ctx.bucket() else {
        return Err(refused("K1", "a writer-lock context names no bucket"));
    };
    // SEAM-06 INV-LK-01: the lock identity is the exact key of the request, never a resolved version
    let key = match ctx.object() {
        Some(ObjectTarget::Unresolved {
            key,
            selector: PublicVersionSelector::Current,
        }) => key.as_bytes().to_vec(),
        _ => {
            return Err(refused(
                "K1",
                "a writer-lock context does not name one unresolved current key",
            ));
        }
    };
    if ctx.issuer().role != ServiceRole::Lb {
        return Err(refused("K8", "the context was not minted by an lb kernel"));
    }
    check_holder(&req.holder)?;
    Ok((check_ttl(req.ttl_ms)?, bucket.bucket, key))
}

/// Issues one `WriterLock` token (kind 15, ops exactly `LOCK`) for `WriterLockAcquire`, `WriterLockHeartbeat`,
/// `WriterLockRelease`, `WriterLockReconcile` or `WriterLockBreak`. The rules, in order: the acceptance is this
/// request's and for the operation's action; K2 the operation is one of the five; K1 the fingerprint is present exactly
/// for heartbeat, release and reconcile; K1 the expected fencing counter is present (>= 1) exactly for break; K8 the
/// access class is `Write`; K1 the context names a bucket and one unresolved current key; K8 it was minted by an lb
/// kernel; K3 the holder; K4 the lifetime.
///
/// # Errors
/// `AUZ_CAPABILITY_INVALID`, with nothing minted, when a rule refuses or a field is outside `mint_writer_lock`'s
/// bounds.
// SEAM-14 INV-AUZ-68: a capability is issued only by the kernel, from a kernel-minted context
pub fn issue_writer_lock(
    req: &WriterLockIssue<'_>,
    capability_id: ScopedCapabilityId,
    key: &SessionCapKey,
) -> Result<IssuedCapability, AuthError> {
    let (ttl_ms, bucket, object_key) = match check_writer_lock(req) {
        Ok(t) => t,
        Err(r) => {
            tracing::warn!(
                rule = r.rule,
                reason = r.reason,
                request_id = %req.ctx.request_id(),
                "SEAM-14 capability issuance refused"
            );
            return Err(AuthError::CapabilityInvalid);
        }
    };
    let ctx = req.ctx;
    // K6: every scope field from the context, the worker from the holder, the fingerprint from the request
    let binding = WriterLockBinding {
        scope: *ctx.scope(),
        bucket,
        key: object_key,
        operation: ctx.operation(),
        token_fp: req.token_fp,
        expected_fencing_counter: req.expected_fencing_counter,
        worker: req.holder.service,
        policy: ctx.policy_generation(),
    };
    let minted = mint_writer_lock(
        &WriterLockMintRequest {
            capability_id,
            issuer: req.issuer,
            holder: HolderBinding {
                instance: req.holder.instance,
                device_context_digest: req.holder.device_context_digest,
            },
            issued_at_ms: req.issued_at_ms,
            ttl_ms,
            binding: &binding,
            principal: ctx.principal().principal,
            // SEAM-14 INV-AUZ-21: the digest computed once at acceptance, never recomputed or taken from a caller
            guard_digest: req.accepted.guard_digest(),
            admission: req.holder.admission,
        },
        key,
    );
    match minted {
        Ok(token) => Ok(IssuedCapability {
            id: capability_id,
            token,
        }),
        Err(e) => {
            tracing::warn!(
                rule = "mint",
                reason = "a field is outside the token's bounds",
                request_id = %ctx.request_id(),
                "SEAM-14 capability issuance refused"
            );
            Err(e)
        }
    }
}

/// The acceptance is this request's (SEAM-14 §3.11, R4-M2): the accepted principal and namespace are the authority's
/// and the context's, and the accepted target digest is the one recomputed from the context.
fn accepted_for(
    ctx: &RequestContext,
    accepted: &AcceptedDecision,
    authority: &AuthenticatedNamespaceAuthority,
) -> Result<(), Refused> {
    // SEAM-14 INV-AUZ-21: the decision was accepted for the authority the context was minted from
    if accepted.principal() != authority.principal().principal
        || accepted.scope() != authority.scope()
    {
        return Err(refused(
            "acceptance",
            "the accepted decision names another principal or namespace than the authority",
        ));
    }
    // SEAM-14 INV-AUZ-68: and for the context's principal and namespace
    if accepted.principal() != ctx.principal().principal || accepted.scope() != ctx.scope() {
        return Err(refused(
            "acceptance",
            "the accepted decision names another principal or namespace than the context",
        ));
    }
    // SEAM-14 INV-AUZ-21: the target digest is recomputed from the context, never taken from the caller
    let key = match ctx.object() {
        Some(ObjectTarget::Unresolved { key, .. }) => Some(key),
        Some(ObjectTarget::Resolved { version, .. }) => Some(&version.identity().object().key),
        None => None,
    };
    let target = match (ctx.bucket(), key) {
        (Some(b), Some(k)) => AuthzTarget::Object(b.bucket, k.clone()),
        (Some(b), None) => AuthzTarget::Bucket(b.bucket),
        (None, None) => AuthzTarget::Namespace,
        (None, Some(_)) => {
            return Err(refused(
                "acceptance",
                "the context names an object without a bucket",
            ));
        }
    };
    if accepted.target_digest() != target_digest(ctx.scope(), &target) {
        return Err(refused(
            "acceptance",
            "the accepted decision is for another target than the context's",
        ));
    }
    Ok(())
}

/// K2 (S4.6 Object Lock slice 2): `bypass` is the second decision this request's bypass bit needs. It was accepted for
/// the same principal, namespace and target as the context ([`accepted_for`]), for [`BYPASS_GOVERNANCE_ACTION`], over
/// the primary decision's guard set (equal digests, so the same snapshot and policy generation).
fn bypass_for(req: &IssueRequest<'_>, bypass: &AcceptedDecision) -> Result<(), Refused> {
    accepted_for(req.ctx, bypass, req.authority)?;
    if bypass.action().as_str() != BYPASS_GOVERNANCE_ACTION {
        return Err(refused("K2", "the bypass decision is for another action"));
    }
    // SEAM-14 INV-AUZ-21: the second decision consumed exactly the primary's guards
    if bypass.guard_digest() != req.accepted.guard_digest() {
        return Err(refused(
            "K2",
            "the bypass decision binds another guard set than the primary",
        ));
    }
    Ok(())
}

/// What a binding names: an exact version, or (B3) an `ObjectRead` GET of the current version the holder resolves.
enum Bound {
    Version(ObjectVersionIdentity),
    UnresolvedCurrent(ObjectIdentity),
}

/// K1: the object and version come only from the context.
fn object_version(req: &IssueRequest<'_>, row: &IssueRow) -> Result<Bound, Refused> {
    let ctx = req.ctx;
    let Some(target) = ctx.object() else {
        return Err(refused("K1", "the context names no object"));
    };
    match row.target {
        TargetForm::Resolved => {
            // SEAM-05 INV-IO-29: read authority only after version resolution; the caller cannot pick the version
            // SEAM-14 INV-AUZ-68 OD-AUZ-34: an unresolved DELETE (a marker-creating one included) is refused
            if req.write_generation.is_some() {
                return Err(refused("K1", "a write generation for a resolved kind"));
            }
            let Some(version) = ctx.object_version() else {
                return read_from_unresolved(req, row, target);
            };
            if req.read_generation.is_some() {
                return Err(refused("K1", "a read generation with a resolved context"));
            }
            // SEAM-14 INV-AUZ-68: an `ObjectMetadata` token binds only the current version (the SEAM-14 owner's
            // condition 2), so a resolved context whose selector names a version is refused here with nothing minted,
            // as the unresolved path refuses it; a `LEGAL_HOLD` row alone may name one (S4.6 Object Lock slice 1,
            // keyed on the row's ops, never the request's)
            if row.kind == CapKind::ObjectMetadata
                && !names_versions(row)
                && !matches!(
                    target,
                    ObjectTarget::Resolved {
                        selector: PublicVersionSelector::Current,
                        ..
                    }
                )
            {
                return Err(refused(
                    "K1",
                    "an object-metadata token for a named version",
                ));
            }
            // SEAM-14 INV-AUZ-68 OD-AUZ-34: (XO ruling R2, 6 November 2026) a DELETE token binds the resolved version,
            // whatever the selector: `versionId` = a token or `null` (SEAM-05 §3.19 "Permanent version deletion"), or
            // none (`Current`, resolved to the current version). The holder keeps a `Current` DELETE from creating a
            // marker: storage refuses a key DELETE on any bucket that is not unversioned, and commits only while the
            // head's current generation is the bound one, so the token never deletes more than that one version
            Ok(Bound::Version(version.clone()))
        }
        TargetForm::Unresolved => {
            let ObjectTarget::Unresolved { key, .. } = target else {
                return Err(refused("K1", "a write kind from a resolved context"));
            };
            if req.read_generation.is_some() {
                return Err(refused("K1", "a read generation for a write kind"));
            }
            let Some(generation) = req.write_generation else {
                return Err(refused("K1", "a write kind without a write generation"));
            };
            let Some(bucket) = ctx.bucket() else {
                return Err(refused("K1", "the context names no bucket"));
            };
            // SEAM-14 INV-AUZ-68: tenant, namespace, bucket and key are the context's; only the generation is the
            // caller's, and its freshness is INV-AUZ-64's at the caller (CT-AUZ-66)
            Ok(Bound::Version(ObjectVersionIdentity::new(
                &SEAL,
                ObjectIdentity {
                    bucket: BucketScope {
                        ns: *ctx.scope(),
                        bucket: bucket.bucket,
                    },
                    key: key.clone(),
                },
                generation,
            )))
        }
    }
}

/// K1 for a GET whose context is still unresolved: the caller resolved `Current` through C2 `ResolveRead` and names
/// the generation it will read (`IssueRequest::read_generation`); the token binds that exact version, so storage reads
/// one generation and never another (SEAM-05 INV-IO-28). Only `ObjectRead` at `Current` qualifies.
///
/// B3: an `ObjectRead` GET at `Current` with no `read_generation` binds the current version unresolved
/// ([`CapabilityBinding::new_unresolved_read`]); storage resolves it once in its own snapshot, pins that generation for
/// the whole response and reports it in `HeadConfirm.internal_generation`. A named version, a HEAD and every other
/// kind still need a resolved generation.
fn read_from_unresolved(
    req: &IssueRequest<'_>,
    row: &IssueRow,
    target: &ObjectTarget,
) -> Result<Bound, Refused> {
    let ctx = req.ctx;
    let Some(generation) = req.read_generation else {
        return unresolved_current_read(req, row, target);
    };
    // SEAM-14 OD-AUZ-34: (XO ruling R2) a `Current` DELETE binds the resolved generation as a GET does; storage commits
    // it only while the head's current generation is that one, on an unversioned bucket. S4.6 tagging slice 2: an
    // `ObjectMetadata` (PutObjectTagging, DeleteObjectTagging) token likewise binds the resolved current version, and
    // only at `Current` (below): a named version is refused here with nothing minted (the SEAM-14 owner's condition 2)
    if !matches!(
        row.kind,
        CapKind::ObjectRead | CapKind::ObjectDelete | CapKind::ObjectMetadata
    ) {
        return Err(refused(
            "K1",
            "a resolved generation for a kind other than ObjectRead, ObjectDelete or ObjectMetadata",
        ));
    }
    // S4.6 slice 3a: a GET naming a version reads the generation C2 resolved for it under this exact key. A named
    // `Id(t)` binds only `t`'s own generation (SEAM-02 INV-DM-06: never another the caller names); `Null` binds the
    // generation C2 resolved as the key's null version. S4.6 slice 3c: a DELETE naming a version (SEAM-05 §3.19
    // "Permanent version deletion") binds the same generation as the GET would: `Id(t)` only `t`'s own, `Null` the
    // resolved null version's; storage removes exactly that version, and only while it still exists under this key
    let key = match target {
        ObjectTarget::Unresolved {
            key,
            selector: PublicVersionSelector::Current,
        } => key,
        // the tagging slice's condition 2 (SEAM-14 owner) stands: a `TAG` `ObjectMetadata` token binds `Current` only;
        // a `LEGAL_HOLD` one names a version by the same K1 rule as a GET (S4.6 Object Lock slice 1, owner's condition 2)
        ObjectTarget::Unresolved {
            key,
            selector: PublicVersionSelector::Id(t),
        } if t.generation() == generation && names_versions(row) => key,
        ObjectTarget::Unresolved {
            key,
            selector: PublicVersionSelector::Null,
        } if names_versions(row) => key,
        _ => return Err(refused("K1", "a read generation for a named version")),
    };
    let Some(bucket) = ctx.bucket() else {
        return Err(refused("K1", "the context names no bucket"));
    };
    // SEAM-14 INV-AUZ-68: tenant, namespace, bucket and key are the context's; only the resolved generation is the
    // caller's, read through C2 ResolveRead under the same authority
    Ok(Bound::Version(ObjectVersionIdentity::new(
        &SEAL,
        ObjectIdentity {
            bucket: BucketScope {
                ns: *ctx.scope(),
                bucket: bucket.bucket,
            },
            key: key.clone(),
        },
        generation,
    )))
}

/// Whether a row's token may bind a named version (`Id(t)` or `Null`): every kind but `ObjectMetadata`, and of that
/// kind only the `LEGAL_HOLD` and (S4.6 Object Lock slice 2) `RETENTION` rows (the SEAM-14 owner's conditions: tagging binds `Current` only, 8 November 2026;
/// legal hold names a version, 10 November 2026). Keyed on the row, never on the request.
fn names_versions(row: &IssueRow) -> bool {
    row.kind != CapKind::ObjectMetadata
        || row.ops == CapOps::LEGAL_HOLD
        || row.ops == CapOps::RETENTION
}

/// B3, K1: an unresolved `Current` GET binds no generation. Only `ObjectRead` with the context's operation `GetObject`
/// at `Current` qualifies; anything else without a generation is refused as before.
///
/// S6.23 D2-3 (shape A, the XO's GO; SEAM-14 owner's OK with conditions, 10 November 2026): an `ObjectDelete` with
/// the context's operation `DeleteObject` at `Current` and no generation is the blind DELETE of a key the lb resolved
/// as absent or as a delete marker. Storage admits it only to withdraw that key's given-up one-sync records; it never
/// reads, removes or replaces a head (the storage enforcement point). A named version is still refused.
fn unresolved_current_read(
    req: &IssueRequest<'_>,
    row: &IssueRow,
    target: &ObjectTarget,
) -> Result<Bound, Refused> {
    let ctx = req.ctx;
    // SEAM-14 INV-AUZ-68: the unbound form is an ObjectRead GET or (D2-3) a withdraw-only ObjectDelete DELETE; a HEAD
    // or any other kind without a generation is refused (the zero generation is refused at decode in every other
    // kind, SEAM-02 INV-DM-32)
    let unbound = match row.kind {
        CapKind::ObjectRead => ctx.operation() == op::GET_OBJECT,
        CapKind::ObjectDelete => ctx.operation() == op::DELETE_OBJECT,
        _ => false,
    };
    if !unbound {
        return Err(refused("K1", "a resolved kind from an unresolved context"));
    }
    // SEAM-05 INV-IO-28: a GET or DELETE naming a versionId always binds its generation; only `Current` is unbound
    let ObjectTarget::Unresolved {
        key,
        selector: PublicVersionSelector::Current,
    } = target
    else {
        return Err(refused("K1", "an unresolved read of a named version"));
    };
    let Some(bucket) = ctx.bucket() else {
        return Err(refused("K1", "the context names no bucket"));
    };
    // SEAM-14 INV-AUZ-68: tenant, namespace, bucket and key are the context's, so the unbound token reads only the
    // current version of this one key: no permission wider than the per-key GET the decision allowed
    Ok(Bound::UnresolvedCurrent(ObjectIdentity {
        bucket: BucketScope {
            ns: *ctx.scope(),
            bucket: bucket.bucket,
        },
        key: key.clone(),
    }))
}
