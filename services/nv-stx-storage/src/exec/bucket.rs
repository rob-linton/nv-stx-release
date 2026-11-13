//! Bucket ops (PR2b CreateBucket, PR2c DeleteBucket): admission of a `Dispatch` whose target is SEAM-08 `TargetIdentity::Bucket`
//! (EXEC tag 9), carrying a SEAM-14 kind 13 `BucketAdmin` token. The rows run in [`super::admit`]'s order, with the
//! object rows replaced by their bucket forms:
//!
//! 0 an authority; 1 the namespace is the peer's (SEAM-08 INV-RPC-01); a, c the route names this worker at its current
//! generation and the pinned namespace epoch is current (INV-RPC-24); b0 the claim decodes; b1 the claim's operation is
//! the target's (`CreateBucket` 2, `DeleteBucket` 3); b `verify_bucket_admin` (SEAM-14 §3.15 steps 1-7, INV-AUZ-32) against the target the
//! envelope names; d `revalidate` mints a fresh context (SEAM-02 INV-DM-09); d2 the context is the envelope's (scope,
//! request, no object, no bucket for a create and the target's bucket for a delete; profile, policy, format and epoch current); d3 the token's binding
//! names this context (worker, operation, policy, principal; INV-AUZ-31); e the Write grant is consumed last
//! (INV-RPC-09).
//!
//! No dedupe entry is recorded: a repeated route attempt reaches CP-019's own name check, which answers
//! `MD_BUCKET_OWNED` for the bucket the first attempt created, never a second bucket; a repeated delete finds the bucket
//! no longer `Active` and is refused, never a second deletion.

use std::sync::Arc;
use std::time::Instant;

use nv_stx_auth::capability::{
    BucketAdminTarget, BucketBodyClaim, BucketCurrencyCheck, BucketRequestFacts, CapHeader,
    VerifiedBucketAdmin, verify_bucket_admin,
};
use nv_stx_auth::error::AuthError;
use nv_stx_errors::{Deadline, RemainingBudget, md};
use nv_stx_kernel::authority::{self, LiveAuthority};
use nv_stx_rpc::proto;
use nv_stx_rpc::proto::exec as px;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::Cbe;
use nv_stx_types::context::{ContextClaim, RequestContext};
use nv_stx_types::id::{BucketId, ScopedCapabilityId};

use super::credits::{CreditClass, GrantFor, GrantSlot};
use super::{
    AdmitCheck, AuthoritySource, ExecAuthority, ExecSession, Refused, capability_invalid,
    capability_refusal, concealed, envelope_scope, holder_ctx, id16, overload, refused,
    revalidate_refusal, stale, structure,
};

/// A `Bucket` target that passed every row.
#[derive(Debug)]
pub(crate) struct BucketAdmitted {
    /// The context `revalidate` minted, with this worker as issuer.
    pub(crate) ctx: Arc<RequestContext>,
    /// The verified token.
    pub(crate) capability: VerifiedBucketAdmin,
    /// The consumed grant: the operation's slot in the worker's bound, freed when this admission drops.
    pub(crate) grant: GrantSlot,
}

/// Steps 6 and 7 for a `BucketAdmin` token at this worker: the holder admission is this worker's, the namespace's
/// policy generation is the token's, and the guard digest is current. For a create there is no bucket, so the digest
/// is the carried set's (the lb's kernel bound it; PILOT, as [`super::bed_authority::PilotView`] does for an object).
pub(crate) struct BucketCurrency<'a> {
    /// The worker's authority.
    pub(crate) authority: &'a dyn ExecAuthority,
    /// This worker's current admission.
    pub(crate) local_admission: nv_stx_types::context::AdmissionRef,
    /// The digest of the `Dispatch`'s carried `policy_guards`; `None` refuses step 6.
    pub(crate) carried_guards: Option<[u8; 16]>,
    /// The session's revocation list.
    pub(crate) revoked: &'a std::collections::BTreeSet<[u8; 16]>,
}

impl BucketCurrencyCheck for BucketCurrency<'_> {
    // SEAM-14 INV-AUZ-32: step 6, every bound generation is current; a failed read refuses (fail closed)
    fn is_current(&self, _: &CapHeader, body: &BucketBodyClaim) -> Result<bool, AuthError> {
        if body.admission != self.local_admission {
            return Ok(false);
        }
        let Some(ns) = self.authority.namespace(&body.binding.scope) else {
            return Ok(false);
        };
        if body.binding.policy != ns.policy_generation {
            return Ok(false);
        }
        let digest = match &body.binding.target {
            // S1.14 task 3: a principal create names no bucket either, so it binds the carried set as a create does
            // S4.7: an identity-mapping operation names no bucket either
            BucketAdminTarget::Create { .. }
            | BucketAdminTarget::CreatePrincipal
            | BucketAdminTarget::IdentityAdmin
            | BucketAdminTarget::FolderSecurity => self
                .carried_guards
                .ok_or(AuthError::DependencyUnavailable)?,
            BucketAdminTarget::Delete { bucket } => self
                .authority
                .guard_digest(&body.binding.scope, *bucket)
                .map_err(|_| AuthError::DependencyUnavailable)?,
        };
        Ok(digest == body.guard_digest)
    }

    // SEAM-14 INV-AUZ-32: step 7, a revoked token is refused
    fn is_revoked(&self, id: &ScopedCapabilityId) -> Result<bool, AuthError> {
        Ok(self.revoked.contains(id.as_bytes()))
    }
}

/// The target the envelope names, in the token's terms: a create's name, or a delete's `BucketId` (`validate_target`
/// already required 16 bytes).
pub(crate) fn target_of(t: &px::BucketTarget) -> Result<BucketAdminTarget, Refused> {
    match t.op {
        px::BUCKET_OP_CREATE => Ok(BucketAdminTarget::Create {
            name: t.name.clone(),
        }),
        // WP-D0-17 PR-2: a policy write names an existing bucket, as a delete does (the token's operation says which)
        // S4.6 slice 1: so does a versioning write; WP-D2-05 task 2 PR-2: and the two destination-grant writes
        px::BUCKET_OP_DELETE
        | px::BUCKET_OP_PUT_POLICY
        | px::BUCKET_OP_DELETE_POLICY
        | px::BUCKET_OP_PUT_VERSIONING
        | px::BUCKET_OP_CREATE_GRANT
        | px::BUCKET_OP_REVOKE_GRANT
        // Slice 1 of SEAM-21: and the bucket-limits read and write
        | px::BUCKET_OP_GET_LIMITS
        | px::BUCKET_OP_PUT_LIMITS
        // S4.6 Object Lock slice 2: the lock configuration's write and read name an existing bucket too
        | px::BUCKET_OP_PUT_LOCK_CONFIG
        | px::BUCKET_OP_GET_LOCK_CONFIG => {
            let bucket = id16(&t.bucket)
                .and_then(|b| BucketId::from_bytes(b).ok())
                .ok_or_else(structure)?;
            Ok(BucketAdminTarget::Delete { bucket })
        }
        _ => Err(structure()),
    }
}

/// The SEAM-07 §3.9 operation a target's op names (`validate_target` refused every other op).
pub(crate) fn operation_of(
    t: &px::BucketTarget,
) -> Result<nv_stx_types::context::OperationCode, Refused> {
    match t.op {
        px::BUCKET_OP_CREATE => Ok(authority::op::CREATE_BUCKET),
        px::BUCKET_OP_DELETE => Ok(authority::op::DELETE_BUCKET),
        px::BUCKET_OP_PUT_POLICY => Ok(authority::op::PUT_BUCKET_POLICY),
        px::BUCKET_OP_DELETE_POLICY => Ok(authority::op::DELETE_BUCKET_POLICY),
        px::BUCKET_OP_PUT_VERSIONING => Ok(authority::op::PUT_BUCKET_VERSIONING),
        px::BUCKET_OP_CREATE_GRANT => Ok(authority::op::CREATE_DESTINATION_GRANT),
        px::BUCKET_OP_REVOKE_GRANT => Ok(authority::op::REVOKE_DESTINATION_GRANT),
        px::BUCKET_OP_GET_LIMITS => Ok(authority::op::GET_BUCKET_LIMITS),
        px::BUCKET_OP_PUT_LIMITS => Ok(authority::op::PUT_BUCKET_LIMITS),
        px::BUCKET_OP_PUT_LOCK_CONFIG => Ok(authority::op::PUT_OBJECT_LOCK_CONFIGURATION),
        px::BUCKET_OP_GET_LOCK_CONFIG => Ok(authority::op::GET_OBJECT_LOCK_CONFIGURATION),
        _ => Err(structure()),
    }
}

/// The kind 13 target a `Dispatch` names: a bucket op (EXEC tag 9) or, S1.14 task 3, a CreateTenantPrincipal (tag 10),
/// or, S4.7, an identity-mapping operation (tag 12) or a folder-security operation (tag 13).
#[derive(Clone, Copy)]
pub(crate) enum AdminTarget<'a> {
    Bucket(&'a px::BucketTarget),
    Principal(&'a px::PrincipalTarget),
    Identity(&'a px::IdentityMappingTarget),
    Folder(&'a px::FolderSecurityTarget),
}

/// (S4.7, WP-D3-07) The SEAM-07 §3.9 operation a folder-security target's op names (`validate_target` refused every
/// other op).
pub(crate) fn folder_operation_of(
    t: &px::FolderSecurityTarget,
) -> Result<nv_stx_types::context::OperationCode, Refused> {
    match t.op {
        px::FOLDER_SECURITY_OP_PUT => Ok(authority::op::PUT_FOLDER_SECURITY),
        px::FOLDER_SECURITY_OP_GET => Ok(authority::op::GET_FOLDER_SECURITY),
        px::FOLDER_SECURITY_OP_DELETE => Ok(authority::op::DELETE_FOLDER_SECURITY),
        _ => Err(structure()),
    }
}

/// (S4.7) The SEAM-07 §3.9 operation an identity-mapping target's op names (`validate_target` refused every other op).
pub(crate) fn identity_operation_of(
    t: &px::IdentityMappingTarget,
) -> Result<nv_stx_types::context::OperationCode, Refused> {
    match t.op {
        px::IDENTITY_MAPPING_OP_PUT => Ok(authority::op::PUT_IDENTITY_MAPPING),
        px::IDENTITY_MAPPING_OP_GET => Ok(authority::op::GET_IDENTITY_MAPPING),
        px::IDENTITY_MAPPING_OP_DELETE => Ok(authority::op::DELETE_IDENTITY_MAPPING),
        px::IDENTITY_MAPPING_OP_LIST => Ok(authority::op::LIST_IDENTITY_MAPPINGS),
        _ => Err(structure()),
    }
}

impl AdminTarget<'_> {
    fn target(self) -> Result<BucketAdminTarget, Refused> {
        match self {
            Self::Bucket(t) => target_of(t),
            Self::Principal(p) if p.op == px::PRINCIPAL_OP_CREATE => {
                Ok(BucketAdminTarget::CreatePrincipal)
            }
            Self::Principal(_) => Err(structure()),
            Self::Identity(t) => identity_operation_of(t).map(|_| BucketAdminTarget::IdentityAdmin),
            Self::Folder(t) => folder_operation_of(t).map(|_| BucketAdminTarget::FolderSecurity),
        }
    }

    fn operation(self) -> Result<nv_stx_types::context::OperationCode, Refused> {
        match self {
            Self::Bucket(t) => operation_of(t),
            Self::Principal(p) if p.op == px::PRINCIPAL_OP_CREATE => {
                Ok(authority::op::CREATE_PRINCIPAL)
            }
            Self::Principal(_) => Err(structure()),
            Self::Identity(t) => identity_operation_of(t),
            Self::Folder(t) => folder_operation_of(t),
        }
    }
}

/// Admits a `Bucket` `Dispatch` (rows in the module doc's order); the first refusal ends it with nothing executed.
pub(crate) fn admit_bucket(
    s: &mut ExecSession,
    authority: AuthoritySource<'_>,
    carried_guards: Option<[u8; 16]>,
    env: &proto::Envelope,
    d: &px::Dispatch,
    t: &px::BucketTarget,
    received_at: Instant,
) -> Result<BucketAdmitted, Refused> {
    admit_admin(
        s,
        authority,
        carried_guards,
        env,
        d,
        AdminTarget::Bucket(t),
        received_at,
    )
}

/// (S1.14 task 3) Admits a `Principal` `Dispatch` by the same rows as [`admit_bucket`]: the kind 13 token's target is
/// `CreatePrincipal`, its operation `CREATE_PRINCIPAL` (55), and the context names no bucket and no object.
pub(crate) fn admit_principal(
    s: &mut ExecSession,
    authority: AuthoritySource<'_>,
    carried_guards: Option<[u8; 16]>,
    env: &proto::Envelope,
    d: &px::Dispatch,
    t: &px::PrincipalTarget,
    received_at: Instant,
) -> Result<BucketAdmitted, Refused> {
    admit_admin(
        s,
        authority,
        carried_guards,
        env,
        d,
        AdminTarget::Principal(t),
        received_at,
    )
}

/// (S4.7) Admits an `IdentityMapping` `Dispatch` by the same rows as [`admit_principal`]: the kind 13 token's target is
/// `IdentityAdmin`, its operation the target's (65-68), and the context names no bucket and no object.
pub(crate) fn admit_identity_mapping(
    s: &mut ExecSession,
    authority: AuthoritySource<'_>,
    carried_guards: Option<[u8; 16]>,
    env: &proto::Envelope,
    d: &px::Dispatch,
    t: &px::IdentityMappingTarget,
    received_at: Instant,
) -> Result<BucketAdmitted, Refused> {
    admit_admin(
        s,
        authority,
        carried_guards,
        env,
        d,
        AdminTarget::Identity(t),
        received_at,
    )
}

/// (S4.7, WP-D3-07) Admits a `FolderSecurity` `Dispatch` by the same rows as [`admit_identity_mapping`]: the kind 13
/// token's target is `FolderSecurity`, its operation the target's (69-71), and the context names no bucket and no object
/// (the bucket name and the prefix are the target's, which CP-019 resolves inside the namespace only).
pub(crate) fn admit_folder_security(
    s: &mut ExecSession,
    authority: AuthoritySource<'_>,
    carried_guards: Option<[u8; 16]>,
    env: &proto::Envelope,
    d: &px::Dispatch,
    t: &px::FolderSecurityTarget,
    received_at: Instant,
) -> Result<BucketAdmitted, Refused> {
    admit_admin(
        s,
        authority,
        carried_guards,
        env,
        d,
        AdminTarget::Folder(t),
        received_at,
    )
}

fn admit_admin(
    s: &mut ExecSession,
    authority: AuthoritySource<'_>,
    carried_guards: Option<[u8; 16]>,
    env: &proto::Envelope,
    d: &px::Dispatch,
    t: AdminTarget<'_>,
    received_at: Instant,
) -> Result<BucketAdmitted, Refused> {
    // 0: SEAM-14 INV-AUZ-48: nothing stands in for a missing authority
    let Some(source) = authority else {
        super::release_named_grant(s, d);
        return Err(refused(
            AdmitCheck::Authority,
            RpcStatus::AuthorityUnavailable,
            md::MD_AUTHORITY_UNAVAILABLE,
            false,
        ));
    };
    let (Some(ids), Some(wire)) = (env.ids.as_ref(), env.scope.as_ref()) else {
        return Err(structure());
    };
    let scope = envelope_scope(wire).ok_or_else(structure)?;
    // 1: SEAM-08 INV-RPC-01, before anything about the scope is read
    if !s.peer.authorizes(&scope.namespace) {
        return Err(concealed(AdmitCheck::Namespace));
    }
    let target = t.target()?;
    // a: SEAM-08 INV-RPC-24, the route names this worker at its current generation
    let chosen = d
        .route
        .as_ref()
        .and_then(|r| r.chosen.as_ref())
        .ok_or_else(structure)?;
    if chosen.instance_id.as_slice() != s.local.instance.id.as_bytes()
        || chosen.generation != s.local.instance.generation.get()
    {
        return Err(stale(AdmitCheck::Route));
    }
    // c: SEAM-08 INV-RPC-24, the pinned namespace epoch is current
    let pins = d.pins.as_ref().ok_or_else(structure)?;
    let Some(live) = source.namespace(&scope) else {
        return Err(concealed(AdmitCheck::Epoch));
    };
    if pins.namespace_epoch != live.namespace_epoch.get()
        || wire.namespace_epoch != live.namespace_epoch.get()
    {
        return Err(stale(AdmitCheck::Epoch));
    }
    // b0
    let claim = ContextClaim::from_cbe_slice(&d.context).map_err(|_| {
        refused(
            AdmitCheck::ClaimDecode,
            RpcStatus::ProtocolViolation,
            nv_stx_errors::dm::DM_MALFORMED_ENCODING,
            false,
        )
    })?;
    // b1: SEAM-14 INV-AUZ-31, the claim's operation is the one the target names
    let operation = t.operation()?;
    if claim.operation != operation {
        return Err(capability_invalid(AdmitCheck::TokenBinding));
    }
    // b: SEAM-14 §3.15 steps 1-7 against the request the envelope names
    let holder = holder_ctx(s.cap_key.as_ref(), &s.local, s.now_ns(received_at))
        .ok_or_else(|| capability_invalid(AdmitCheck::Capability))?;
    let facts = BucketRequestFacts {
        scope: &scope,
        target: &target,
        operation,
    };
    let currency = BucketCurrency {
        authority: source,
        local_admission: s.local.service.admission,
        carried_guards,
        revoked: &s.revoked,
    };
    // SEAM-14 INV-AUZ-32: verified at every process boundary, in the fixed step order
    let cap = verify_bucket_admin(&d.capability, &holder, &facts, &currency, &mut s.seen)
        .map_err(capability_refusal)?;
    if cap.header().capability_id.as_bytes().as_slice() != d.capability_id.as_slice() {
        return Err(capability_invalid(AdmitCheck::Capability));
    }
    // d: SEAM-02 INV-DM-09, a claim is re-validated and a fresh context minted, never converted
    let budget = RemainingBudget::from_millis(env.budget_ms).ok_or_else(structure)?;
    let live_authority: &dyn LiveAuthority = source;
    let ctx = authority::revalidate(
        &claim,
        &s.peer,
        live_authority,
        &s.local.service,
        Deadline::from_wire(budget, received_at),
    )
    .map_err(revalidate_refusal)?;
    // d2: SEAM-08 INV-RPC-01, the context is the envelope's; a create names no bucket and no object
    let bucket_ok = match target {
        BucketAdminTarget::Create { .. }
        | BucketAdminTarget::CreatePrincipal
        | BucketAdminTarget::IdentityAdmin
        | BucketAdminTarget::FolderSecurity => ctx.bucket().is_none(),
        BucketAdminTarget::Delete { bucket } => ctx.bucket().map(|b| b.bucket) == Some(bucket),
    };
    if *ctx.scope() != scope
        || ctx.request_id().as_bytes().as_slice() != ids.request_id.as_slice()
        || !bucket_ok
        || ctx.object().is_some()
    {
        return Err(concealed(AdmitCheck::ContextBinding));
    }
    let profile = ctx.profile();
    if profile.profile_id.as_bytes().as_slice() != wire.profile_id.as_slice()
        || profile.profile_version.get() != wire.profile_version
        || ctx.policy_generation().get() != wire.policy_generation
        || u32::from(ctx.storage_format().0) != wire.storage_format_version
        || ctx.fencing().namespace_epoch.get() != wire.namespace_epoch
    {
        return Err(stale(AdmitCheck::ContextBinding));
    }
    // d3: SEAM-14 INV-AUZ-31, the token's binding names this context
    let binding = &cap.body().binding;
    let bound = binding.scope == *ctx.scope()
        && binding.operation == ctx.operation()
        && binding.worker == s.local.service.issuer
        && binding.policy == ctx.policy_generation()
        && cap.body().principal == ctx.principal().principal;
    if !bound {
        return Err(capability_invalid(AdmitCheck::TokenBinding));
    }
    // e: SEAM-08 INV-RPC-09, the grant is consumed last, so no refusal above spends one; a bucket op pays from Write
    let request_id = id16(&ids.request_id).ok_or_else(structure)?;
    let credit = d
        .credit
        .as_ref()
        .and_then(|c| c.kind.as_ref())
        .ok_or_else(structure)?;
    let what = GrantFor {
        scope,
        class: CreditClass::Write,
        request_id,
        route_attempt: ids.route_attempt,
    };
    let Some(grant) = s.session.and_then(|session| match credit {
        px::credit_ref::Kind::GrantId(g) => {
            GrantSlot::redeem(&s.credits, session, *g, what, received_at)
        }
        // OD-RPC-15 (b), bit 12: reserved here, declined before any work
        px::credit_ref::Kind::ReserveInline(_) => {
            GrantSlot::reserve_inline(&s.credits, session, what, received_at)
        }
    }) else {
        return Err(overload(AdmitCheck::Credit));
    };
    Ok(BucketAdmitted {
        ctx,
        capability: cap,
        grant,
    })
}
