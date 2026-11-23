//! S4.18 B3a: storage's answer to an admitted `repository.get` (host method 0x0102, operation `backup.repository.get`),
//! relayed by the agent from CP-005 inside an open `namespaces.backup_policies.verify` dispatch. It reads one object of
//! the namespace's own development-loopback repository on behalf of the verified dispatch owner, under the kernel's
//! backup read mint (option (A), accepted by nv-stx for SEAM-02/05/01 and nv-stx7 for SEAM-14 on 15 November 2026).
//! A `backup-loopback` build only (S4.18 F1; `dev-gate` implies it): the kernel feature `backup-read-mint` is enabled by
//! storage's `backup-loopback` alone, and check-layers pins the mint's one call site to this file.
//!
//! In this order, each refusal before anything after it is read:
//! 1. **Request.** `target_chain` is exactly `[tenant, namespace]`; field 4 is a SEAM-02 `PrincipalContext` and field 14
//!    is not 0 (field 9 is absent on this non-mutating route); the body is `{dest_id, repository_id, key}` with unknown
//!    fields refused, `dest_id` 32 lowercase hex, `repository_id` a `RepositoryId`, and `key` a SEAM-24 §3.10.1
//!    repository-relative key (`nv_stx_backup::verify::key_kind`). Else `ERR_MALFORMED_MESSAGE`.
//! 2. **Development** (nv-stx 4): storage's own switch ([`super::backup_policy::BackupDevelopment`], F1: read for this
//!    request from the current decision); off is the same concealed `ERR_CONCEALED_NOT_FOUND` as a missing destination,
//!    before the snapshot and the mint. Then the dispatch's deadline on the kernel clock.
//! 3. **One CP-019 snapshot** (D1, D2; `nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read`): the Destination in
//!    this namespace (another namespace's `dest_id` is concealed), the policy naming the repository (bounded scan), the
//!    #2308 owner check, the Destination's profile decoded here (a `DevelopmentLoopback` the card qualifies, else
//!    concealed; the kernel's repository root byte-equal to `nv_stx_backup::destination::repository_root`), the bucket
//!    and the owner's `s3:GetObject` decision over the R4 guards. A store or evaluator failure is
//!    `AUZ_DEPENDENCY_UNAVAILABLE`, quorum loss `MD_QUORUM_UNAVAILABLE` (R3); never not-found or empty.
//! 4. **Acceptance** (R2, R4): `accept_owner_read_decision`; a deny is `AUZ_DENIED`, any other refusal
//!    `AUZ_POLICY_CHANGED`. **Mint** (nv-stx 1, (a), (b); R5): `mint_backup_read_context` over this instance's admission
//!    as verified now and the snapshot's namespace and bucket; a scope refusal is concealed, a stale generation
//!    `AUZ_POLICY_CHANGED`. The context's deadline is the dispatch's, so the authority dies with the verify (R5).
//! 5. **Read** (nv-stx 3, 5): only through `GetEngine::get` with its normal visibility (an unpublished or quarantined
//!    version is its refusal, never bytes); an object over [`dispatch::REPOSITORY_GET_MAX_REPLY_BYTES`] is
//!    `ERR_LIMIT_EXCEEDED` from the head's length, before any body byte. The answer is `200` with the bytes, no ETag, no
//!    audit reference (nothing is written).
//!
//! The owner's session restrictions (R6) are the agent's: a restricted cluster session is refused before any dispatch.

use core::str::FromStr as _;
use std::sync::Arc;

use nv_stx_auth::action::ActionId;
use nv_stx_auth::decision::AuthzTarget;
use nv_stx_backup::destination::{DestinationKind, repository_root};
use nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::{
    BackupReadAsk, BackupReadView, read_backup_target,
};
use nv_stx_cp_019_tikv_metadata::lb_adapter::{AuthzProviders, GuardStandIns, PolicyStateStore};
use nv_stx_errors::{Deadline, ErrorCode, auz, err, md};
use nv_stx_kernel::authority::{
    AcceptRefusal, BackupReadTarget, LiveAuthority, LiveNamespace, LocalService,
    accept_owner_read_decision, backup_repository_root, mint_backup_read_context,
};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_types::context::{AdmissionRef, BucketContext, RequestContext, StorageFormatVersion};
use nv_stx_types::id::{BucketId, RepositoryId, RequestId};
use nv_stx_types::name::{BucketName, ObjectKey};
use nv_stx_types::principal::PrincipalContext;
use nv_stx_types::profile::NamespaceProfileRef;
use nv_stx_types::version::PublicVersionSelector;
use nv_stx_types::{DomainError, NamespaceScope};

use super::{ProductHandler, chain_scope, deadline_of};

/// The forwarding provider admitted to name it.
pub(crate) const CP_005: &str = super::backup_policy::CP_005;

/// Storage's one read of a repository object under a minted context (module docs step 5): the exec server's
/// `GetEngine` in a product start, a fake in tests.
pub(crate) trait RepositoryRead: Send + Sync {
    /// The bytes of `key`'s current version in `bucket`, read under `ctx`, at most `max` bytes.
    ///
    /// # Errors
    /// `ERR_LIMIT_EXCEEDED` for a version longer than `max` (from its head, before any body byte); the GET's own
    /// refusal (`IO_NOT_FOUND`, `IO_NOT_RELEASED`, ...); `ERR_NOT_AVAILABLE` with no data path.
    fn read(
        &self,
        ctx: Arc<RequestContext>,
        bucket: BucketId,
        key: ObjectKey,
        max: usize,
    ) -> Result<Vec<u8>, ErrorCode>;
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GetBody {
    dest_id: String,
    repository_id: String,
    key: String,
}

/// A read's request, checked before anything is read (module docs step 1).
#[derive(Clone, Debug)]
pub(crate) struct GetInput {
    scope: NamespaceScope,
    principal: PrincipalContext,
    principal_state_generation: u64,
    dest_id: [u8; 16],
    repository: RepositoryId,
    key: String,
    request_id: RequestId,
}

impl GetInput {
    /// (S4.18 T4-1c) One of the three objects a restore's planning reads (`super::restores`), in the same form as a
    /// verify's read: the policy's own Destination and repository (CP-019's owner-checked read, never the request's;
    /// the SEAM-14 condition (1)), a key the planner built from `nv_stx_backup::verify`'s table, and the restore
    /// dispatch's request ID, which the minted context carries (nv-stx's ruling R5b: the read is the restore's).
    /// (S4.18 T4-3d) Also one restore part read (`crate::recovery_methods::stage::product`): the restore record's
    /// Destination and repository, its requester, and a request ID the kernel drew for the read.
    pub(crate) fn for_restore(
        scope: NamespaceScope,
        principal: PrincipalContext,
        principal_state_generation: u64,
        dest_id: [u8; 16],
        repository: RepositoryId,
        key: String,
        request_id: RequestId,
    ) -> Self {
        Self {
            scope,
            principal,
            principal_state_generation,
            dest_id,
            repository,
            key,
            request_id,
        }
    }
}

fn hex16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32
        || !s
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// `request`'s [`GetInput`].
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for anything module docs step 1 refuses.
fn get_input(request: &DispatchRequest) -> Result<GetInput, ErrorCode> {
    let bad = err::ERR_MALFORMED_MESSAGE;
    let scope = chain_scope(&request.target_chain).ok_or(bad)?;
    let principal = request
        .principal
        .as_ref()
        .and_then(dispatch::PrincipalContext::to_domain)
        .ok_or(bad)?;
    // SEAM-14 INV-AUZ-62: without the session's generation the owner check cannot run
    if request.principal_state_generation == 0 {
        return Err(bad);
    }
    let id = <[u8; 16]>::try_from(request.request_id.as_slice()).map_err(|_| bad)?;
    let request_id = RequestId::from_bytes(id).map_err(|_| bad)?;
    let body: GetBody = serde_json::from_slice(&request.body).map_err(|_| bad)?;
    let dest_id = hex16(&body.dest_id).ok_or(bad)?;
    let repository = RepositoryId::parse_text(&body.repository_id).map_err(|_| bad)?;
    // (SEAM-24 §3.10.1) only a key of the repository table, never a path the caller composes
    // and never a segment a path would read as navigation (the S3 key is opaque, but no such key is the table's)
    if body.key.len() > dispatch::REPOSITORY_GET_MAX_KEY_BYTES
        || !body.key.bytes().all(|c| c.is_ascii_graphic() && c != b'\\')
        || body
            .key
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
        || nv_stx_backup::verify::key_kind(&body.key).is_none()
    {
        return Err(bad);
    }
    Ok(GetInput {
        scope,
        principal,
        principal_state_generation: request.principal_state_generation,
        dest_id,
        repository,
        key: body.key,
        request_id,
    })
}

/// The live view one backup read is minted under: this instance's admission as verified for this request, and the
/// snapshot's namespace and bucket for the one scope.
pub(super) struct BackupLive {
    pub(super) local: LocalService,
    pub(super) admission: Option<AdmissionRef>,
    pub(super) scope: NamespaceScope,
    pub(super) namespace: LiveNamespace,
    pub(super) bucket: BucketContext,
}

impl LiveAuthority for BackupLive {
    fn admission(
        &self,
        service: &nv_stx_types::topology::ServiceInstanceRef,
    ) -> Option<AdmissionRef> {
        // SEAM-13 INV-ID-09: this request's own probe, never the instance's echoed admission
        (*service == self.local.issuer)
            .then_some(self.admission)
            .flatten()
    }
    fn namespace(&self, scope: &NamespaceScope) -> Option<LiveNamespace> {
        (*scope == self.scope).then_some(self.namespace)
    }
    fn endpoint(
        &self,
        _: &NamespaceScope,
        _: nv_stx_types::id::EndpointId,
    ) -> Option<nv_stx_types::generation::EndpointGeneration> {
        None
    }
    fn bucket(&self, scope: &NamespaceScope, bucket: BucketId) -> Option<BucketContext> {
        // SEAM-02 INV-DM-18: only this namespace's own bucket, as the snapshot read it
        (*scope == self.scope && bucket == self.bucket.bucket).then(|| self.bucket.clone())
    }
}

/// What the authorization steps (2-4) give the read.
pub(crate) struct Authorized {
    pub(super) ctx: Arc<RequestContext>,
    pub(super) bucket: BucketId,
    pub(super) key: ObjectKey,
}

/// The inputs of [`authorize`] beside the request.
pub(crate) struct Deps<'a, S, G> {
    pub(crate) store: &'a S,
    pub(crate) stand_ins: &'a G,
    pub(crate) providers: Option<&'a AuthzProviders>,
    pub(crate) local: &'a LocalService,
    /// This instance's admission as verified now (`None`: refused).
    pub(crate) admission: Option<AdmissionRef>,
    pub(crate) development: bool,
}

/// The CP-019 failure as this route answers it (R3).
pub(super) fn store_code(e: &nv_stx_errors::NvStxError) -> ErrorCode {
    let c = e.code();
    if c == md::MD_QUORUM_UNAVAILABLE || c == auz::AUZ_DEPENDENCY_UNAVAILABLE {
        return c;
    }
    tracing::warn!(code = %c, "SCC repository read: the policy state did not read; refused");
    auz::AUZ_DEPENDENCY_UNAVAILABLE
}

/// The Destination's bucket and the full key, when its profile is a qualified development loopback (module docs
/// step 3); also the profile's prefix, for the mint.
fn loopback_target(
    dest: &nv_stx_metadata::records::destination::Destination,
    repository: RepositoryId,
    key: &str,
) -> Option<(BucketName, ObjectKey, String)> {
    let profile = nv_stx_backup::destination_codec::decode(&dest.backup_profile).ok()?;
    // a loopback only, this route runs only in development (SEAM-24 §3.9.1)
    if profile.kind != DestinationKind::DevelopmentLoopback || profile.check(true).is_err() {
        return None;
    }
    let root = backup_repository_root(&profile.prefix, repository);
    // the kernel's root is the one CP-005 writes under, byte for byte
    if root != repository_root(&profile, repository) {
        tracing::error!("SCC repository read: the kernel's repository root differs from SEAM-24's");
        return None;
    }
    let full = ObjectKey::from_wire_bytes(format!("{root}{key}").as_bytes()).ok()?;
    Some((profile.bucket, full, profile.prefix))
}

/// Steps 2-4 of the module docs for an already parsed request. (S4.18 T4-1c) Also the restore planner's one path to a
/// repository object (`super::restores`): the backup read mint's call site stays here alone (check-layers). (S4.18
/// T4-3d) And the restore part read's (`crate::recovery_methods::stage::product`).
///
/// # Errors
/// The registered code to answer.
pub(crate) async fn authorize<S: PolicyStateStore, G: GuardStandIns>(
    deps: &Deps<'_, S, G>,
    input: &GetInput,
    deadline: Deadline,
) -> Result<Authorized, ErrorCode> {
    let ask = BackupReadAsk {
        scope: input.scope,
        principal: input.principal.principal,
        principal_state_generation: input.principal_state_generation,
        dest_id: input.dest_id,
        repository: input.repository,
    };
    let prefix = std::cell::RefCell::new(None);
    let view = read_backup_target(deps.store, deps.stand_ins, deps.providers, &ask, |d| {
        let (bucket, key, p) = loopback_target(d, input.repository, &input.key)?;
        *prefix.borrow_mut() = Some(p);
        Some((bucket, key))
    })
    .await
    .map_err(|e| store_code(&e))?;
    let (
        Some(BackupReadView {
            namespace,
            bucket,
            key,
            guards,
            decision,
        }),
        Some(prefix),
    ) = (view, prefix.into_inner())
    else {
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    };
    let action = ActionId::from_str(nv_stx_kernel::authority::ACTION_GET_OBJECT)
        .map_err(|_| err::ERR_INTERNAL)?;
    let target = AuthzTarget::Object(bucket.bucket, key.clone());
    // SEAM-14 INV-AUZ-21: (R2, R4) the kernel accepts the owner's decision before any context exists
    let accepted = accept_owner_read_decision(
        &input.principal,
        &input.scope,
        namespace.policy_generation,
        &guards,
        &target,
        &action,
        &decision,
    )
    .map_err(|r| match r {
        AcceptRefusal::NotAllowed(_) => auz::AUZ_DENIED,
        AcceptRefusal::Malformed => err::ERR_INTERNAL,
        _ => auz::AUZ_POLICY_CHANGED,
    })?;
    let bucket_id = bucket.bucket;
    let live = BackupLive {
        local: *deps.local,
        admission: deps.admission,
        scope: input.scope,
        namespace: LiveNamespace {
            profile: NamespaceProfileRef {
                profile_id: namespace.profile_id,
                profile_version: namespace.profile_version,
                trust_class: namespace.trust_class,
            },
            policy_generation: namespace.policy_generation,
            storage_format: StorageFormatVersion(namespace.storage_format_version.get()),
            namespace_epoch: namespace.namespace_epoch,
        },
        bucket,
    };
    let ctx = mint_backup_read_context(
        &live,
        deps.local,
        BackupReadTarget {
            scope: input.scope,
            bucket: bucket_id,
            key: key.clone(),
            selector: PublicVersionSelector::Current,
            prefix: &prefix,
            repository: input.repository,
        },
        input.principal,
        &accepted,
        input.request_id,
        deadline,
    )
    .map_err(|e| match e {
        DomainError::ScopeMismatch => err::ERR_CONCEALED_NOT_FOUND,
        DomainError::StaleGeneration => auz::AUZ_POLICY_CHANGED,
        other => {
            tracing::warn!(refusal = ?other, "SCC repository read: the read context was refused");
            err::ERR_INTERNAL
        }
    })?;
    Ok(Authorized {
        ctx,
        bucket: bucket_id,
        key,
    })
}

/// The whole read for `request` (module docs), with the kernel clock `clock`: the object's bytes or the code to answer.
///
/// # Errors
/// The registered code to answer.
pub(super) async fn serve<S: PolicyStateStore, G: GuardStandIns>(
    deps: &Deps<'_, S, G>,
    request: &DispatchRequest,
    clock: std::io::Result<nv_stx_kernel_clock::KernelClockReading>,
) -> Result<Authorized, ErrorCode> {
    let input = get_input(request)?;
    // nv-stx 4: storage's own development switch; off reads like a missing destination
    if !deps.development {
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    }
    let deadline = deadline_of(request.deadline_unix_ms, clock)?;
    authorize(deps, &input, deadline).await
}

/// Reads the authorized object through `reader` (module docs step 5).
///
/// # Errors
/// The reader's code.
pub(super) fn read(reader: &dyn RepositoryRead, a: Authorized) -> Result<Vec<u8>, ErrorCode> {
    read_at_most(reader, a, dispatch::REPOSITORY_GET_MAX_REPLY_BYTES)
}

/// Reads the authorized object through `reader`, at most `max` bytes: this route's bound for [`read`], (S4.18 T4-3d) a
/// restore part read's own cap (`nv_stx_backup::restore_stage::PART_READ_MAX`) for the restore read path.
///
/// # Errors
/// The reader's code (`ERR_LIMIT_EXCEEDED` over `max`, from the head).
pub(crate) fn read_at_most(
    reader: &dyn RepositoryRead,
    a: Authorized,
    max: usize,
) -> Result<Vec<u8>, ErrorCode> {
    reader.read(a.ctx, a.bucket, a.key, max)
}

/// The dispatch answer: `200` with the bytes, or the problem document of the code.
pub(super) fn answer(result: Result<Vec<u8>, ErrorCode>, id: &[u8; 16]) -> DispatchResponse {
    match result {
        Ok(body) => DispatchResponse {
            status: 200,
            body,
            etag_revision: None,
            audit_ref: Vec::new(),
        },
        Err(code) => {
            tracing::info!(code = %code, "SCC repository read refused");
            dispatch::problem_response(code, id)
                .or_else(|| dispatch::problem_response(err::ERR_INTERNAL, id))
                .unwrap_or(DispatchResponse {
                    status: 500,
                    body: Vec::new(),
                    etag_revision: None,
                    audit_ref: Vec::new(),
                })
        }
    }
}

impl ProductHandler {
    /// (S4.18 B3a) The admitted `backup.repository.get` (module docs).
    pub(super) fn repository_get(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        let Some(reader) = self.repository.as_ref() else {
            tracing::warn!("SCC repository read: no data path here; refused");
            return answer(Err(err::ERR_DEPENDENCY_UNAVAILABLE), id);
        };
        let deps = Deps {
            store: &self.authority,
            stand_ins: &self.stand_ins,
            providers: self.authz.as_ref(),
            local: &self.local,
            // SEAM-13 INV-ID-09: expired, revoked or invalid: the kernel refuses the mint
            admission: self.own.admitted_now().ok(),
            // SEAM-19 INV-DEP-14: the current decision, read for this request; off refuses before the mint
            development: self.backup_development.on(),
        };
        let authorized = self
            .rt
            .block_on(serve(&deps, request, nv_stx_kernel_clock::read()));
        answer(authorized.and_then(|a| read(reader.as_ref(), a)), id)
    }
}

#[cfg(test)]
mod tests;
