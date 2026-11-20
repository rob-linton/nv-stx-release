//! Authorization (WP-D0-16 P5-3d-2, plan D7; P5-3d-3a, plan revisions 4-5; SEAM-14 §3.8, §3.11, §3.11.1, §3.12).
//!
//! Per object request, in order:
//! 1. `ReadPolicyState` #1, bucket-ID discovery only: it names the bucket and the three keys that need no bucket ID
//!    (`Credential(c)`, `PrincipalMirror(p)`, `TenantMirror`), a subset of #2's, so a refusal of #1 is one #2 would
//!    have given too. Nothing of its answer but the bucket ID and the namespace authority view is used.
//! 2. The object's policy stripe, `stripe_from_digest(SHA-256(stripe_hash_input(bucket_id, key)))` (SEAM-03 §3.8).
//! 3. `ReadPolicyState` #2 naming exactly `NsPolicy{stripe}`, `BucketPolicy(id)`, `Credential(c)`, `PrincipalMirror(p)`
//!    and `TenantMirror`. A bucket ID or namespace authority view that differs from #1's is `AUZ_POLICY_CHANGED`.
//! 4. One retry in total per request, whatever its cause (either read's `AUZ_SERVICE_NOT_ASSIGNED` or
//!    `MD_GUARD_KEY_UNKNOWN`, or step 3's change), redoing both reads: at most [`POLICY_READS`] calls, 2 on the happy
//!    path. A second `MD_GUARD_KEY_UNKNOWN` is the lb's own deny (`AUZ_DENIED`), never the MD code.
//! 5. A bucket absent in either read is `ERR_CONCEALED_NOT_FOUND`, the same answer whichever read finds it.
//! 6. `Credential(c)` read at another generation than the evidence's, either direction: `AUZ_POLICY_CHANGED`.
//! 7. The credential restriction (binding check 6), before any evaluator.
//! 8. The kernel facts (the evidence, the verified grant, #2's view), `S3AuthorityInput::bind`, the snapshot of #2's
//!    Present pairs, the evaluator the namespace's persisted selection names, and `accept_decision`.
//!
//! Only #2's answer reaches the decision and the accepted set.

use std::str::FromStr as _;
use std::sync::Arc;

use nv_stx_auth::decision::{
    AuthorizationEvaluator, AuthzRequest, AuthzTarget, ChoiceError, EvaluatorChoice,
    PolicySnapshot, RoleGrants, choose_evaluator, resolve_evaluator,
};
use nv_stx_auth::rbac;
use nv_stx_errors::{ErrorCode, auz, dep, err, md, s3 as s3_codes};
use nv_stx_kernel::authority::{
    AcceptRefusal, AcceptedDecision, AuthorityRefusal, CheckedPolicyFacts, CredentialFacts,
    EndpointFacts, PolicyViewParts, S3AuthorityInput, S3EvidenceFacts, accept_decision,
};
use nv_stx_metadata::authority::{stripe_from_digest, stripe_hash_input};
use nv_stx_metadata::lb_adapter::{
    EvaluatedSelection, FolderChain, FolderRead, GuardRead, ListedBucket, PolicyStateAnswer,
    ReadPolicyState,
};
use nv_stx_s3::op::{S3OperationId, VerifiedRequestEvidence};
use nv_stx_s3::sigv4::{CredentialRestrictionView, EndpointBindingRef};
use nv_stx_types::context::StorageFormatVersion;
use nv_stx_types::id::{BucketId, ClusterId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::profile::NamespaceProfileRef;
use nv_stx_types::{
    ActionId, Cbe as _, CredentialRef, NamespaceScope, PolicyGuardKey, PolicyGuardSet,
    PublicVersionId, PublicVersionSelector,
};

use super::authn::GrantFacts;
use crate::meta::{MetaClient, MetaHeader};

/// The SEAM-14 action of a served operation; `None` for any other (the op gate refused it before this point).
pub(crate) fn action_of(op: S3OperationId) -> Option<&'static str> {
    match op {
        // a HEAD reads what a GET reads, so it is the same action (AWS: HeadObject needs s3:GetObject)
        S3OperationId::GetObject | S3OperationId::HeadObject => Some("s3:GetObject"),
        // S4.6 (AWS): its own action on the object, which the owner holds (`OWNER_OBJECT_ACTIONS`)
        S3OperationId::GetObjectTagging => Some("s3:GetObjectTagging"),
        // S4.6 slice 2 (AWS): each its own action on the object, which the owner holds (`OWNER_OBJECT_ACTIONS`)
        S3OperationId::PutObjectTagging => Some("s3:PutObjectTagging"),
        S3OperationId::DeleteObjectTagging => Some("s3:DeleteObjectTagging"),
        // S4.6 Object Lock slice 1 (AWS): each its own action, which the owner holds (`OWNER_OBJECT_ACTIONS`); a
        // tagging grant never authorizes a hold (the SEAM-14 owner's condition 4)
        S3OperationId::PutObjectLegalHold => Some("s3:PutObjectLegalHold"),
        S3OperationId::GetObjectLegalHold => Some("s3:GetObjectLegalHold"),
        // S4.6 Object Lock slice 2 (AWS): likewise, the owner's (the SEAM-14 owner's Q1 OK); the GOVERNANCE bypass is a
        // second decision (`governance_bypass_allowed`), never this action
        S3OperationId::PutObjectRetention => Some("s3:PutObjectRetention"),
        S3OperationId::GetObjectRetention => Some("s3:GetObjectRetention"),
        S3OperationId::PutObject => Some("s3:PutObject"),
        // HeadBucket and GetBucketLocation are authorized as s3:ListBucket on the bucket (SEAM-14 §3.10 S3 action map)
        S3OperationId::ListObjectsV2
        | S3OperationId::ListObjects
        | S3OperationId::HeadBucket
        | S3OperationId::GetBucketLocation => Some("s3:ListBucket"),
        // WP-D3-02 (SEAM-14 §3.10 row 6, AWS): on the bucket target (`OwnerOnlyEvaluator::OWNER_BUCKET_ACTIONS`)
        S3OperationId::GetBucketVersioning => Some("s3:GetBucketVersioning"),
        // S4.6 slice 1 (SEAM-14 §3.10, AWS): likewise, the bucket's owner only; the provider then decides the change
        S3OperationId::PutBucketVersioning => Some("s3:PutBucketVersioning"),
        // S4.6 Object Lock slice 2 (AWS action names): on the bucket target, the bucket's owner only
        // (`OwnerOnlyEvaluator::OWNER_BUCKET_ACTIONS`); the provider then decides the change on storage. Their rows
        // in SEAM-14 §3.10 are owed in nv-stx's docs PR
        S3OperationId::PutObjectLockConfiguration => Some("s3:PutBucketObjectLockConfiguration"),
        S3OperationId::GetObjectLockConfiguration => Some("s3:GetBucketObjectLockConfiguration"),
        S3OperationId::DeleteObject => Some("s3:DeleteObject"),
        // per SEAM-14 §3.11.1 rule 3, evaluated per candidate bucket, never once for the namespace
        S3OperationId::ListBuckets => Some("s3:ListBuckets"),
        // SEAM-14 OD-AUZ-30: on the namespace target, allowed only for the namespace owner (§3.11.1)
        S3OperationId::CreateBucket => Some("s3:CreateBucket"),
        // S1.14 task 3 (pilot, SEAM-14 OD-AUZ-30): an nv-stx action, on the namespace target, for its owner alone
        // (`OwnerOnlyEvaluator::OWNER_NAMESPACE_ACTIONS`); its SEAM-14 §3.10 row is owed in nv-stx's docs PR
        S3OperationId::CreateTenantPrincipal => Some("nvstx:CreateTenantPrincipal"),
        // S4.7 (XO ruling (d)): the namespace's identity mappings (the SEAM-14 §3.14 SID realm), nv-stx actions on the
        // namespace target (`OwnerOnlyEvaluator::OWNER_NAMESPACE_ACTIONS`); their SEAM-14 §3.10 rows are owed in nv-stx's
        // docs PR
        S3OperationId::PutIdentityMapping => Some("nvstx:PutIdentityMapping"),
        S3OperationId::GetIdentityMapping => Some("nvstx:GetIdentityMapping"),
        S3OperationId::DeleteIdentityMapping => Some("nvstx:DeleteIdentityMapping"),
        S3OperationId::ListIdentityMappings => Some("nvstx:ListIdentityMappings"),
        // S4.7 (WP-D3-07): a bucket folder's security descriptor (SEAM-03 0x40/0x41), nv-stx actions on the namespace
        // target (`OwnerOnlyEvaluator::OWNER_NAMESPACE_ACTIONS`); their SEAM-14 §3.10 rows are owed in nv-stx's docs PR
        S3OperationId::PutFolderSecurity => Some("nvstx:PutFolderSecurity"),
        S3OperationId::GetFolderSecurity => Some("nvstx:GetFolderSecurity"),
        S3OperationId::DeleteFolderSecurity => Some("nvstx:DeleteFolderSecurity"),
        // SEAM-14 INV-AUZ-62: on the bucket target, allowed only for the bucket's owner (§3.11.1 closed list)
        S3OperationId::DeleteBucket => Some("s3:DeleteBucket"),
        // pilot multipart (AWS): the upload, its parts and its completion are s3:PutObject; an abort its own action
        S3OperationId::CreateMultipartUpload
        | S3OperationId::UploadPart
        | S3OperationId::CompleteMultipartUpload => Some("s3:PutObject"),
        S3OperationId::AbortMultipartUpload => Some("s3:AbortMultipartUpload"),
        // pilot multipart listing (AWS): the bucket's uploads, and one upload's parts on its object
        S3OperationId::ListMultipartUploads => Some("s3:ListBucketMultipartUploads"),
        S3OperationId::ListParts => Some("s3:ListMultipartUploadParts"),
        // WP-D3-02 task 7 (AWS): on the bucket target (`OwnerOnlyEvaluator::OWNER_BUCKET_ACTIONS`)
        S3OperationId::ListObjectVersions => Some("s3:ListBucketVersions"),
        // WP-D0-17 PR-2: on the bucket target, decided by the bucket's owner alone (CP-018 `POLICY_ACTIONS`)
        S3OperationId::PutBucketPolicy => Some("s3:PutBucketPolicy"),
        S3OperationId::GetBucketPolicy => Some("s3:GetBucketPolicy"),
        S3OperationId::DeleteBucketPolicy => Some("s3:DeleteBucketPolicy"),
        // WP-D2-05 task 2 PR-2 (pilot, SEAM-14 §3.16): nv-stx actions on the bucket target, for its owner alone
        // (`OwnerOnlyEvaluator::OWNER_BUCKET_ACTIONS`); their SEAM-14 §3.10 rows are owed in nv-stx's docs PR
        S3OperationId::CreateDestinationGrant => Some("nvstx:CreateDestinationGrant"),
        S3OperationId::RevokeDestinationGrant => Some("nvstx:RevokeDestinationGrant"),
        // S4.6 writer locks (SEAM-14 names, s46-locks-nvstx7-ok): on the object target, which the bucket owner holds
        // as it holds s3:PutObject (`OWNER_OBJECT_ACTIONS`), reconcile included (slice 3)
        S3OperationId::WriterLockAcquire => Some("nvstx:WriterLockAcquire"),
        S3OperationId::WriterLockHeartbeat => Some("nvstx:WriterLockHeartbeat"),
        S3OperationId::WriterLockRelease => Some("nvstx:WriterLockRelease"),
        S3OperationId::WriterLockReconcile => Some("nvstx:WriterLockReconcile"),
        // slice 3, the SEAM-14 owner's ruling: the administrative override; the owner-only evaluator denies it for
        // everyone (CT-AUZ-64), so it is served only where a selected evaluator grants it
        S3OperationId::WriterLockBreak => Some("nvstx:WriterLockBreak"),
        // Slice 1 of SEAM-21 (pilot): nv-stx actions on the bucket target, for its owner alone
        // (`OwnerOnlyEvaluator::OWNER_BUCKET_ACTIONS`); their SEAM-14 §3.10 rows are owed in nv-stx's docs PR
        S3OperationId::GetBucketLimits => Some("nvstx:GetBucketLimits"),
        S3OperationId::PutBucketLimits => Some("nvstx:PutBucketLimits"),
        _ => None,
    }
}

/// The action a request is decided on: [`action_of`] its operation, except that a GetObject or HeadObject naming a
/// version (`versionId`, `null` included: the SEAM-07 owner's condition 6, 10 November 2026) reads it as
/// `s3:GetObjectVersion`, as AWS evaluates it (`OwnerOnlyEvaluator::OWNER_OBJECT_ACTIONS` holds it), never as the
/// current version's `s3:GetObject`, so a policy or restriction granting only `s3:GetObject` does not reach older
/// versions.
pub(crate) fn action_for(op: S3OperationId, version_selected: bool) -> Option<&'static str> {
    match op {
        S3OperationId::GetObject | S3OperationId::HeadObject if version_selected => {
            Some("s3:GetObjectVersion")
        }
        // S4.6 slice 3c: a DELETE naming a version removes it permanently, so it is `s3:DeleteObjectVersion` (AWS;
        // `OWNER_OBJECT_ACTIONS` holds it), never the key DELETE's `s3:DeleteObject`, which only hides the current
        // version behind a marker in a versioned bucket
        S3OperationId::DeleteObject if version_selected => Some("s3:DeleteObjectVersion"),
        op => action_of(op),
    }
}

/// A bucket-policy operation (WP-D0-17 PR-2): served only where the namespace selects an authorization provider.
pub(crate) fn policy_op(op: S3OperationId) -> bool {
    matches!(
        op,
        S3OperationId::PutBucketPolicy
            | S3OperationId::GetBucketPolicy
            | S3OperationId::DeleteBucketPolicy
    )
}

/// A served operation on the bucket itself (no key, `AuthzTarget::Bucket`), as against one on an object.
pub(crate) fn bucket_op(op: S3OperationId) -> bool {
    matches!(
        op,
        S3OperationId::ListObjectsV2
            | S3OperationId::ListObjects
            | S3OperationId::HeadBucket
            | S3OperationId::GetBucketLocation
            | S3OperationId::GetBucketVersioning
            | S3OperationId::PutBucketVersioning
            | S3OperationId::DeleteBucket
            | S3OperationId::ListMultipartUploads
            | S3OperationId::ListObjectVersions
            | S3OperationId::PutBucketPolicy
            | S3OperationId::GetBucketPolicy
            | S3OperationId::DeleteBucketPolicy
            | S3OperationId::CreateDestinationGrant
            | S3OperationId::RevokeDestinationGrant
            | S3OperationId::GetBucketLimits
            | S3OperationId::PutBucketLimits
            | S3OperationId::PutObjectLockConfiguration
            | S3OperationId::GetObjectLockConfiguration
    )
}

/// Read #1's keys: the three of read #2's that need no bucket ID.
fn discovery_keys(ev: &VerifiedRequestEvidence) -> Vec<PolicyGuardKey> {
    vec![
        PolicyGuardKey::Credential {
            credential: ev.credential,
        },
        PolicyGuardKey::PrincipalMirror {
            principal: ev.principal,
        },
        PolicyGuardKey::TenantMirror,
    ]
}

/// Read #2's keys (SEAM-14 §3.12, plan revision 4 G3): exactly the object's namespace policy stripe, the bucket's
/// policy guard, the credential, the principal's and the tenant's namespace mirrors. Every one a data-plane kind
/// (SEAM-03 §3.16), five of at most 32.
pub(crate) fn decision_keys(
    ev: &VerifiedRequestEvidence,
    bucket: BucketId,
    stripe: u16,
) -> Vec<PolicyGuardKey> {
    vec![
        PolicyGuardKey::NsPolicy { stripe },
        PolicyGuardKey::BucketPolicy { bucket },
        PolicyGuardKey::Credential {
            credential: ev.credential,
        },
        PolicyGuardKey::PrincipalMirror {
            principal: ev.principal,
        },
        PolicyGuardKey::TenantMirror,
    ]
}

/// The object's policy stripe (SEAM-03 §3.8): SEAM-03's input and reduction, the SHA-256 here (aws-lc-rs, which every
/// build of this module has: the pipeline exists only with `bed-file-identity`, which enables it).
pub(crate) fn stripe_of(bucket: &BucketId, key: &[u8]) -> u16 {
    // SEAM-03 INV-MD-16 OD-MD-07: the stripe a publication of this key locks is the one the decision binds
    let input = stripe_hash_input(bucket.as_bytes(), key);
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &input);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    stripe_from_digest(&out)
}

/// The `ReadPolicyState` calls one request may make (plan revision 4 G3 condition 5): at most 4, 2 on the happy path
/// (1 for a PutObject whose bucket hint holds, [`read_policy_state_hinted`]).
pub(crate) const POLICY_READS: usize = 4;
/// The reads of one attempt: discovery, then decision.
const READS_PER_ATTEMPT: usize = 2;
/// The attempts of one request: the first, and one retry in total, whatever its cause, each redoing both reads.
pub(crate) const ATTEMPTS: usize = POLICY_READS / READS_PER_ATTEMPT;

/// Why one attempt failed.
enum Failed {
    /// Retried once: `AUZ_SERVICE_NOT_ASSIGNED`, `MD_GUARD_KEY_UNKNOWN`, or a bucket ID or namespace authority view
    /// changed between the reads (`AUZ_POLICY_CHANGED`).
    Retry(ErrorCode),
    /// Never retried: the request is answered with this code.
    Final(ErrorCode),
}

/// One `ReadPolicyState`, its failure classified.
async fn read(
    meta: &MetaClient,
    header: &MetaHeader,
    req: &ReadPolicyState,
    which: u8,
) -> Result<PolicyStateAnswer, Failed> {
    meta.read_policy_state(header, req).await.map_err(|e| {
        let code = e.policy_code();
        tracing::debug!(
            read = which,
            err.code = code.name(),
            class = e.class(),
            "ReadPolicyState failed"
        );
        // SEAM-03 OD-MD-23: only these two codes are retried (the §6 MD_GUARD_KEY_UNKNOWN row's refresh; the XO order
        // of 3 November 2026 for AUZ_SERVICE_NOT_ASSIGNED), never any other
        if code == auz::AUZ_SERVICE_NOT_ASSIGNED || code == md::MD_GUARD_KEY_UNKNOWN {
            Failed::Retry(code)
        } else {
            Failed::Final(code)
        }
    })
}

/// (S4.7) What read #2 asks beside its guard keys: a GetObject's, HeadObject's or copy source's candidate folder chain,
/// and (S4.7 task 3, "owner-at-GET") the version it reads, whose owner resolves `CREATOR OWNER`. The default asks
/// nothing (every other read, whose read set is then exactly the one before S4.7).
#[derive(Debug, Clone, Default)]
pub(crate) struct FolderAsk {
    /// The key's candidate folder chain (`FolderChain::of`), shortest first; empty when the key has none or too many.
    pub(crate) chain: FolderChain,
    /// The explicit `versionId` (`None`: the current version), sent only beside a non-empty chain.
    pub(crate) version_id: Option<PublicVersionId>,
    /// Whether the request's version is known: false for a `versionId` CP-021 refuses (the request is refused 400 by
    /// its normalization later), so its owner answer is never used (the owner is unknown, never a guess).
    pub(crate) version_known: bool,
}

impl FolderAsk {
    /// The ask of every read that names no folder, shared: a borrowed default held across a read would add the
    /// value itself to that future (DeleteObjects' per-entry future sits at the `large_futures` bound).
    pub(crate) fn none() -> &'static FolderAsk {
        static NONE: std::sync::OnceLock<FolderAsk> = std::sync::OnceLock::new();
        NONE.get_or_init(FolderAsk::default)
    }

    /// (S4.7 task 3) The `versionId` SEAM-03 field 8 carries for `selector`: none for the current version.
    pub(crate) fn version_of(selector: PublicVersionSelector) -> Option<PublicVersionId> {
        match selector {
            PublicVersionSelector::Current => None,
            PublicVersionSelector::Null => Some(PublicVersionId::Null),
            PublicVersionSelector::Id(t) => Some(PublicVersionId::Versioned(t)),
        }
    }

    /// The version field 8 carries: none without a chain (SEAM-03 refuses a version alone, and no owner is read then).
    fn version_sent(&self) -> Option<PublicVersionId> {
        self.version_id.filter(|_| !self.chain.is_empty())
    }
}

/// (S4.7 task 3) The folder ask of object `key` read at `version` (`Err`: a `versionId` CP-021 refuses), and whether
/// the key has more candidate folders than one read names (as [`folder_chain_of`]).
pub(crate) fn folder_ask_of<E>(
    key: &[u8],
    version: Result<Option<PublicVersionId>, E>,
) -> (FolderAsk, bool) {
    let (chain, too_long) = folder_chain_of(key);
    let version_known = version.is_ok();
    let ask = FolderAsk {
        chain,
        version_id: version.ok().flatten(),
        version_known,
    };
    (ask, too_long)
}

/// One attempt: read #1, the stripe, read #2, the comparison. `Ok(None)`: the bucket is absent in this namespace.
/// `folders` (S4.7): the key's candidate folder chain and version, sent on read #2 only (a GetObject, a HeadObject or a
/// copy's source read; empty for every other request, whose read set is then exactly today's).
async fn attempt(
    meta: &MetaClient,
    header: &MetaHeader,
    ev: &VerifiedRequestEvidence,
    bucket: &[u8],
    key: Option<&[u8]>,
    folders: &FolderAsk,
) -> Result<Option<PolicyStateAnswer>, Failed> {
    let request = |guard_keys, folders: &FolderAsk| ReadPolicyState {
        endpoint: ev.endpoint,
        endpoint_generation: ev.endpoint_generation,
        credential: CredentialRef {
            id: ev.credential,
            generation: ev.credential_generation,
        },
        guard_keys,
        bucket: Some(bucket.to_vec()),
        folder_chain: folders.chain.clone(),
        version_id: folders.version_sent(),
    };
    let first = read(
        meta,
        header,
        &request(discovery_keys(ev), FolderAsk::none()),
        1,
    )
    .await?;
    // SEAM-07 INV-S3-14: absent in this namespace, byte for byte as a bucket that exists nowhere
    let Some(found) = first.bucket.as_ref().map(|b| b.bucket) else {
        return Ok(None);
    };
    // Per SEAM-14 §3.12, every NsPolicy stripe carries the one generation; only a publication needs its key's stripe (its
    // write set conflicts there), so a bucket operation (LIST, no key, no write set) binds stripe 0, the one CP-019 reads
    let stripe = key.map_or(0, |k| stripe_of(&found, k));
    // (S4.7 folder ACL slice C) a listing's container ask goes only to a bucket read #1 answered with folders: a bucket
    // that never had one is read exactly as before slice C (no chain, no field 9)
    let container = folders.chain.is_container();
    let ask = if container && !first.bucket_has_folders {
        FolderAsk::none()
    } else {
        folders
    };
    let req2 = request(decision_keys(ev, found, stripe), ask);
    let second = read(meta, header, &req2, 2).await?;
    let Some(answered) = second.bucket.as_ref().map(|b| b.bucket) else {
        return Ok(None);
    };
    // SEAM-14 INV-AUZ-29: the decision binds the bucket the stripe was computed for; a bucket replaced or a namespace
    // view changed between the reads is re-read once (never 412), and a second change refuses
    if answered != found || second.namespace_authority != first.namespace_authority {
        tracing::debug!("the bucket or the namespace authority changed between the policy reads");
        return Err(Failed::Retry(auz::AUZ_POLICY_CHANGED));
    }
    // SEAM-14 INV-AUZ-29: (S4.7 folder ACL slice C) a bucket's first folder created between the reads: read #2 went
    // without the container ask it now needs, so the pair is re-read once, never decided without it
    if container && second.bucket_has_folders != first.bucket_has_folders {
        tracing::debug!("the bucket's folder gate changed between the policy reads of a listing");
        return Err(Failed::Retry(auz::AUZ_POLICY_CHANGED));
    }
    Ok(Some(second))
}

/// Steps 1-5: read #2's answer and request, with the one retry.
///
/// # Errors
/// `ERR_CONCEALED_NOT_FOUND` for an absent bucket; the SEAM-20 code of the last failure
/// ([`crate::meta::MetaError::policy_code`], or `AUZ_POLICY_CHANGED`), `AUZ_DENIED` when that is `MD_GUARD_KEY_UNKNOWN`
/// (SEAM-03 §6: not client-facing).
pub(crate) async fn read_policy_state(
    meta: &MetaClient,
    header: &MetaHeader,
    ev: &VerifiedRequestEvidence,
    bucket: &[u8],
    key: Option<&[u8]>,
    folders: &FolderAsk,
) -> Result<PolicyStateAnswer, ErrorCode> {
    let mut last = err::ERR_INTERNAL;
    for _ in 0..ATTEMPTS {
        // SEAM-14 INV-AUZ-62 OD-AUZ-19: one retry in total, whatever its cause, never unbounded
        match attempt(meta, header, ev, bucket, key, folders).await {
            Ok(Some(read)) => return Ok(read),
            Ok(None) => return Err(err::ERR_CONCEALED_NOT_FOUND),
            Err(Failed::Final(code)) => return Err(client_code(code)),
            Err(Failed::Retry(code)) => last = code,
        }
    }
    Err(client_code(last))
}

/// The most (endpoint, credential, bucket) slots [`BucketHints`] holds; a full store is emptied before the next insert.
const BUCKET_HINT_SLOTS: usize = 1_024;

/// The bucket ID read #1 last answered per [`slot_key`], so that a later PutObject can skip read #1 (D37 item C: two
/// `ReadPolicyState` round trips were 5.7 of the lb's 6.9 ms at 1 MiB PUT c1). A hint is never authority: it only
/// chooses read #2's keys, and the hinted read decides only when its own answer names the same bucket
/// ([`read_policy_state_hinted`]). Nothing a decision binds comes from here, so there is no staleness to bound.
#[derive(Default)]
pub(crate) struct BucketHints {
    ids: std::sync::Mutex<std::collections::HashMap<SlotKey, BucketId>>,
}

impl std::fmt::Debug for BucketHints {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BucketHints")
    }
}

impl BucketHints {
    fn ids(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<SlotKey, BucketId>> {
        self.ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn get(&self, k: &SlotKey) -> Option<BucketId> {
        self.ids().get(k).copied()
    }

    fn put(&self, k: SlotKey, id: BucketId) {
        let mut ids = self.ids();
        if !ids.contains_key(&k) && ids.len() >= BUCKET_HINT_SLOTS {
            ids.clear();
        }
        ids.insert(k, id);
    }

    fn forget(&self, k: &SlotKey) {
        self.ids().remove(k);
    }
}

/// Steps 1-5 as [`read_policy_state`], with read #1 skipped when `hints` holds the bucket's ID: one `ReadPolicyState`
/// of read #2's keys for that ID. Its answer decides only if it names that same bucket, so it is exactly read #2 of
/// an attempt whose read #1 answered the hint, in one snapshot (SEAM-14 INV-AUZ-29; SEAM-14 §3.12's one read). Any
/// other outcome (another bucket, no bucket, any failure: a stale hint's keys may be refused as `MD_GUARD_KEY_UNKNOWN`
/// or malformed, which must never become the answer) drops the hint, and the request takes one full attempt, its one
/// retry (INV-AUZ-62 OD-AUZ-19): at most 3 reads, within [`POLICY_READS`]. Without a hint, [`read_policy_state`],
/// whose answered bucket becomes the hint.
///
/// # Errors
/// As [`read_policy_state`].
pub(crate) async fn read_policy_state_hinted(
    hints: &BucketHints,
    meta: &MetaClient,
    header: &MetaHeader,
    ev: &VerifiedRequestEvidence,
    bucket: &[u8],
    key: Option<&[u8]>,
    folders: &FolderAsk,
) -> Result<PolicyStateAnswer, ErrorCode> {
    let slot = slot_key(ev, bucket);
    let Some(id) = hints.get(&slot) else {
        let answer = read_policy_state(meta, header, ev, bucket, key, folders).await?;
        if let Some(b) = answer.bucket.as_ref() {
            hints.put(slot, b.bucket);
        }
        return Ok(answer);
    };
    if let Some(answer) = read_known(meta, header, ev, bucket, id, key, folders).await {
        return Ok(answer);
    }
    tracing::debug!("the bucket hint did not hold: one full attempt");
    hints.forget(&slot);
    match attempt(meta, header, ev, bucket, key, folders).await {
        Ok(Some(answer)) => {
            if let Some(b) = answer.bucket.as_ref() {
                hints.put(slot, b.bucket);
            }
            Ok(answer)
        }
        Ok(None) => Err(err::ERR_CONCEALED_NOT_FOUND),
        Err(Failed::Final(code) | Failed::Retry(code)) => Err(client_code(code)),
    }
}

/// One `ReadPolicyState` of read #2's keys for bucket ID `id`, already known for `bucket` (a hint, or a cached slot's):
/// its answer only when it names that same bucket, so it is exactly read #2 of an attempt whose read #1 answered `id`.
/// `None` for any other outcome (another bucket, no bucket, any failure), which never becomes an answer.
async fn read_known(
    meta: &MetaClient,
    header: &MetaHeader,
    ev: &VerifiedRequestEvidence,
    bucket: &[u8],
    id: BucketId,
    key: Option<&[u8]>,
    folders: &FolderAsk,
) -> Option<PolicyStateAnswer> {
    let stripe = key.map_or(0, |k| stripe_of(&id, k));
    let req = ReadPolicyState {
        endpoint: ev.endpoint,
        endpoint_generation: ev.endpoint_generation,
        credential: CredentialRef {
            id: ev.credential,
            generation: ev.credential_generation,
        },
        guard_keys: decision_keys(ev, id, stripe),
        bucket: Some(bucket.to_vec()),
        folder_chain: folders.chain.clone(),
        version_id: folders.version_sent(),
    };
    // SEAM-14 INV-AUZ-29: the known ID decides nothing; only an answer naming that bucket is read #2's answer
    read(meta, header, &req, 2)
        .await
        .ok()
        .filter(|answer| answer.bucket.as_ref().map(|b| b.bucket) == Some(id))
}

/// How long a read #2 answer may decide later GetObject, HeadObject and PutObject requests. Freshness never rests on
/// this bound. A GET's or HEAD's ResolveRead carries the decision's policy generation and accepted guards, CP-019
/// rereads them in the snapshot it resolves from, and a moved one is `AUZ_POLICY_CHANGED` (SEAM-03 §3.16 item (f)).
/// A PUT's `Dispatch` carries the same, and storage step 6 rereads every pair in the snapshot it admits the PUT from
/// (SEAM-14 §3.15 holder step 6 item 2; #1159), refusing a moved one `AUZ_STALE_GENERATION` before `Accepted`. Either
/// refusal evicts the entry ([`PolicyCache::evict`]). The bound only ages out answers no request disproves.
///
/// Each object policy stripe's answer ages on its own clock (R4 attribution row 2a: one clock per slot expired all 16
/// stripes together every 2 s, and the next 16 GETs each paid two reads, 7.25 ms). An answer read at `read_at` is
/// served until `read_at + ` [`entry_lifetime`]`(stripe)`, a lifetime of at least 3/4 of this bound and never more
/// (the jitter spreads a slot's stripes apart), and never at or after `read_at + POLICY_CACHE_TTL`. A hit past half
/// of the bound starts one background read of the same request facts, which replaces the answer when it succeeds.
pub(crate) const POLICY_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(2);
/// The most (endpoint, credential, bucket) slots the cache holds; a full cache is emptied before the next insert.
const POLICY_CACHE_SLOTS: usize = 1_024;
/// The jitter's step count: stripe `s` loses `(s % 16) / 64` of [`POLICY_CACHE_TTL`], so at most 15/64, under 1/4.
const JITTER_STEPS: u32 = 64;

/// How long the answer for object policy stripe `stripe` may be served after it was read: [`POLICY_CACHE_TTL`] less a
/// jitter in [0, TTL/4) derived from the stripe alone (deterministic, so a test needs no RNG). The 16 stripes of one
/// slot get 16 distinct lifetimes, from TTL down to TTL - 15/64 TTL.
pub(crate) fn entry_lifetime(stripe: u16) -> std::time::Duration {
    let jitter = POLICY_CACHE_TTL
        .checked_div(JITTER_STEPS)
        .and_then(|step| step.checked_mul(u32::from(stripe % 16)))
        .unwrap_or_default();
    POLICY_CACHE_TTL.saturating_sub(jitter)
}

/// (endpoint, its generation, credential, its generation, bucket name): every input of read #2 but the object's
/// stripe, which needs the bucket ID the slot holds.
pub(crate) type SlotKey = ([u8; 16], u64, [u8; 16], u64, Vec<u8>);

/// One stripe's read #2 answer, on its own clock.
struct Entry {
    stripe: u16,
    answer: PolicyStateAnswer,
    /// When the read that produced `answer` started (a refresh's: when it was started).
    read_at: std::time::Instant,
    /// `read_at + entry_lifetime(stripe)`: never served at or after it.
    expires_at: std::time::Instant,
    /// A background refresh of this entry is running; no other is started.
    refreshing: bool,
}

impl Entry {
    fn new(stripe: u16, answer: PolicyStateAnswer, read_at: std::time::Instant) -> Entry {
        // an unrepresentable expiry (never on a real clock) is the read itself: never served
        let expires_at = read_at
            .checked_add(entry_lifetime(stripe))
            .unwrap_or(read_at);
        Entry {
            stripe,
            answer,
            read_at,
            expires_at,
            refreshing: false,
        }
    }

    /// Past half of [`POLICY_CACHE_TTL`] at `now`: a hit starts a refresh.
    fn half_life(&self, now: std::time::Instant) -> bool {
        now.saturating_duration_since(self.read_at) >= POLICY_CACHE_TTL / 2
    }
}

struct Slot {
    bucket: BucketId,
    /// This slot's incarnation, unique in the cache: a refresh started under another one never lands.
    epoch: u64,
    /// Read #2's answer per object policy stripe (at most `NS_POLICY_STRIPES`).
    by_stripe: Vec<Entry>,
}

#[derive(Default)]
struct Slots {
    map: std::collections::HashMap<SlotKey, Slot>,
    /// The last epoch handed out; never reset, also not when the cache is emptied.
    epochs: u64,
}

impl Slots {
    fn new_slot(&mut self, bucket: BucketId) -> Slot {
        self.epochs = self.epochs.wrapping_add(1);
        Slot {
            bucket,
            epoch: self.epochs,
            by_stripe: Vec::new(),
        }
    }
}

/// A claimed background refresh of one stripe's entry ([`PolicyCache::lookup`]). It lands only on the very entry it was
/// claimed for: the same slot incarnation (no `evict`, `forget`, emptying or replaced bucket since), the same read, its
/// flag still set ([`PolicyCache::refreshed`]).
#[derive(Debug)]
pub(crate) struct Refresh {
    slot: SlotKey,
    bucket: BucketId,
    epoch: u64,
    stripe: u16,
    /// The refreshed entry's `read_at`.
    of: std::time::Instant,
    /// When the refresh started: the new answer's `read_at`.
    started: std::time::Instant,
}

/// The lb's cache of read #2 answers for GetObject, HeadObject and (D37 item C (b) step 2) PutObject (D37: two of a
/// small GET's three C2 calls, a PUT's one, and the storage META sessions' load). Only those operations use it,
/// because only for them is the decision's generation and every guard rechecked fail-closed in the same request:
/// a GET's or HEAD's by its ResolveRead, a PUT's by storage step 6 before `Accepted` (see [`POLICY_CACHE_TTL`]).
/// Every other operation reads the policy state each time. The decision itself (evaluator, restriction, acceptance)
/// still runs per request.
///
/// Each (slot, stripe) entry expires on its own ([`entry_lifetime`]); an expired one is dropped alone, never its slot.
/// A hit past half of [`POLICY_CACHE_TTL`] claims at most one background refresh per entry ([`Refresh`]); the request
/// is decided from the cached answer, the refresh serves nothing, and a refresh that fails or never lands leaves the
/// entry to expire as it would have. A slot that `evict`, `forget` or emptying removed, or a replaced bucket, takes its
/// in-flight refreshes with it: they never reinsert the old state.
#[derive(Default)]
pub(crate) struct PolicyCache {
    slots: Arc<std::sync::Mutex<Slots>>,
}

impl std::fmt::Debug for PolicyCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PolicyCache")
    }
}

/// The slot of `bucket` under `ev`'s endpoint and credential.
pub(crate) fn slot_key(ev: &VerifiedRequestEvidence, bucket: &[u8]) -> SlotKey {
    (
        *ev.endpoint.as_bytes(),
        ev.endpoint_generation.get(),
        *ev.credential.as_bytes(),
        ev.credential_generation.get(),
        bucket.to_vec(),
    )
}

impl PolicyCache {
    fn slots(&self) -> std::sync::MutexGuard<'_, Slots> {
        self.slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The same cache, for a background refresh to land in.
    fn shared(&self) -> PolicyCache {
        PolicyCache {
            slots: Arc::clone(&self.slots),
        }
    }

    /// The cached answer for object `key` in slot `k` ([`slot_key`]), if its entry has not expired at `now`, and the
    /// refresh this hit claimed: one when the entry is past half of [`POLICY_CACHE_TTL`] and none is running. An
    /// expired entry is dropped (its slot too once it holds none).
    pub(crate) fn lookup(
        &self,
        k: &SlotKey,
        key: &[u8],
        now: std::time::Instant,
    ) -> Option<(PolicyStateAnswer, Option<Refresh>)> {
        self.hit(k, key, now, true)
    }

    /// [`PolicyCache::lookup`]'s answer, claiming no refresh.
    #[cfg(all(test, feature = "bed-file-identity"))]
    pub(crate) fn get(
        &self,
        k: &SlotKey,
        key: &[u8],
        now: std::time::Instant,
    ) -> Option<PolicyStateAnswer> {
        self.hit(k, key, now, false).map(|(a, _)| a)
    }

    fn hit(
        &self,
        k: &SlotKey,
        key: &[u8],
        now: std::time::Instant,
        claim: bool,
    ) -> Option<(PolicyStateAnswer, Option<Refresh>)> {
        let mut slots = self.slots();
        let slot = slots.map.get_mut(k)?;
        let stripe = stripe_of(&slot.bucket, key);
        let i = slot.by_stripe.iter().position(|e| e.stripe == stripe)?;
        let (bucket, epoch) = (slot.bucket, slot.epoch);
        let e = slot.by_stripe.get_mut(i)?;
        if now >= e.expires_at {
            slot.by_stripe.swap_remove(i);
            if slot.by_stripe.is_empty() {
                slots.map.remove(k);
            }
            return None;
        }
        let refresh = (claim && !e.refreshing && e.half_life(now)).then(|| {
            e.refreshing = true;
            Refresh {
                slot: k.clone(),
                bucket,
                epoch,
                stripe,
                of: e.read_at,
                started: now,
            }
        });
        Some((e.answer.clone(), refresh))
    }

    /// Keeps read #2's `answer` for object `key` in slot `k`, read at `now`; an answer without a bucket is never kept,
    /// nor (S4.7) one whose bucket has ever had a folder: its Windows layer depends on the key's own folder chain, which
    /// a slot shared by every key of the bucket cannot hold, so such a bucket is read on every request.
    pub(crate) fn put(
        &self,
        k: SlotKey,
        key: &[u8],
        answer: &PolicyStateAnswer,
        now: std::time::Instant,
    ) {
        let Some(id) = answer.bucket.as_ref().map(|b| b.bucket) else {
            return;
        };
        // SEAM-14 INV-AUZ-29: (S4.7) only an answer with bucket_has_folders == false is ever cached
        if answer.bucket_has_folders {
            return;
        }
        let stripe = stripe_of(&id, key);
        let mut slots = self.slots();
        if !slots.map.contains_key(&k) && slots.map.len() >= POLICY_CACHE_SLOTS {
            slots.map.clear();
        }
        // a bucket replaced under the same name starts a new slot (a new incarnation: its refreshes never land)
        let fresh = slots.map.get(&k).is_none_or(|s| s.bucket != id);
        if fresh {
            let slot = slots.new_slot(id);
            slots.map.insert(k.clone(), slot);
        }
        let Some(slot) = slots.map.get_mut(&k) else {
            return;
        };
        slot.by_stripe.retain(|e| e.stripe != stripe);
        slot.by_stripe.push(Entry::new(stripe, answer.clone(), now));
    }

    /// Lands refresh `r`'s `answer`: only on the entry it was claimed for, still in the same slot incarnation with
    /// its flag set, and only when the answer names the slot's bucket. Whether it landed. (S4.7) A refresh finding the
    /// bucket now has folders lands nothing and drops the slot: its no-folder answers no longer hold.
    pub(crate) fn refreshed(&self, r: Refresh, answer: &PolicyStateAnswer) -> bool {
        if answer.bucket.as_ref().map(|b| b.bucket) != Some(r.bucket) {
            self.refresh_failed(r);
            return false;
        }
        // SEAM-14 INV-AUZ-29: (S4.7) never a folder bucket's answer in the cache, also not by a refresh
        if answer.bucket_has_folders {
            let mut slots = self.slots();
            if slots
                .map
                .get(&r.slot)
                .is_some_and(|s| s.epoch == r.epoch && s.bucket == r.bucket)
            {
                slots.map.remove(&r.slot);
            }
            return false;
        }
        let mut slots = self.slots();
        let Some(e) = Self::claimed(&mut slots, &r) else {
            return false;
        };
        *e = Entry::new(r.stripe, answer.clone(), r.started);
        true
    }

    /// Ends refresh `r` without an answer: the entry keeps its answer and expires as it would have.
    pub(crate) fn refresh_failed(&self, r: Refresh) {
        let mut slots = self.slots();
        if let Some(e) = Self::claimed(&mut slots, &r) {
            e.refreshing = false;
        }
    }

    /// The entry `r` was claimed for, if it is still there with its flag set.
    fn claimed<'a>(slots: &'a mut Slots, r: &Refresh) -> Option<&'a mut Entry> {
        let slot = slots
            .map
            .get_mut(&r.slot)
            .filter(|s| s.epoch == r.epoch && s.bucket == r.bucket)?;
        slot.by_stripe
            .iter_mut()
            .find(|e| e.stripe == r.stripe && e.read_at == r.of && e.refreshing)
    }

    /// Drops slot `k`: its answer was found behind the request's own facts when it was decided.
    pub(crate) fn forget(&self, k: &SlotKey) {
        self.slots().map.remove(k);
    }

    /// Drops every answer for `bucket` under `credential`: its ResolveRead found a guard or the policy generation
    /// moved, so the next request reads the policy state again.
    pub(crate) fn evict(&self, credential: &nv_stx_types::id::CredentialId, bucket: &BucketId) {
        let c = *credential.as_bytes();
        self.slots()
            .map
            .retain(|k, s| !(k.2 == c && s.bucket == *bucket));
    }

    /// Every entry's `read_at` moved `by` into the past (a test's stand-in for waiting).
    #[cfg(all(test, feature = "bed-file-identity"))]
    pub(crate) fn backdate(&self, by: std::time::Duration) {
        for slot in self.slots().map.values_mut() {
            for e in &mut slot.by_stripe {
                if let (Some(r), Some(x)) =
                    (e.read_at.checked_sub(by), e.expires_at.checked_sub(by))
                {
                    (e.read_at, e.expires_at) = (r, x);
                }
            }
        }
    }

    /// Every entry's (`read_at`, refresh running), expired or not.
    #[cfg(all(test, feature = "bed-file-identity"))]
    pub(crate) fn entries(&self) -> Vec<(std::time::Instant, bool)> {
        self.slots()
            .map
            .values()
            .flat_map(|s| s.by_stripe.iter().map(|e| (e.read_at, e.refreshing)))
            .collect()
    }
}

/// Starts refresh `r` in the background: read #2's keys for the slot's bucket ID and `r`'s stripe under the same
/// request facts (`ev`'s endpoint and credential generations are the slot's key), one `ReadPolicyState` taken exactly
/// as [`read_policy_state_hinted`] takes its hinted read, so its answer is what a fresh request's read #2 would answer
/// now. It serves nothing: it lands in `cache` or ends without an answer. Outside a tokio runtime nothing starts.
fn spawn_refresh(
    cache: &PolicyCache,
    r: Refresh,
    meta: &MetaClient,
    header: &MetaHeader,
    ev: &VerifiedRequestEvidence,
    bucket: &[u8],
    key: &[u8],
) {
    let Ok(rt) = tokio::runtime::Handle::try_current() else {
        cache.refresh_failed(r);
        return;
    };
    let (cache, meta, header, ev) = (cache.shared(), meta.clone(), header.clone(), ev.clone());
    let (bucket, key) = (bucket.to_vec(), key.to_vec());
    drop(rt.spawn(async move {
        // (S4.7) no prefixes: the refresh only needs the gate (bucket_has_folders), which every bucketed answer carries
        match read_known(&meta, &header, &ev, &bucket, r.bucket, Some(&key), FolderAsk::none()).await {
            Some(answer) => {
                cache.refreshed(r, &answer);
            }
            None => {
                tracing::debug!(
                    "a policy cache refresh found no answer for the slot's bucket; its entry expires on its own"
                );
                cache.refresh_failed(r);
            }
        }
    }));
}

/// Steps 1-5, through `cache` when one is given and the request names a key (a GetObject, HeadObject or PutObject,
/// [`policy_cacheable`]): its answer when its entry for the key's stripe has not expired, else a fresh read, whose
/// answer it keeps. A hit past half of [`POLICY_CACHE_TTL`] also starts the entry's one background refresh
/// ([`spawn_refresh`]); this request is decided from the cached answer either way. A fresh read is
/// [`read_policy_state_hinted`] when `hints` is given (a PutObject), else [`read_policy_state`]. The flag is whether
/// the answer came from the cache (the caller re-decides once, uncached, when the request's ResolveRead or storage
/// step 6 finds it moved).
///
/// # Errors
/// As [`read_policy_state`].
#[allow(
    clippy::too_many_arguments,
    reason = "S4.7: the folder prefixes beside the request facts; each a borrowed input of one read"
)]
pub(crate) async fn read_policy_state_via(
    cache: Option<&PolicyCache>,
    hints: Option<&BucketHints>,
    meta: &MetaClient,
    header: &MetaHeader,
    ev: &VerifiedRequestEvidence,
    bucket: &[u8],
    key: Option<&[u8]>,
    folders: &FolderAsk,
) -> Result<(PolicyStateAnswer, bool), ErrorCode> {
    let fresh = async || match hints {
        Some(h) => read_policy_state_hinted(h, meta, header, ev, bucket, key, folders).await,
        None => read_policy_state(meta, header, ev, bucket, key, folders).await,
    };
    let (Some(cache), Some(k)) = (cache, key) else {
        return Ok((fresh().await?, false));
    };
    let now = std::time::Instant::now();
    let slot = slot_key(ev, bucket);
    if let Some((answer, refresh)) = cache.lookup(&slot, k, now) {
        if let Some(r) = refresh {
            spawn_refresh(cache, r, meta, header, ev, bucket, k);
        }
        return Ok((answer, true));
    }
    let answer = fresh().await?;
    cache.put(slot, k, &answer, now);
    Ok((answer, false))
}

/// Whether `op` may be decided from a cached read #2 answer: an operation whose decision is rechecked fail-closed in
/// the same request, a GET's or HEAD's by its ResolveRead, a PUT's by storage step 6 before `Accepted`.
pub(crate) fn policy_cacheable(op: S3OperationId) -> bool {
    // SEAM-14 INV-AUZ-29: a PutObject only since storage step 6 rereads its carried guard pairs (#1159)
    matches!(
        op,
        S3OperationId::GetObject | S3OperationId::HeadObject | S3OperationId::PutObject
    )
}

/// The code a failed policy read is answered with. `MD_GUARD_KEY_UNKNOWN` is not client-facing (SEAM-03 §6): after its
/// one refresh the lb fails the request closed as its own SEAM-14 decision, `AUZ_DENIED`, rendered as the evaluator's
/// deny (403 `AccessDenied`), never a retryable 503 carrying the MD code. Every other code is unchanged.
fn client_code(last: ErrorCode) -> ErrorCode {
    // SEAM-03 OD-MD-23: the §6 MD_GUARD_KEY_UNKNOWN row: not client-facing; the lb's own SEAM-14 decision denies
    if last == md::MD_GUARD_KEY_UNKNOWN {
        let answered = auz::AUZ_DENIED;
        // SEAM-20 INV-ERR-37: the mapped code is logged with err.code and err.kind (SEAM-18 §3.4 field names) and the
        // client-facing code; no bucket, key or access key ID
        tracing::warn!(
            err.code = last.name(),
            err.kind = nv_stx_errors::registry::lookup(last).map(|r| r.kind().public_code()),
            answered = answered.name(),
            "ReadPolicyState answered MD_GUARD_KEY_UNKNOWN after its one refresh; denied as the lb's own decision"
        );
        answered
    } else {
        last
    }
}

/// SEAM-14 §3.8 binding check 6: whether a request falls inside its credential's restriction. `touches` is every
/// (answered bucket, SEAM-14 §3.10 action text) pair the request needs: exactly one for Get/Head/Put; two for a COPY
/// (source read, destination write), whose pipeline test is owed with the copy slice (COPY stays behind the op gate).
/// `None` is the only "unrestricted" and passes everything. With `Some(r)` EVERY pair must pass: its bucket is `Some`
/// and in `r.buckets()` (a request with no answered bucket, such as ListBuckets or CreateBucket, matches nothing on
/// that axis), and its action is in `r.actions()`; an empty list matches nothing, and an empty `touches` refuses
/// (fail closed). The restriction narrows only (SEAM-14 owner rulings on #701, fix round 3). Called by the lb's
/// pipeline only, never inside an evaluator, so no evaluator can widen it.
pub(crate) fn within_restriction(
    r: Option<&CredentialRestrictionView>,
    touches: &[(Option<&BucketId>, &str)],
) -> bool {
    let Some(r) = r else {
        return true;
    };
    !touches.is_empty()
        && touches.iter().all(|&(bucket, action)| {
            let bucket_in = bucket.is_some_and(|b| r.buckets().contains(b));
            let action_in = r.actions().iter().any(|a| &**a == action);
            bucket_in && action_in
        })
}

/// Plan D7 step 3: the evaluator a persisted selection names. Only an explicit `none` chooses owner-only; a missing
/// selection or an unavailable provider is 503, an undecodable one an internal fault.
///
/// # Errors
/// `AUZ_EVALUATOR_UNAVAILABLE` or `ERR_INTERNAL`.
pub(crate) fn evaluator_for(
    choice: Result<EvaluatorChoice, ChoiceError>,
) -> Result<Arc<dyn AuthorizationEvaluator>, ErrorCode> {
    let refused = |e: ChoiceError| match e {
        // SEAM-14 INV-AUZ-62 OD-AUZ-19: never owner-only for a missing selection or a missing provider
        ChoiceError::SelectionMissing | ChoiceError::ProviderUnavailable => {
            auz::AUZ_EVALUATOR_UNAVAILABLE
        }
        _ => {
            tracing::error!("a namespace's persisted authorization selection does not decode");
            err::ERR_INTERNAL
        }
    };
    let choice = choice.map_err(refused)?;
    // SEAM-14 INV-AUZ-62: only the exact provider release this lb admitted decides; any other selection denies
    resolve_evaluator(&choice, admitted).map_err(refused)
}

/// WP-D0-17 task 1: the provider release the linked CP-018 answers to (`authz.cp018_provider`), set once at start
/// before any request is served. Unset: no provider is admitted. A stand-in for SEAM-16 package admission.
#[cfg(feature = "provider-cp-018")]
static CP018: std::sync::OnceLock<nv_stx_types::profile::ProviderRef> = std::sync::OnceLock::new();

/// Admits the linked CP-018 under `release`. False when another release was admitted already (never replaced). Every
/// build with CP-018 linked (S1.17: the bed's and the product's start call it alike); with no `authz.cp018_provider` key
/// nothing calls it, so none is admitted and a namespace selecting CP-018 is 503.
#[cfg(feature = "provider-cp-018")]
pub(crate) fn admit_cp018(release: nv_stx_types::profile::ProviderRef) -> bool {
    *CP018.get_or_init(|| release) == release
}

/// The admitted evaluator a selection names, if this lb has one: CP-018's product evaluator, for its exact release.
fn admitted(
    selected: &nv_stx_types::profile::ProviderRef,
) -> Option<Arc<dyn AuthorizationEvaluator>> {
    #[cfg(feature = "provider-cp-018")]
    if CP018.get() == Some(selected) {
        return Some(Arc::new(
            nv_stx_cp_018_authz::bucket_policy::ProductPolicyEvaluator,
        ));
    }
    let _ = selected;
    None
}

/// The snapshot's guard pairs: exactly the answer's `Present` pairs. Any other answer is an error, never a default
/// generation; `PolicyStateAnswer::check_against` already refused `Absent` on every non-folder kind at decode (SEAM-14
/// OD-AUZ-28 (b)), and the lb requests no folder guard key (S4.7: folders are answered in `folders`, and a Present
/// folder's guard is added by the Windows layer only).
///
/// # Errors
/// `ERR_INTERNAL` (logged) for an `Absent` pair or a set `PolicyGuardSet` refuses.
pub(crate) fn present_pairs(
    guards: &[(PolicyGuardKey, GuardRead)],
) -> Result<PolicyGuardSet, ErrorCode> {
    let mut pairs = Vec::with_capacity(guards.len());
    for (k, g) in guards {
        match g {
            GuardRead::Present(n) => pairs.push((k.clone(), *n)),
            // SEAM-14 OD-AUZ-28: no guard is ever bound absent, and absence is never read as a generation
            GuardRead::Absent => {
                tracing::error!("an absent guard reached the decision snapshot");
                return Err(err::ERR_INTERNAL);
            }
        }
    }
    PolicyGuardSet::new(pairs).map_err(|_| {
        tracing::error!("the decision snapshot's guard pairs do not form a set");
        err::ERR_INTERNAL
    })
}

/// The code of a refused bind or `from_s3` (plan revision 5 refusal map).
pub(crate) fn authority_code(r: AuthorityRefusal) -> ErrorCode {
    match r {
        // SEAM-07 INV-S3-03: rendered as binding check 2's AccessDenied, no detail
        AuthorityRefusal::NamespaceMismatch => auz::AUZ_NAMESPACE_MISMATCH,
        AuthorityRefusal::CredentialGenerationMismatch => auz::AUZ_POLICY_CHANGED,
        // SEAM-02 INV-DM-09: no kind or home served: no authority and no context, never a default
        AuthorityRefusal::PrincipalFactsMissing => dep::DEP_NOT_READY,
        AuthorityRefusal::CredentialMismatch => {
            tracing::error!(
                err.code = err::ERR_INTERNAL.name(),
                "the credential answer is not the one the evidence was verified with"
            );
            err::ERR_INTERNAL
        }
        // SEAM-14 INV-AUZ-21: from_s3 got another request's acceptance; the lb accepts the request it bound, so a fault
        AuthorityRefusal::DecisionMismatch => {
            tracing::error!(
                err.code = err::ERR_INTERNAL.name(),
                "the accepted decision is not the bound request's (principal or namespace)"
            );
            err::ERR_INTERNAL
        }
        other => {
            tracing::error!(err.code = err::ERR_INTERNAL.name(), refusal = ?other, "the S3 authority facts do not bind");
            err::ERR_INTERNAL
        }
    }
}

/// The code of a refused acceptance (plan revision 5 refusal map).
pub(crate) fn accept_code(r: AcceptRefusal) -> ErrorCode {
    match r {
        AcceptRefusal::NotAllowed(effect) => {
            tracing::debug!(effect = ?effect, "authorization denied");
            auz::AUZ_DENIED
        }
        // SEAM-14 INV-AUZ-21: a decision not bound to this request and its reads is refused, retryable
        AcceptRefusal::PrincipalMismatch
        | AcceptRefusal::PolicyGenerationMismatch
        | AcceptRefusal::TargetMismatch
        | AcceptRefusal::GuardNotRead
        | AcceptRefusal::CredentialGenerationMismatch => auz::AUZ_POLICY_CHANGED,
        other => {
            tracing::error!(err.code = err::ERR_INTERNAL.name(), refusal = ?other, "the decision cannot be accepted");
            err::ERR_INTERNAL
        }
    }
}

/// What one request's authorization produced: the kernel's acceptance and the bound input `from_s3` takes.
#[derive(Debug)]
pub(crate) struct Decided {
    /// The accepted decision: the guard set and its digest. `from_s3` takes it (SEC MED-1), and P5-3d-3b's `issue()`.
    pub(crate) accepted: AcceptedDecision,
    /// The cross-checked input of `AuthenticatedNamespaceAuthority::from_s3`.
    pub(crate) input: S3AuthorityInput,
    /// The bucket's context, from the same read as the accepted guards (the request context's bucket).
    pub(crate) bucket: nv_stx_types::context::BucketContext,
    /// The namespace's authority view, from the same read (the EXEC envelope scope and the token's provider profile).
    pub(crate) view: nv_stx_metadata::lb_adapter::NamespaceAuthorityView,
    /// The bucket's owner, from the same read (SEAM-03 `PolicyStateAnswer.bucket_owner`, fenced by its
    /// `BucketPolicy` guard): the owner-only evaluator's input, and every object's owner (ListObjectsV2 fetch-owner).
    pub(crate) bucket_owner: Option<nv_stx_types::id::PrincipalId>,
    /// The bucket's policy document, from the same read (fenced by the same `BucketPolicy` guard); `None` when the
    /// bucket has no policy record. Only GetBucketPolicy renders it.
    pub(crate) bucket_policy: Option<Vec<u8>>,
    /// S4.6 slice 2: the bucket's stored versioning state, from the same read (SEAM-03 `PolicyStateAnswer` field 7).
    /// Only GetBucketVersioning renders it.
    pub(crate) bucket_versioning: Option<nv_stx_metadata::records::policy_state::Versioning>,
    /// q143 PR 3: the bucket requires the whole SHA-256 (SEAM-03 `PolicyStateAnswer` field 16, from the same read): a
    /// PutObject into it gets a SHA-256 permit, never CRC-32C ([`super::whole_sha`]).
    pub(crate) bucket_requires_whole_sha256: bool,
    /// S4.6 Object Lock slice 2: the request asked for the GOVERNANCE bypass AND the second decision
    /// ([`governance_bypass_allowed`]) allowed `s3:BypassGovernanceRetention` on the same snapshot: the kernel's
    /// acceptance of that decision. Only with it is the write's token issued with `RETENTION_BYPASS`
    /// (the kernel issuer's `issue_governance_bypass`, which checks it again, in the relay). `None` for every other request.
    pub(crate) bypass_governance: Option<AcceptedDecision>,
    /// (S4.7 task 3, the M1 pin) What the head selected when its owner resolved `CREATOR OWNER` in this decision
    /// (SEAM-03 `PolicyStateAnswer.evaluated_selection`, [`owner_pin`]): a version, or `NoVersion` for no object (then
    /// the owner was "Other"). Every `ResolveRead` of the read this decision authorizes carries it as
    /// `expected_selection`, so it serves that version, or still nothing, or nothing at all. `None`: nothing to pin (no
    /// owner answer used, or a `Versioned` token).
    pub(crate) evaluated_selection: Option<EvaluatedSelection>,
    /// (S3.3 task 6) The bucket's binding-set generation from the same read (SEAM-03 `PolicyStateAnswer` field 16):
    /// the dispatch pins it ([`super::relay::pins`]) and storage compares it with its own read before any bound gate
    /// runs (SEAM-16 INV-EXT-22). 0: the bucket has no head row.
    pub(crate) binding_set_generation: u64,
}

/// The parts of one request [`decide`] needs.
#[derive(Debug)]
pub(crate) struct DecideParts<'a> {
    /// The endpoint the request arrived on (its SNI binding).
    pub(crate) endpoint: &'a EndpointBindingRef,
    /// The cluster the lb serves (its admission's).
    pub(crate) cluster: ClusterId,
    /// The classified operation.
    pub(crate) op: S3OperationId,
    /// The object key, as parsed.
    pub(crate) key: Option<&'a [u8]>,
    /// CP-021's evidence.
    pub(crate) evidence: &'a VerifiedRequestEvidence,
    /// The verified grant's binding.
    pub(crate) grant: GrantFacts,
    /// The verified grant's restriction.
    pub(crate) restriction: Option<&'a CredentialRestrictionView>,
    /// (S4.6 slice 3a) The request names a version (`versionId`): a GET or HEAD of it is `s3:GetObjectVersion`.
    pub(crate) version_selected: bool,
    /// (S4.6 Object Lock slice 2) A PutObjectRetention, or (S4.6) a DELETE naming a version, carrying
    /// `x-amz-bypass-governance-retention: true`, as CP-021 read it once (`retention::bypass_governance`); false for
    /// every other request.
    pub(crate) bypass_requested: bool,
    /// (S4.7) A GetObject's, HeadObject's or copy source read's Windows-layer inputs, and (S4.7 folder ACL slice A) a
    /// DeleteObject's (a DeleteObjects entry's included), and (S4.7 folder ACL slice C) a ListObjects', ListObjectsV2's
    /// or ListObjectVersions' ([`WindowsAccess::List`]); `None` for every other request (no layer applies).
    pub(crate) windows: Option<WindowsInputs<'a>>,
}

/// (S4.7) The candidate folder chain read #2 sends for object `key`, and whether the key has more candidates than one
/// read names (`ChainTooLong`): then nothing is sent, and [`windows_layer`] refuses the request only if the answered
/// bucket has folders (pilot M1: a bucket that never had one serves the key as before S4.7).
pub(crate) fn folder_chain_of(key: &[u8]) -> (FolderChain, bool) {
    match FolderChain::of(key) {
        Ok(c) => (c, false),
        Err(nv_stx_metadata::lb_adapter::ChainTooLong) => (FolderChain::default(), true),
    }
}

/// (S4.7, SEAM-14 §3.10 L3) What the Windows layer of a GetObject, a HeadObject or a copy's source read needs beside
/// read #2's answer.
#[derive(Debug, Clone, Copy)]
pub(crate) struct WindowsInputs<'a> {
    /// Exactly what read #2 asked: the key's candidate folder chain (`FolderChain::of(key)`), shortest first, empty
    /// when `too_long`, and (S4.7 task 3) the version whose owner the answer compares with the caller.
    pub(crate) ask: &'a FolderAsk,
    /// The key has more candidate folders than one read names (`ChainTooLong`), so read #2 sent none. The request is
    /// refused only when the answered bucket has folders; in a bucket that never had one it is served as before S4.7.
    pub(crate) too_long: bool,
    /// Trusted time's lower bound (SEAM-06 `QualifiedNow::lower`).
    pub(crate) lower_ms: u64,
    /// Trusted time's upper bound (`QualifiedNow::upper`).
    pub(crate) upper_ms: u64,
    /// (S4.7 folder ACL slice A) What the request asks of the layer.
    pub(crate) access: WindowsAccess,
}

/// (S4.7 folder ACL slice A) What a request asks of the Windows layer (CP-018's `WindowsRequest`, which is linked only
/// with the `provider-cp-018` feature).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WindowsAccess {
    /// `FILE_READ_DATA` on the object: a GetObject, HeadObject or copy source read.
    Read,
    /// A DeleteObject (current or named version): `DELETE` on the object OR `FILE_DELETE_CHILD` on its parent
    /// container, the one [`depth_below`] levels below the nearest explicit folder (SEAM-14 §3.10 L1504 [PROPOSED]).
    Delete,
    /// (S4.7 folder ACL slice B, SEAM-14 §3.10 L1501 [PROPOSED]) A PutObject, a CopyObject destination or a
    /// CreateMultipartUpload of the current key: what the head selected decides the request. No version (a new key):
    /// `FILE_ADD_FILE` on the parent container; a version (an overwrite, a delete marker included): `FILE_WRITE_DATA`
    /// on the object's descriptor, inherited with that version's owner. A selection the read cannot pin (no answer, or
    /// bit 24 not negotiated) is no decision: the layer denies (fail closed, never decided unpinned).
    Put,
    /// (S4.7 folder ACL slice C, SEAM-14 §3.10 L1500 [PROPOSED]) A ListObjects, ListObjectsV2 or ListObjectVersions.
    /// In a bucket whose `BucketRecord.folders_ever` is set (the coarse rule, no scan) and once the product layer
    /// allowed it: a delimiter `/` listing of a prefix ending in `/` checks `FILE_LIST_DIRECTORY` on that prefix's own
    /// container descriptor (SEAM-03 field 9's container ask); one of the empty prefix (the bucket root, where no
    /// FolderSecurity record can exist) has no Windows layer; every other listing (`recursive`) is refused
    /// `S3_FOLDER_LIST_UNSUPPORTED` until per-entry filtering (slice D, OD-AUZ-11), fail closed.
    List {
        /// No delimiter, a delimiter other than `/`, or a prefix that does not end in `/` (and is not empty).
        recursive: bool,
    },
}

/// (S4.7 folder ACL slice C) Whether a listing of `prefix` with `delimiter` is one container's: delimiter `/` and a
/// prefix that is empty (the bucket root) or ends in `/`. Anything else lists across folders, which a folder bucket
/// refuses until slice D.
pub(crate) fn container_listing(prefix: &[u8], delimiter: &[u8]) -> bool {
    delimiter == b"/" && (prefix.is_empty() || prefix.ends_with(b"/"))
}

/// (S4.7 folder ACL slice C) The Windows access and read #2's folder ask of a listing of `prefix` with `delimiter`, and
/// whether the prefix has more candidate folders than one read names. A container listing of a non-empty prefix asks
/// its own container chain (SEAM-03 field 9: the prefix itself included), sent only to a bucket read #1 found with
/// folders ([`attempt`]); the root and a recursive listing ask nothing.
pub(crate) fn list_ask_of(prefix: &[u8], delimiter: &[u8]) -> (WindowsAccess, FolderAsk, bool) {
    let container = container_listing(prefix, delimiter);
    let access = WindowsAccess::List {
        recursive: !container,
    };
    if !container || prefix.is_empty() {
        return (access, FolderAsk::default(), false);
    }
    match FolderChain::container_of(prefix) {
        Ok(chain) => (
            access,
            FolderAsk {
                chain,
                ..FolderAsk::default()
            },
            false,
        ),
        Err(nv_stx_metadata::lb_adapter::ChainTooLong) => (access, FolderAsk::default(), true),
    }
}

/// (S4.7) The Windows layer of one GetObject, HeadObject or copy source read, applied to the product `decision` over `snapshot` (the
/// decision snapshot's pairs). It applies iff some candidate folder is Present in `answer` (SEAM-03 §3.16 fields 8-10).
/// Then CP-018's pure `windows_get` decides L2 ∧ L3, and an allowed decision binds every Present folder's guard at its
/// `guard_generation`, added to both the snapshot and the decision's binding (the kernel accepts only pairs read).
/// `None`: the layer changes nothing (no folder applies, or the product decision denied).
///
/// # Errors
/// `AUZ_DENIED` for a Windows deny or refusal, a binding over the guard-set bound, or a key with more candidate folders
/// than one read names in a bucket with folders (each rendered as the evaluator's deny); `ERR_INTERNAL` for an answer
/// whose folders do not match the prefixes sent.
fn windows_layer(
    w: WindowsInputs<'_>,
    key: &[u8],
    answer: &PolicyStateAnswer,
    snapshot: &PolicyGuardSet,
    decision: &nv_stx_auth::decision::AuthzDecision,
) -> Result<Option<(PolicyGuardSet, nv_stx_auth::decision::AuthzDecision)>, ErrorCode> {
    // (SEAM-14 §3.10) bucket_has_folders false is WindowsLayer::NotApplicable, with nothing more read
    if !answer.bucket_has_folders {
        return Ok(None);
    }
    // (SEAM-14 §3.14) in a bucket with folders the decision never rests on a partial ancestor set: a key with more
    // candidates than one read names is refused (rendered as the evaluator's deny), never decided without them
    if w.too_long {
        tracing::debug!(
            "authz: a key with more candidate folders than one read names, in a bucket with folders; denied"
        );
        return Err(auz::AUZ_DENIED);
    }
    if answer.folders.len() != w.ask.chain.len() {
        tracing::error!("a folder answer does not match the prefixes read #2 sent");
        return Err(err::ERR_INTERNAL);
    }
    let Some(bucket) = answer.bucket.as_ref().map(|b| b.bucket) else {
        return Err(err::ERR_INTERNAL);
    };
    let present: Vec<(usize, u64)> = answer
        .folders
        .iter()
        .enumerate()
        .filter_map(|(i, f)| match f.read {
            FolderRead::Present {
                guard_generation, ..
            } => Some((i, guard_generation.get())),
            FolderRead::Absent => None,
        })
        .collect();
    // no explicit ancestor folder: the layer does not apply
    let Some(&(nearest, _)) = present.last() else {
        return Ok(None);
    };
    let (Some(&prefix_len), Some(descriptor)) = (
        w.ask.chain.lengths().get(nearest),
        answer
            .folders
            .get(nearest)
            .and_then(|f| f.descriptor.as_ref()),
    ) else {
        tracing::error!("the nearest Present folder carries no descriptor");
        return Err(err::ERR_INTERNAL);
    };
    // (S4.7 folder ACL slice C) a listed container's level counts its own trailing '/'; an object's does not
    let depth = match w.access {
        WindowsAccess::List { .. } => container_level(key, usize::from(prefix_len)),
        WindowsAccess::Read | WindowsAccess::Delete | WindowsAccess::Put => {
            depth_below(key, usize::from(prefix_len))
        }
    };
    // per SEAM-03 (the owner's condition 3): (S4.7 task 3) whether the caller owns the object is used only here, to resolve
    // CREATOR OWNER, and only for a version the request named validly and the read can pin (otherwise the owner is
    // unknown); never rendered, logged or carried further
    // (S4.7 folder ACL slice B) a PUT's request is chosen by what the head selected, the selection the PUT is pinned to
    let (caller_is_owner, selection) = owner_pin(w.ask, answer);
    // per SEAM-14 §3.10 L1501: (the SEAM-14 owner's ruling) SEAM-03 field 15, read only beside the pinned version it
    // describes
    let delete_marker =
        matches!(selection, Some(EvaluatedSelection::Version(_))) && answer.evaluated_delete_marker;
    let stands = windows_lets_stand(
        decision.effect,
        &descriptor.canonical,
        depth,
        answer.caller_mapping.as_ref(),
        (caller_is_owner, selection, delete_marker),
        w,
    );
    if !stands {
        // SEAM-07 INV-S3-03: a Windows deny renders exactly as the evaluator's: AccessDenied, no detail
        return Err(auz::AUZ_DENIED);
    }
    if decision.effect != nv_stx_auth::decision::DecisionEffect::Allow {
        // a product deny stands (the kernel refuses it NotAllowed); nothing more is bound
        return Ok(None);
    }
    // SEAM-14 OD-AUZ-28: every Present folder's guard is bound at its guard_generation; Absent ones never. A Present
    // folder whose prefix or generation cannot be formed is never left unbound: the request fails
    let folder_pairs = present
        .iter()
        .map(|&(i, g)| {
            Some((
                PolicyGuardKey::Folder {
                    bucket,
                    prefix: w.ask.chain.prefix(i)?,
                },
                core::num::NonZeroU64::new(g)?,
            ))
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| {
            tracing::error!("a Present folder's guard key cannot be formed");
            err::ERR_INTERNAL
        })?;
    let extend = |set: &PolicyGuardSet| {
        let mut pairs: Vec<(PolicyGuardKey, core::num::NonZeroU64)> =
            set.pairs().map(|(k, g)| (k.clone(), g)).collect();
        pairs.extend(folder_pairs.iter().cloned());
        PolicyGuardSet::new(pairs)
    };
    // the accepted set the Dispatch and the ResolveRead context carry: the binding's pairs and Credential(c), which
    // accept_decision adds (SEAM-08 Dispatch.policy_guards: at most MAX_POLICY_GUARD_PAIRS)
    let carried = |b: &PolicyGuardSet| {
        b.pairs()
            .filter(|(k, _)| !matches!(k, PolicyGuardKey::Credential { .. }))
            .count()
            .saturating_add(1)
    };
    match (extend(snapshot), extend(&decision.binding.guards)) {
        (Ok(s), Ok(b)) if carried(&b) <= nv_stx_rpc::exec::MAX_POLICY_GUARD_PAIRS => {
            let mut bound = decision.clone();
            bound.binding.guards = b;
            Ok(Some((s, bound)))
        }
        _ => {
            // (SEAM-14 §3.15) a guard set over its bound (32 pairs) is never cut short: the request is denied
            tracing::warn!(
                folders = present.len(),
                "authz: a read under more Present folders than one guard set binds; denied"
            );
            Err(auz::AUZ_DENIED)
        }
    }
}

/// (S4.7 folder ACL slice C, SEAM-14 §3.10 L1500 [PROPOSED]) The folder ACL layer of a ListObjects, ListObjectsV2 or
/// ListObjectVersions (`w.access` is [`WindowsAccess::List`]). It changes nothing in a bucket that never had a folder
/// (`bucket_has_folders` false: the read set and the answer are today's) and for a product deny, which stands first
/// (the kernel refuses it). Otherwise:
/// - a recursive listing (no delimiter `/`, or a prefix not ending in `/`) is refused `S3_FOLDER_LIST_UNSUPPORTED`
///   (400 InvalidRequest with its registered message), fail closed until per-entry filtering (slice D, OD-AUZ-11);
/// - the root (an empty prefix) has no Windows layer: no FolderSecurity record can exist at the empty prefix (a
///   `FolderPrefix` is 1..=1,024 bytes), so only the product layer decides it;
/// - a prefix ending in `/` is decided by [`windows_layer`] over its container ask: `FILE_LIST_DIRECTORY` on the
///   prefix's own container descriptor, binding every Present folder of the chain as a GET does.
///
/// # Errors
/// `S3_FOLDER_LIST_UNSUPPORTED`, or [`windows_layer`]'s.
fn list_layer(
    w: WindowsInputs<'_>,
    answer: &PolicyStateAnswer,
    snapshot: &PolicyGuardSet,
    decision: &nv_stx_auth::decision::AuthzDecision,
) -> Result<Option<(PolicyGuardSet, nv_stx_auth::decision::AuthzDecision)>, ErrorCode> {
    let WindowsAccess::List { recursive } = w.access else {
        tracing::error!("an object request's Windows layer without its key");
        return Err(err::ERR_INTERNAL);
    };
    // (SEAM-14 §3.10) bucket_has_folders false is WindowsLayer::NotApplicable: a bucket that never had a folder lists
    // exactly as before; SEAM-14 INV-AUZ-23: a product deny stands first, the kernel refuses it
    if !answer.bucket_has_folders || decision.effect != nv_stx_auth::decision::DecisionEffect::Allow
    {
        return Ok(None);
    }
    if recursive {
        // SEAM-07 INV-S3-22: an unsupported combination is refused explicitly, never served unfiltered (OD-AUZ-11)
        tracing::debug!(
            code = ?s3_codes::S3_FOLDER_LIST_UNSUPPORTED,
            "authz: a recursive listing in a bucket with folder security; refused"
        );
        return Err(s3_codes::S3_FOLDER_LIST_UNSUPPORTED);
    }
    if w.ask.chain.is_empty() && !w.too_long {
        // the bucket root: no folder record can exist at the empty prefix, so no Windows layer applies
        return Ok(None);
    }
    windows_layer(w, w.ask.chain.key(), answer, snapshot, decision)
}

/// (S4.7 folder ACL slice C) The level of listed container `prefix` (ending in `/`) below the folder whose prefix is its
/// first `prefix_len` bytes: every separator after the folder's prefix, the container's own trailing one included
/// (`a/` under `a/` is 0, the folder itself; `a/b/c/` under `a/` is 2). `inherit::container_descriptor` reads 0 as the
/// folder's own ACEs.
pub(crate) fn container_level(prefix: &[u8], prefix_len: usize) -> u32 {
    let below = prefix.get(prefix_len..).unwrap_or_default();
    u32::try_from(below.iter().filter(|b| **b == b'/').count()).unwrap_or(u32::MAX)
}

/// (S4.7, SEAM-14 §3.14) The depth of object `key` below the folder whose prefix is its first `prefix_len` bytes: the
/// separators after the prefix, excluding one at the key's very end, so a directory-marker key's own trailing '/' is no
/// level (`a/b/` under `a/` is 0, `a/b/c` under `a/` is 1). `inherit::object_descriptor` reads 0 as a direct child,
/// where a NO_PROPAGATE ACE still applies.
pub(crate) fn depth_below(key: &[u8], prefix_len: usize) -> u32 {
    let below = key.get(prefix_len..).unwrap_or_default();
    let below = below.strip_suffix(b"/").unwrap_or(below);
    u32::try_from(below.iter().filter(|b| **b == b'/').count()).unwrap_or(u32::MAX)
}

/// (S4.7 task 3, the M1 pin) The owner answer read #2 may be used with, and the selection its `ResolveRead` must pin.
/// - A `versionId` CP-021 refuses: the owner is unknown and nothing is pinned.
/// - A `Versioned` token: the token already names the generation, so the owner answer stands and nothing more is
///   pinned (SEAM-03 never answers field 13 for it).
/// - The current version, or `Null`: the owner answer stands only beside what SEAM-03 compared it on (the oneof of
///   fields 13/14: a version, or `NoVersion` for no object, which answers "Other"), which the read then pins; without
///   it (an older storage, or bit 24 not negotiated, where the meta client already dropped both) the owner is unknown.
///   The lb never uses an owner answer it cannot pin.
pub(crate) fn owner_pin(
    ask: &FolderAsk,
    answer: &PolicyStateAnswer,
) -> (Option<bool>, Option<EvaluatedSelection>) {
    if !ask.version_known || answer.caller_is_owner.is_none() {
        return (None, None);
    }
    match ask.version_sent() {
        Some(PublicVersionId::Versioned(_)) => (answer.caller_is_owner, None),
        None | Some(PublicVersionId::Null) => match answer.evaluated_selection {
            Some(g) => (answer.caller_is_owner, Some(g)),
            None => (None, None),
        },
    }
}

/// (S4.7) Whether the Windows layer lets the product decision stand (L2 ∧ L3 through CP-018's pure `windows_get`: an
/// allow both layers grant, or a product deny, which the kernel then refuses); false is the Windows layer's deny.
/// `caller_is_owner` (S4.7 task 3) is SEAM-03's comparison of the version's `owner_principal` with the caller's
/// principal; CP-018 resolves `CREATOR OWNER` to the caller's own SID on `true`, leaves its ACEs out on `false`, and
/// treats `None` as an unknown owner. `delete_marker` (SEAM-03 field 15) is true only beside a pinned `Version`: that
/// version is a delete marker, so a PUT over it is a creation.
#[cfg(feature = "provider-cp-018")]
fn windows_lets_stand(
    product: nv_stx_auth::decision::DecisionEffect,
    canonical: &[u8],
    depth: u32,
    caller: Option<&nv_stx_metadata::lb_adapter::CallerSidMapping>,
    (caller_is_owner, selection, delete_marker): (Option<bool>, Option<EvaluatedSelection>, bool),
    w: WindowsInputs<'_>,
) -> bool {
    use nv_stx_cp_018_authz::sid_token::{MappedSid, SidRow};
    use nv_stx_cp_018_authz::windows_get::{
        NearestFolder, ObjectOwner, TrustedWindow, WindowsRequest, windows_decide,
    };
    use nv_stx_metadata::lb_adapter::SidRowState;
    let mapped = caller.map(|c| MappedSid {
        sid: &c.sid,
        sid_row: match c.sid_row {
            SidRowState::Active => SidRow::Active,
            SidRowState::Retired => SidRow::Retired,
            SidRowState::OtherSubject => SidRow::OtherSubject,
            SidRowState::Absent => SidRow::Absent,
        },
        valid_from_ms: c.valid_from_ms,
        valid_until_ms: c.valid_until_ms,
    });
    // (S4.7 folder ACL slice A) a DELETE's parent container is the one `depth` levels below the folder
    let request = match (w.access, selection) {
        (WindowsAccess::Read, _) => {
            WindowsRequest::Object(nv_stx_cp_018_authz::windows_get::GET_RIGHTS)
        }
        (WindowsAccess::Delete, _) => WindowsRequest::Delete,
        // per SEAM-14 §3.10 L1500: (S4.7 folder ACL slice C) FILE_LIST_DIRECTORY on the listed container (a recursive
        // listing never reaches the layer: `list_layer` refused it)
        (WindowsAccess::List { .. }, _) => WindowsRequest::List,
        // per SEAM-14 §3.10 L1501: (S4.7 folder ACL slice B) a new key is created in its parent; an existing one is
        // overwritten under its own descriptor and current owner. (The SEAM-14 owner's ruling, XO MAJOR) A key whose
        // head is a delete marker does not visibly exist: its PUT is a creation (FILE_ADD_FILE on the parent, no owner),
        // still pinned to the marker's generation, so the marker's creator gains nothing from having left it
        (WindowsAccess::Put, Some(EvaluatedSelection::NoVersion)) => WindowsRequest::AddFile,
        (WindowsAccess::Put, Some(EvaluatedSelection::Version(_))) if delete_marker => {
            WindowsRequest::AddFile
        }
        (WindowsAccess::Put, Some(EvaluatedSelection::Version(_))) => {
            WindowsRequest::Object(nv_stx_cp_018_authz::windows_get::PUT_OVERWRITE_RIGHTS)
        }
        // SEAM-14 INV-AUZ-24: a PUT whose selection cannot be pinned is never decided; a product deny still stands as
        // the evaluator's own
        (WindowsAccess::Put, None) => {
            if !matches!(product, nv_stx_auth::decision::DecisionEffect::Allow) {
                return true;
            }
            tracing::debug!(
                access = ?w.access,
                "authz: a folder PUT whose selection cannot be pinned; denied"
            );
            return false;
        }
    };
    // per SEAM-14 §3.10 L1501: (the SEAM-14 owner's ruling) a creation over a delete marker has no owner: the marker's
    // owner never resolves CREATOR OWNER for it
    let owner = if delete_marker && matches!(w.access, WindowsAccess::Put) {
        ObjectOwner::Unknown
    } else {
        ObjectOwner::from(caller_is_owner)
    };
    let (composed, refused) = windows_decide(
        product,
        Some(NearestFolder { canonical, depth }),
        mapped.as_ref(),
        owner,
        TrustedWindow {
            lower_ms: w.lower_ms,
            upper_ms: w.upper_ms,
        },
        request,
    );
    match composed {
        nv_stx_cp_018_authz::compose::Composed::Allowed => true,
        // a product deny is the evaluator's own (the kernel refuses it); never reported as the Windows layer's
        nv_stx_cp_018_authz::compose::Composed::ProductDenied(_) => true,
        nv_stx_cp_018_authz::compose::Composed::WindowsDenied { ungranted } => {
            // SEAM-18 INV-TEL-10: the reason and the bits only; never a key, prefix, SID or descriptor byte
            tracing::debug!(ungranted, refused = ?refused, access = ?w.access, "authz: the folder ACL layer denied a request");
            false
        }
    }
}

/// (S4.7) Without CP-018 linked no descriptor can be checked: a read under a Present folder fails closed.
#[cfg(not(feature = "provider-cp-018"))]
fn windows_lets_stand(
    _product: nv_stx_auth::decision::DecisionEffect,
    _canonical: &[u8],
    _depth: u32,
    _caller: Option<&nv_stx_metadata::lb_adapter::CallerSidMapping>,
    _owner: (Option<bool>, Option<EvaluatedSelection>, bool),
    _w: WindowsInputs<'_>,
) -> bool {
    tracing::warn!("authz: a read under a folder ACL with no Windows layer linked; denied");
    false
}

/// Steps 6-8 over read #2's `answer`.
///
/// # Errors
/// `AUZ_POLICY_CHANGED` (the credential's generation, or a decision not bound to the reads), `AUZ_DENIED` (outside the
/// restriction, or the evaluator's deny), `AUZ_NAMESPACE_MISMATCH`, the evaluator's code, or `ERR_INTERNAL`.
pub(crate) fn decide(
    parts: &DecideParts<'_>,
    answer: &PolicyStateAnswer,
) -> Result<Decided, ErrorCode> {
    decide_marked(parts, answer).map_err(|r| r.code)
}

/// (S4.7 folder ACL slice A) A refused decision: its code, and whether it is the folder ACL layer's own deny of a
/// request the product layer allowed. DeleteObjects answers such an entry with its own `AccessDenied` (the bucket is the
/// caller's to delete in), never through the bucket gate as the whole request's refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Refused {
    /// The SEAM-20 code [`decide`] answers.
    pub(crate) code: ErrorCode,
    /// The Windows layer denied what the product decision allowed.
    pub(crate) windows: bool,
}

impl From<ErrorCode> for Refused {
    fn from(code: ErrorCode) -> Self {
        Self {
            code,
            windows: false,
        }
    }
}

/// [`decide`], with a refusal marked when it is the Windows layer's deny of a product allow ([`Refused::windows`]).
///
/// # Errors
/// As [`decide`].
pub(crate) fn decide_marked(
    parts: &DecideParts<'_>,
    answer: &PolicyStateAnswer,
) -> Result<Decided, Refused> {
    let ev = parts.evidence;
    let scope: NamespaceScope = parts.endpoint.scope;
    let internal = |what: &str| {
        tracing::error!(what, "an authorized request's target cannot be formed");
        err::ERR_INTERNAL
    };
    let Some(bucket) = answer.bucket.as_ref() else {
        return Err(internal("bucket").into());
    };
    check_fences(parts, answer)?;
    let action_text =
        action_for(parts.op, parts.version_selected).ok_or_else(|| internal("action"))?;
    // SEAM-14 INV-AUZ-62: binding check 6 narrows owner-only: outside the credential's restriction is AUZ_DENIED,
    // rendered as the evaluator's deny, so a restricted key learns nothing a denied one does not
    if !within_restriction(parts.restriction, &[(Some(&bucket.bucket), action_text)]) {
        tracing::debug!("outside the credential restriction; denied");
        return Err(auz::AUZ_DENIED.into());
    }
    // the kernel facts: the evidence (verify's output), the verified grant, and read #2's view (R4-L2)
    let view = &answer.namespace_authority;
    let input = bind_input(parts, view)?;
    let choice = choose_evaluator(Some(&view.authz_selection.to_cbe_vec()));
    // WP-D0-17 PR-2: a namespace with no authorization provider (explicit none) has no bucket policies installed; core
    // never reads or writes one (SEAM-14 §3.11.1 rule 5), so the operations are 501, never owner-only
    if policy_op(parts.op) && matches!(choice, Ok(EvaluatorChoice::OwnerOnly)) {
        tracing::debug!("a bucket-policy operation in a namespace with no authorization provider");
        return Err(err::ERR_FEATURE_NOT_INSTALLED.into());
    }
    let evaluator = evaluator_for(choice)?;
    let action = ActionId::from_str(action_text).map_err(|_| internal("action"))?;
    // ListObjectsV2, HeadBucket and GetBucketLocation are bucket-row actions on the bucket (SEAM-14 §3.10); every other served
    // operation is an object's
    let target = if bucket_op(parts.op) {
        if parts.key.is_some() {
            return Err(internal("a bucket operation with a key").into());
        }
        AuthzTarget::Bucket(bucket.bucket)
    } else {
        let key = parts
            .key
            .and_then(|k| ObjectKey::from_wire_bytes(k).ok())
            .ok_or_else(|| internal("object key"))?;
        AuthzTarget::Object(bucket.bucket, key)
    };
    let guards = present_pairs(&answer.guards)?;
    let req = AuthzRequest {
        scope,
        principal: ev.principal,
        action: action.clone(),
        target: target.clone(),
    };
    let snap = PolicySnapshot {
        scope,
        bucket: Some(bucket.bucket),
        policy_generation: view.policy_generation,
        bucket_owner: answer.bucket_owner,
        namespace_owner: answer.namespace_owner,
        bucket_policy: answer
            .bucket_policy
            .as_ref()
            .map(|p| (p.generation.get(), p.document.clone().unwrap_or_default())),
        // SEAM-14 INV-AUZ-62: membership only for the verified principal, and only because the grant's namespace was
        // checked against the endpoint's (SEAM-07 INV-S3-03; binding checks 2 and 4 as the lb can read them)
        namespace_member: Some(ev.principal),
        guards,
        // S4.7 slice 3: the member's own namespace role bindings, read in the same snapshot (SEAM-03 field 11)
        role_grants: Some(RoleGrants {
            home: parts.grant.facts.home,
            bindings: answer
                .role_bindings
                .iter()
                .filter_map(|b| role_binding_of(b, &ev.principal))
                .collect(),
        }),
    };
    let decision = evaluate(evaluator.as_ref(), &req, &snap)?;
    // S4.7 (SEAM-14 §3.10 L3): a GetObject's, HeadObject's or (slice A) DeleteObject's folder ACL layer, composed with
    // the product decision; an allow under a Present folder binds its guards (every other request, and a bucket with no
    // folder, is unchanged)
    // (S4.7 folder ACL slice C) a listing's: its listed prefix's container, or its refusal in a folder bucket
    let layered = match (parts.windows, parts.key) {
        (Some(w), Some(k)) => windows_layer(w, k, answer, &snap.guards, &decision),
        (Some(w), None) => list_layer(w, answer, &snap.guards, &decision),
        _ => Ok(None),
    };
    let windowed = layered.map_err(|code| Refused {
        code,
        // only a deny of what the product allowed is the layer's own (never a product deny, nor a fault)
        windows: code == auz::AUZ_DENIED
            && decision.effect == nv_stx_auth::decision::DecisionEffect::Allow,
    })?;
    let (accept_guards, accept_of) = windowed
        .as_ref()
        .map_or((&snap.guards, &decision), |(g, d)| (g, d));
    // SEAM-14 INV-AUZ-21: the kernel accepts the decision before any request context exists
    let accepted =
        accept_decision(&input, accept_guards, &target, &action, accept_of).map_err(accept_code)?;
    // S4.6 Object Lock slice 2 (the SEAM-14 owner's Q2 conditions): the bypass is a second decision, only when asked
    // (S4.6, SEAM-06 §3.14.2) and for a DELETE naming a version, the same helper on the same snapshot (condition 6)
    let bypass_governance = if parts.bypass_requested
        && (parts.op == S3OperationId::PutObjectRetention
            || (parts.op == S3OperationId::DeleteObject && parts.version_selected))
    {
        governance_bypass_allowed(
            evaluator.as_ref(),
            parts.restriction,
            &input,
            &req,
            &snap,
            &decision,
            windowed.as_ref(),
        )
    } else {
        None
    };
    Ok(Decided {
        bypass_governance,
        accepted,
        input,
        bucket: bucket.clone(),
        view: view.clone(),
        bucket_owner: answer.bucket_owner,
        bucket_policy: answer
            .bucket_policy
            .as_ref()
            .and_then(|p| p.document.clone()),
        bucket_versioning: answer.bucket_versioning,
        bucket_requires_whole_sha256: answer.bucket_requires_whole_sha256,
        // S4.7 task 3: whenever the answer carried a usable field 13 (a GET, HEAD, copy source or lineage source)
        evaluated_selection: parts.windows.and_then(|w| owner_pin(w.ask, answer).1),
        binding_set_generation: answer.binding_set_generation,
    })
}

/// S4.6 Object Lock slice 2 (the SEAM-14 owner's Q2 OK, 10 November 2026): whether `s3:BypassGovernanceRetention`
/// is allowed for the primary request's principal and target. It is one helper, keyed on the request and its target, so
/// a later DeleteObject of a GOVERNANCE version takes the same rule (condition 6). The second decision runs on the
/// primary's own snapshot (`snap`: the same guards and policy generation, no second read; condition 2). It counts only
/// when it allows, at that policy generation, having consumed exactly the primary decision's guards. Anything else (a
/// deny, a restricted key without the action, an evaluator error, a different guard set) is no bypass. That is never an
/// error and never a 403 by itself: storage then refuses only a weakening, `LK_BYPASS_NOT_PERMITTED` (condition 3).
/// An allowed decision is returned as the kernel accepted it (`accept_decision` over the same input and snapshot), the
/// evidence the kernel issuer requires before it sets the bypass bit.
///
/// (S4.7 folder ACL slice A) `windowed` is the primary's Windows layer outcome under Present folders: the snapshot and
/// the binding with every Present folder's guard added. The primary was accepted over that set, so the bypass decision
/// binds the same folder pairs and is accepted over the same snapshot (kernel K2 compares the two guard digests). The
/// Windows layer already allowed the primary (a Windows deny refused the request before this decision), so the bypass
/// never stands in for it.
pub(crate) fn governance_bypass_allowed(
    evaluator: &dyn AuthorizationEvaluator,
    restriction: Option<&CredentialRestrictionView>,
    input: &S3AuthorityInput,
    primary_req: &AuthzRequest,
    snap: &PolicySnapshot,
    primary: &nv_stx_auth::decision::AuthzDecision,
    windowed: Option<&(PolicyGuardSet, nv_stx_auth::decision::AuthzDecision)>,
) -> Option<AcceptedDecision> {
    const BYPASS: &str = "s3:BypassGovernanceRetention";
    let bucket = match &primary_req.target {
        AuthzTarget::Object(b, _) => *b,
        _ => return None,
    };
    // SEAM-14 INV-AUZ-62: a restricted key holds the bypass only when its restriction names the action
    if !within_restriction(restriction, &[(Some(&bucket), BYPASS)]) {
        tracing::info!(
            allowed = false,
            why = "restriction",
            "authz: GOVERNANCE bypass decision"
        );
        return None;
    }
    let Ok(action) = ActionId::from_str(BYPASS) else {
        return None;
    };
    let req = AuthzRequest {
        action,
        ..primary_req.clone()
    };
    let accepted = match evaluate(evaluator, &req, snap) {
        Ok(d)
            if d.effect == nv_stx_auth::decision::DecisionEffect::Allow
                && d.binding.policy_generation == primary.binding.policy_generation
                && d.binding.guards == primary.binding.guards =>
        {
            // SEAM-14 INV-AUZ-21: the kernel accepts the second decision as it accepted the primary: (S4.7) over the
            // primary's folder pairs too, so K2's guard digests are equal
            match windowed {
                None => accept_decision(input, &snap.guards, &req.target, &req.action, &d).ok(),
                Some((folder_snap, bound)) => {
                    let mut d = d;
                    d.binding.guards = bound.binding.guards.clone();
                    accept_decision(input, folder_snap, &req.target, &req.action, &d).ok()
                }
            }
        }
        _ => None,
    };
    // the second decision is recorded either way, beside the request's primary decision (SEAM-14 condition 3)
    tracing::info!(
        allowed = accepted.is_some(),
        "authz: GOVERNANCE bypass decision"
    );
    accepted
}

/// One evaluation; an evaluator error is the 503 `AUZ_EVALUATOR_UNAVAILABLE`, logged.
fn evaluate(
    evaluator: &dyn AuthorizationEvaluator,
    req: &AuthzRequest,
    snap: &PolicySnapshot,
) -> Result<nv_stx_auth::decision::AuthzDecision, ErrorCode> {
    evaluator.evaluate(req, snap).map_err(|e| {
        let code = auz::AUZ_EVALUATOR_UNAVAILABLE;
        // SEAM-20 INV-ERR-37: an evaluator error is logged with err.kind and err.code before its 503; no bucket, key or
        // access key ID
        tracing::warn!(
            err.code = code.name(),
            err.kind = nv_stx_errors::registry::lookup(code).map(|r| r.kind().public_code()),
            reason = ?e,
            "the authorization evaluator made no decision; refused 503"
        );
        code
    })
}

/// Step 6's two fences over a policy answer: the credential at the generation verified, and the principal's mirror at
/// the generation the grant's facts were read at.
///
/// # Errors
/// `AUZ_POLICY_CHANGED` for either generation moved; `ERR_INTERNAL` for a guard missing from the answer.
/// (S4.7 slice 3) One answered NamespaceRoleBinding as the decision reads it, when it is `principal`'s own and
/// `Active`; `None` for another subject, a group, or a field the decision cannot hold (a non-UTF-8 prefix), so a binding
/// that does not convert grants nothing.
fn role_binding_of(
    b: &nv_stx_metadata::records::role_binding::NamespaceRoleBinding,
    principal: &nv_stx_types::id::PrincipalId,
) -> Option<rbac::HeldBinding> {
    use nv_stx_metadata::records::role_binding::{
        BindingBody as _, BindingScopeKind, RoleBindingState, binding_condition::Condition as C,
        binding_subject::Subject,
    };
    use nv_stx_types::id::{NamespaceId, RoleBindingId, RoleId, TenantId};
    fn id16(b: &[u8]) -> Option<[u8; 16]> {
        b.try_into().ok()
    }
    let own = matches!(b.subject(), Some(Subject::PrincipalId(p)) if p.as_slice() == principal.as_bytes().as_slice());
    if !own || b.binding_state() != Some(RoleBindingState::Active) {
        return None;
    }
    let s = b.scope()?;
    let t = TenantId::from_bytes(id16(&s.tenant_id)?).ok()?;
    let n = NamespaceId::from_bytes(id16(&s.namespace_id)?).ok()?;
    let bucket = || BucketId::from_bytes(id16(&s.bucket_id)?).ok();
    let scope = match BindingScopeKind::try_from(s.kind).ok()? {
        BindingScopeKind::Namespace => rbac::ResourceScope::Namespace(t, n),
        BindingScopeKind::Bucket => rbac::ResourceScope::Bucket(t, n, bucket()?),
        BindingScopeKind::Prefix => {
            rbac::ResourceScope::Prefix(t, n, bucket()?, String::from_utf8(s.prefix.clone()).ok()?)
        }
        BindingScopeKind::Invalid | BindingScopeKind::System | BindingScopeKind::Tenant => {
            return None;
        }
    };
    let conditions = b
        .conditions()
        .iter()
        .map(|c| match c.condition? {
            C::NotBeforeMs(v) => Some(rbac::Condition::NotBefore(v)),
            C::NotAfterMs(v) => Some(rbac::Condition::NotAfter(v)),
            C::MinAssurance(v) => Some(rbac::Condition::MinAssurance(u8::try_from(v).ok()?)),
            C::RequireReason(_) => Some(rbac::Condition::RequireReason),
        })
        .collect::<Option<Vec<_>>>()?;
    Some(rbac::HeldBinding {
        binding: RoleBindingId::from_bytes(id16(b.binding_id())?).ok()?,
        principal: *principal,
        role: RoleId::from_bytes(id16(b.role_id())?).ok()?,
        scope,
        conditions,
        active: true,
        // the field, never prost's getter (which reads an absent bound as 0)
        not_after_ns: b.not_after_ns,
    })
}

fn check_fences(parts: &DecideParts<'_>, answer: &PolicyStateAnswer) -> Result<(), ErrorCode> {
    let ev = parts.evidence;
    let internal = |what: &str| {
        tracing::error!(what, "an authorized request's target cannot be formed");
        err::ERR_INTERNAL
    };
    // SEAM-14 INV-AUZ-30: the credential read now is the generation verified, neither ahead nor behind (CT-AUZ-26)
    let credential_key = PolicyGuardKey::Credential {
        credential: ev.credential,
    };
    match answer.guards.iter().find(|(k, _)| *k == credential_key) {
        Some((_, GuardRead::Present(g))) if g.get() == ev.credential_generation.get() => {}
        Some((_, GuardRead::Present(_))) => {
            tracing::debug!("the credential's generation moved since its signature was verified");
            return Err(auz::AUZ_POLICY_CHANGED);
        }
        _ => return Err(internal("credential guard")),
    }
    // (SEAM-03 0.32) The fence: the decision binds exactly the PrincipalMirror(p) generation the grant's facts were
    // read at (CredentialAnswer field 10); a mirror that moved since (kind, home or membership changed) is the credential
    // generation's case, AUZ_POLICY_CHANGED, so facts cached as Active are never bound after a deactivation
    let mirror_key = PolicyGuardKey::PrincipalMirror {
        principal: ev.principal,
    };
    match answer.guards.iter().find(|(k, _)| *k == mirror_key) {
        Some((_, GuardRead::Present(g))) if *g == parts.grant.facts.mirror_generation => Ok(()),
        Some((_, GuardRead::Present(_))) => {
            tracing::debug!("the principal's mirror moved since the grant's facts were read");
            Err(auz::AUZ_POLICY_CHANGED)
        }
        _ => Err(internal("principal mirror guard")),
    }
}

/// Step 8's kernel facts: the evidence (verify's output), the verified grant and the answer's namespace view, bound.
///
/// # Errors
/// [`authority_code`] of the refusal.
fn bind_input(
    parts: &DecideParts<'_>,
    view: &nv_stx_metadata::lb_adapter::NamespaceAuthorityView,
) -> Result<S3AuthorityInput, ErrorCode> {
    let ev = parts.evidence;
    let scope: NamespaceScope = parts.endpoint.scope;
    let endpoint = EndpointFacts {
        binding: parts.endpoint.binding,
        scope,
        cluster: parts.cluster,
    };
    let policy = CheckedPolicyFacts::check(
        PolicyViewParts {
            scope,
            endpoint: nv_stx_types::context::EndpointBinding {
                endpoint: ev.endpoint,
                generation: ev.endpoint_generation,
            },
            profile: NamespaceProfileRef {
                profile_id: view.profile_id,
                profile_version: view.profile_version,
                trust_class: view.trust_class,
            },
            policy_generation: view.policy_generation,
            storage_format: StorageFormatVersion(view.storage_format_version.get()),
            namespace_epoch: view.namespace_epoch,
        },
        &endpoint,
    )
    .map_err(authority_code)?;
    S3AuthorityInput::bind(
        S3EvidenceFacts {
            tenant: ev.tenant,
            namespace: ev.namespace,
            endpoint: ev.endpoint,
            endpoint_generation: ev.endpoint_generation,
            credential: ev.credential,
            credential_generation: ev.credential_generation,
            principal: ev.principal,
        },
        CredentialFacts {
            credential: parts.grant.credential.id,
            generation: parts.grant.credential.generation,
            principal: parts.grant.principal,
            namespace: parts.grant.namespace_id,
            // (SEAM-03 0.32) The verified grant's own facts (CredentialAnswer fields 7 and 8), never a default; check
            // 4's membership half ran in `authenticate`, and the kernel refuses a home outside the endpoint's tenant
            principal_kind: Some(parts.grant.facts.kind),
            principal_home: Some(parts.grant.facts.home),
        },
        policy,
        endpoint,
    )
    .map_err(authority_code)
}

/// ListBuckets' one read (bucket ops PR2a): no bucket is named, so the keys are the three that need no bucket ID and
/// the namespace policy's stripe 0 (SEAM-14 §3.12: a namespace operation has no key's stripe; CP-019 reads stripe 0).
pub(crate) fn namespace_keys(ev: &VerifiedRequestEvidence) -> Vec<PolicyGuardKey> {
    let mut keys = vec![PolicyGuardKey::NsPolicy { stripe: 0 }];
    keys.extend(discovery_keys(ev));
    keys
}

/// ListBuckets' `ReadPolicyState`, naming no bucket, with the same one retry in total as [`read_policy_state`].
///
/// # Errors
/// As [`read_policy_state`], less the absent-bucket case.
pub(crate) async fn read_namespace_policy_state(
    meta: &MetaClient,
    header: &MetaHeader,
    ev: &VerifiedRequestEvidence,
) -> Result<PolicyStateAnswer, ErrorCode> {
    let req = ReadPolicyState {
        endpoint: ev.endpoint,
        endpoint_generation: ev.endpoint_generation,
        credential: CredentialRef {
            id: ev.credential,
            generation: ev.credential_generation,
        },
        guard_keys: namespace_keys(ev),
        bucket: None,
        folder_chain: FolderChain::default(),
        version_id: None,
    };
    let mut last = err::ERR_INTERNAL;
    for _ in 0..ATTEMPTS {
        // SEAM-14 INV-AUZ-62 OD-AUZ-19: one retry in total, whatever its cause, never unbounded
        match read(meta, header, &req, 1).await {
            Ok(answer) => return Ok(answer),
            Err(Failed::Final(code)) => return Err(client_code(code)),
            Err(Failed::Retry(code)) => last = code,
        }
    }
    Err(client_code(last))
}

/// What a ListBuckets' namespace read decided: everything [`NamespaceDecided::allows`] needs to evaluate
/// `s3:ListBuckets` per candidate bucket.
pub(crate) struct NamespaceDecided {
    /// The bound kernel input every per-bucket decision is accepted against.
    pub(crate) input: S3AuthorityInput,
    /// The read's guard pairs: the C2 `ListBuckets` context and every per-bucket snapshot.
    pub(crate) guards: PolicyGuardSet,
    /// The namespace's authority view, from the same read.
    pub(crate) view: nv_stx_metadata::lb_adapter::NamespaceAuthorityView,
    /// The namespace owner (tenant root) the read answered.
    namespace_owner: Option<nv_stx_types::id::PrincipalId>,
    /// The evaluator the namespace's persisted selection names.
    evaluator: Arc<dyn AuthorizationEvaluator>,
    /// `s3:ListBuckets`.
    action: ActionId,
}

/// ListBuckets' decision before the C2 list (SEAM-14 §3.11.1 rule 3): the two fences, binding check 6, the kernel
/// input and the evaluator. Per-bucket evaluation follows the list ([`NamespaceDecided::allows`]).
///
/// # Errors
/// `AUZ_POLICY_CHANGED`, `AUZ_DENIED` (any restricted credential: SEAM-14 §3.8 check 6, no answered bucket),
/// `AUZ_NAMESPACE_MISMATCH`, `AUZ_EVALUATOR_UNAVAILABLE` or `ERR_INTERNAL`.
pub(crate) fn decide_namespace(
    parts: &DecideParts<'_>,
    answer: &PolicyStateAnswer,
) -> Result<NamespaceDecided, ErrorCode> {
    let internal = |what: &str| {
        tracing::error!(what, "a namespace request's decision cannot be formed");
        err::ERR_INTERNAL
    };
    // a namespace read names no bucket, so none is answered
    if answer.bucket.is_some() || parts.key.is_some() {
        return Err(internal("a bucket in a namespace request"));
    }
    check_fences(parts, answer)?;
    let action_text = action_of(parts.op)
        .filter(|a| {
            matches!(
                *a,
                "s3:ListBuckets"
                    | "s3:CreateBucket"
                    | "nvstx:CreateTenantPrincipal"
                    | "nvstx:PutIdentityMapping"
                    | "nvstx:GetIdentityMapping"
                    | "nvstx:DeleteIdentityMapping"
                    | "nvstx:ListIdentityMappings"
                    | "nvstx:PutFolderSecurity"
                    | "nvstx:GetFolderSecurity"
                    | "nvstx:DeleteFolderSecurity"
            )
        })
        .ok_or_else(|| internal("action"))?;
    // SEAM-14 INV-AUZ-62: check 6 with no answered bucket: every restricted credential is denied, rendered as the
    // evaluator's deny (SEAM-14 0.27: a per-candidate filter by r.buckets would be a later widening)
    if !within_restriction(parts.restriction, &[(None, action_text)]) {
        tracing::debug!("a restricted credential cannot list buckets; denied");
        return Err(auz::AUZ_DENIED);
    }
    let view = &answer.namespace_authority;
    let input = bind_input(parts, view)?;
    let evaluator = evaluator_for(choose_evaluator(Some(&view.authz_selection.to_cbe_vec())))?;
    let action = ActionId::from_str(action_text).map_err(|_| internal("action"))?;
    Ok(NamespaceDecided {
        input,
        guards: present_pairs(&answer.guards)?,
        view: view.clone(),
        namespace_owner: answer.namespace_owner,
        evaluator,
        action,
    })
}

impl NamespaceDecided {
    /// Whether `s3:ListBuckets` allows the caller to see one listed bucket: evaluated on a `Bucket` target with that
    /// bucket's owner (SEAM-14 §3.11.1 rule 3: the caller returns only allowed entries; the evaluator never lists), and
    /// an allow accepted by the kernel against the bound input.
    ///
    /// # Errors
    /// `AUZ_EVALUATOR_UNAVAILABLE`, `AUZ_POLICY_CHANGED` (a decision not bound to the read) or `ERR_INTERNAL`.
    pub(crate) fn allows(&self, listed: &ListedBucket) -> Result<bool, ErrorCode> {
        let bucket = listed.bucket;
        let scope = *self.input.scope();
        // Per SEAM-03 0.18, the owner is fenced by BucketPolicy(bucket), read with it in the list's snapshot; the decision
        // binds that pair beside the namespace read's (SEAM-14 INV-AUZ-62: an allow binds every guard it consumed)
        let mut pairs: Vec<(PolicyGuardKey, core::num::NonZeroU64)> = self
            .guards
            .pairs()
            .filter(|(k, _)| !matches!(k, PolicyGuardKey::BucketPolicy { .. }))
            .map(|(k, g)| (k.clone(), g))
            .collect();
        pairs.push((
            PolicyGuardKey::BucketPolicy { bucket },
            listed.policy_generation,
        ));
        let guards = PolicyGuardSet::new(pairs).map_err(|_| {
            tracing::error!("a listed bucket's guard pairs do not form a set");
            err::ERR_INTERNAL
        })?;
        let principal = self.input.principal();
        let target = AuthzTarget::Bucket(bucket);
        let req = AuthzRequest {
            scope,
            principal,
            action: self.action.clone(),
            target: target.clone(),
        };
        let snap = PolicySnapshot {
            role_grants: None,
            scope,
            bucket: Some(bucket),
            policy_generation: self.input.policy_generation(),
            // the owner CP-019 joined (SEAM-03 §3.16) from the bucket's record in the list's snapshot
            bucket_owner: Some(listed.owner),
            namespace_owner: self.namespace_owner,
            bucket_policy: None,
            // SEAM-14 INV-AUZ-62: membership only for the verified principal (the grant's namespace is the endpoint's)
            namespace_member: Some(principal),
            guards,
        };
        let decision = evaluate(self.evaluator.as_ref(), &req, &snap)?;
        match accept_decision(&self.input, &snap.guards, &target, &self.action, &decision) {
            Ok(_) => Ok(true),
            // a deny only leaves the bucket out; its reason is never shown (SEAM-14 §3.11.1 rule 6)
            Err(AcceptRefusal::NotAllowed(_)) => Ok(false),
            Err(other) => Err(accept_code(other)),
        }
    }

    /// CreateBucket's decision (bucket ops PR2b): `s3:CreateBucket` on the `Namespace` target with the namespace read's
    /// guards, its owner and the caller's membership, accepted by the kernel against the bound input. The new name is
    /// not part of the target: the decision is the caller's right to create in this namespace (OD-AUZ-30).
    ///
    /// # Errors
    /// `AUZ_DENIED` (the evaluator's deny: not the namespace owner, or no owner read), `AUZ_EVALUATOR_UNAVAILABLE`,
    /// `AUZ_POLICY_CHANGED` (a decision not bound to the read) or `ERR_INTERNAL` (another action).
    pub(crate) fn accept_create(&self) -> Result<AcceptedDecision, ErrorCode> {
        self.accept_namespace_action("s3:CreateBucket")
    }

    /// (S1.14 task 3) CreateTenantPrincipal's decision: `nvstx:CreateTenantPrincipal` on the `Namespace` target, decided
    /// and accepted exactly as [`Self::accept_create`] (the owner-only evaluator allows it to the namespace owner alone).
    ///
    /// # Errors
    /// As [`Self::accept_create`].
    pub(crate) fn accept_create_principal(&self) -> Result<AcceptedDecision, ErrorCode> {
        self.accept_namespace_action("nvstx:CreateTenantPrincipal")
    }

    /// (S4.7) An identity-mapping operation's decision: its `nvstx:*IdentityMapping(s)` action on the `Namespace`
    /// target, decided and accepted exactly as [`Self::accept_create`], so only the namespace owner is allowed.
    ///
    /// # Errors
    /// As [`Self::accept_create`]; `ERR_INTERNAL` for an operation that is not an identity-mapping one.
    pub(crate) fn accept_identity_mapping(
        &self,
        op: S3OperationId,
    ) -> Result<AcceptedDecision, ErrorCode> {
        let expected = match op {
            S3OperationId::PutIdentityMapping
            | S3OperationId::GetIdentityMapping
            | S3OperationId::DeleteIdentityMapping
            | S3OperationId::ListIdentityMappings => action_of(op),
            _ => None,
        };
        let Some(expected) = expected else {
            tracing::error!("an identity-mapping acceptance for another operation");
            return Err(err::ERR_INTERNAL);
        };
        // interim: owner; namespace.security-admin replaces it when namespace role bindings land
        self.accept_namespace_action(expected)
    }

    /// (S4.7, WP-D3-07) A folder-security operation's decision: its `nvstx:*FolderSecurity` action on the `Namespace`
    /// target, decided and accepted exactly as [`Self::accept_create`], so only the namespace owner is allowed.
    ///
    /// # Errors
    /// As [`Self::accept_create`]; `ERR_INTERNAL` for an operation that is not a folder-security one.
    pub(crate) fn accept_folder_security(
        &self,
        op: S3OperationId,
    ) -> Result<AcceptedDecision, ErrorCode> {
        let expected = match op {
            S3OperationId::PutFolderSecurity
            | S3OperationId::GetFolderSecurity
            | S3OperationId::DeleteFolderSecurity => action_of(op),
            _ => None,
        };
        let Some(expected) = expected else {
            tracing::error!("a folder-security acceptance for another operation");
            return Err(err::ERR_INTERNAL);
        };
        // interim: owner; namespace.security-admin replaces it when namespace role bindings land
        self.accept_namespace_action(expected)
    }

    fn accept_namespace_action(&self, expected: &str) -> Result<AcceptedDecision, ErrorCode> {
        if self.action.as_str() != expected {
            tracing::error!(
                expected,
                "a namespace decision for another action reached a namespace create"
            );
            return Err(err::ERR_INTERNAL);
        }
        let scope = *self.input.scope();
        let principal = self.input.principal();
        let target = AuthzTarget::Namespace;
        let req = AuthzRequest {
            scope,
            principal,
            action: self.action.clone(),
            target: target.clone(),
        };
        let snap = PolicySnapshot {
            role_grants: None,
            scope,
            bucket: None,
            policy_generation: self.input.policy_generation(),
            bucket_owner: None,
            namespace_owner: self.namespace_owner,
            bucket_policy: None,
            // SEAM-14 INV-AUZ-62: membership only for the verified principal (the grant's namespace is the endpoint's)
            namespace_member: Some(principal),
            guards: self.guards.clone(),
        };
        let decision = evaluate(self.evaluator.as_ref(), &req, &snap)?;
        // SEAM-14 INV-AUZ-21: the kernel accepts the decision before any request context exists
        accept_decision(&self.input, &snap.guards, &target, &self.action, &decision)
            .map_err(accept_code)
    }
}

// S1.17: the CP-018 admission in every build with CP-018 linked, a product build's included (the bed's pipeline tests
// are `tests.rs`)
#[cfg(all(test, feature = "provider-cp-018"))]
#[path = "authz_cp018_tests.rs"]
mod cp018_tests;
