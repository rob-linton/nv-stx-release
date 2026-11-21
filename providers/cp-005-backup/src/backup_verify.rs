//! S4.18 B3a: CP-005's handler for `POST /v1/namespaces/{namespace_id}/backup-policies/{policy_id}/verify` (SEAM-17
//! registry row `namespaces.backup_policies.verify`, `ProductDispatch(Backup)`, cluster authority, non-mutating; the
//! interim route the XO adopted and nv-stx (SEAM-17) accepted on 15 November 2026; SEAM-24 §3.10.2, §3.18.2).
//!
//! Order (each refusal reads nothing after it, and nothing is ever written, journaled or stored):
//! 1. The target chain is exactly `[tenant, namespace]` and the dispatch carries fields 3, 4 and 14 (cluster authority,
//!    its principal, the session's state generation), and field 6 names `policy_id`: else `ERR_MALFORMED_MESSAGE` (a
//!    host defect). A principal of another tenant, or a `policy_id` that is no `BackupPolicyId`, is the concealed
//!    `ERR_CONCEALED_NOT_FOUND`, the answer of a missing policy (nv-stx3: a non-owner reads like an absent policy).
//! 2. The body is `{"seq", "trust_anchor"}`, unknown members refused (`MGT_FIELD_INVALID`). `seq` is a JSON decimal
//!    string of a u64 (`^(0|[1-9][0-9]*)$`, at most 20 digits, no overflow), else 400 `DM_NON_CANONICAL_TEXT`.
//!    `trust_anchor` is [`crate::trust_anchor::Anchor`]'s form, else 400 `DM_MALFORMED_ENCODING`.
//! 3. **One policy read** (`0x0101` `metadata.backup_policy.get`; nv-stx's verify-ids ruling (A)): storage answers the
//!    policy's `dest_id`, `repository_id` and public profile for its owner, or the concealed not-found, which passes
//!    through as it is. The client never names a key, a Destination or a repository.
//! 4. **At most [`MAX_READS`] repository reads** (`0x0102` `repository.get`), each ≤ 256 KiB (storage and the agent
//!    refuse more, never truncated), derived here from the policy's repository: the seal `ckpt/<seq:016x>.seal` first,
//!    then the manifest of the checkpoint the verified seal names, `ckpt/<seq:016x>-<checkpoint_id:032x>.mf` (S4.18
//!    T2-1d: per-attempt manifest keys; a seal that does not verify names nothing, and no manifest is read), then the
//!    `repository` descriptor. Storage re-checks every read against a live policy of the namespace (ruling condition
//!    4). Any non-200 read passes through as its problem: a missing checkpoint object is storage's typed
//!    `IO_NOT_FOUND` (404 with its `detail_code`), never the concealed not-found and never a 500; a policy deleted
//!    since the get is the concealed not-found.
//! 5. The seal goes through `nv_stx_backup::verify::verify_seal` (the signed acceptance the storage kernel stored),
//!    every other object through `verify_repository_object`, against the caller's anchor (and the namespace's
//!    repository scope). A tampered object is a **reported** failure: `200` with `verified: false` and the object's
//!    key and reason, never a 5xx.
//!
//! The answer is `200` (synchronous, never `202`; the agent adds `Cache-Control: no-store` to every answer) with the
//! policy, the sequence, the result and the anchor's SPKI SHA-256 fingerprint, stating that the result holds against the
//! caller-supplied anchor: the route never vouches for the anchor (nv-stx3's ruling (c)). The anchor itself is never
//! logged or answered (ruling (b)). The whole verify is bounded: one get and at most three reads, each nested request
//! bounded by the open `DISPATCH`'s own remaining budget (the SDK's rule, SEAM-16 §3.19.5), so it ends within the
//! route deadline.

use nv_stx_backup::verify::{
    ObjectRefused, Refused, RepositoryReport, RepositoryScope, manifest_key, seal_key,
    verify_repository_object, verify_seal, verify_sealed_manifest,
};
use nv_stx_errors::{ErrorCode, dm, err, mgt};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind, ScopeRef};
use nv_stx_types::id::{BackupPolicyId, CheckpointId, Id128, NamespaceId, RepositoryId, TenantId};
use nv_stx_types::principal::{AuthorityScope, PrincipalHome};
use serde::Deserialize;

use crate::route::{Forwarded, MetadataForward};
use crate::trust_anchor::{Anchor, AwsLc};

/// The route's operation (SEAM-17 registry row).
pub const OPERATION: &str = dispatch::OPERATION_BACKUP_POLICY_VERIFY;
/// Most repository reads one verify makes.
pub const MAX_READS: usize = 3;
/// The answer's statement of what the result holds against (nv-stx3's ruling (c)).
pub const VERIFIED_AGAINST: &str = "caller_supplied_trust_anchor";
/// Longest `seq` text: `u64::MAX` has 20 digits.
const SEQ_MAX_DIGITS: usize = 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyBody {
    seq: String,
    trust_anchor: String,
}

/// The policy read's answer (storage's `metadata.backup_policy.get`); any other member is refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyIds {
    dest_id: String,
    repository_id: String,
    #[allow(dead_code)]
    destination: PublicProfile,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct PublicProfile {
    kind: String,
    bucket: String,
    prefix: String,
}

/// `text` as a u64 when it is its canonical decimal form (module docs step 2).
#[must_use]
pub fn parse_seq(text: &str) -> Option<u64> {
    let b = text.as_bytes();
    let canonical = !b.is_empty()
        && b.len() <= SEQ_MAX_DIGITS
        && b.iter().all(u8::is_ascii_digit)
        && (b.len() == 1 || b.first() != Some(&b'0'));
    canonical.then(|| text.parse::<u64>().ok()).flatten()
}

/// The repository-relative keys one verify reads for `seq` when its seal names `checkpoint`, in reading order (SEAM-24
/// §3.10.1): the seal, the sealed checkpoint's manifest, the descriptor.
#[must_use]
pub fn keys_for(seq: u64, checkpoint: &CheckpointId) -> [String; MAX_READS] {
    [
        seal_key(seq),
        manifest_key(seq, checkpoint),
        "repository".to_owned(),
    ]
}

/// The short reason one refused object is answered with (≤ 64 bytes; never the object's bytes).
fn reason(r: &ObjectRefused) -> &'static str {
    match r {
        ObjectRefused::Object(Refused::Container(_)) => "object_invalid",
        ObjectRefused::Object(Refused::NotTheAnchor) => "signer_not_the_trust_anchor",
        ObjectRefused::Object(Refused::BadSignature) => "signature_invalid",
        ObjectRefused::UnknownKey => "key_unknown",
        ObjectRefused::KindMismatch => "kind_mismatch",
        ObjectRefused::SeqMismatch => "seq_mismatch",
        ObjectRefused::ForeignScope => "foreign_scope",
        ObjectRefused::SealInvalid => "seal_invalid",
        ObjectRefused::CheckpointMismatch => "checkpoint_mismatch",
        ObjectRefused::NotSealed => "manifest_not_sealed",
    }
}

/// A problem document for `code`, or a bare 500 if the registry cannot render one (logged; never a success). Also the
/// policy get's ([`crate::backup_policy_get`]).
pub(crate) fn refuse(code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    dispatch::problem_response(code, id).unwrap_or_else(|| {
        tracing::error!(code = %code, "cp-005: a verify refusal rendered no problem document");
        DispatchResponse {
            status: 500,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        }
    })
}

/// The `[tenant, namespace]` a chain names.
pub(crate) fn scope_of(chain: &[ScopeRef]) -> Option<(TenantId, NamespaceId)> {
    let [t, n] = chain else { return None };
    if t.kind != ScopeKind::Tenant as i32 || n.kind != ScopeKind::Namespace as i32 {
        return None;
    }
    let tenant = TenantId::from_bytes(<[u8; 16]>::try_from(t.id.as_slice()).ok()?).ok()?;
    let namespace = NamespaceId::from_bytes(<[u8; 16]>::try_from(n.id.as_slice()).ok()?).ok()?;
    Some((tenant, namespace))
}

/// The caller's home when the agent filled fields 3, 4 and 14 as a cluster dispatch (`None`: a host defect).
pub(crate) fn home_of(request: &DispatchRequest) -> Option<PrincipalHome> {
    let authority = request.authority.as_ref()?.to_domain()?;
    let principal = request.principal.as_ref()?.to_domain()?;
    (matches!(authority, AuthorityScope::Cluster(_))
        && principal.authority == authority
        && request.principal_state_generation != 0)
        .then_some(principal.home)
}

/// An inner request of `operation` with `body`, carrying the open dispatch's request ID, chain, deadline and fields 4
/// and 14 as they are (the agent compares them byte for byte); no field 3, no field 9 (the verify and the policy get
/// carry none).
pub(crate) fn inner(
    request: &DispatchRequest,
    operation: &str,
    body: &serde_json::Value,
) -> DispatchRequest {
    DispatchRequest {
        request_id: request.request_id.clone(),
        operation: operation.to_owned(),
        target_chain: request.target_chain.clone(),
        principal: request.principal.clone(),
        body: body.to_string().into_bytes(),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    }
}

/// Handles one verify (module docs). `request` is the route's dispatch as the agent sent it.
pub fn verify(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    let Ok(id) = <[u8; 16]>::try_from(request.request_id.as_slice()) else {
        // decode_request refuses it first; never reached
        return DispatchResponse {
            status: 400,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        };
    };
    let (Some((tenant, namespace)), Some(home), Some(policy_text)) = (
        scope_of(&request.target_chain),
        home_of(request),
        request.path_param("policy_id"),
    ) else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    // SEAM-14 INV-AUZ-62: another tenant's principal is never this tenant's root; the answer of an absent policy
    if !matches!(home, PrincipalHome::Tenant(t) if t == tenant) {
        tracing::info!("cp-005: verify refused by the tenant pre-check; concealed");
        return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
    }
    let Ok(policy) = BackupPolicyId::parse_text(policy_text) else {
        return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
    };
    let Ok(body) = serde_json::from_slice::<VerifyBody>(&request.body) else {
        return refuse(mgt::MGT_FIELD_INVALID, &id);
    };
    let Some(seq) = parse_seq(&body.seq) else {
        return refuse(dm::DM_NON_CANONICAL_TEXT, &id);
    };
    let anchor = match Anchor::parse(&body.trust_anchor) {
        Ok(a) => a,
        Err(why) => {
            tracing::info!(
                ?why,
                "cp-005: verify refused: the trust anchor is not the ruled form"
            );
            return refuse(dm::DM_MALFORMED_ENCODING, &id);
        }
    };
    // nv-stx's verify-ids ruling (A): the policy's IDs come from storage, for its owner, never from the client
    let get = inner(
        request,
        dispatch::OPERATION_BACKUP_POLICY_GET,
        &serde_json::json!({ "policy_id": policy.to_text() }),
    );
    let ids = match forward.forward(&get) {
        Forwarded::Answered(r) if r.status == 200 => r,
        Forwarded::Answered(r) => return r,
        Forwarded::NotSent | Forwarded::Unknown => {
            tracing::warn!("cp-005: verify: the policy read did not complete; refused");
            return refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id);
        }
    };
    let Some((dest_id, repository)) = serde_json::from_slice::<PolicyIds>(&ids.body)
        .ok()
        .and_then(|p| Some((p.dest_id, RepositoryId::parse_text(&p.repository_id).ok()?)))
    else {
        tracing::error!("cp-005: verify: storage's policy read answered another shape");
        return refuse(err::ERR_INTERNAL, &id);
    };
    let Ok(repository_id) = Id128::from_bytes(*repository.as_bytes()) else {
        return refuse(err::ERR_INTERNAL, &id);
    };
    let scope = RepositoryScope {
        tenant,
        namespace,
        repository: repository_id,
    };
    // SEAM-24 INV-BAK-07: the keys (§3.10.1) are derived here under the policy's own repository, never named by the
    // client; at most MAX_READS reads
    let read = |key: &str| {
        let read = inner(
            request,
            dispatch::OPERATION_REPOSITORY_GET,
            &serde_json::json!({
                "dest_id": dest_id,
                "repository_id": repository.to_text(),
                "key": key,
            }),
        );
        match forward.repository_get(&read) {
            Forwarded::Answered(r) if r.status == 200 => Ok(r.body),
            // SEAM-20 INV-ERR-01: a missing object, a vanished policy or an over-bound object is its own refusal
            Forwarded::Answered(r) => Err(r),
            Forwarded::NotSent | Forwarded::Unknown => {
                tracing::warn!("cp-005: verify: a repository read did not complete; refused");
                Err(refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id))
            }
        }
    };
    let mut report = RepositoryReport::default();
    // SEAM-24 INV-BAK-24: only the operator-supplied anchor is trusted; a refusal is reported, never a 5xx. The seal
    // first: the manifest read is the one of the checkpoint a verified seal names (the per-attempt key, S4.18 T2-1d)
    let seal = seal_key(seq);
    let sealed = match read(&seal) {
        Ok(bytes) => verify_seal(&mut report, &seal, &bytes, anchor.trust_anchor(), &AwsLc),
        Err(r) => return r,
    };
    // SEAM-24 INV-BAK-07: the manifest must be the one the seal accepted (its checkpoint and digest), whose signed body
    // names this repository's scope; a refused seal reads no manifest
    if let Some(sealed) = sealed {
        let key = manifest_key(seq, &sealed.checkpoint);
        match read(&key) {
            Ok(bytes) => verify_sealed_manifest(
                &mut report,
                &key,
                &bytes,
                &scope,
                &sealed,
                anchor.trust_anchor(),
                &AwsLc,
            ),
            Err(r) => return r,
        }
    }
    match read("repository") {
        Ok(bytes) => verify_repository_object(
            &mut report,
            "repository",
            &bytes,
            &scope,
            anchor.trust_anchor(),
            &AwsLc,
        ),
        Err(r) => return r,
    }
    let fingerprint = anchor.fingerprint_hex();
    let verified = report.passed();
    tracing::info!(
        trust_anchor_sha256 = %fingerprint,
        verified,
        objects = report.objects,
        refused = report.refused.len(),
        "cp-005: checkpoint verified against the caller-supplied anchor"
    );
    let refused: Vec<serde_json::Value> = report
        .refused
        .iter()
        .map(|(k, r)| serde_json::json!({ "key": k, "reason": reason(r) }))
        .collect();
    let body = serde_json::json!({
        "policy_id": policy.to_text(),
        "seq": seq.to_string(),
        "verified": verified,
        "objects": report.objects,
        "refused": refused,
        "trust_anchor_sha256": fingerprint,
        "verified_against": VERIFIED_AGAINST,
    });
    DispatchResponse {
        status: 200,
        body: body.to_string().into_bytes(),
        etag_revision: None,
        audit_ref: Vec::new(),
    }
}

#[cfg(test)]
#[path = "backup_verify_tests.rs"]
mod tests;
