//! ListBuckets past authentication (bucket ops PR2a, XO ruling of 6 November 2026): `aws s3 ls` with no bucket.
//!
//! 1. One `ReadPolicyState` naming no bucket ([`super::authz::read_namespace_policy_state`]) and the namespace decision
//!    ([`super::authz::decide_namespace`]): the two fences, binding check 6 (a restricted credential is denied: SEAM-14
//!    §3.8, no answered bucket), the kernel input and the evaluator.
//! 2. One C2 `ListBuckets` (method 11; read-only, no capability): every bucket of the namespace with its owner, read
//!    by CP-019 in one snapshot after it rechecks the read's guards.
//! 3. `s3:ListBuckets` evaluated per bucket on a `Bucket` target (SEAM-14 §3.11.1 rule 3): only allowed entries are
//!    rendered; a denied one is left out without a trace in the answer.
//! 4. CP-021's `list_buckets_document` builds the `ListAllMyBucketsResult` and `render_success` frames it.

use nv_stx_cp_021_s3::bucket::{BucketEntry, list_buckets_document};
use nv_stx_errors::err;
use nv_stx_locks::time::MonotonicClock;
use nv_stx_metadata::lb_adapter::{LbVerifiedContext, ListBuckets};
use nv_stx_s3::adapter::{S3Error, S3ProtocolAdapter as _, S3Response, SuccessOutcome};
use nv_stx_s3::op::VerifiedRequestEvidence;
use nv_stx_s3::sigv4::SigningRegion;
use nv_stx_types::principal::CredentialRef;

use super::Pipeline;
use super::authz::NamespaceDecided;
use super::relay::envelope_scope;
use crate::meta::MetaHeader;

/// What one ListBuckets carries past its namespace decision.
pub(super) struct BucketList<'a> {
    /// The verified request.
    pub(super) ev: &'a VerifiedRequestEvidence,
    /// The namespace decision.
    pub(super) decided: &'a NamespaceDecided,
    /// The request's META header (its scope is replaced by the decision's).
    pub(super) header: &'a MetaHeader,
    /// The endpoint's signing region (each entry's `BucketRegion`).
    pub(super) region: &'a SigningRegion,
}

impl<C: MonotonicClock> Pipeline<C> {
    /// One ListBuckets answer: the caller's own buckets of the endpoint's namespace.
    ///
    /// # Errors
    /// [`S3Error`]: the C2 refusal by [`crate::meta::MetaError::bucket_list_code`], a per-bucket evaluation that could
    /// not decide, or an answer `list_buckets_document` refuses.
    pub(super) async fn list_buckets(&self, l: BucketList<'_>) -> Result<S3Response, S3Error> {
        let scope = *l.decided.input.scope();
        let eh = MetaHeader {
            scope: envelope_scope(&scope, &l.decided.view),
            ..l.header.clone()
        };
        let req = ListBuckets {
            // SEAM-02 INV-DM-09: the context comes from the bound input and the read, never the request
            ctx: LbVerifiedContext {
                endpoint: l.ev.endpoint,
                endpoint_generation: l.ev.endpoint_generation,
                scope,
                principal: l.ev.principal,
                credential: CredentialRef {
                    id: l.ev.credential,
                    generation: l.ev.credential_generation,
                },
                policy_generation: l.decided.input.policy_generation(),
                guards: l.decided.guards.clone(),
            },
        };
        let a = self.meta.list_buckets(&eh, &req).await.map_err(|e| {
            tracing::debug!(class = e.class(), "ListBuckets refused");
            S3Error::code(e.bucket_list_code())
        })?;
        let mut kept = Vec::with_capacity(a.buckets.len());
        for b in &a.buckets {
            // per SEAM-14 §3.11.1 rule 3: per candidate, on its own Bucket target and owner; the evaluator never lists
            if !l.decided.allows(b).map_err(S3Error::code)? {
                continue;
            }
            let created_ms = u64::try_from(b.created_at_ns / 1_000_000).map_err(|_| {
                tracing::error!("a listed bucket's creation time is before the epoch");
                S3Error::code(err::ERR_INTERNAL)
            })?;
            kept.push(BucketEntry {
                name: &b.name,
                created_ms,
            });
        }
        // the caller's own principal: the document names no other
        let owner = l.ev.principal.to_string();
        let document = list_buckets_document(&kept, Some(&owner), l.region)?;
        Ok(self.adapter.render_success(
            SuccessOutcome::ListBuckets { document },
            &l.header.request_id,
        ))
    }
}
