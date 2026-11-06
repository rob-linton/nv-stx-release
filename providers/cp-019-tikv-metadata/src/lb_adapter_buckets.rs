//! C2 `ListBuckets` (SEAM-08 method 11; bucket ops PR2a, XO ruling of 6 November 2026): the buckets of the endpoint's
//! namespace, read from one snapshot, each with its owner and creation time, so nv-stx-lb can evaluate `s3:ListBuckets`
//! per bucket (SEAM-14 §3.11.1 rule 3: only the caller's own buckets are listed; the evaluator never lists). There is
//! no capability: as for `ListObjects`, the scope comes from the verified context's endpoint (INV-MD-02).
//!
//! The order, every step before the snapshot refusing without a read:
//! 1. decode (`ERR_MALFORMED_MESSAGE`);
//! 2. the acceptance rule of skeleton item (c) (one uniform `AUZ_SERVICE_NOT_ASSIGNED`);
//! 3. the context guard kinds (`Folder` is `ERR_FEATURE_DISABLED`);
//! 4. one snapshot: the context check, then the BucketNameCatalog `0x02` scan of the namespace, each entry joined to
//!    its BucketRecord `0x03` through `assemble_bucket` (the catalog holds only `Active` buckets, §3.6.1) and to its
//!    bucket policy stripe 0 (the `BucketPolicy(bucket)` generation that fences the owner);
//! 5. the answer, shape-checked and encoded within one frame.
//!
//! A namespace holding more than [`LIST_BUCKETS_MAX`] buckets is refused with `MD_BOUND_EXCEEDED`, never answered with
//! a truncated list (SEAM-20 INV-ERR-01): ListBuckets carries no continuation in this version.

use nv_stx_errors::{NvStxError, err, md};
use nv_stx_metadata::authority::{
    BucketRecordKey, FAMILY_BUCKET_NAME_CATALOG, MdError, NamespaceKey as _, PolicyStripeKey,
    StripeScope,
};
use nv_stx_metadata::key::{self, KeyBuf};
use nv_stx_metadata::lb_adapter::{LIST_BUCKETS_MAX, ListBucketsAnswer, ListedBucket, wire};
use nv_stx_metadata::records::policy_state::{BucketNameEntry, BucketRecord, assemble_bucket};
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_types::id::BucketId;
use nv_stx_types::{NamespaceScope, ServiceInstanceRef};

use nv_stx_auth::s3cred::Clock;

use super::resolve::screen_guards;
use super::{
    EndpointDirectory, GuardStandIns, HolderDirectory, LbAdapter, PolicySnapshot, PolicyStateStore,
    ServiceAssignments, error, read_record,
};
use crate::token_seal::TokenRootRing;

/// The encoded answer's bound: the same frame budget as a `ListObjects` page.
pub(crate) const LIST_BUCKETS_ANSWER_MAX: usize = 48 * 1_024;

fn malformed() -> NvStxError {
    error(md::MD_VALUE_MALFORMED)
}

impl<E, S, P, G, O, K, R, H> LbAdapter<E, S, P, G, O, K, R, H>
where
    E: EndpointDirectory,
    S: ServiceAssignments,
    P: PolicyStateStore,
    G: GuardStandIns,
    K: Clock,
    R: TokenRootRing,
    H: HolderDirectory,
{
    /// C2 `ListBuckets` (SEAM-08 method 11): the encoded `ListBucketsAnswer` for one encoded `ListBucketsRequest` from
    /// the authenticated `peer`.
    ///
    /// # Errors
    /// - `ERR_MALFORMED_MESSAGE`: outside the fixed shape (before any read).
    /// - `AUZ_SERVICE_NOT_ASSIGNED`: not nv-stx-lb, an unknown or stale endpoint, a context scope other than the
    ///   endpoint's, or an unassigned member (uniform, before any read).
    /// - `ERR_FEATURE_DISABLED`: a `Folder` context guard (before any read).
    /// - `AUZ_POLICY_CHANGED`: the context's policy generation or a guard differs from the store.
    /// - `MD_BOUND_EXCEEDED`: more than [`LIST_BUCKETS_MAX`] buckets in the namespace.
    /// - the store's failure class; `MD_VALUE_MALFORMED` / `MD_OWNERSHIP_MISMATCH` for malformed or foreign stored state.
    /// - `ERR_INTERNAL`: an answer that cannot be encoded or does not fit its frame.
    pub async fn list_buckets(
        &self,
        peer: &ServiceInstanceRef,
        request: &[u8],
    ) -> Result<Vec<u8>, NvStxError> {
        // SEAM-03 INV-MD-34: the fixed shape is checked before any read
        let req =
            wire::decode_list_buckets(request).map_err(|_| error(err::ERR_MALFORMED_MESSAGE))?;
        let scope = self.accept_context(peer, &req.ctx)?;
        screen_guards(&req.ctx)?;
        let mut snap = self.ports.store.snapshot().await?;
        let buckets = match self.check_context(&mut snap, &scope, &req.ctx).await {
            Ok(()) => catalog(&mut snap, &scope).await,
            Err(e) => Err(e),
        }
        .inspect_err(|e| {
            if e.code() == md::MD_VALUE_MALFORMED || e.code() == md::MD_OWNERSHIP_MISMATCH {
                // an integrity failure names the endpoint and the code only: never a bucket name
                tracing::error!(
                    endpoint = ?req.ctx.endpoint,
                    code = ?e.code(),
                    "md.lb_adapter: bucket list refused on malformed stored state"
                );
            }
        })?;
        // SEAM-03 INV-MD-34: the adapter checks its own answer before it leaves, and it fits one frame
        let bytes = wire::encode_list_buckets_answer(&ListBucketsAnswer { buckets })
            .map_err(|_| error(err::ERR_INTERNAL))?;
        if bytes.len() > LIST_BUCKETS_ANSWER_MAX {
            return Err(error(err::ERR_INTERNAL));
        }
        Ok(bytes)
    }
}

/// Every bucket of `scope` in name order: the namespace's BucketNameCatalog range, each entry joined to its record.
async fn catalog<Q: PolicySnapshot>(
    snap: &mut Q,
    scope: &NamespaceScope,
) -> Result<Vec<ListedBucket>, MdError> {
    // SEAM-03 INV-MD-07: both ends lie inside the scope's own catalog header; a request names no range
    let header = KeyBuf::namespace(
        scope.tenant.as_bytes(),
        scope.namespace.as_bytes(),
        FAMILY_BUCKET_NAME_CATALOG,
    )?;
    let range = key::prefix_range(header.as_bytes(), b"")?;
    let limit = u32::try_from(LIST_BUCKETS_MAX.saturating_add(1)).unwrap_or(u32::MAX);
    let rows = snap.scan(range.start, range.end, limit).await?;
    // SEAM-20 INV-ERR-01: a namespace over the bound is an explicit refusal, never a silently truncated list
    if rows.len() > LIST_BUCKETS_MAX {
        return Err(error(md::MD_BOUND_EXCEEDED));
    }
    let mut out = Vec::with_capacity(rows.len());
    for (k, v) in &rows {
        // SEAM-03 INV-MD-05: every scanned value passes the §3.5 owner check, as a point read's does
        let entry = crate::authority::decode_record::<BucketNameEntry>(k, v)?.record;
        let name = name_of(header.as_bytes(), k)?;
        let id: [u8; 16] = entry
            .bucket_id
            .as_slice()
            .try_into()
            .map_err(|_| malformed())?;
        let bucket = BucketId::from_bytes(id).map_err(|_| malformed())?;
        // SEAM-03 INV-MD-38: a catalog entry exists only with its record; one without is malformed state
        let record =
            read_record::<BucketRecord, _>(snap, BucketRecordKey { bucket }.encode_in(scope)?)
                .await?
                .ok_or_else(malformed)?;
        // the catalog entry and the record must describe one Active bucket with one owner (R14)
        let assembled = assemble_bucket(&name, &entry, &record)?;
        // the owner's fence (SEAM-03 0.18: bucket_owner is fenced by BucketPolicy(bucket)): the bucket's one logical
        // policy generation, read at stripe 0 in this snapshot, so the lb's per-bucket decision binds what was read
        let stripe = read_record::<PolicyStripe, _>(
            snap,
            PolicyStripeKey {
                scope: StripeScope::Bucket(bucket),
                stripe: 0,
            }
            .encode_in(scope)?,
        )
        .await?
        .ok_or_else(malformed)?;
        // SEAM-03 INV-MD-38 OD-MD-30: the record's bucket_policy_generation is written to every bucket stripe
        if stripe.policy_generation != record.bucket_policy_generation {
            return Err(malformed());
        }
        let policy_generation =
            core::num::NonZeroU64::new(stripe.policy_generation).ok_or_else(malformed)?;
        out.push(ListedBucket {
            bucket,
            name,
            owner: assembled.owner,
            policy_generation,
            created_at_ns: record.created_at_ns,
        });
    }
    Ok(out)
}

/// The bucket name of a scanned catalog key: inside the catalog header, one terminated component, nothing after it.
fn name_of(header: &[u8], raw: &[u8]) -> Result<Vec<u8>, MdError> {
    // SEAM-03 INV-MD-07: a scanned key outside the namespace's catalog header is a fault, never listed
    if !raw.starts_with(header) {
        return Err(malformed());
    }
    let (_, mut r) = key::read_header(raw).map_err(|_| malformed())?;
    let name = r.esc().map_err(|_| malformed())?;
    r.finish().map_err(|_| malformed())?;
    if name.is_empty() {
        return Err(malformed());
    }
    Ok(name)
}

#[cfg(test)]
#[path = "lb_adapter_buckets_tests.rs"]
mod tests;
