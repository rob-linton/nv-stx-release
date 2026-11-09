//! C2 `LookupLimits` (SEAM-08 method 6; SEAM-03 §3.16; SEAM-21 slice 1): the SEAM-21 flow terms (`0x0010`-`0x0013`)
//! of one bucket of the endpoint's namespace, read from one snapshot, so nv-stx-lb can apply a bucket's request-rate
//! limits. There is no capability: as for `ListBuckets`, the scope comes from the verified context's endpoint
//! (INV-MD-02).
//!
//! The order, every step before the snapshot refusing without a read:
//! 1. decode (`ERR_MALFORMED_MESSAGE`; exactly one scope, SEAM-21 slice 1);
//! 2. the acceptance rule of skeleton item (c) (one uniform `AUZ_SERVICE_NOT_ASSIGNED`);
//! 3. the context guard kinds (`Folder` is `ERR_FEATURE_DISABLED`);
//! 4. the scope kind: only `Bucket` is served in slice 1; `Namespace` and `PrincipalInNamespace` limits have no
//!    document yet and are `ERR_FEATURE_DISABLED`, never answered with defaults;
//! 5. one snapshot: the context check, the bucket's record (`Active`, else `ERR_CONCEALED_NOT_FOUND`), then its
//!    BucketConfigDocument `0x0A` / `0x0100`; every flow dimension with bucket scope answers its configured terms or,
//!    when the document does not name it (or there is none), its SEAM-21 registry default;
//! 6. the answer, shape-checked and encoded; `limits_generation` is the document's, absent for no document.

use std::collections::BTreeMap;

use nv_stx_admission::DimensionCode;
use nv_stx_admission::dims::Scopes;
use nv_stx_errors::{NvStxError, err, md};
use nv_stx_metadata::authority::{BucketLimitsKey, BucketRecordKey, MdError, NamespaceKey as _};
use nv_stx_metadata::lb_adapter::{LIMIT_DIMENSIONS, LimitsAnswer, QuotaScopeRef, wire};
use nv_stx_metadata::records::bucket_limits::BucketLimitsDocument;
use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState};
use nv_stx_types::generation::LimitsGeneration;
use nv_stx_types::id::BucketId;
use nv_stx_types::{NamespaceScope, ServiceInstanceRef};

use nv_stx_auth::s3cred::Clock;

use super::resolve::screen_guards;
use super::{
    EndpointDirectory, GuardStandIns, HolderDirectory, LbAdapter, PolicySnapshot, PolicyStateStore,
    ServiceAssignments, error, read_record,
};
use crate::bucket_limits::configured_of;
use crate::token_seal::TokenRootRing;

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
    /// C2 `LookupLimits` (SEAM-08 method 6): the encoded `LimitsAnswer` for one encoded `LookupLimitsRequest` from the
    /// authenticated `peer`.
    ///
    /// # Errors
    /// - `ERR_MALFORMED_MESSAGE`: outside the fixed shape (before any read).
    /// - `AUZ_SERVICE_NOT_ASSIGNED`: not nv-stx-lb, an unknown or stale endpoint, a context scope other than the
    ///   endpoint's, or an unassigned member (uniform, before any read).
    /// - `ERR_FEATURE_DISABLED`: a `Folder` context guard, or a scope other than a bucket (before any read).
    /// - `AUZ_POLICY_CHANGED`: the context's policy generation or a guard differs from the store.
    /// - `ERR_CONCEALED_NOT_FOUND`: no `Active` bucket of this ID in the namespace.
    /// - `ADM_DIMENSION_UNKNOWN`: the document names a dimension this binary does not know.
    /// - the store's failure class; `MD_VALUE_MALFORMED` / `MD_OWNERSHIP_MISMATCH` for malformed or foreign stored state.
    /// - `ERR_INTERNAL`: an answer that cannot be encoded.
    pub async fn lookup_limits(
        &self,
        peer: &ServiceInstanceRef,
        request: &[u8],
    ) -> Result<Vec<u8>, NvStxError> {
        // SEAM-03 INV-MD-34: the fixed shape is checked before any read
        let req =
            wire::decode_lookup_limits(request).map_err(|_| error(err::ERR_MALFORMED_MESSAGE))?;
        let scope = self.accept_context(peer, &req.ctx)?;
        screen_guards(&req.ctx)?;
        // Slice 1 of SEAM-21: only a bucket's document exists; another scope kind is refused, never defaulted
        let [QuotaScopeRef::Bucket(bucket)] = req.scopes.as_slice() else {
            return Err(error(err::ERR_FEATURE_DISABLED));
        };
        let bucket = *bucket;
        let mut snap = self.ports.store.snapshot().await?;
        let answer = match self.check_context(&mut snap, &scope, &req.ctx).await {
            Ok(()) => bucket_terms(&mut snap, &scope, bucket).await,
            Err(e) => Err(e),
        }
        .inspect_err(|e| {
            if e.code() == md::MD_VALUE_MALFORMED || e.code() == md::MD_OWNERSHIP_MISMATCH {
                // an integrity failure names the endpoint and the code only: never a bucket name
                tracing::error!(
                    endpoint = ?req.ctx.endpoint,
                    code = ?e.code(),
                    "md.lb_adapter: limits lookup refused on malformed stored state"
                );
            }
        })?;
        // SEAM-03 INV-MD-34: the adapter checks its own answer before it leaves
        wire::encode_limits_answer(&answer).map_err(|_| error(err::ERR_INTERNAL))
    }
}

/// The bucket's flow terms at the snapshot: configured, else the registry default, for every flow dimension with
/// bucket scope, in code order.
async fn bucket_terms<Q: PolicySnapshot>(
    snap: &mut Q,
    scope: &NamespaceScope,
    bucket: BucketId,
) -> Result<LimitsAnswer, MdError> {
    // SEAM-03 INV-MD-02: keys derive from the endpoint's namespace, so another namespace's bucket is absent here
    let record =
        read_record::<BucketRecord, _>(snap, BucketRecordKey { bucket }.encode_in(scope)?).await?;
    if !record.is_some_and(|r| r.state == BucketState::Active as i32) {
        return Err(error(err::ERR_CONCEALED_NOT_FOUND));
    }
    let doc =
        read_record::<BucketLimitsDocument, _>(snap, BucketLimitsKey { bucket }.encode_in(scope)?)
            .await?;
    let (limits_generation, configured) = match &doc {
        None => (None, BTreeMap::new()),
        // the body check refuses generation 0, so a stored document always has a generation
        Some(d) => (
            LimitsGeneration::new(d.limits_generation),
            configured_of(d)?,
        ),
    };
    let terms = LIMIT_DIMENSIONS
        .filter_map(|c| DimensionCode(c).row())
        .filter(|r| r.scopes.contains(Scopes::B))
        .map(|r| {
            // Per SEAM-21 §3.5: an absent dimension takes the registry default, never "no limit" by omission
            let t = configured
                .get(&r.code)
                .copied()
                .unwrap_or_else(|| r.default_terms());
            (QuotaScopeRef::Bucket(bucket), r.code.0, t.to_bytes())
        })
        .collect();
    Ok(LimitsAnswer {
        terms,
        limits_generation,
    })
}

#[cfg(test)]
#[path = "lb_adapter_limits_tests.rs"]
mod tests;
