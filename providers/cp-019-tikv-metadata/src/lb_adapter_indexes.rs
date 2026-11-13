//! S4.2 slice g (WP-D3-02 task 1): the status of one bucket's typed indexes, served over the broker protocol
//! (OD-MD-09, `nv_stx_metadata::broker::BrokerOp::ListIndexes`) to nv-stx-agent's ADMIN `B/metadata-indexes`,
//! `GET /v1/namespaces/{namespace_id}/buckets/{bucket_id}/metadata-indexes`.
//!
//! The order; every step before the snapshot refuses without a read:
//! 1. the peer role and decode (the search's, in `serve_broker`);
//! 2. the namespace authority view held for the selected namespace;
//! 3. one snapshot: the search's own admission (NsPolicy stripe 0, the principal's `Active` membership homed in the
//!    tenant, then the bucket by ID: its record `0x03` under the namespace's key and the catalog `0x02` by its name,
//!    which must name the same ID; then `s3:ListBucket` on it from the namespace's evaluator), then one point read of
//!    the bucket's built-in definition `IndexDefinitionKey { bucket, field_id: FIELD_CONTENT_TYPE }` (no scan);
//! 4. the list: that definition's field, state, generation, `required` flag and watermark, or an empty list when the
//!    bucket has no definition (the namespace has the built-in index switched off, or nothing was committed yet).
//!
//! Every failure of step 2 or 3's admission is the search's one concealed `ERR_CONCEALED_NOT_FOUND`, so the list
//! never tells whether a namespace or a bucket exists (SEAM-14 INV-AUZ-18). A stored definition that fails the §3.5
//! owner check or its body rules is `MD_VALUE_MALFORMED`/`MD_OWNERSHIP_MISMATCH` (logged with the code only), never an
//! empty list. Out of scope: user-defined indexes (only the built-in `content_type` definition is read) and the
//! backfill's position (#1486's field 13).

use core::num::NonZeroU64;

use nv_stx_auth::s3cred::Clock;
use nv_stx_errors::{NvStxError, err, md};
use nv_stx_metadata::authority::{IndexDefinitionKey, NamespaceKey as _};
use nv_stx_metadata::broker::{
    BrokerRequest, INDEX_FIELD_CONTENT_TYPE, IndexList, IndexStatus, ListIndexes, Watermark,
};
use nv_stx_metadata::records::index::{FIELD_CONTENT_TYPE, IndexDefinition};

use super::search::{BucketSel, concealed};
use super::{
    EndpointDirectory, GuardStandIns, HolderDirectory, LbAdapter, PolicySnapshot, PolicyStateStore,
    ServiceAssignments, error,
};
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
    /// The index list of `l.bucket` for `req`'s principal in its selected namespace (module docs).
    pub(super) async fn list_indexes(
        &self,
        req: &BrokerRequest,
        l: &ListIndexes,
    ) -> Result<IndexList, NvStxError> {
        let scope = req.scope;
        // SEAM-03 INV-MD-02 OD-MD-36: no view held for the selected namespace answers as no namespace (concealed)
        let Some(authority) = self.ports.guards.namespace_authority(&scope) else {
            return Err(concealed());
        };
        let integrity = |e: &NvStxError| {
            if e.code() == md::MD_VALUE_MALFORMED || e.code() == md::MD_OWNERSHIP_MISMATCH {
                // an integrity failure names the code only: never a principal or a bucket
                tracing::error!(code = ?e.code(), "md.broker: index list refused on malformed stored state");
            }
        };
        let mut snap = self.ports.store.snapshot().await?;
        // SEAM-03 INV-MD-29: the search's own admission, so a denied, foreign and absent bucket answer alike
        let admitted = self
            .admit(
                &mut snap,
                &scope,
                &req.principal,
                BucketSel::Id(l.bucket),
                &authority,
                "s3:ListBucket",
            )
            .await
            .inspect_err(integrity)?;
        // SEAM-03 INV-MD-07: a point read under the admitted namespace and bucket, never a scan or a caller's key
        let key = IndexDefinitionKey {
            bucket: admitted.bucket,
            field_id: FIELD_CONTENT_TYPE,
        }
        .encode_in(&scope)
        .map_err(|_| error(err::ERR_INTERNAL))?;
        let Some(value) = snap.get(key.clone()).await? else {
            // SEAM-03 INV-MD-28: no definition is an empty list (the index is off), never a refusal or a guess
            return Ok(IndexList::default());
        };
        // SEAM-03 INV-MD-05: the stored definition passes the §3.5 owner check and its body rules before release
        let def = crate::authority::decode_record::<IndexDefinition>(&key, &value)
            .map(|r| r.record)
            .inspect_err(integrity)?;
        let status = status_of(&def).inspect_err(integrity)?;
        Ok(IndexList {
            indexes: vec![status],
        })
    }
}

/// The broker's view of a checked built-in definition.
fn status_of(def: &IndexDefinition) -> Result<IndexStatus, NvStxError> {
    let malformed = || error(md::MD_VALUE_MALFORMED);
    // SEAM-03 INV-MD-28: a non-required index exposes its state, generation and watermark as stored
    Ok(IndexStatus {
        field: INDEX_FIELD_CONTENT_TYPE.to_owned(),
        state: def.index_state().map_err(|_| malformed())?,
        definition_generation: NonZeroU64::new(def.definition_generation).ok_or_else(malformed)?,
        required: def.required,
        watermark: def.watermark.as_ref().map(|w| Watermark {
            snapshot_ts: w.snapshot_ts,
            frontier: w.frontier.clone(),
        }),
    })
}
