//! ADMIN `GET B/metadata-indexes` (ADMIN §9.2 L279):
//! `GET /v1/namespaces/{namespace_id}/buckets/{bucket_id}/metadata-indexes?tenant_id=<tn_…>` (SEAM-17 API-B09; SEAM-03
//! §3.11, INV-MD-28, OD-MD-09; S4.2 slice g): the status of one bucket's typed indexes, answered by the CP-019 broker
//! in nv-stx-storage over `storage.broker.local` (SEAM-12 0x0026), through the search's client.
//!
//! - **Authority.** Cluster only (S4.2, XO ruling A, 17 November 2026): the row is `ProductDispatch(Metadata)` and the
//!   agent serves it from the verified cluster session ([`super::broker_dispatch`]); on `agent.mgmt` it is 421.
//! - **Principal.** The cluster session's own principal is forwarded, never a path or query word. The namespace in the path is
//!   a selection: the broker admits it only through that principal's `Active` membership, then reads the bucket by ID
//!   under that namespace and decides `s3:ListBucket` on it, exactly as for `POST /v1/search`. Every scope, bucket or
//!   authorization miss is the one concealed 404.
//! - **Tenant.** `tenant_id` is the one query word, required: a namespace's tenant is part of every namespace-domain
//!   key, and neither the session nor any record maps a namespace to its tenant yet (SEAM-03 OD-MD-36).
//! - **Order.** The cluster session (401, before this handler); the IDs and the query (400 on any shape error: an ID that is not its kind's text, a missing,
//!   repeated or unknown word); no broker attached, or none reachable, is 503; then the broker's answer: the list
//!   (200), or its refusal code rendered as a problem. An answer of the wrong kind (a search page) is 503, never shown.

use nv_stx_errors::err;
use nv_stx_metadata::broker::{
    self, BrokerAnswer, BrokerOp, BrokerRequest, IndexList, ListIndexes,
};
use nv_stx_metadata::records::index::IndexState;
use nv_stx_mgmt_api::indexes::{
    IndexListView, IndexStateView, IndexStatusView, IndexWatermarkView, PARAM_TENANT_ID,
};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{BucketId, NamespaceId, PrincipalId, TenantId};

use super::local::{ClaimHost, Refusal};
use super::session::Answer;

fn malformed() -> Answer {
    Answer::Refused(Refusal::problem(err::ERR_MALFORMED_MESSAGE))
}

/// The broker request `op(bucket)` for the path's `namespace_id` and `bucket_id` and the query string `query`
/// (without `?`) on behalf of `principal`, or the 400 a malformed one gets. `tenant_id` exactly once; any other
/// word is refused, never ignored. Shared by every `B/` route of the broker (the index list, the version counts).
pub(super) fn request_of(
    namespace_id: &str,
    bucket_id: &str,
    query: Option<&str>,
    principal: PrincipalId,
    op: impl FnOnce(BucketId) -> BrokerOp,
) -> Result<BrokerRequest, Answer> {
    let namespace = NamespaceId::parse_text(namespace_id).map_err(|_| malformed())?;
    let bucket = BucketId::parse_text(bucket_id).map_err(|_| malformed())?;
    let mut tenant = None;
    for seg in query
        .filter(|q| !q.is_empty())
        .into_iter()
        .flat_map(|q| q.split('&'))
    {
        match seg.split_once('=') {
            Some((PARAM_TENANT_ID, val)) if tenant.is_none() => tenant = Some(val),
            _ => return Err(malformed()),
        }
    }
    let tenant = TenantId::parse_text(tenant.ok_or_else(malformed)?).map_err(|_| malformed())?;
    Ok(BrokerRequest {
        // SEAM-03 INV-MD-02: the verified cluster session's principal, never a path or query word
        principal,
        scope: NamespaceScope { tenant, namespace },
        trace: None,
        op: op(bucket),
    })
}

/// The view of a decoded index list.
fn view_of(l: IndexList) -> IndexListView {
    IndexListView {
        indexes: l
            .indexes
            .into_iter()
            .map(|s| IndexStatusView {
                field: s.field,
                state: match s.state {
                    IndexState::Building => IndexStateView::Building,
                    IndexState::Ready => IndexStateView::Ready,
                    IndexState::Failed => IndexStateView::Failed,
                    IndexState::Dropping => IndexStateView::Dropping,
                },
                definition_generation: s.definition_generation.get().to_string(),
                required: s.required,
                watermark: s.watermark.map(|w| IndexWatermarkView {
                    snapshot_ts: w.snapshot_ts.to_string(),
                    frontier: w.frontier.iter().map(u64::to_string).collect(),
                }),
            })
            .collect(),
    }
}

/// `GET /v1/namespaces/{namespace_id}/buckets/{bucket_id}/metadata-indexes` for `principal`, the verified cluster
/// session's; `query` is the target's query string.
pub(crate) async fn list(
    namespace_id: &str,
    bucket_id: &str,
    query: Option<&str>,
    principal: PrincipalId,
    host: &ClaimHost,
) -> Answer {
    let request = match request_of(namespace_id, bucket_id, query, principal, |bucket| {
        BrokerOp::ListIndexes(ListIndexes { bucket })
    }) {
        Ok(r) => r,
        Err(a) => return a,
    };
    let Ok(bytes) = broker::encode_request(&request) else {
        return malformed();
    };
    let unavailable = || Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    // SEAM-17 INV-MGT-04: no broker is 503, never an empty list
    let Some(client) = host.broker.clone() else {
        return unavailable();
    };
    let called = tokio::task::spawn_blocking(move || client.call(&bytes)).await;
    let Ok(Ok(answer)) = called else {
        return unavailable();
    };
    match broker::decode_answer_for_op(&answer, &request.op) {
        Ok(BrokerAnswer::Indexes(l)) => serde_json::to_vec(&view_of(l)).map_or_else(
            |_| Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
            |b| Answer::Json(200, b),
        ),
        // SEAM-20 INV-ERR-06: the broker's code as it is; its concealed 404 stays the concealed 404
        Ok(BrokerAnswer::Refused(code)) => Answer::Refused(Refusal::problem(code)),
        Ok(
            BrokerAnswer::Page(_)
            | BrokerAnswer::Counts(_)
            | BrokerAnswer::Health(_)
            | BrokerAnswer::Roll(_),
        )
        | Err(_) => {
            tracing::warn!(
                listener = "storage.broker.local",
                "the broker's index list answer did not decode"
            );
            unavailable()
        }
    }
}
