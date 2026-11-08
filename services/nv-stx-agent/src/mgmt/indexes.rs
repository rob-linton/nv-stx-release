//! `GET /v1/buckets/{bucket}/indexes?tenant_id=<tn_…>&namespace_id=<ns_…>` (SEAM-17 API-B09; SEAM-03 §3.11, INV-MD-28,
//! OD-MD-09; S4.2 slice g): the status of one bucket's typed indexes, answered by the CP-019 broker in nv-stx-storage
//! over `storage.broker.local` (SEAM-12 0x0026), through the search's client.
//!
//! - **Principal.** The session's own principal is forwarded, never a query word. The namespace named in the query is
//!   a selection: the broker admits it only through that principal's `Active` membership, then `s3:ListBucket` on the
//!   bucket, exactly as for `POST /v1/search`. Every scope, bucket or authorization miss is the one concealed 404.
//! - **Order.** The session (401, before this handler); the claim's restricted host-maintenance session is 403 before
//!   the query is parsed; the bucket and the query (400 on any shape error: a name that is no bucket name, a missing,
//!   repeated or unknown word); no broker attached, or none reachable, is 503; then the broker's answer: the list
//!   (200), or its refusal code rendered as a problem. An answer of the wrong kind (a search page) is 503, never shown.

use nv_stx_auth::session::{Restriction, VerifiedSession};
use nv_stx_errors::{auz, err};
use nv_stx_metadata::broker::{
    self, BrokerAnswer, BrokerOp, BrokerRequest, IndexList, ListIndexes,
};
use nv_stx_metadata::records::index::IndexState;
use nv_stx_mgmt_api::indexes::{
    IndexListView, IndexStateView, IndexStatusView, IndexWatermarkView, PARAM_NAMESPACE_ID,
    PARAM_TENANT_ID,
};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{NamespaceId, TenantId};
use nv_stx_types::name::BucketName;

use super::local::{ClaimHost, Refusal};
use super::session::Answer;

fn malformed() -> Answer {
    Answer::Refused(Refusal::problem(err::ERR_MALFORMED_MESSAGE))
}

/// The broker request for `bucket` and the query string `query` (without `?`) on behalf of `v`'s principal, or the
/// 400 a malformed one gets. Each of the two words exactly once; any other word is refused, never ignored.
fn request_of(
    bucket: &str,
    query: Option<&str>,
    v: &VerifiedSession,
) -> Result<BrokerRequest, Answer> {
    let bucket = BucketName::new(bucket).map_err(|_| malformed())?;
    let (mut tenant, mut namespace) = (None, None);
    for seg in query
        .filter(|q| !q.is_empty())
        .into_iter()
        .flat_map(|q| q.split('&'))
    {
        let (k, val) = seg.split_once('=').ok_or_else(malformed)?;
        let slot = match k {
            PARAM_TENANT_ID => &mut tenant,
            PARAM_NAMESPACE_ID => &mut namespace,
            _ => return Err(malformed()),
        };
        if slot.replace(val).is_some() {
            return Err(malformed());
        }
    }
    let (Some(t), Some(n)) = (tenant, namespace) else {
        return Err(malformed());
    };
    let scope = NamespaceScope {
        tenant: TenantId::parse_text(t).map_err(|_| malformed())?,
        namespace: NamespaceId::parse_text(n).map_err(|_| malformed())?,
    };
    Ok(BrokerRequest {
        // SEAM-03 INV-MD-02: the verified session's principal, never a query word
        principal: v.principal_id,
        scope,
        trace: None,
        op: BrokerOp::ListIndexes(ListIndexes { bucket }),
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

/// `GET /v1/buckets/{bucket}/indexes` for the verified session `v`; `query` is the target's query string.
pub(crate) async fn list(
    bucket: &str,
    query: Option<&str>,
    v: &VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    // SEAM-14 INV-AUZ-13: the claim's restricted host-maintenance session reaches no tenant data
    if v.restriction == Restriction::HostMaintenance {
        return Answer::Refused(Refusal::problem(auz::AUZ_DENIED));
    }
    let request = match request_of(bucket, query, v) {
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
    match broker::decode_answer_for(&answer, &request.op) {
        Ok(BrokerAnswer::Indexes(l)) => serde_json::to_vec(&view_of(l)).map_or_else(
            |_| Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
            |b| Answer::Json(200, b),
        ),
        // SEAM-20 INV-ERR-06: the broker's code as it is; its concealed 404 stays the concealed 404
        Ok(BrokerAnswer::Refused(code)) => Answer::Refused(Refusal::problem(code)),
        Ok(BrokerAnswer::Page(_)) | Err(_) => {
            tracing::warn!(
                listener = "storage.broker.local",
                "the broker's index list answer did not decode"
            );
            unavailable()
        }
    }
}
