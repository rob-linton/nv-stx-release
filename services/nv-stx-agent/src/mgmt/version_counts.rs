//! `GET /v1/namespaces/{namespace_id}/buckets/{bucket_id}/version-counts?tenant_id=<tn_…>` (SEAM-17 API-B09; SEAM-03
//! §3.7 `count_bucket_versions`, OD-MD-26 (a), OD-MD-09; S4.2 C2): one bucket's whole version and delete-marker
//! counts, answered by the CP-019 broker in nv-stx-storage over `storage.broker.local` (SEAM-12 0x0026), through the
//! search's client.
//!
//! - **Principal.** The session's own principal is forwarded, never a path or query word. The broker admits the path's
//!   namespace only through that principal's `Active` membership, reads the bucket by ID under it and decides
//!   `s3:ListBucketVersions` on it; every scope, bucket or authorization miss is the one concealed 404.
//! - **Tenant.** `tenant_id` is the one query word, required, as for `B/metadata-indexes` (SEAM-03 OD-MD-36).
//! - **Order.** As `B/metadata-indexes`: the session (401, before this handler); the claim's restricted
//!   host-maintenance session 403 before the target is parsed; the IDs and the query 400; no broker attached, or none
//!   reachable, 503; then the broker's answer: the counts (200) or its refusal code as a problem. An answer of the
//!   wrong kind, or counts of another bucket, is 503, never shown.
//! - **Time.** A count scans the whole bucket, so the call waits [`COUNT_CALL_TIMEOUT`] (9 s) per read and write
//!   instead of the search's 2 s. The bounds nest under this listener's 10 s request deadline (`HEAD_TIMEOUT`, which
//!   is also `nv-stxctl`'s socket deadline): the broker's count deadline 6 s < storage's count bound 8 s < this wait
//!   9 s < 10 s. A slow count therefore ends in the broker (which then releases its lease) and its refusal reaches the
//!   client before any caller gives up.

use std::time::Duration;

use nv_stx_auth::session::{Restriction, VerifiedSession};
use nv_stx_errors::{auz, err};
use nv_stx_metadata::broker::{self, BrokerAnswer, BrokerOp, CountVersions, VersionCounts};
use nv_stx_mgmt_api::version_counts::VersionCountsView;

use super::indexes::request_of;
use super::local::{ClaimHost, Refusal};
use super::session::Answer;

/// The longest one read or write on the broker connection may block for a count: above storage's
/// `COUNT_CALL_BOUND` (8 s), below the request deadline [`super::listener::HEAD_TIMEOUT`] (10 s).
pub(crate) const COUNT_CALL_TIMEOUT: Duration = Duration::from_secs(9);

/// The view of decoded counts.
fn view_of(c: VersionCounts) -> VersionCountsView {
    VersionCountsView {
        bucket_id: c.bucket.to_text(),
        snapshot_ts: c.snapshot_ts.to_string(),
        versions: c.versions.to_string(),
        delete_markers: c.delete_markers.to_string(),
    }
}

/// `GET /v1/namespaces/{namespace_id}/buckets/{bucket_id}/version-counts` for the verified session `v`; `query` is
/// the target's query string.
pub(crate) async fn get(
    namespace_id: &str,
    bucket_id: &str,
    query: Option<&str>,
    v: &VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    // SEAM-14 INV-AUZ-13: the claim's restricted host-maintenance session reaches no tenant data
    if v.restriction == Restriction::HostMaintenance {
        return Answer::Refused(Refusal::problem(auz::AUZ_DENIED));
    }
    let request = match request_of(namespace_id, bucket_id, query, v, |bucket| {
        BrokerOp::CountVersions(CountVersions { bucket })
    }) {
        Ok(r) => r,
        Err(a) => return a,
    };
    let Ok(bytes) = broker::encode_request(&request) else {
        return Answer::Refused(Refusal::problem(err::ERR_MALFORMED_MESSAGE));
    };
    let unavailable = || Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    // SEAM-17 INV-MGT-04: no broker is 503, never a zero count
    let Some(client) = host.broker.clone() else {
        return unavailable();
    };
    let called =
        tokio::task::spawn_blocking(move || client.call_within(&bytes, COUNT_CALL_TIMEOUT)).await;
    let Ok(Ok(answer)) = called else {
        return unavailable();
    };
    // SEAM-03 INV-MD-07: decode_answer_for_op refuses counts of any bucket but the requested one
    match broker::decode_answer_for_op(&answer, &request.op) {
        Ok(BrokerAnswer::Counts(c)) => serde_json::to_vec(&view_of(c)).map_or_else(
            |_| Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
            |b| Answer::Json(200, b),
        ),
        // SEAM-20 INV-ERR-06: the broker's code as it is; its concealed 404 stays the concealed 404
        Ok(BrokerAnswer::Refused(code)) => Answer::Refused(Refusal::problem(code)),
        Ok(BrokerAnswer::Page(_) | BrokerAnswer::Indexes(_)) | Err(_) => {
            tracing::warn!(
                listener = "storage.broker.local",
                "the broker's version count answer did not decode"
            );
            unavailable()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The count's wait fits inside the request deadline the listener (and nv-stxctl's socket) holds every request to,
    /// with time to render the answer, and above storage's 8 s count bound, so the agent always sees storage's answer.
    #[test]
    fn the_count_wait_nests_under_the_request_deadline() {
        let head = super::super::listener::HEAD_TIMEOUT;
        assert!(
            COUNT_CALL_TIMEOUT < head,
            "{COUNT_CALL_TIMEOUT:?} vs {head:?}"
        );
        assert!(COUNT_CALL_TIMEOUT > Duration::from_secs(8));
    }
}
