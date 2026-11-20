//! `POST /v1/search` (SEAM-17 API-B09; SEAM-03 §3.11, OD-MD-09): typed metadata search v1, one bucket and a key-prefix
//! filter, answered by the CP-019 broker in nv-stx-storage over `storage.broker.local` (SEAM-12 0x0026).
//!
//! - **Authority.** Cluster only (S4.2, XO ruling A, 17 November 2026): the row is `ProductDispatch(Metadata)` and the
//!   agent serves it from the verified cluster session ([`super::broker_dispatch`]); on `agent.mgmt` it is 421.
//! - **Principal.** The cluster session's own principal is forwarded, never a body field. The namespace named in the body is a
//!   selection: the broker admits it only through that principal's `Active` membership, then `s3:ListBucket` on the
//!   bucket. Every scope, bucket or authorization miss comes back as the one concealed 404.
//! - **Count and facets** (S4.2 slice f). `want_count` and `facets` pass through; the broker rechecks `s3:GetObject`
//!   on every hit, so the hits, the count and the facets cover only what the caller may read. An answer that does not
//!   fit the request (a count not asked for, another facet) is a broker fault: 503, never forwarded.
//! - **Size range** (S4.2 slice h). `size {min, max}` becomes the broker's `size_range`; a bound that is not canonical
//!   decimal, a filter with neither bound, or min above max is a 400 before any call.
//! - **Order.** The cluster session (the caller, 401, before this handler); the body (400 on any shape error); no broker attached, or none reachable, is 503; then the broker's
//!   answer: a page (200), or its refusal code rendered as a problem.
//! - **Transport.** A blocking Unix-socket call on the runtime's blocking pool, bounded by [`CALL_TIMEOUT`] per read
//!   and write; one connection per request.

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use nv_stx_errors::err;
use nv_stx_metadata::broker::{
    self, ANSWER_MAX, BrokerAnswer, BrokerOp, BrokerRequest, CONTENT_TYPE_MAX, FRAME_HEADER_LEN,
    REQUEST_MAX, SearchKeyPrefix, SizeRange,
};
use nv_stx_mgmt_api::search::{
    PAGE_SIZE_DEFAULT, PAGE_SIZE_MAX, SearchCountView, SearchFacetValueView, SearchFacetView,
    SearchHitView, SearchPageView, SearchRequest, SearchWatermarkView, cursor_bytes, cursor_text,
    size_bound,
};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{NamespaceId, PrincipalId, TenantId};
use nv_stx_types::name::BucketName;

use super::local::{ClaimHost, Refusal};
use super::session::Answer;

/// The broker socket under the runtime directory (SEAM-19 §3.9; storage's `STORAGE_BROKER_SOCKET`).
pub(crate) const BROKER_SOCKET: &str = "mdbroker/broker.sock";
/// The longest one read or write on the broker connection may block.
pub(crate) const CALL_TIMEOUT: Duration = Duration::from_secs(2);

/// The broker could not be reached or answered no frame.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BrokerUnavailable;

/// One broker call: request body bytes in, answer body bytes out.
pub(crate) trait BrokerClient: Send + Sync {
    /// Sends one encoded request and returns the encoded answer.
    ///
    /// # Errors
    /// [`BrokerUnavailable`] when the socket cannot be reached, a timeout runs out or the answer frame is malformed.
    fn call(&self, request: &[u8]) -> Result<Vec<u8>, BrokerUnavailable>;

    /// [`BrokerClient::call`] with `timeout` per read and write instead of [`CALL_TIMEOUT`]: a version count (S4.2 C2)
    /// runs longer than a search page. A client with no socket of its own answers as `call`.
    ///
    /// # Errors
    /// As [`BrokerClient::call`].
    fn call_within(&self, request: &[u8], timeout: Duration) -> Result<Vec<u8>, BrokerUnavailable> {
        let _ = timeout;
        self.call(request)
    }
}

/// The broker client over `<runtime_dir>/mdbroker/broker.sock`.
pub(crate) struct UnixBrokerClient {
    path: PathBuf,
}

impl UnixBrokerClient {
    /// A client of the broker socket under `runtime_dir`.
    pub(crate) fn under(runtime_dir: &std::path::Path) -> Self {
        Self {
            path: runtime_dir.join(BROKER_SOCKET),
        }
    }
}

impl BrokerClient for UnixBrokerClient {
    fn call(&self, request: &[u8]) -> Result<Vec<u8>, BrokerUnavailable> {
        self.call_within(request, CALL_TIMEOUT)
    }

    fn call_within(&self, request: &[u8], timeout: Duration) -> Result<Vec<u8>, BrokerUnavailable> {
        let unavailable = |what: &str| {
            tracing::warn!(
                listener = "storage.broker.local",
                what,
                "broker call failed"
            );
            BrokerUnavailable
        };
        let mut s = UnixStream::connect(&self.path).map_err(|_| unavailable("connect"))?;
        s.set_read_timeout(Some(timeout))
            .and_then(|()| s.set_write_timeout(Some(timeout)))
            .map_err(|_| unavailable("timeouts"))?;
        let head =
            broker::frame_header(request.len(), REQUEST_MAX).map_err(|_| unavailable("request"))?;
        s.write_all(&head)
            .and_then(|()| s.write_all(request))
            .map_err(|_| unavailable("write"))?;
        let mut h = [0u8; FRAME_HEADER_LEN];
        s.read_exact(&mut h).map_err(|_| unavailable("read"))?;
        // the bound is checked before the answer body is allocated
        let len = broker::read_frame_header(&h, ANSWER_MAX).map_err(|_| unavailable("frame"))?;
        let mut body = vec![0u8; len];
        s.read_exact(&mut body).map_err(|_| unavailable("read"))?;
        Ok(body)
    }
}

fn malformed() -> Answer {
    Answer::Refused(Refusal::problem(err::ERR_MALFORMED_MESSAGE))
}

/// The broker request for `body` on behalf of `principal`, or the 400 a malformed body gets.
fn request_of(body: &[u8], principal: PrincipalId) -> Result<BrokerRequest, Answer> {
    let r: SearchRequest = serde_json::from_slice(body).map_err(|_| malformed())?;
    let tenant = TenantId::parse_text(&r.tenant_id).map_err(|_| malformed())?;
    let namespace = NamespaceId::parse_text(&r.namespace_id).map_err(|_| malformed())?;
    let bucket = BucketName::new(&r.bucket).map_err(|_| malformed())?;
    let page_size = core::num::NonZeroU16::new(r.page_size.unwrap_or(PAGE_SIZE_DEFAULT))
        .filter(|p| p.get() <= PAGE_SIZE_MAX)
        .ok_or_else(malformed)?;
    let cursor = match &r.cursor {
        None => None,
        Some(c) => Some(
            cursor_bytes(c)
                .filter(|b| !b.is_empty())
                .ok_or_else(malformed)?,
        ),
    };
    // S4.2 (d): the content-type filter is 1..=1,024 bytes when present (the broker request's bound)
    let content_type = match r.content_type {
        None => None,
        Some(c) if !c.is_empty() && c.len() <= CONTENT_TYPE_MAX => Some(c),
        Some(_) => return Err(malformed()),
    };
    // S4.2 (h): each bound canonical decimal; "neither bound" and min above max are the broker codec's refusals (400)
    let size_range = match &r.size {
        None => None,
        Some(s) => {
            let bound = |b: &Option<String>| match b {
                None => Ok(None),
                Some(t) => size_bound(t).map(Some).ok_or_else(malformed),
            };
            Some(SizeRange {
                min: bound(&s.min)?,
                max: bound(&s.max)?,
            })
        }
    };
    Ok(BrokerRequest {
        // SEAM-03 INV-MD-02: the verified cluster session's principal, never a body field
        principal,
        scope: NamespaceScope { tenant, namespace },
        trace: None,
        op: BrokerOp::Search(SearchKeyPrefix {
            bucket,
            key_prefix: r.key_prefix.into_bytes(),
            page_size,
            cursor,
            content_type,
            want_count: r.want_count,
            facets: r.facets,
            size_range,
        }),
    })
}

/// `POST /v1/search` for `principal`, the verified cluster session's.
pub(crate) async fn search(body: &[u8], principal: PrincipalId, host: &ClaimHost) -> Answer {
    let request = match request_of(body, principal) {
        Ok(r) => r,
        Err(a) => return a,
    };
    // the facet bounds (at most 4, each 1..=64 bytes, none twice) are the broker codec's: a body over them is a 400
    let Ok(bytes) = broker::encode_request(&request) else {
        return malformed();
    };
    // request_of builds only a search
    let BrokerOp::Search(asked) = request.op else {
        return Answer::Refused(Refusal::problem(err::ERR_INTERNAL));
    };
    let unavailable = || Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    // SEAM-17 INV-MGT-34: no broker is 503, never an empty page
    let Some(client) = host.broker.clone() else {
        return unavailable();
    };
    let called = tokio::task::spawn_blocking(move || client.call(&bytes)).await;
    let Ok(Ok(answer)) = called else {
        return unavailable();
    };
    // SEAM-03 OD-MD-09: the answer must fit what was asked (a page, never an index list; a count exactly when asked,
    // the requested facets in order)
    match broker::decode_answer_for(&answer, &asked) {
        Ok(BrokerAnswer::Page(p)) => {
            let hits: Option<Vec<SearchHitView>> = p
                .hits
                .into_iter()
                .map(|h| {
                    Some(SearchHitView {
                        key: String::from_utf8(h.key).ok()?,
                        size_bytes: h.logical_length.to_string(),
                        etag: String::from_utf8(h.etag).ok()?,
                        last_modified_ms: h.last_modified_ms,
                    })
                })
                .collect();
            let facets: Option<Vec<SearchFacetView>> = p
                .facets
                .into_iter()
                .map(|f| {
                    Some(SearchFacetView {
                        field: f.field,
                        values: f
                            .values
                            .into_iter()
                            .map(|v| {
                                Some(SearchFacetValueView {
                                    value: String::from_utf8(v.value).ok()?,
                                    count: v.count,
                                })
                            })
                            .collect::<Option<_>>()?,
                        exact: f.exact,
                    })
                })
                .collect();
            let (Some(hits), Some(facets)) = (hits, facets) else {
                return Answer::Refused(Refusal::problem(err::ERR_INTERNAL));
            };
            let view = SearchPageView {
                hits,
                next_cursor: p.next.as_deref().map(cursor_text),
                watermark: p.watermark.map(|w| SearchWatermarkView {
                    snapshot_ts: w.snapshot_ts.to_string(),
                    frontier: w.frontier.iter().map(u64::to_string).collect(),
                }),
                count: p.count.map(|c| SearchCountView {
                    value: c.value,
                    exact: c.exact,
                }),
                facets,
            };
            serde_json::to_vec(&view).map_or_else(
                |_| Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
                |b| Answer::Json(200, b),
            )
        }
        // SEAM-20 INV-ERR-06: the broker's code as it is; its concealed 404 stays the concealed 404
        Ok(BrokerAnswer::Refused(code)) => Answer::Refused(Refusal::problem(code)),
        // an index list or counts never answer a search (decode_answer_for refuses them)
        Ok(
            BrokerAnswer::Indexes(_)
            | BrokerAnswer::Counts(_)
            | BrokerAnswer::Health(_)
            | BrokerAnswer::Roll(_),
        )
        | Err(_) => {
            tracing::warn!(
                listener = "storage.broker.local",
                "the broker's answer did not decode"
            );
            unavailable()
        }
    }
}

/// A client that answers from a closure: the route's tests.
#[cfg(test)]
pub(crate) struct FnBroker<F>(pub(crate) F);

#[cfg(test)]
impl<F> BrokerClient for FnBroker<F>
where
    F: Fn(&[u8]) -> Result<Vec<u8>, BrokerUnavailable> + Send + Sync,
{
    fn call(&self, request: &[u8]) -> Result<Vec<u8>, BrokerUnavailable> {
        (self.0)(request)
    }
}

/// A shared [`FnBroker`].
#[cfg(test)]
pub(crate) fn fn_broker<F>(f: F) -> std::sync::Arc<dyn BrokerClient>
where
    F: Fn(&[u8]) -> Result<Vec<u8>, BrokerUnavailable> + Send + Sync + 'static,
{
    std::sync::Arc::new(FnBroker(f))
}
