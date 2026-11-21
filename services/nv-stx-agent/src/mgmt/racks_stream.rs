//! S4.21: `GET /v1/namespaces/{namespace_id}/observability/racks/stream`, the reliable 1 Hz racks channel as
//! server-sent events (SEAM-18 §3.21 `racks-stream.v1`; SEAM-17 §3.20: route and authentication here, content and
//! cursors SEAM-18's).
//!
//! - **Authorization once per connection.** [`open`] runs the snapshot's authorization
//!   ([`super::racks_dispatch::RacksDispatch::authorize`]: storage's `internal.auz.evaluate` for the snapshot's read
//!   action on [home tenant, path namespace], CP-020 asked only on its explicit ALLOW; concealed is the 404 of an
//!   unknown namespace). Then a place under [`MAX_RACKS_STREAMS`] (another is 503 `ERR_RESERVE_EXHAUSTED`), then the
//!   first page, so a CP-020 that is down is 503 `EXT_PROVIDER_UNAVAILABLE` before any head. A cursor is never
//!   authorization (SEAM-18 INV-TEL-27): CP-020 judges it within the scope of the chain the evaluate allowed.
//! - **Start.** The request's one `Last-Event-ID` is the first cursor; without one, `null` (the retained ring from its
//!   start, the catch-up). Two `Last-Event-ID` headers are sent as the empty cursor, which CP-020 resets.
//! - **Events.** Head `200`, `content-type: text/event-stream`, `cache-control: no-store`, `x-accel-buffering: no`,
//!   no compression. First `hello` `{schema, baseline_epoch, scope, retained, period_ms: 1000}`; then each entry as
//!   `id: <the cursor that resumes after it>`, `event: baseline`, `data: <its view>`; a page with `more` is followed
//!   at once, otherwise the next dispatch is one [`RacksTiming::tick`] later with the page's `next_cursor`. A reset
//!   writes `reset` `{reason, new_baseline_epoch, snapshot_required: true}` and ends the stream. `: ka` after
//!   [`RacksTiming::keepalive`] without an event.
//! - **End.** After [`RacksTiming::max`] (the client reconnects with `Last-Event-ID`), on a write error or a write
//!   that does not finish within the listener's head timeout, and when CP-020 stops answering mid-stream. No `gap`
//!   event is written for that: the stream ends, and the client's reconnect resumes from its last id (the ring is
//!   still there) or gets `reset`; nothing is claimed delivered that was not.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use nv_stx_auth::cluster_session::VerifiedClusterSession;
use nv_stx_errors::{ErrorCode, err, ext};
use nv_stx_mgmt_api::dispatch::DispatchRequest;
use nv_stx_types::id::{NamespaceId, RequestId, TenantId};
use serde_json::{Value, json};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

use super::cluster_dispatch::{Refused, RouteInput, Routed};
use super::racks_dispatch::RacksDispatch;

/// The `hello` event's `schema`.
pub(crate) const STREAM_SCHEMA: &str = "nvstx.racks.stream.v1";
/// The baseline period the `hello` event names.
pub(crate) const PERIOD_MS: u64 = 1000;
/// Racks streams one agent serves at once; one more is refused.
pub(crate) const MAX_RACKS_STREAMS: usize = 8;
/// The success media type.
const CONTENT_TYPE: &str = "text/event-stream";

/// The stream's clocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RacksTiming {
    /// The pause between two dispatches once the stream has caught up.
    pub(crate) tick: Duration,
    /// The idle time after which a `: ka` comment is written.
    pub(crate) keepalive: Duration,
    /// The longest a stream stays open.
    pub(crate) max: Duration,
}

impl RacksTiming {
    /// SEAM-18 §3.21: a dispatch every second, `: ka` after 15 s idle, closed after at most 300 s (as `/v1/events`:
    /// the authorization is the connection's, so a revoked session follows the stream for at most that long).
    pub(crate) const PRODUCTION: Self = Self {
        tick: Duration::from_secs(1),
        keepalive: Duration::from_secs(15),
        max: Duration::from_secs(300),
    };
}

/// The agent's racks streams: how many are open, and their clocks.
#[derive(Debug)]
pub(crate) struct RacksStreams {
    active: Arc<AtomicUsize>,
    pub(crate) timing: RacksTiming,
}

impl RacksStreams {
    pub(crate) fn new(timing: RacksTiming) -> Self {
        Self {
            active: Arc::new(AtomicUsize::new(0)),
            timing,
        }
    }

    /// One more stream, or `None` at [`MAX_RACKS_STREAMS`].
    fn try_acquire(&self) -> Option<StreamPermit> {
        self.active
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_RACKS_STREAMS).then(|| n.saturating_add(1))
            })
            .ok()
            .map(|_| StreamPermit(Arc::clone(&self.active)))
    }

    /// The streams open now.
    #[cfg(test)]
    pub(crate) fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }
}

/// One open stream's place under [`MAX_RACKS_STREAMS`], given back when the stream ends.
struct StreamPermit(Arc<AtomicUsize>);

impl Drop for StreamPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// One page CP-020 answered, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Page {
    Resumed {
        epoch: String,
        retained: Value,
        /// `(id, data)` per entry: the cursor resuming after it and its view's compact JSON.
        entries: Vec<(String, String)>,
        more: bool,
        next_cursor: String,
    },
    Reset {
        reason: String,
        epoch: String,
    },
}

/// An SSE `id:` (a CP-020 cursor): non-empty printable ASCII without spaces, so it cannot break a frame.
fn sse_id(v: &Value) -> Option<String> {
    let s = v.as_str()?;
    (!s.is_empty() && s.len() <= 256 && s.bytes().all(|b| (0x21..=0x7e).contains(&b)))
        .then(|| s.to_owned())
}

/// CP-020's stream page (`ProviderState::racks_stream_page`): anything else is `None`.
fn parse_page(body: &[u8]) -> Option<Page> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let epoch = v.get("baseline_epoch")?.as_str()?.to_owned();
    match v.get("outcome")?.as_str()? {
        "resumed" => {
            let mut entries = Vec::new();
            for e in v.get("entries")?.as_array()? {
                let view = e.get("view").filter(|x| x.is_object())?;
                entries.push((sse_id(e.get("cursor")?)?, serde_json::to_string(view).ok()?));
            }
            Some(Page::Resumed {
                epoch,
                retained: v.get("retained")?.clone(),
                entries,
                more: v.get("more")?.as_bool()?,
                next_cursor: sse_id(v.get("next_cursor")?)?,
            })
        }
        "reset" => Some(Page::Reset {
            reason: v.get("reason")?.as_str()?.to_owned(),
            epoch,
        }),
        _ => None,
    }
}

/// One dispatch of the stream operation with `cursor`. Blocking.
fn page(
    dispatch: &RacksDispatch,
    outer: &mut DispatchRequest,
    cursor: Option<&str>,
) -> Result<Page, Refused> {
    outer.body = serde_json::to_vec(&json!({ "cursor": cursor }))
        .map_err(|_| Refused::Code(err::ERR_INTERNAL))?;
    match dispatch.send(
        outer,
        "/v1/namespaces/{namespace_id}/observability/racks/stream",
    )? {
        Routed::Ok(200, body, _) => parse_page(&body).ok_or_else(|| {
            tracing::warn!("racks stream: CP-020's page does not parse; refused");
            Refused::Code(ext::EXT_PROVIDER_UNAVAILABLE)
        }),
        Routed::Ok(status, _, _) | Routed::Problem(status, _) | Routed::Located(status, _, _) => {
            tracing::warn!(status, "racks stream: CP-020 did not answer a page");
            Err(Refused::Code(ext::EXT_PROVIDER_UNAVAILABLE))
        }
    }
}

/// An accepted racks stream: what [`run`] needs to write it.
pub(crate) struct RacksStream {
    dispatch: Arc<RacksDispatch>,
    outer: DispatchRequest,
    scope: Value,
    first: Page,
    _permit: StreamPermit,
}

/// Opens the stream for the verified `session` (module docs): authorize, a place under the bound, the first page from
/// `last_event_id`. Blocking.
///
/// # Errors
/// [`Refused`]: the snapshot's authorization refusals, `ERR_RESERVE_EXHAUSTED`, `EXT_PROVIDER_UNAVAILABLE`.
pub(crate) fn open(
    dispatch: Arc<RacksDispatch>,
    session: &VerifiedClusterSession,
    reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
    input: &RouteInput<'_>,
    request: &RequestId,
    last_event_id: Option<&str>,
) -> Result<RacksStream, Refused> {
    let mut outer = dispatch.authorize(session, reresolve, input, request)?;
    outer.operation = super::racks_dispatch::STREAM_OPERATION.to_owned();
    // SEAM-18 INV-TEL-09: the scope the hello names is the chain the evaluate allowed, nothing else
    let id = |i: usize| outer.target_chain.get(i).map(|r| r.id.clone());
    let scope = json!({
        "tenant_id": id(0).and_then(|b| <[u8; 16]>::try_from(b).ok())
            .and_then(|b| TenantId::from_bytes(b).ok()).map(|t| t.to_text()),
        "namespace_id": id(1).and_then(|b| <[u8; 16]>::try_from(b).ok())
            .and_then(|b| NamespaceId::from_bytes(b).ok()).map(|n| n.to_text()),
    });
    let Some(permit) = dispatch.streams.try_acquire() else {
        return Err(Refused::Code(err::ERR_RESERVE_EXHAUSTED));
    };
    let first = page(&dispatch, &mut outer, last_event_id)?;
    Ok(RacksStream {
        dispatch,
        outer,
        scope,
        first,
        _permit: permit,
    })
}

/// One event frame; `data` is compact JSON (no line break).
fn frame(id: Option<&str>, event: &str, data: &str) -> String {
    let id = id.map_or_else(String::new, |i| format!("id: {i}\n"));
    format!("{id}event: {event}\ndata: {data}\n\n")
}

/// The stream's writer: each write bounded by the listener's head timeout and never past the stream's end.
struct Writer<'a, S> {
    s: &'a mut S,
    deadline: Instant,
}

impl<S: AsyncWrite + Unpin> Writer<'_, S> {
    /// Writes and flushes `bytes`; `false` ends the stream.
    async fn send(&mut self, bytes: &[u8]) -> bool {
        let left = self.deadline.saturating_duration_since(Instant::now());
        let bound = super::listener::HEAD_TIMEOUT.min(left.max(Duration::from_millis(1)));
        let s = &mut *self.s;
        matches!(
            tokio::time::timeout(bound, async {
                s.write_all(bytes).await?;
                s.flush().await
            })
            .await,
            Ok(Ok(()))
        )
    }
}

/// Runs an accepted stream on `s` until its end (module docs).
pub(crate) async fn run<S: AsyncWrite + Unpin>(s: &mut S, stream: RacksStream) {
    let RacksStream {
        dispatch,
        mut outer,
        scope,
        first,
        _permit,
    } = stream;
    let timing = dispatch.streams.timing;
    let opened = Instant::now();
    let deadline = opened.checked_add(timing.max).unwrap_or(opened);
    let mut w = Writer { s, deadline };
    // every update flushed promptly, nothing buffered by a proxy or compression (SEAM-18 §3.21's flush rule)
    let head = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: {CONTENT_TYPE}\r\ncache-control: no-store\r\nx-accel-buffering: no\r\n\
         connection: close\r\n\r\n"
    );
    if !w.send(head.as_bytes()).await {
        return;
    }
    let (epoch, retained) = match &first {
        Page::Resumed {
            epoch, retained, ..
        } => (epoch.clone(), retained.clone()),
        Page::Reset { epoch, .. } => (epoch.clone(), Value::Null),
    };
    let hello = json!({
        "schema": STREAM_SCHEMA,
        "baseline_epoch": epoch,
        "scope": scope,
        "retained": retained,
        "period_ms": PERIOD_MS,
    });
    if !w
        .send(frame(None, "hello", &hello.to_string()).as_bytes())
        .await
    {
        return;
    }
    let mut last_write = Instant::now();
    let mut current = first;
    loop {
        let (more, cursor) = match current {
            // SEAM-18 INV-TEL-26: a reset is explicit and ends the stream; the client takes a new snapshot
            Page::Reset { reason, epoch } => {
                let data = json!({"reason": reason, "new_baseline_epoch": epoch, "snapshot_required": true});
                let _ = w
                    .send(frame(None, "reset", &data.to_string()).as_bytes())
                    .await;
                return;
            }
            Page::Resumed {
                entries,
                more,
                next_cursor,
                ..
            } => {
                for (id, data) in &entries {
                    if !w.send(frame(Some(id), "baseline", data).as_bytes()).await {
                        return;
                    }
                    last_write = Instant::now();
                }
                (more, next_cursor)
            }
        };
        // a page that ended early is followed at once; a caught-up stream waits for the next tick
        if !more {
            let next_tick = Instant::now().checked_add(timing.tick).unwrap_or(deadline);
            loop {
                let ka = last_write.checked_add(timing.keepalive).unwrap_or(deadline);
                tokio::time::sleep_until(next_tick.min(ka).min(deadline)).await;
                let now = Instant::now();
                if now >= deadline {
                    return;
                }
                if now >= ka {
                    if !w.send(b": ka\n\n").await {
                        return;
                    }
                    last_write = Instant::now();
                }
                if now >= next_tick {
                    break;
                }
            }
        }
        if Instant::now() >= deadline {
            return;
        }
        let d = Arc::clone(&dispatch);
        let mut o = outer.clone();
        let subscriber = tracing::dispatcher::get_default(Clone::clone);
        let next = tokio::task::spawn_blocking(move || {
            tracing::dispatcher::with_default(&subscriber, || {
                page(&d, &mut o, Some(&cursor)).map(|p| (p, o))
            })
        })
        .await;
        match next {
            Ok(Ok((p, o))) => {
                current = p;
                outer = o;
            }
            // CP-020 stopped answering: the stream ends (no gap event); the client resumes from its last id
            _ => {
                tracing::warn!("racks stream: CP-020 did not answer a tick; the stream ends");
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn a_page_parses_only_in_its_shape_and_ids_cannot_break_a_frame() {
        let ok = br#"{"outcome":"resumed","baseline_epoch":"0102030405060708","retained":null,
            "entries":[{"seq":"1","cursor":"c1.AAA","view":{"seq":"1"}}],"more":false,"next_cursor":"c1.BBB"}"#;
        assert_eq!(
            parse_page(ok),
            Some(Page::Resumed {
                epoch: "0102030405060708".into(),
                retained: Value::Null,
                entries: vec![("c1.AAA".into(), r#"{"seq":"1"}"#.into())],
                more: false,
                next_cursor: "c1.BBB".into(),
            })
        );
        let reset = br#"{"outcome":"reset","reason":"expired","baseline_epoch":"01","snapshot_required":true}"#;
        assert_eq!(
            parse_page(reset),
            Some(Page::Reset {
                reason: "expired".into(),
                epoch: "01".into()
            })
        );
        let text = std::str::from_utf8(ok).unwrap();
        for bad in [
            text.replace("c1.AAA", "c1 AAA"),
            text.replace("c1.AAA", "c1\\nid: x"),
            text.replace("c1.AAA", ""),
            text.replace(r#"{"seq":"1"}"#, "null"),
            text.replace("\"resumed\"", "\"other\""),
            text.replace("false", "\"no\""),
            "{}".into(),
            "not json".into(),
        ] {
            assert_eq!(parse_page(bad.as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn the_stream_bound_admits_eight_and_frees_on_drop() {
        let r = RacksStreams::new(RacksTiming::PRODUCTION);
        let held: Vec<StreamPermit> = (0..MAX_RACKS_STREAMS)
            .map(|_| r.try_acquire().unwrap())
            .collect();
        assert_eq!(r.active(), 8);
        assert!(r.try_acquire().is_none(), "the ninth is refused");
        drop(held);
        assert_eq!(r.active(), 0);
        assert!(r.try_acquire().is_some());
    }

    #[test]
    fn frames_are_sse() {
        assert_eq!(
            frame(Some("c1.x"), "baseline", "{}"),
            "id: c1.x\nevent: baseline\ndata: {}\n\n"
        );
        assert_eq!(frame(None, "hello", "{}"), "event: hello\ndata: {}\n\n");
    }
}
