//! `GET /v1/events` (SEAM-17 §3.12 Evidence row, L3081; SEAM-17 owner rulings G1-R6..R9, nv-stx3, 10 November 2026):
//! the node's administrative events as server-sent events, one J1 audit record per event in the projection
//! `GET /v1/system/audit` serves ([`super::audit_read::item_on`]), so the stream exposes nothing the list does not.
//!
//! - **Start.** No `Last-Event-ID`: from now, the records appended after the journal's head when the stream opened. A
//!   `Last-Event-ID` that names a record the journal holds: the records after it. Anything else (malformed, two
//!   headers, a position older than the oldest retained record or not a record at all): exactly one `reset` event,
//!   then the stream from the oldest retained record.
//! - **Hold.** The journal is polled at most once per [`StreamTiming::poll`]; an idle stream gets a `: hb` comment
//!   every [`StreamTiming::heartbeat`]; the stream closes after at most [`StreamTiming::max`] (the client reconnects
//!   with `Last-Event-ID`), on any write error, and when the journal cannot be read.
//! - **Authorization per event (G1-R8).** Before every write, the head and heartbeats included, the request's bearer
//!   is verified again (expiry, revocation, the account's standing) and node.admin required again; a failure ends the
//!   stream with nothing more written. Each write is bounded by the listener's response deadline.
//! - **Bound.** At most [`MAX_STREAMS`] streams per agent; another is refused `ERR_RESERVE_EXHAUSTED` (503,
//!   `after_change`), the code the agent's other aggregate session bound (upload sessions) answers.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use nv_stx_auth::session::VerifiedSession;
use nv_stx_errors::err;
use nv_stx_mgmt_api::events::{
    CONTENT_TYPE, EVENT_AUDIT, EVENT_RESET, HEARTBEAT, HEARTBEAT_SECONDS, LAST_EVENT_ID,
    MAX_STREAM_SECONDS, MAX_STREAMS, POLL_SECONDS, RESET_DATA, comment, frame,
};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

use super::local::{ClaimHost, Headers, Refusal};
use super::session::Answer;

/// Records read from the journal per poll (the audit list's default page).
const BATCH: usize = 100;

/// The stream's clocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StreamTiming {
    /// The longest pause between two journal polls.
    pub(crate) poll: Duration,
    /// The idle time after which a heartbeat comment is written.
    pub(crate) heartbeat: Duration,
    /// The longest a stream stays open.
    pub(crate) max: Duration,
}

impl StreamTiming {
    /// G1-R7: poll at most once per second, a heartbeat every 15 s, closed after at most 300 s.
    pub(crate) const PRODUCTION: Self = Self {
        poll: Duration::from_secs(POLL_SECONDS),
        heartbeat: Duration::from_secs(HEARTBEAT_SECONDS),
        max: Duration::from_secs(MAX_STREAM_SECONDS),
    };
}

/// The agent's event streams: how many are open, and their clocks.
#[derive(Debug)]
pub(crate) struct EventStreams {
    active: Arc<AtomicUsize>,
    pub(crate) timing: StreamTiming,
}

impl EventStreams {
    pub(crate) fn new(timing: StreamTiming) -> Self {
        Self {
            active: Arc::new(AtomicUsize::new(0)),
            timing,
        }
    }

    /// One more stream, or `None` at [`MAX_STREAMS`].
    fn try_acquire(&self) -> Option<StreamPermit> {
        self.active
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_STREAMS).then(|| n.saturating_add(1))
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

/// One open stream's place under [`MAX_STREAMS`], given back when the stream ends.
struct StreamPermit(Arc<AtomicUsize>);

impl Drop for StreamPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Where a stream starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Start {
    /// After this journal position (`None`: from the oldest record).
    After(Option<u64>),
    /// One `reset` event, then from the oldest retained record.
    Reset,
}

/// An accepted `GET /v1/events`: the request's headers (its bearer is verified again before every write), where it
/// starts, and its place under the bound.
pub(crate) struct EventStream {
    headers: Headers,
    start: Start,
    _permit: StreamPermit,
}

/// A `Last-Event-ID` position: canonical decimal digits of a non-zero u64, nothing else.
fn position(text: &str) -> Option<u64> {
    let ok = !text.is_empty()
        && text.len() <= 20
        && text.bytes().all(|b| b.is_ascii_digit())
        && !text.starts_with('0');
    ok.then(|| text.parse::<u64>().ok()).flatten()
}

/// Whether the journal holds an audit record at exactly `position`.
fn held(host: &ClaimHost, position: u64) -> Result<bool, ()> {
    let read = host
        .store
        .audit_records(Some(position.saturating_sub(1)), 1)
        .map_err(|_| ())?;
    Ok(read.records.first().is_some_and(|(s, _)| *s == position))
}

/// `GET /v1/events` (G1-R6, G1-R7): node.admin, then a place under the bound, then the start. The session was verified
/// by the caller (401 before this).
pub(crate) fn subscribe(headers: Headers, v: &VerifiedSession, host: &ClaimHost) -> Answer {
    // SEAM-14 INV-AUZ-13: the node's audit is node.admin's, never the claim's restricted session
    if let Err(r) = host.require_node_admin(v) {
        return Answer::Refused(r);
    }
    // G1-R8: at most MAX_STREAMS streams per agent; the next is refused, never queued
    let Some(permit) = host.event_streams.try_acquire() else {
        return Answer::Refused(Refusal::problem(err::ERR_RESERVE_EXHAUSTED));
    };
    let unavailable = || Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    let start = match headers.all(LAST_EVENT_ID).as_slice() {
        // from now: every record appended after the journal's head
        [] => match host.store.journal_head() {
            Ok(head) => Start::After(head),
            Err(_) => return unavailable(),
        },
        [one] => match position(one) {
            Some(p) => match held(host, p) {
                Ok(true) => Start::After(Some(p)),
                Ok(false) => Start::Reset,
                Err(()) => return unavailable(),
            },
            None => Start::Reset,
        },
        _ => Start::Reset,
    };
    Answer::Stream(EventStream {
        headers,
        start,
        _permit: permit,
    })
}

/// Whether the stream's caller may still read events: the bearer verified again and node.admin (G1-R8).
fn authorized(headers: &Headers, host: &ClaimHost) -> bool {
    super::session::bearer(headers, host).is_ok_and(|v| host.require_node_admin(&v).is_ok())
}

/// The stream's writer: the authorization re-check before every write, each write bounded by the response deadline
/// and never past the stream's end.
struct Writer<'a, S> {
    s: &'a mut S,
    host: &'a ClaimHost,
    headers: &'a Headers,
    deadline: Instant,
}

impl<S: AsyncWrite + Unpin> Writer<'_, S> {
    /// Writes `bytes` when the caller is still authorized; `false` ends the stream.
    async fn send(&mut self, bytes: &[u8]) -> bool {
        // SEAM-17 INV-MGT-45: authority is re-evaluated before every write, not only at subscription (G1-R8)
        if !authorized(self.headers, self.host) {
            tracing::info!("events: the stream's session is no longer authorized; the stream ends");
            return false;
        }
        let left = self.deadline.saturating_duration_since(Instant::now());
        let bound = super::listener::HEAD_TIMEOUT.min(left);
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

/// Runs an accepted stream on `s` until its end (G1-R7, G1-R8): the head, the reset when due, then the records.
pub(crate) async fn run<S: AsyncWrite + Unpin>(s: &mut S, stream: EventStream, host: &ClaimHost) {
    let timing = host.event_streams.timing;
    let opened = Instant::now();
    let deadline = opened.checked_add(timing.max).unwrap_or(opened);
    let EventStream {
        headers,
        start,
        _permit,
    } = stream;
    let mut w = Writer {
        s,
        host,
        headers: &headers,
        deadline,
    };
    let head = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: {CONTENT_TYPE}\r\ncache-control: no-store\r\nconnection: close\r\n\r\n"
    );
    if !w.send(head.as_bytes()).await {
        return;
    }
    let mut after = match start {
        Start::After(a) => a,
        Start::Reset => {
            if !w
                .send(frame(None, EVENT_RESET, RESET_DATA).as_bytes())
                .await
            {
                return;
            }
            None
        }
    };
    let mut last_write = Instant::now();
    loop {
        // an unreadable journal ends the stream: never a silent gap
        let Ok(read) = host.store.audit_records(after, BATCH) else {
            tracing::warn!("events: the host journal cannot be read; the stream ends");
            return;
        };
        for (seq, payload) in &read.records {
            let item = super::audit_read::item_on(*seq, payload, host.node.as_bytes());
            let Ok(data) = serde_json::to_string(&item) else {
                return;
            };
            if !w
                .send(frame(Some(*seq), EVENT_AUDIT, &data).as_bytes())
                .await
            {
                return;
            }
            after = Some(*seq);
            last_write = Instant::now();
        }
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        // a full batch: more may be waiting, so read again at once
        if read.records.len() >= BATCH {
            continue;
        }
        if now.saturating_duration_since(last_write) >= timing.heartbeat {
            if !w.send(comment(HEARTBEAT).as_bytes()).await {
                return;
            }
            last_write = Instant::now();
        }
        let next_beat = last_write.checked_add(timing.heartbeat).unwrap_or(deadline);
        let next_poll = now.checked_add(timing.poll).unwrap_or(deadline);
        tokio::time::sleep_until(next_poll.min(next_beat).min(deadline)).await;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn a_last_event_id_is_canonical_decimal_only() {
        assert_eq!(position("7"), Some(7));
        assert_eq!(position("18446744073709551615"), Some(u64::MAX));
        for bad in [
            "",
            "0",
            "07",
            "+7",
            "-7",
            "7 ",
            " 7",
            "7a",
            "0x7",
            "18446744073709551616",
        ] {
            assert_eq!(position(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_stream_bound_admits_four_and_frees_on_drop() {
        let e = EventStreams::new(StreamTiming::PRODUCTION);
        let held: Vec<StreamPermit> = (0..MAX_STREAMS).map(|_| e.try_acquire().unwrap()).collect();
        assert_eq!(e.active(), 4);
        assert!(e.try_acquire().is_none(), "the fifth is refused");
        drop(held);
        assert_eq!(e.active(), 0);
        assert!(e.try_acquire().is_some());
    }
}
