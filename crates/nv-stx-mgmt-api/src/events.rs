//! The node's administrative event stream (SEAM-17 §3.12 Evidence row, L3081; SEAM-17 owner rulings G1-R6..R9,
//! nv-stx3, 10 November 2026): `GET /v1/events`, operation `events.subscribe`, `text/event-stream`.
//!
//! Each event is one J1 audit record `GET /v1/system/audit` serves, in the same projection (no new exposure):
//! `id:` the record's audit position as a decimal, `event:` [`EVENT_AUDIT`], `data:` the same JSON item the audit list
//! serves (`crate::audit::AuditItemView`). `Last-Event-ID` resumes after that position; without it the stream starts
//! from now. A position the node does not hold, or a malformed one, gets exactly one [`EVENT_RESET`] event with data
//! [`RESET_DATA`] first, then the stream from the oldest retained record. A [`HEARTBEAT`] comment keeps an idle
//! connection open; the node closes the stream after at most [`MAX_STREAM_SECONDS`] and the client reconnects with
//! `Last-Event-ID`.
//!
//! Every wire word of the stream lives here: the agent writes frames with [`frame`] and [`comment`], and `nv-stxctl`
//! reads them with [`SseParser`].

use crate::health::{RequestError, request_head};

/// `GET /v1/events` (SEAM-17 §3.12 Evidence row).
pub const EVENTS_PATH: &str = "/v1/events";
/// The route's operation name.
pub const OPERATION: &str = "events.subscribe";
/// The success media type.
pub const CONTENT_TYPE: &str = "text/event-stream";
/// The request header that resumes a stream (lowercase, as the agent's header parser keys it).
pub const LAST_EVENT_ID: &str = "last-event-id";
/// The event name of an audit record.
pub const EVENT_AUDIT: &str = "audit";
/// The event name sent once, first, when the requested position is not one the node holds.
pub const EVENT_RESET: &str = "reset";
/// The data of [`EVENT_RESET`].
pub const RESET_DATA: &str = "{}";
/// The heartbeat comment's text (the line is `: hb`).
pub const HEARTBEAT: &str = "hb";
/// How often the node polls its journal for new records, at most.
pub const POLL_SECONDS: u64 = 1;
/// The heartbeat interval.
pub const HEARTBEAT_SECONDS: u64 = 15;
/// The longest a stream stays open before the node closes it.
pub const MAX_STREAM_SECONDS: u64 = 300;
/// Event streams one agent serves at once; one more is refused.
pub const MAX_STREAMS: usize = 4;

/// One event frame: `id: <id>` when given, `event: <event>`, `data: <data>`, then the blank line. `data` must hold no
/// line break (a compact JSON document never does).
#[must_use]
pub fn frame(id: Option<u64>, event: &str, data: &str) -> String {
    let id = id.map_or_else(String::new, |i| format!("id: {i}\n"));
    format!("{id}event: {event}\ndata: {data}\n\n")
}

/// One comment frame, `: <text>` and the blank line.
#[must_use]
pub fn comment(text: &str) -> String {
    format!(": {text}\n\n")
}

/// The `GET /v1/events` request head, with `Last-Event-ID` when resuming.
///
/// # Errors
/// [`RequestError`] for a token, host or event ID that could inject a header.
pub fn events_request(
    host_header: &str,
    bearer: Option<&str>,
    user_agent: &str,
    last_event_id: Option<&str>,
) -> Result<String, RequestError> {
    match last_event_id {
        Some(id) if id.is_empty() || !id.bytes().all(|b| (0x21..=0x7e).contains(&b)) => {
            Err(RequestError::Host)
        }
        Some(id) => request_head(
            "GET",
            EVENTS_PATH,
            host_header,
            bearer,
            user_agent,
            &[("Last-Event-ID", id)],
        ),
        None => request_head("GET", EVENTS_PATH, host_header, bearer, user_agent, &[]),
    }
}

/// One parsed event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SseEvent {
    /// `id:`, when the frame carried one.
    pub id: Option<String>,
    /// `event:`; `message` when the frame named none.
    pub event: String,
    /// `data:` lines joined with `\n`.
    pub data: String,
}

/// An incremental `text/event-stream` reader: feed it bytes as they arrive, take each complete event. Comment lines
/// (heartbeats) and unknown fields are skipped; a frame with no `data:` line dispatches nothing.
#[derive(Debug, Default)]
pub struct SseParser {
    buf: Vec<u8>,
    id: Option<String>,
    event: Option<String>,
    data: Option<String>,
}

impl SseParser {
    /// Adds `bytes` and returns the events they completed, in order.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<SseEvent> {
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        while let Some(at) = self.buf.iter().position(|b| *b == b'\n') {
            let raw: Vec<u8> = self.buf.drain(..=at).collect();
            let line = raw.strip_suffix(b"\n").unwrap_or(raw.as_slice());
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let line = String::from_utf8_lossy(line);
            if line.is_empty() {
                if let Some(data) = self.data.take() {
                    out.push(SseEvent {
                        id: self.id.take(),
                        event: self.event.take().unwrap_or_else(|| "message".to_owned()),
                        data,
                    });
                }
                self.id = None;
                self.event = None;
                continue;
            }
            if line.starts_with(':') {
                continue;
            }
            let (field, value) = line.split_once(':').unwrap_or((&line, ""));
            let value = value.strip_prefix(' ').unwrap_or(value).to_owned();
            match field {
                "id" => self.id = Some(value),
                "event" => self.event = Some(value),
                "data" => {
                    self.data = Some(match self.data.take() {
                        Some(d) => format!("{d}\n{value}"),
                        None => value,
                    });
                }
                _ => {}
            }
        }
        out
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn the_events_words_and_frames_are_pinned() {
        assert_eq!(EVENTS_PATH, "/v1/events");
        assert_eq!(OPERATION, "events.subscribe");
        assert_eq!(CONTENT_TYPE, "text/event-stream");
        assert_eq!(LAST_EVENT_ID, "last-event-id");
        assert_eq!(
            (EVENT_AUDIT, EVENT_RESET, RESET_DATA),
            ("audit", "reset", "{}")
        );
        assert_eq!(
            (
                POLL_SECONDS,
                HEARTBEAT_SECONDS,
                MAX_STREAM_SECONDS,
                MAX_STREAMS
            ),
            (1, 15, 300, 4)
        );
        assert_eq!(
            frame(Some(7), EVENT_AUDIT, r#"{"position":"7"}"#),
            "id: 7\nevent: audit\ndata: {\"position\":\"7\"}\n\n"
        );
        assert_eq!(
            frame(None, EVENT_RESET, RESET_DATA),
            "event: reset\ndata: {}\n\n"
        );
        assert_eq!(comment(HEARTBEAT), ": hb\n\n");
    }

    /// The parser reads what [`frame`] and [`comment`] write, across any split of the bytes; a heartbeat yields
    /// nothing.
    #[test]
    fn the_parser_reads_the_frames_in_any_split() {
        let wire = format!(
            "{}{}{}{}",
            frame(None, EVENT_RESET, RESET_DATA),
            comment(HEARTBEAT),
            frame(Some(7), EVENT_AUDIT, r#"{"position":"7"}"#),
            "id: 9\r\nevent: audit\r\ndata: a\r\ndata: b\r\n\r\n"
        );
        let want = vec![
            SseEvent {
                id: None,
                event: "reset".into(),
                data: "{}".into(),
            },
            SseEvent {
                id: Some("7".into()),
                event: "audit".into(),
                data: r#"{"position":"7"}"#.into(),
            },
            SseEvent {
                id: Some("9".into()),
                event: "audit".into(),
                data: "a\nb".into(),
            },
        ];
        for step in [1, 2, 5, wire.len()] {
            let mut p = SseParser::default();
            let mut got = Vec::new();
            for c in wire.as_bytes().chunks(step) {
                got.extend(p.push(c));
            }
            assert_eq!(got, want, "step {step}");
        }
        let mut p = SseParser::default();
        assert!(p.push(comment(HEARTBEAT).as_bytes()).is_empty());
    }

    #[test]
    fn the_request_carries_last_event_id_only_when_resuming() {
        let r = events_request("h:1", Some("tok"), "ua", Some("42")).unwrap();
        assert!(r.starts_with("GET /v1/events HTTP/1.1\r\n"), "{r}");
        assert!(r.contains("\r\nLast-Event-ID: 42\r\n"), "{r}");
        assert!(r.contains("\r\nAuthorization: Bearer tok\r\n"), "{r}");
        let r = events_request("h:1", None, "ua", None).unwrap();
        assert!(!r.to_ascii_lowercase().contains("last-event-id"), "{r}");
        for bad in ["", "4 2", "4\r\nX: y"] {
            assert!(
                events_request("h:1", None, "ua", Some(bad)).is_err(),
                "{bad:?}"
            );
        }
    }
}
