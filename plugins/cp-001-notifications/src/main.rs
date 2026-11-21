//! `nv-stx-cp-001-notifications`: the CP-001 object-notifications bucket plugin (S4.23, WP-D3-23 slice 1). It depends
//! only on the public SDK (SEAM-16 INV-EXT-58, CT-EXT-62).
//!
//! One hook, the `object.committed` observer. It runs after the PUT is acknowledged and never vetoes it (SEAM-16
//! INV-EXT-24). For each committed object whose key passes the binding's filter (`key_prefix`, `key_suffix`), it builds
//! the CloudEvents 1.0 structured-mode JSON event a sink will receive, counts it in `events_matched`, and logs one
//! bounded line with the event id and body length. An object the filter skips is counted in `events_skipped`.
//!
//! Slice 2 piece A delivers it: when the settings name a `destination`, the event is POSTed once through the broker's
//! egress (host method 0x0011, profile `https-webhook-v1`): the broker resolves the name to the operator's destination
//! for this namespace, signs the body (Standard Webhooks v1, `webhook-id` = the event id) and follows no redirect. The
//! worker never sees the URL or the key. A 2xx counts in `events_delivered`, anything else in `events_undelivered`.
//! Piece C retries it: the broker sees every send's outcome, and a delivery whose send got anything but a 2xx (a non-2xx
//! status, no answer, or the host's refusal) is answered undelivered whatever this observer answers, so storage's
//! committed feed delivers the event again on its job's `ext.job` backoff, under the same event id (the `webhook-id`
//! a sink deduplicates on), and dead-letters it after 5 attempts. The worker sees request metadata only, never object
//! bytes (SEAM-16 INV-EXT-32). `plugin!` generates `main`, which speaks `nvwk/1` to the broker on fd 3.
#![forbid(unsafe_code)]

use nv_stx_plugin_sdk::prelude::*;

/// The binding's settings: which committed keys produce an event. Both are optional; an absent one matches every key.
#[config]
#[allow(
    dead_code,
    reason = "the struct declares the schema; the worker reads the values from config_json (SDK slice C2 pending)"
)]
pub struct Settings {
    /// Only keys starting with this produce an event.
    #[config(max_len = 1024)]
    pub key_prefix: Option<String>,
    /// Only keys ending with this produce an event.
    #[config(max_len = 1024)]
    pub key_suffix: Option<String>,
    /// The webhook destination each event is POSTed to: the name the operator configured for this namespace, never a
    /// URL. Absent: events are built and counted, and not sent.
    #[config(max_len = 64)]
    pub destination: Option<String>,
}

/// The binding's key filter and destination, read from its canonical settings JSON.
#[derive(Debug, Default, PartialEq, Eq)]
struct Filter {
    prefix: Option<String>,
    suffix: Option<String>,
    destination: Option<String>,
}

impl Filter {
    /// Reads the filter from the binding's settings as canonical JSON (RFC 8785): a flat object whose only keys are
    /// `key_prefix`, `key_suffix` and `destination`, each a string, each at most once. Anything else is refused, so a filter the
    /// agent did not validate never narrows or widens what is sent.
    fn parse(json: &str) -> Result<Filter, Reason> {
        let mut r = Reader {
            b: json.as_bytes(),
            i: 0,
        };
        let mut f = Filter::default();
        r.expect(b'{')?;
        if r.peek() == Some(b'}') {
            r.i += 1;
        } else {
            loop {
                let name = r.string()?;
                r.expect(b':')?;
                let value = r.string()?;
                let slot = match name.as_str() {
                    "key_prefix" => &mut f.prefix,
                    "key_suffix" => &mut f.suffix,
                    "destination" => &mut f.destination,
                    _ => return Err(Reason::new("settings: unknown key")),
                };
                if slot.replace(value).is_some() {
                    return Err(Reason::new("settings: duplicate key"));
                }
                match r.next()? {
                    b',' => continue,
                    b'}' => break,
                    _ => return Err(Reason::new("settings: malformed object")),
                }
            }
        }
        if r.i != r.b.len() {
            return Err(Reason::new("settings: trailing bytes"));
        }
        Ok(f)
    }

    /// Whether `key` passes the filter.
    fn matches(&self, key: &str) -> bool {
        self.prefix.as_deref().is_none_or(|p| key.starts_with(p))
            && self.suffix.as_deref().is_none_or(|s| key.ends_with(s))
    }
}

/// A strict reader of the JSON subset the settings use: objects of strings, no whitespace (canonical form).
struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn next(&mut self) -> Result<u8, Reason> {
        let c = self
            .peek()
            .ok_or_else(|| Reason::new("settings: truncated"))?;
        self.i += 1;
        Ok(c)
    }

    fn expect(&mut self, want: u8) -> Result<(), Reason> {
        if self.next()? == want {
            Ok(())
        } else {
            Err(Reason::new("settings: malformed object"))
        }
    }

    fn hex4(&mut self) -> Result<u32, Reason> {
        let mut v = 0u32;
        for _ in 0..4 {
            let d = char::from(self.next()?)
                .to_digit(16)
                .ok_or_else(|| Reason::new("settings: bad escape"))?;
            v = v * 16 + d;
        }
        Ok(v)
    }

    /// One JSON string (RFC 8259 §7), unescaped. A raw control character or a lone surrogate is refused.
    fn string(&mut self) -> Result<String, Reason> {
        self.expect(b'"')?;
        let mut out: Vec<u8> = Vec::new();
        loop {
            match self.next()? {
                b'"' => break,
                b'\\' => {
                    let c = match self.next()? {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                self.expect(b'\\')?;
                                self.expect(b'u')?;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(Reason::new("settings: bad escape"));
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else {
                                hi
                            };
                            char::from_u32(cp).ok_or_else(|| Reason::new("settings: bad escape"))?
                        }
                        _ => return Err(Reason::new("settings: bad escape")),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                }
                c if c < 0x20 => return Err(Reason::new("settings: control character")),
                c => out.push(c),
            }
        }
        // the input is a &str, and every byte copied is a whole run of it or an encoded char, so this never fails
        String::from_utf8(out).map_err(|_| Reason::new("settings: not UTF-8"))
    }
}

/// Appends `s` to `out` as a JSON string (RFC 8259 §7): quotes, backslash and every control character escaped.
fn push_json_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// The CloudEvents `type` of every event CP-001 sends.
const EVENT_TYPE: &str = "com.nv-stx.object.committed";

/// The CloudEvents 1.0 structured-mode JSON body (`application/cloudevents+json`) of one committed object. `id` is
/// the commit's correlation key in hex, unique per committed version, so a sink can drop a redelivered event.
fn cloud_event(id: &str, ev: &CommittedEvent) -> String {
    let mut out = String::with_capacity(256 + 2 * (ev.bucket().len() + ev.key().len()));
    out.push_str("{\"specversion\":\"1.0\",\"type\":");
    push_json_string(&mut out, EVENT_TYPE);
    out.push_str(",\"source\":");
    push_json_string(&mut out, &format!("/buckets/{}", ev.bucket()));
    out.push_str(",\"id\":");
    push_json_string(&mut out, id);
    out.push_str(",\"subject\":");
    push_json_string(&mut out, ev.key());
    out.push_str(",\"datacontenttype\":\"application/json\",\"data\":{\"bucket\":");
    push_json_string(&mut out, ev.bucket());
    out.push_str(",\"key\":");
    push_json_string(&mut out, ev.key());
    out.push_str(&format!(",\"size\":{},\"contentType\":", ev.size()));
    push_json_string(&mut out, ev.content_type());
    out.push_str("}}");
    out
}

/// Lower-case hex of `bytes`.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The event for `ev` under `filter`: `Some(body)` when its key passes, `None` when it is skipped.
fn notification(filter: &Filter, id: &str, ev: &CommittedEvent) -> Option<String> {
    filter.matches(ev.key()).then(|| cloud_event(id, ev))
}

/// The package's approved counters (`nv-stx-plugin.toml` `[[metrics]]`).
const EVENTS_MATCHED: &str = "events_matched";
const EVENTS_SKIPPED: &str = "events_skipped";
const EVENTS_DELIVERED: &str = "events_delivered";
const EVENTS_UNDELIVERED: &str = "events_undelivered";

/// The message of the one log line per event: fixed text, never built from request data.
const EVENT_LOG: &str = "cp-001 built an object.committed event";
/// The message of the one log line per delivery attempt.
const DELIVERY_LOG: &str = "cp-001 sent an object.committed event";

/// Whether a destination's answer delivered the event: a 2xx. A 3xx is not followed and is not a delivery.
fn delivered(status: u16) -> bool {
    (200..=299).contains(&status)
}

/// Sends `body` to the binding's destination, if it names one, and counts and logs the outcome: the status, or the
/// host's refusal code. One attempt per delivery: a send that is not a 2xx reaches the host's retry path on its own
/// (S4.23 piece C, the broker answers the delivery undelivered), so this observer still answers `Ok`.
fn deliver(ev: &CommittedEvent, destination: &str, id: &str, body: &str) {
    let (ok, outcome) = match ev.webhook(destination, id, body.as_bytes()) {
        Ok(status) => (delivered(status), status.to_string()),
        Err(e) => (false, e.code().to_owned()),
    };
    let counter = if ok {
        EVENTS_DELIVERED
    } else {
        EVENTS_UNDELIVERED
    };
    let _ = ev.emit_counter(counter, 1);
    let _ = ev.log_fields(
        if ok { Level::Info } else { Level::Warn },
        DELIVERY_LOG,
        &[("event_id", id), ("outcome", outcome.as_str())],
    );
}

/// Builds the event for a committed object the binding's filter passes, counts it, and sends it to the binding's
/// destination when the settings name one; counts a skipped one. The log lines carry the event id, body length and
/// delivery outcome only, never the key, bucket or metadata. Telemetry and delivery never fail the observer (SEAM-18
/// INV-TEL-36; SEAM-16 INV-EXT-24: the PUT was already acknowledged); an undelivered send is retried by the host (S4.23
/// piece C), never by a failed answer here. Settings that do not parse, or an event with no
/// correlation key, are author errors: nothing is built.
#[hook("object.committed")]
fn notify_committed(ev: &CommittedEvent) -> Result<(), Reason> {
    let filter = Filter::parse(ev.config_json())?;
    let id = ev
        .correlation_key()
        .map(|k| hex(k.as_bytes()))
        .ok_or_else(|| Reason::new("event has no correlation key"))?;
    match notification(&filter, &id, ev) {
        Some(body) => {
            let len = body.len().to_string();
            // a refusal is the host's to count and report; this observer has no second channel for it
            let _ = ev.emit_counter(EVENTS_MATCHED, 1);
            let _ = ev.log_fields(
                Level::Info,
                EVENT_LOG,
                &[("event_id", id.as_str()), ("body_len", len.as_str())],
            );
            if let Some(d) = filter.destination.as_deref() {
                deliver(ev, d, &id, &body);
            }
        }
        None => {
            let _ = ev.emit_counter(EVENTS_SKIPPED, 1);
        }
    }
    Ok(())
}

nv_stx_plugin_sdk::plugin!("cp-001-notifications", config = Settings, notify_committed);

/// Unit tests of CP-001's own logic, built with the SDK's contexts only (SEAM-16 INV-EXT-58). Never host or
/// integration evidence (INV-EXT-68): no broker, sandbox or card is involved.
#[cfg(test)]
mod author_unit_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn ev(key: &str) -> CommittedEvent {
        CommittedEvent::new("photos", key, 4096, BTreeMap::new(), "image/jpeg")
    }

    fn filter(json: &str) -> Filter {
        Filter::parse(json).unwrap_or_else(|r| panic!("{}: {}", json, r.as_str()))
    }

    #[test]
    fn unit_settings_read_the_filter_and_refuse_anything_else() {
        assert_eq!(filter("{}"), Filter::default());
        assert_eq!(
            filter(r#"{"key_prefix":"in/","key_suffix":".jpg"}"#),
            Filter {
                prefix: Some("in/".into()),
                suffix: Some(".jpg".into()),
                destination: None,
            }
        );
        assert_eq!(
            filter(r#"{"destination":"ops-hook","key_prefix":"in/"}"#).destination,
            Some("ops-hook".into())
        );
        assert_eq!(
            filter(r#"{"key_prefix":"a\"\\é😀"}"#).prefix,
            Some("a\"\\é😀".into())
        );
        for bad in [
            "",
            "{",
            "[]",
            r#"{"key_prefix":1}"#,
            r#"{"key_prefix":null}"#,
            r#"{"other":"x"}"#,
            r#"{"key_prefix":"a","key_prefix":"b"}"#,
            r#"{"destination":"a","destination":"b"}"#,
            r#"{"destination":1}"#,
            r#"{"key_prefix":"a"} "#,
            r#"{"key_prefix":"a",}"#,
            r#"{"key_prefix":"a"#,
            "{\"key_prefix\":\"a\nb\"}",
            r#"{"key_prefix":"\ud800"}"#,
            r#"{"key_prefix":"\q"}"#,
        ] {
            assert!(Filter::parse(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn unit_the_filter_passes_only_matching_keys() {
        let f = filter(r#"{"key_prefix":"in/","key_suffix":".jpg"}"#);
        assert!(f.matches("in/a.jpg"));
        assert!(!f.matches("out/a.jpg"), "prefix");
        assert!(!f.matches("in/a.png"), "suffix");
        assert!(Filter::default().matches(""), "no filter passes every key");
        assert!(notification(&f, "00", &ev("out/a.jpg")).is_none());
        assert!(notification(&f, "00", &ev("in/a.jpg")).is_some());
    }

    #[test]
    fn unit_the_event_is_cloudevents_structured_json_with_escaped_fields() {
        let body = cloud_event("0a0b", &ev("in/\"q\"\\\n\u{1}é.jpg"));
        assert_eq!(
            body,
            concat!(
                r#"{"specversion":"1.0","type":"com.nv-stx.object.committed","source":"/buckets/photos","#,
                r#""id":"0a0b","subject":"in/\"q\"\\\n\u0001é.jpg","datacontenttype":"application/json","#,
                r#""data":{"bucket":"photos","key":"in/\"q\"\\\n\u0001é.jpg","size":4096,"#,
                r#""contentType":"image/jpeg"}}"#
            )
        );
        // the escaped key reads back to the key: the body is the key's own JSON form
        let subject = &body[body.find("\"subject\":").unwrap_or(0) + 10..];
        let mut r = Reader {
            b: subject.as_bytes(),
            i: 0,
        };
        assert_eq!(r.string().ok().as_deref(), Some("in/\"q\"\\\n\u{1}é.jpg"));
        assert_eq!(hex(&[0, 0xab, 0x10]), "00ab10");
    }

    #[test]
    fn unit_only_a_2xx_is_a_delivery() {
        assert!(delivered(200) && delivered(204) && delivered(299));
        // a redirect is never followed, so it is not a delivery
        assert!(
            !delivered(301)
                && !delivered(308)
                && !delivered(404)
                && !delivered(500)
                && !delivered(199)
        );
    }

    #[test]
    fn unit_an_event_without_a_correlation_key_is_an_author_error() {
        // a context built with ::new has settings {} and no correlation key; the runtime always supplies one
        assert!(notify_committed(&ev("in/a.jpg")).is_err());
    }
}
