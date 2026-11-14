//! `nvstx.log.v1` structured diagnostic log records (SEAM-18 §3.4; WP-D0-11 S1.11 PR-3).
//!
//! [`encode_event`] turns one `tracing` event into one JSON line. It uses the `tracing` facade only: a service's
//! subscriber layer calls it and owns the sink (SEAM-18: libraries never install a subscriber).
//!
//! What a line carries (the §3.4 table): `schema`, `ts` (RFC 3339 UTC with ns, the producer's wall clock), `clk`
//! (`unqualified`: no SEAM-06 time status is wired to the log yet, so no `unc_ns` is claimed), `mono_ns`, `sev`,
//! `scope` (`system`: no record yet carries tenant or namespace IDs), `svc`, `boot`, `msg`, `f` and `origin` (`core`).
//! - Bounds: `msg` at most 1 KiB, at most 32 fields of at most 256 B each, the record at most 8 KiB; anything cut sets
//!   `"trunc":true`.
//! - Sensitivity, deny by default for secrets: a text field whose name names key, secret, token, credential, password,
//!   principal, signature, authorization, cookie, seal, private or capability material is written as `"[redacted]"`,
//!   never its value (SEAM-18 §3.4: credentials and key material never reach normal logs). Numbers and booleans are
//!   written as they are.
//! - The event's target goes in `f.target`.

use core::fmt::{self, Write as _};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tracing::field::{Field, Visit};
use tracing::{Event, Level};

/// The schema name.
pub const SCHEMA: &str = "nvstx.log.v1";
/// The longest message, in bytes.
pub const MAX_MSG: usize = 1024;
/// The most fields a record carries.
pub const MAX_FIELDS: usize = 32;
/// The longest field value, in bytes.
pub const MAX_FIELD: usize = 256;
/// The longest encoded record, in bytes (newline excluded).
pub const MAX_RECORD: usize = 8 * 1024;
/// What a sensitive field's value is replaced with.
pub const REDACTED: &str = "[redacted]";

/// Name segments that mark a field as secret-bearing (split on `.`, `_` and `-`, compared ASCII case-insensitively).
const SENSITIVE: &[&str] = &[
    "key",
    "keys",
    "secret",
    "secrets",
    "token",
    "tokens",
    "credential",
    "credentials",
    "cred",
    "creds",
    "password",
    "passwd",
    "principal",
    "signature",
    "sig",
    "authorization",
    "auth",
    "cookie",
    "seal",
    "private",
    "capability",
    "akid",
];

/// Whether a field named `name` may carry secret material (module doc).
#[must_use]
pub fn is_sensitive(name: &str) -> bool {
    name.split(['.', '_', '-'])
        .any(|seg| SENSITIVE.iter().any(|s| seg.eq_ignore_ascii_case(s)))
}

/// One field's value, as the record keeps it.
enum Value {
    Text(String),
    Int(i128),
    Float(f64),
    Bool(bool),
}

/// The fields of one event, filtered and bounded as they are visited.
#[derive(Default)]
struct Fields {
    msg: String,
    fields: Vec<(&'static str, Value)>,
    trunc: bool,
}

/// Cuts `s` to at most `max` bytes on a char boundary; true when it cut.
fn cut(s: &mut String, max: usize) -> bool {
    if s.len() <= max {
        return false;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    s.truncate(end);
    true
}

impl Fields {
    fn push(&mut self, field: &Field, v: Value) {
        if self.fields.len() >= MAX_FIELDS {
            self.trunc = true;
            return;
        }
        self.fields.push((field.name(), v));
    }

    fn text(&mut self, field: &Field, args: fmt::Arguments<'_>) {
        if field.name() == "message" {
            let _ = self.msg.write_fmt(args);
            self.trunc |= cut(&mut self.msg, MAX_MSG);
            return;
        }
        if is_sensitive(field.name()) {
            self.push(field, Value::Text(REDACTED.to_owned()));
            return;
        }
        let mut s = String::new();
        let _ = s.write_fmt(args);
        self.trunc |= cut(&mut s, MAX_FIELD);
        self.push(field, Value::Text(s));
    }
}

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.text(field, format_args!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.text(field, format_args!("{value}"));
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.text(field, format_args!("{value}"));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.push(field, Value::Int(value.into()));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.push(field, Value::Int(value.into()));
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        self.push(field, Value::Int(value));
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        match i128::try_from(value) {
            Ok(v) => self.push(field, Value::Int(v)),
            Err(_) => self.text(field, format_args!("{value}")),
        }
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.push(field, Value::Float(value));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.push(field, Value::Bool(value));
    }
}

/// Writes `s` as a JSON string literal (also [`crate::explain`]'s writer).
pub(crate) fn json_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// The OTLP-aligned severity name of a `tracing` level (§3.4 `sev`).
fn severity(level: Level) -> &'static str {
    match level {
        Level::TRACE => "TRACE",
        Level::DEBUG => "DEBUG",
        Level::INFO => "INFO",
        Level::WARN => "WARN",
        Level::ERROR => "ERROR",
    }
}

/// `t` as RFC 3339 UTC with nanoseconds (`2026-11-06T11:40:00.123456789Z`). Before the epoch it writes the epoch.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "calendar math on days < 2^47 (u64 seconds / 86 400) and constant non-zero divisors: no overflow, no division by zero"
)]
fn rfc3339(out: &mut String, t: SystemTime) {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let secs = d.as_secs();
    let days = i64::try_from(secs / 86_400).unwrap_or(i64::MAX);
    let rem = secs % 86_400;
    // days to civil date (Howard Hinnant's algorithm), proleptic Gregorian
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let _ = write!(
        out,
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:09}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60,
        d.subsec_nanos()
    );
}

/// The producer facts every record of a process carries.
#[derive(Clone, Copy, Debug)]
pub struct Producer {
    /// `svc`: the service role (`lb`, `storage`, ...).
    pub svc: &'static str,
    /// `boot`: the producer's boot sequence (§3.18); 0 until one is wired.
    pub boot: u32,
}

/// Encodes `event` as one `nvstx.log.v1` line into `out` (cleared first; no trailing newline), at wall time `now`
/// and `mono_ns` since the process started (module doc).
pub fn encode_event(
    out: &mut String,
    event: &Event<'_>,
    producer: Producer,
    now: SystemTime,
    mono_ns: u64,
) {
    let mut f = Fields::default();
    event.record(&mut f);
    let meta = event.metadata();
    out.clear();
    out.push_str("{\"schema\":\"");
    out.push_str(SCHEMA);
    out.push_str("\",\"ts\":\"");
    rfc3339(out, now);
    let _ = write!(
        out,
        "\",\"clk\":\"unqualified\",\"mono_ns\":{mono_ns},\"sev\":\"{}\",\"scope\":\"system\",\"svc\":",
        severity(*meta.level())
    );
    json_str(out, producer.svc);
    let _ = write!(out, ",\"boot\":{},\"msg\":", producer.boot);
    json_str(out, &f.msg);
    out.push_str(",\"f\":{\"target\":");
    json_str(out, meta.target());
    // room left for the closing keys: `},"origin":"core","trunc":true}`
    const TAIL: usize = 40;
    for (name, v) in &f.fields {
        let mark = out.len();
        out.push(',');
        json_str(out, name);
        out.push(':');
        match v {
            Value::Text(s) => json_str(out, s),
            Value::Int(i) => {
                let _ = write!(out, "{i}");
            }
            Value::Float(x) if x.is_finite() => {
                let _ = write!(out, "{x}");
            }
            Value::Float(x) => json_str(out, &format!("{x}")),
            Value::Bool(b) => {
                let _ = write!(out, "{b}");
            }
        }
        if out.len().saturating_add(TAIL) > MAX_RECORD {
            out.truncate(mark);
            f.trunc = true;
            break;
        }
    }
    out.push_str("},\"origin\":\"core\"");
    if f.trunc {
        out.push_str(",\"trunc\":true");
    }
    out.push('}');
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// A subscriber that encodes every event with [`encode_event`] (the facade only: no tracing-subscriber here).
    struct Capture(Arc<Mutex<Vec<String>>>);

    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &Event<'_>) {
            let mut line = String::new();
            let p = Producer {
                svc: "storage",
                boot: 0,
            };
            encode_event(
                &mut line,
                event,
                p,
                UNIX_EPOCH + Duration::new(1_762_429_200, 5),
                42,
            );
            self.0.lock().unwrap().push(line);
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    fn capture(f: impl FnOnce()) -> Vec<serde_json::Value> {
        let lines = Arc::new(Mutex::new(Vec::new()));
        tracing::subscriber::with_default(Capture(Arc::clone(&lines)), f);
        let lines = lines.lock().unwrap().clone();
        lines
            .iter()
            .map(|l| {
                assert!(l.len() <= MAX_RECORD, "{l}");
                serde_json::from_str(l).unwrap()
            })
            .collect()
    }

    /// The required keys, the RFC 3339 time and the typed fields.
    #[test]
    fn an_event_is_one_nvstx_log_v1_record() {
        let v = capture(|| {
            tracing::warn!(
                bytes = 4096_u64,
                ok = false,
                error = "disk full",
                "the stage spool write failed"
            );
        });
        let r = &v[0];
        assert_eq!(r["schema"], "nvstx.log.v1");
        assert_eq!(r["ts"], "2025-11-06T11:40:00.000000005Z");
        assert_eq!(
            (r["clk"].as_str(), r["mono_ns"].as_u64()),
            (Some("unqualified"), Some(42))
        );
        assert_eq!(
            (r["sev"].as_str(), r["scope"].as_str()),
            (Some("WARN"), Some("system"))
        );
        assert_eq!(
            (r["svc"].as_str(), r["origin"].as_str()),
            (Some("storage"), Some("core"))
        );
        assert_eq!(r["msg"], "the stage spool write failed");
        assert_eq!(r["f"]["bytes"], 4096);
        assert_eq!(r["f"]["ok"], false);
        assert_eq!(r["f"]["error"], "disk full");
        assert!(r["f"]["target"].as_str().unwrap().contains("log"));
        assert!(r.get("trunc").is_none());
    }

    /// DENY: a credential, a token, a secret key and a principal never reach the line, whatever their form (str,
    /// Display or Debug); the field is kept, its value is `[redacted]`.
    #[test]
    fn a_credential_never_reaches_the_sink() {
        let secret = "AKIAEXAMPLE/wJalrXUtnFEMI-K7MDENG";
        let v = capture(|| {
            tracing::info!(
                credential = secret,
                token = %secret,
                s3.secret_key = ?secret,
                principal = secret,
                "auth.Authorization" = secret,
                "a request"
            );
        });
        let line = serde_json::to_string(&v[0]).unwrap();
        assert!(!line.contains("AKIAEXAMPLE"), "{line}");
        assert!(!line.contains("wJalrXUtnFEMI"), "{line}");
        for k in [
            "credential",
            "token",
            "s3.secret_key",
            "principal",
            "auth.Authorization",
        ] {
            assert_eq!(v[0]["f"][k], REDACTED, "{k}");
        }
    }

    /// ALLOW: fields that only look near a secret name keep their values (`signers`, `monkey`, `generation`).
    #[test]
    fn ordinary_fields_keep_their_values() {
        let v = capture(|| tracing::info!(signers = "dev", monkey = "x", generation = 3_u64, "ok"));
        assert_eq!(v[0]["f"]["signers"], "dev");
        assert_eq!(v[0]["f"]["monkey"], "x");
        assert_eq!(v[0]["f"]["generation"], 3);
    }

    /// A long message and a long field are cut on a char boundary and the record says so.
    #[test]
    fn long_values_are_cut_and_flagged() {
        let long = "é".repeat(2_000);
        let v = capture(|| tracing::error!(detail = %long, "{}", long));
        assert!(v[0]["msg"].as_str().unwrap().len() <= MAX_MSG);
        assert!(v[0]["f"]["detail"].as_str().unwrap().len() <= MAX_FIELD);
        assert_eq!(v[0]["trunc"], true);
    }

    #[test]
    fn rfc3339_handles_a_leap_day_and_the_epoch() {
        let mut s = String::new();
        rfc3339(&mut s, UNIX_EPOCH + Duration::from_secs(951_782_400)); // 2000-02-29
        assert_eq!(s, "2000-02-29T00:00:00.000000000Z");
        s.clear();
        rfc3339(&mut s, UNIX_EPOCH);
        assert_eq!(s, "1970-01-01T00:00:00.000000000Z");
    }
}
