//! `nv-stx-pdk-probe`: the small PDK probe plugin (WP-D1-08, DEV-1 plan §WP-D1-08). It is the PDK's permanent
//! conformance consumer: a real plugin built, served and invoked by the tools during construction (MVP §21 L1561),
//! kept apart from CP-007 (OQ-D1-06). It depends only on the public SDK (SEAM-16 INV-EXT-58).
//!
//! Two hooks:
//! - `put.admit` admits a PUT only when it carries non-empty `probe-id` user metadata (or the binding's configured
//!   `probe_key`) no longer than `max_id_len`; in `observe` mode it never vetoes. `Continue` means "no additional
//!   veto" and never grants anything (SEAM-16 INV-EXT-16).
//! - `object.committed` acknowledges a committed object that carries `probe-id`, after adding 1 to its one approved
//!   counter and logging one bounded line (WP-D1-08 task 3), and answers a typed author error for one that does not.
//!   Neither answer changes the acknowledged PUT (SEAM-16 INV-EXT-24), and a host that refuses the telemetry calls
//!   never turns the acknowledgement into an error.
//!
//! Two configuration callbacks (S2.9b), which its author manifest declares as `[callbacks.*]` for `pack`:
//! - `config.validate` refuses a `bucket_binding` candidate in `enforce` mode whose `max_id_len` is under 8, a rule the
//!   schema cannot state; every other candidate is valid.
//! - `config.options` answers the choices of `mode`; any other field has no dynamic choices (an unavailable resolver,
//!   never an empty page).
//!
//! The worker sees request metadata only, never object bytes (SEAM-16 INV-EXT-32). `plugin!` generates `main`, which
//! speaks `nvwk/1` to the broker on fd 3.
#![forbid(unsafe_code)]

use nv_stx_plugin_sdk::prelude::*;

/// The user metadata key the probe requires.
const PROBE_KEY: &str = "probe-id";

/// The probe's bucket-binding settings (WP-D1-08 task 2): one enum, one bounded integer with a step and one optional
/// string, in the subset the agent admits today. Since S2.9b the probe's [`probe_validate`] and [`probe_options`]
/// callbacks check and offer them (the descriptor lint admits `validate` and `options`). Slice C1 declared and packed
/// them; since slice C2
/// (S2.7) the `put.admit` gate reads the bound binding's values from [`MetadataContext::config_json`]
/// ([`Settings::from_json`]).
#[config]
#[derive(Debug, PartialEq, Eq)]
pub struct Settings {
    /// `enforce` vetoes a PUT without the key; `observe` only reports it.
    #[config(one_of = ["enforce", "observe"])]
    pub mode: String,
    /// The longest admitted `probe-id` value, in bytes: 4 to 256, in steps of 4.
    #[config(min = 4, max = 256, step = 4)]
    pub max_id_len: u32,
    /// The user metadata key to require instead of `probe-id`.
    #[config(max_len = 64)]
    pub probe_key: Option<String>,
}

// WP-D1-08 task 4: the known-bad revision exists for the repair loop only, never in a release
#[cfg(all(feature = "known-bad", not(debug_assertions)))]
compile_error!(
    "pdk-probe's known-bad feature is the WP-D1-16 repair-loop exercise; never build it for release"
);

/// Whether the `put.admit` gate admits a `probe-id` value: any non-empty one.
#[cfg(not(feature = "known-bad"))]
fn admits(id: &str) -> bool {
    !id.is_empty()
}

/// The tagged known-bad revision (WP-D1-08 task 4, feature `known-bad`): a deliberately inverted comparison that
/// admits only an EMPTY `probe-id`, for the WP-D1-16 repair loop to find with the tools and fix. The author unit
/// tests below fail under it (`cargo test --features known-bad`).
#[cfg(feature = "known-bad")]
fn admits(id: &str) -> bool {
    id.is_empty()
}

/// The veto when the default key is missing or empty (unchanged since slice C1).
const MISSING_DEFAULT: &str = "probe-id metadata is required";
/// The veto when a configured `probe_key` is missing or empty. Fixed text: the key is never echoed into a reason.
const MISSING_CONFIGURED: &str = "the configured probe key metadata is required";
/// The veto when the value is longer than `max_id_len`.
const TOO_LONG: &str = "probe-id value is longer than max_id_len";
/// The veto when the binding's settings cannot be read: the gate fails closed (SEAM-16 INV-EXT-18).
const UNREADABLE: &str = "pdk-probe settings are unreadable";

impl Settings {
    /// The settings of a binding with none (`{}`, the bed's development route): enforce `probe-id` with the
    /// schema's largest `max_id_len`, so a configless binding keeps the slice C1 rule.
    fn defaults() -> Settings {
        Settings {
            mode: "enforce".to_owned(),
            max_id_len: 256,
            probe_key: None,
        }
    }

    /// Reads the binding's settings, canonical JSON (RFC 8785) of the `#[config]` schema: a flat object of `mode`
    /// (`enforce` | `observe`), `max_id_len` (an integer 4..=256 on the step grid 4, 8, .., 256) and `probe_key` (a
    /// string of at most 64 bytes),
    /// each at most once. An absent key keeps its [`Settings::defaults`] value; an unknown or repeated key, a value
    /// outside the schema, whitespace or trailing bytes are refused, so settings the agent did not validate never
    /// widen what the gate admits.
    fn from_json(json: &str) -> Result<Settings, ()> {
        let mut r = Reader {
            b: json.as_bytes(),
            i: 0,
        };
        let mut s = Settings::defaults();
        let (mut mode, mut max, mut key) = (false, false, false);
        r.expect(b'{')?;
        if r.peek() == Some(b'}') {
            r.i += 1;
        } else {
            loop {
                let name = r.string()?;
                r.expect(b':')?;
                let seen = match name.as_str() {
                    "mode" => {
                        let v = r.string()?;
                        if v != "enforce" && v != "observe" {
                            return Err(());
                        }
                        s.mode = v;
                        &mut mode
                    }
                    "max_id_len" => {
                        let v = r.integer(4, 256)?;
                        // the schema's x-nv-stx-step {base 4, size 4}: a value off the grid is outside the schema
                        if (v - 4) % 4 != 0 {
                            return Err(());
                        }
                        s.max_id_len = v;
                        &mut max
                    }
                    "probe_key" => {
                        let v = r.string()?;
                        if v.len() > 64 {
                            return Err(());
                        }
                        s.probe_key = Some(v);
                        &mut key
                    }
                    _ => return Err(()),
                };
                if std::mem::replace(seen, true) {
                    return Err(());
                }
                match r.next()? {
                    b',' => continue,
                    b'}' => break,
                    _ => return Err(()),
                }
            }
        }
        if r.i != r.b.len() {
            return Err(());
        }
        Ok(s)
    }

    /// The probe's decision on one PUT's metadata under these settings. `observe` never vetoes (it reports in the
    /// worker's log only); `enforce` vetoes a missing, empty or over-long value.
    fn decide<'m>(&self, metadata: impl Fn(&str) -> Option<&'m str>) -> Decision {
        let key = self.probe_key.as_deref().unwrap_or(PROBE_KEY);
        let max = usize::try_from(self.max_id_len).unwrap_or(usize::MAX);
        let verdict = match metadata(key) {
            Some(id) if !admits(id) => Err(self.missing()),
            Some(id) if id.len() > max => Err(TOO_LONG),
            Some(_) => Ok(()),
            None => Err(self.missing()),
        };
        match verdict {
            Ok(()) => Decision::Continue,
            Err(_) if self.mode == "observe" => Decision::Continue,
            Err(why) => Decision::deny(why),
        }
    }

    fn missing(&self) -> &'static str {
        if self.probe_key.is_some() {
            MISSING_CONFIGURED
        } else {
            MISSING_DEFAULT
        }
    }
}

/// A strict reader of the canonical JSON the settings use: objects of strings and non-negative integers, no
/// whitespace.
struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn next(&mut self) -> Result<u8, ()> {
        let c = self.peek().ok_or(())?;
        self.i += 1;
        Ok(c)
    }

    fn expect(&mut self, want: u8) -> Result<(), ()> {
        if self.next()? == want {
            Ok(())
        } else {
            Err(())
        }
    }

    /// One canonical integer in `lo..=hi`: digits only, no sign, fraction, exponent or leading zero.
    fn integer(&mut self, lo: u32, hi: u32) -> Result<u32, ()> {
        let start = self.i;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.i += 1;
        }
        let digits = &self.b[start..self.i];
        if digits.is_empty() || digits.len() > 9 || (digits.len() > 1 && digits[0] == b'0') {
            return Err(());
        }
        let v = digits
            .iter()
            .fold(0u32, |v, d| v * 10 + u32::from(d - b'0'));
        if (lo..=hi).contains(&v) {
            Ok(v)
        } else {
            Err(())
        }
    }

    fn hex4(&mut self) -> Result<u32, ()> {
        let mut v = 0u32;
        for _ in 0..4 {
            v = v * 16 + char::from(self.next()?).to_digit(16).ok_or(())?;
        }
        Ok(v)
    }

    /// One JSON string (RFC 8259 §7), unescaped. A raw control character or a lone surrogate is refused.
    fn string(&mut self) -> Result<String, ()> {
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
                                    return Err(());
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else {
                                hi
                            };
                            char::from_u32(cp).ok_or(())?
                        }
                        _ => return Err(()),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                }
                c if c < 0x20 => return Err(()),
                c => out.push(c),
            }
        }
        String::from_utf8(out).map_err(|_| ())
    }
}

/// Admits a PUT under the bound binding's settings ([`Settings::decide`]): by default only one that carries a
/// non-empty `probe-id` of at most 256 bytes. Unreadable settings refuse the PUT (fail closed).
#[hook("put.admit")]
fn require_probe_id(ctx: &MetadataContext) -> Decision {
    match Settings::from_json(ctx.config_json()) {
        Ok(s) => s.decide(|k| ctx.user_metadata(k)),
        Err(()) => Decision::deny(UNREADABLE),
    }
}

/// The probe's one approved metric: the counter `nv-stx-plugin.toml` declares in `[[metrics]]` (WP-D1-08 task 3).
const OBJECTS_COMMITTED: &str = "objects_committed";

/// The message of the probe's one log line per observed object: fixed text, never built from request data.
const COMMITTED_LOG: &str = "pdk-probe observed a committed object";

/// Reports one observed object: adds 1 to the declared counter and logs one bounded line, whose one field is the
/// object's length in decimal (at most 20 bytes). It carries no key, bucket or metadata value. Telemetry is
/// observability only and never fails the observer (SEAM-18 INV-TEL-36): a host that does not grant `metric.emit` or
/// `log.emit`, or refuses either call, is answered by acknowledging the event anyway.
fn report_committed(ev: &CommittedEvent) {
    let size = ev.size().to_string();
    // a refusal is the host's to count and report (it counts refused metric calls into its next accepted event); the
    // probe has no second channel to report it on, so each answer is dropped here
    let _ = ev.emit_counter(OBJECTS_COMMITTED, 1);
    let _ = ev.log_fields(Level::Info, COMMITTED_LOG, &[("size", size.as_str())]);
}

/// Acknowledges a committed object that carries `probe-id`, after reporting it ([`report_committed`]); any other is
/// an author error.
#[hook("object.committed")]
fn observe_committed(ev: &CommittedEvent) -> Result<(), Reason> {
    match ev.user_metadata(PROBE_KEY) {
        Some(id) if !id.is_empty() => {
            report_committed(ev);
            Ok(())
        }
        _ => Err(Reason::new("committed without probe-id metadata")),
    }
}

/// The shortest `max_id_len` the `enforce` mode takes (S2.9b): a shorter bound refuses nearly every real id.
const ENFORCE_MIN_ID_LEN: u32 = 8;
/// The finding code of a `max_id_len` under [`ENFORCE_MIN_ID_LEN`] in `enforce` mode.
const TOO_SHORT_FOR_ENFORCE: &str = "TOO_SHORT_FOR_ENFORCE";
/// Its message: fixed text, never built from the candidate's values.
const TOO_SHORT_MESSAGE: &str = "enforce mode takes a max_id_len of 8 or more";
/// The author error when a candidate value cannot be read: the validator is then unavailable, never valid.
const UNREADABLE_CANDIDATE: &str = "the candidate settings are unreadable";

/// One JSON text the broker sends as a candidate value, read whole by `read`: `Err` for anything else.
fn read_json<T>(text: &str, read: impl FnOnce(&mut Reader<'_>) -> Result<T, ()>) -> Result<T, ()> {
    let mut r = Reader {
        b: text.as_bytes(),
        i: 0,
    };
    let v = read(&mut r)?;
    if r.i == r.b.len() { Ok(v) } else { Err(()) }
}

/// The `config.validate` verdict on a `bucket_binding` candidate (S2.9b): `enforce` mode with a `max_id_len` under
/// [`ENFORCE_MIN_ID_LEN`] is invalid, with one finding on `max_id_len` that never echoes the value; everything else is
/// valid. An absent field keeps its [`Settings::defaults`] value. A value that is not the schema's type, or outside it,
/// is an author error, so the validator is unavailable and the settings are never accepted by omission.
#[callback("config.validate")]
fn probe_validate(q: &ValidateQuery) -> Result<ValidateVerdict, Reason> {
    let unreadable = |()| Reason::new(UNREADABLE_CANDIDATE);
    let d = Settings::defaults();
    let mode = match q.value("mode") {
        Some(v) => read_json(v, |r| r.string()).map_err(unreadable)?,
        None => d.mode,
    };
    let max_id_len = match q.value("max_id_len") {
        Some(v) => read_json(v, |r| r.integer(4, 256)).map_err(unreadable)?,
        None => d.max_id_len,
    };
    match mode.as_str() {
        "enforce" if max_id_len < ENFORCE_MIN_ID_LEN => {
            Ok(ValidateVerdict::invalid([Finding::new(
                "max_id_len",
                TOO_SHORT_FOR_ENFORCE,
                TOO_SHORT_MESSAGE,
            )]))
        }
        "enforce" | "observe" => Ok(ValidateVerdict::Valid),
        _ => Err(Reason::new(UNREADABLE_CANDIDATE)),
    }
}

/// The choices of `mode`, in the schema's order, as (value, label).
const MODE_CHOICES: [(&str, &str); 2] = [
    ("enforce", "Enforce: veto a PUT without the probe key"),
    ("observe", "Observe: report only, never veto"),
];

/// The `config.options` page for `field_id` (S2.9b): the choices of `mode` whose value contains the search text, at
/// most `page_size` of them from the cursor on (a cursor is the decimal index of the next matching choice). Any other
/// field, or a cursor naming no later page, is refused, so the resolver is unavailable, never an empty page.
#[callback("config.options")]
fn probe_options(q: &OptionsQuery) -> Result<OptionsPage, Reason> {
    if q.field_id() != "mode" {
        return Err(Reason::new("no dynamic choices for this field"));
    }
    let matching: Vec<Choice> = MODE_CHOICES
        .iter()
        .filter(|(value, _)| q.search().is_none_or(|s| value.contains(s)))
        .map(|(value, label)| Choice::new(*value, *label))
        .collect();
    let start = match q.cursor() {
        None => 0,
        Some(c) => c
            .parse::<usize>()
            .ok()
            .filter(|n| (1..matching.len()).contains(n))
            .ok_or_else(|| Reason::new("the cursor names no page of this field"))?,
    };
    let page: Vec<Choice> = matching
        .iter()
        .skip(start)
        .take(usize::from(q.page_size()))
        .cloned()
        .collect();
    let next = start + page.len();
    let more = !page.is_empty() && next < matching.len();
    let page = OptionsPage::new(page);
    Ok(if more {
        page.next_cursor(next.to_string())
    } else {
        page
    })
}

nv_stx_plugin_sdk::plugin!(
    "pdk-probe",
    config = Settings,
    require_probe_id,
    observe_committed,
    probe_validate,
    probe_options
);

/// Unit tests of the probe's own decision logic, built with the SDK's contexts only (SEAM-16 INV-EXT-58). Never host
/// or integration evidence (INV-EXT-68): no broker, sandbox or card is involved.
#[cfg(test)]
mod author_unit_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn md(metadata: &[(&str, &str)]) -> BTreeMap<String, String> {
        metadata
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn admit(metadata: &[(&str, &str)]) -> Decision {
        require_probe_id(&MetadataContext::new(
            "put.admit",
            md(metadata),
            "application/octet-stream",
        ))
    }

    fn committed(metadata: &[(&str, &str)]) -> Result<(), Reason> {
        observe_committed(&CommittedEvent::new(
            "b1",
            "k/1",
            4096,
            md(metadata),
            "application/octet-stream",
        ))
    }

    /// The settings schema `#[config]` generates, which `pack` writes as the `bucket_binding` scope.
    #[test]
    fn unit_settings_schema() {
        assert_eq!(
            <Settings as Config>::SCHEMA,
            concat!(
                r#"{"additionalProperties":false,"properties":{"#,
                r#""max_id_len":{"maximum":256,"minimum":4,"type":"integer","#,
                r#""x-nv-stx-step":{"base":"4","size":"4"}},"#,
                r#""mode":{"enum":["enforce","observe"],"maxLength":7,"type":"string"},"#,
                r#""probe_key":{"maxLength":64,"type":"string"}},"#,
                r#""required":["max_id_len","mode"],"type":"object"}"#
            )
        );
    }

    #[test]
    fn unit_put_admit_continue_with_probe_id() {
        assert_eq!(admit(&[("probe-id", "p-1")]), Decision::Continue);
    }

    #[test]
    fn unit_put_admit_deny_without_probe_id() {
        assert_eq!(
            admit(&[("dataset-id", "ds-7")]),
            Decision::deny("probe-id metadata is required")
        );
    }

    #[test]
    fn unit_put_admit_deny_with_empty_probe_id() {
        assert_eq!(
            admit(&[("probe-id", "")]),
            Decision::deny("probe-id metadata is required")
        );
    }

    /// S2.7 slice C2: the bound binding's settings, as the agent stores them (canonical JSON), decide the gate.
    fn admit_with(settings: &str, metadata: &[(&str, &str)]) -> Decision {
        let m = md(metadata);
        match Settings::from_json(settings) {
            Ok(s) => s.decide(|k| m.get(k).map(String::as_str)),
            Err(()) => Decision::deny(UNREADABLE),
        }
    }

    const TEAM: &str = r#"{"max_id_len":4,"mode":"enforce","probe_key":"team"}"#;

    #[test]
    fn unit_settings_read_and_default() {
        assert_eq!(Settings::from_json("{}"), Ok(Settings::defaults()));
        assert_eq!(
            Settings::from_json(TEAM),
            Ok(Settings {
                mode: "enforce".to_owned(),
                max_id_len: 4,
                probe_key: Some("team".to_owned()),
            })
        );
        // ALLOW: every point of the step grid, both ends included
        for v in [4u32, 8, 128, 252, 256] {
            assert_eq!(
                Settings::from_json(&format!(r#"{{"max_id_len":{v}}}"#)).map(|s| s.max_id_len),
                Ok(v)
            );
        }
    }

    /// ALLOW: the configured key within its bound; observe mode never vetoes.
    #[test]
    fn unit_put_admit_follows_the_configured_key_and_mode() {
        assert_eq!(admit_with(TEAM, &[("team", "t-1")]), Decision::Continue);
        assert_eq!(admit_with(TEAM, &[("team", "t-12")]), Decision::Continue);
        let observe = r#"{"max_id_len":4,"mode":"observe","probe_key":"team"}"#;
        assert_eq!(admit_with(observe, &[("owner", "a")]), Decision::Continue);
        assert_eq!(
            admit_with(observe, &[("team", "t-123")]),
            Decision::Continue
        );
        // a configless binding keeps the slice C1 rule
        assert_eq!(admit_with("{}", &[("probe-id", "p-1")]), Decision::Continue);
    }

    /// DENY: under enforce, the default key no longer admits once another is configured, and an over-long, missing or
    /// empty value is vetoed.
    #[test]
    fn unit_put_admit_enforce_vetoes_by_the_settings() {
        assert_eq!(
            admit_with(TEAM, &[("probe-id", "p-1")]),
            Decision::deny(MISSING_CONFIGURED)
        );
        assert_eq!(
            admit_with(TEAM, &[("team", "")]),
            Decision::deny(MISSING_CONFIGURED)
        );
        assert_eq!(
            admit_with(TEAM, &[("team", "t-123")]),
            Decision::deny(TOO_LONG)
        );
        assert_eq!(
            admit_with("{}", &[("probe-id", "x".repeat(257).as_str())]),
            Decision::deny(TOO_LONG)
        );
    }

    /// DENY: settings outside the schema refuse every PUT, even one the default rule would admit (fail closed).
    #[test]
    fn unit_put_admit_refuses_on_unreadable_settings() {
        for bad in [
            "",
            "[]",
            r#"{"mode":"strict"}"#,
            r#"{"max_id_len":0}"#,
            r#"{"max_id_len":2}"#,
            r#"{"max_id_len":5}"#,
            r#"{"max_id_len":255}"#,
            r#"{"max_id_len":257}"#,
            r#"{"max_id_len":260}"#,
            r#"{"max_id_len":04}"#,
            r#"{"max_id_len":-1}"#,
            r#"{"max_id_len":1.5}"#,
            r#"{"max_id_len":"4"}"#,
            r#"{"mode":"enforce","mode":"observe"}"#,
            r#"{"other":"x"}"#,
            r#"{ "mode":"enforce"}"#,
            r#"{"mode":"enforce"} "#,
            &format!(r#"{{"probe_key":"{}"}}"#, "k".repeat(65)),
        ] {
            assert_eq!(
                admit_with(bad, &[("probe-id", "p-1")]),
                Decision::deny(UNREADABLE),
                "{bad}"
            );
        }
    }

    #[test]
    fn unit_object_committed_ack_with_probe_id() {
        assert_eq!(committed(&[("probe-id", "p-1")]), Ok(()));
    }

    /// A fixture event has no running handler, so the host refuses both telemetry calls (`no_invocation`); the
    /// observer still acknowledges, as it must on a host that grants neither `metric.emit` nor `log.emit`.
    #[test]
    fn unit_object_committed_acks_when_the_host_refuses_telemetry() {
        let ev = CommittedEvent::new("b1", "k/1", 4096, md(&[("probe-id", "p-1")]), "text/csv");
        assert_eq!(
            ev.emit_counter(OBJECTS_COMMITTED, 1)
                .map_err(|e| e.code().to_owned()),
            Err("no_invocation".to_owned())
        );
        assert!(ev.log_fields(Level::Info, COMMITTED_LOG, &[]).is_err());
        assert_eq!(observe_committed(&ev), Ok(()));
    }

    #[test]
    fn unit_object_committed_author_error_without_probe_id() {
        assert_eq!(
            committed(&[("owner", "team-a")]),
            Err(Reason::new("committed without probe-id metadata"))
        );
    }

    /// A validate query with these (field, JSON text) values, as the broker sends a candidate.
    fn candidate(values: &[(&str, &str)]) -> ValidateQuery {
        values
            .iter()
            .fold(ValidateQuery::new(), |q, (f, v)| q.with_value(f, v))
    }

    /// S2.9b, ALLOW: `enforce` with a `max_id_len` of 8 or more, `observe` with any, and a candidate leaning on the
    /// defaults (enforce, 256) are valid; the extra `probe_key` field changes nothing.
    #[test]
    fn unit_validate_admits_the_settings_enforce_can_use() {
        for values in [
            &[("mode", "\"enforce\""), ("max_id_len", "8")][..],
            &[("mode", "\"enforce\""), ("max_id_len", "16")][..],
            &[("mode", "\"observe\""), ("max_id_len", "4")][..],
            &[
                ("max_id_len", "256"),
                ("mode", "\"enforce\""),
                ("probe_key", "\"team\""),
            ][..],
            &[("mode", "\"enforce\"")][..],
            &[][..],
        ] {
            let verdict = probe_validate(&candidate(values));
            assert_eq!(verdict, Ok(ValidateVerdict::Valid), "{values:?}");
        }
    }

    /// S2.9b, DENY: `enforce` with a `max_id_len` under 8 is invalid with one fixed finding on `max_id_len` that never
    /// echoes the value, within the SDK's bounds; a value outside the schema is an author error (unavailable), never
    /// valid.
    #[test]
    fn unit_validate_refuses_a_short_bound_under_enforce() {
        let want = Ok(ValidateVerdict::invalid([Finding::new(
            "max_id_len",
            "TOO_SHORT_FOR_ENFORCE",
            "enforce mode takes a max_id_len of 8 or more",
        )]));
        for values in [
            &[("mode", "\"enforce\""), ("max_id_len", "4")][..],
            &[("max_id_len", "4")][..],
        ] {
            let verdict = probe_validate(&candidate(values));
            assert_eq!(verdict, want, "{values:?}");
            assert!(verdict.as_ref().is_ok_and(|v| v.check().is_ok()));
        }
        for values in [
            &[("mode", "\"strict\"")][..],
            &[("mode", "enforce")][..],
            &[("max_id_len", "\"4\"")][..],
            &[("max_id_len", "2")][..],
            &[("max_id_len", "4 ")][..],
        ] {
            assert_eq!(
                probe_validate(&candidate(values)),
                Err(Reason::new(UNREADABLE_CANDIDATE)),
                "{values:?}"
            );
        }
    }

    fn values(page: &OptionsPage) -> Vec<&str> {
        page.choices().iter().map(Choice::value).collect()
    }

    /// S2.9b, ALLOW: `mode` answers its two choices in order, narrowed by the search text and cut to the page size with
    /// a cursor that reaches the rest; every page is within the SDK's bounds.
    #[test]
    fn unit_options_offer_the_modes() {
        let q = OptionsQuery::new("mode", 100);
        let page = probe_options(&q);
        assert_eq!(page.as_ref().map(values), Ok(vec!["enforce", "observe"]));
        assert!(page.as_ref().is_ok_and(|p| p.check(&q).is_ok()));
        let q = OptionsQuery::new("mode", 100).with_search("obs");
        assert_eq!(probe_options(&q).as_ref().map(values), Ok(vec!["observe"]));
        let q = OptionsQuery::new("mode", 1);
        let first = probe_options(&q);
        assert_eq!(first.as_ref().map(values), Ok(vec!["enforce"]));
        assert_eq!(
            first,
            Ok(OptionsPage::new([Choice::new("enforce", MODE_CHOICES[0].1)]).next_cursor("1"))
        );
        let q = OptionsQuery::new("mode", 1).with_cursor("1");
        let second = probe_options(&q);
        assert_eq!(
            second,
            Ok(OptionsPage::new([Choice::new(
                "observe",
                MODE_CHOICES[1].1
            )]))
        );
    }

    /// S2.9b, DENY: another field, or a cursor naming no later page, is refused (an unavailable resolver), never an
    /// empty page.
    #[test]
    fn unit_options_refuse_other_fields_and_bad_cursors() {
        for field in ["max_id_len", "probe_key", "other"] {
            assert!(
                probe_options(&OptionsQuery::new(field, 100)).is_err(),
                "{field}"
            );
        }
        for cursor in ["0", "2", "x", ""] {
            let q = OptionsQuery::new("mode", 1).with_cursor(cursor);
            assert!(probe_options(&q).is_err(), "{cursor:?}");
        }
    }
}
