//! The node agent's own log (SEAM-17 §3.12 Evidence row; SEAM-18 §3.4; SEAM-17 owner rulings G1-R3..R5, nv-stx3,
//! 10 November 2026): `GET /v1/system/logs`, operation `system.logs.list`, view v1.
//!
//! The source is the agent's `nvstx.log.v1` file and its one rotation. Each item is a stored record exactly as the
//! agent's sink wrote it: it already passed SEAM-18's encoder and its deny-by-default sensitivity filter (INV-TEL-10),
//! so it is never re-rendered and no member is added. [`write_list`] therefore writes the items' bytes unchanged; a line
//! that is not a `nvstx.log.v1` JSON object ([`classify`]) is never served, only counted in `skipped`.
//!
//! The query words are `/v1/system/audit`'s (the same page bounds and cursor rules) plus `min_level`. Every JSON and
//! query word the route emits or reads is a const here. [`LogListView`] is a RESPONSE view for clients: it tolerates
//! unknown members when read (XO ruling, 8 November 2026).

use serde::{Deserialize, Serialize};

use crate::meta::AuthorityScopeWire;

pub use crate::audit::{
    FIELD_QUERY, PAGE_SIZE_DEFAULT, PAGE_SIZE_MAX, PAGE_SIZE_MIN, PARAM_CURSOR, PARAM_PAGE_SIZE,
};

/// `GET /v1/system/logs` (SEAM-17 §3.12 Evidence row).
pub const LOGS_PATH: &str = "/v1/system/logs";
/// The route's operation name.
pub const OPERATION: &str = "system.logs.list";

/// Query word `min_level`: [`LEVEL_ERROR`], [`LEVEL_WARN`] or [`LEVEL_INFO`]; absent serves every record.
pub const PARAM_MIN_LEVEL: &str = "min_level";
/// The query words v1 accepts; any other parameter is refused.
pub const PARAMS: [&str; 3] = [PARAM_PAGE_SIZE, PARAM_CURSOR, PARAM_MIN_LEVEL];
/// `min_level=error`: `ERROR` records only.
pub const LEVEL_ERROR: &str = "error";
/// `min_level=warn`: `WARN` and `ERROR` records.
pub const LEVEL_WARN: &str = "warn";
/// `min_level=info`: `INFO`, `WARN` and `ERROR` records.
pub const LEVEL_INFO: &str = "info";
/// The `min_level` words v1 accepts.
pub const LEVELS: [&str; 3] = [LEVEL_ERROR, LEVEL_WARN, LEVEL_INFO];

/// The cursor's version byte.
pub const CURSOR_VERSION: u8 = 1;
/// The domain string the cursor binding hashes first.
pub const CURSOR_DOMAIN: &[u8] = b"nv-stx.log-cursor.v1";

/// The response's members, in wire order.
pub const LIST_MEMBERS: [&str; 5] = [
    "node_id",
    "authority_scope",
    "items",
    "next_cursor",
    "skipped",
];

/// A `min_level` filter over the records' SEAM-18 `sev`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MinLevel {
    /// `error`.
    Error,
    /// `warn`.
    Warn,
    /// `info`.
    Info,
}

impl MinLevel {
    /// The filter a `min_level` word names; `None` for any other word.
    #[must_use]
    pub fn parse(word: &str) -> Option<Self> {
        match word {
            LEVEL_ERROR => Some(Self::Error),
            LEVEL_WARN => Some(Self::Warn),
            LEVEL_INFO => Some(Self::Info),
            _ => None,
        }
    }

    /// The query word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => LEVEL_ERROR,
            Self::Warn => LEVEL_WARN,
            Self::Info => LEVEL_INFO,
        }
    }

    /// Whether a record of SEAM-18 severity `sev` (`ERROR`, `WARN`, `INFO`, ...) passes; an unknown severity never does.
    #[must_use]
    pub fn admits(self, sev: &str) -> bool {
        match self {
            Self::Error => sev == "ERROR",
            Self::Warn => matches!(sev, "WARN" | "ERROR"),
            Self::Info => matches!(sev, "INFO" | "WARN" | "ERROR"),
        }
    }
}

/// What one stored line is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LineKind {
    /// A `nvstx.log.v1` record (one JSON object whose `schema` is [`nv_stx_telemetry::log::SCHEMA`]), with its `sev`
    /// when it carries one as a string.
    Record(Option<String>),
    /// Anything else: never served, counted in `skipped`.
    Unparseable,
}

/// Classifies one stored line (without its newline).
#[must_use]
pub fn classify(line: &[u8]) -> LineKind {
    let Ok(serde_json::Value::Object(m)) = serde_json::from_slice::<serde_json::Value>(line) else {
        return LineKind::Unparseable;
    };
    if m.get("schema").and_then(serde_json::Value::as_str) != Some(nv_stx_telemetry::log::SCHEMA) {
        return LineKind::Unparseable;
    }
    LineKind::Record(
        m.get("sev")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
    )
}

/// `GET /v1/system/logs`: one page of the agent's stored log records, oldest first (a client's reading of the body).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LogListView {
    /// This node's ID text.
    pub node_id: String,
    /// Always `node`.
    pub authority_scope: AuthorityScopeWire,
    /// The stored `nvstx.log.v1` records, each exactly as written.
    pub items: Vec<serde_json::Value>,
    /// The cursor of the next page; null when no further record matched at the time of reading.
    pub next_cursor: Option<String>,
    /// How many stored lines in the range this page covers were not `nvstx.log.v1` records (never served).
    pub skipped: u32,
}

/// The response body: `items` are stored records (each one JSON object, already checked by [`classify`]) written as
/// their exact bytes, never re-rendered; the other members are serialised here.
///
/// # Errors
/// A member that does not serialise.
pub fn write_list(
    node_id: &str,
    items: &[&[u8]],
    next_cursor: Option<&str>,
    skipped: u32,
) -> Result<Vec<u8>, serde_json::Error> {
    let mut out = Vec::with_capacity(
        items
            .iter()
            .fold(128usize, |n, i| n.saturating_add(i.len()).saturating_add(1)),
    );
    out.extend_from_slice(b"{\"node_id\":");
    out.extend_from_slice(&serde_json::to_vec(node_id)?);
    out.extend_from_slice(b",\"authority_scope\":");
    out.extend_from_slice(&serde_json::to_vec(&AuthorityScopeWire::Node)?);
    out.extend_from_slice(b",\"items\":[");
    for (n, item) in items.iter().enumerate() {
        if n > 0 {
            out.push(b',');
        }
        out.extend_from_slice(item);
    }
    out.extend_from_slice(b"],\"next_cursor\":");
    out.extend_from_slice(&serde_json::to_vec(&next_cursor)?);
    out.extend_from_slice(b",\"skipped\":");
    out.extend_from_slice(skipped.to_string().as_bytes());
    out.push(b'}');
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const REC: &str = r#"{"schema":"nvstx.log.v1","ts":"2026-11-10T00:00:00.000000001Z","clk":"unqualified","mono_ns":5,"sev":"WARN","scope":"system","svc":"agent","boot":0,"msg":"m","f":{"target":"t","n":1.50},"origin":"core"}"#;

    #[test]
    fn the_logs_words_are_pinned() {
        assert_eq!(LOGS_PATH, "/v1/system/logs");
        assert_eq!(OPERATION, "system.logs.list");
        assert_eq!(PARAMS, ["page_size", "cursor", "min_level"]);
        assert_eq!(LEVELS, ["error", "warn", "info"]);
        assert_eq!(
            (CURSOR_VERSION, CURSOR_DOMAIN),
            (1, &b"nv-stx.log-cursor.v1"[..])
        );
        for w in LEVELS {
            assert_eq!(MinLevel::parse(w).map(MinLevel::as_str), Some(w));
        }
        for w in ["", "ERROR", "debug", "trace", "warning", "Info"] {
            assert_eq!(MinLevel::parse(w), None, "{w}");
        }
        let admitted = |m: MinLevel| -> Vec<&str> {
            ["TRACE", "DEBUG", "INFO", "WARN", "ERROR", "error", ""]
                .into_iter()
                .filter(|s| m.admits(s))
                .collect()
        };
        assert_eq!(admitted(MinLevel::Error), ["ERROR"]);
        assert_eq!(admitted(MinLevel::Warn), ["WARN", "ERROR"]);
        assert_eq!(admitted(MinLevel::Info), ["INFO", "WARN", "ERROR"]);
    }

    /// A stored record is served byte for byte (its member order, spacing and number tokens kept); anything that is
    /// not a `nvstx.log.v1` object is unparseable.
    #[test]
    fn the_list_writes_records_unchanged_and_classifies_lines() {
        assert_eq!(
            classify(REC.as_bytes()),
            LineKind::Record(Some("WARN".into()))
        );
        let no_sev = r#"{"schema":"nvstx.log.v1","msg":"m"}"#;
        assert_eq!(classify(no_sev.as_bytes()), LineKind::Record(None));
        for bad in [
            &b"not json"[..],
            b"",
            b"[1]",
            b"\"nvstx.log.v1\"",
            br#"{"schema":"nvstx.log.v2","sev":"WARN"}"#,
            br#"{"sev":"WARN"}"#,
            br#"{"schema":"nvstx.log.v1","sev":"WARN""#,
            b"{\"schema\":\"nvstx.log.v1\"} trailing",
        ] {
            assert_eq!(
                classify(bad),
                LineKind::Unparseable,
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        let body = write_list(
            "nd_x",
            &[REC.as_bytes(), no_sev.as_bytes()],
            Some("01ab"),
            2,
        )
        .unwrap();
        let text = String::from_utf8(body.clone()).unwrap();
        assert_eq!(
            text,
            format!(
                r#"{{"node_id":"nd_x","authority_scope":"node","items":[{REC},{no_sev}],"next_cursor":"01ab","skipped":2}}"#
            )
        );
        // `1.50` stays `1.50`: never re-rendered
        assert!(text.contains(r#""n":1.50"#), "{text}");
        let v: LogListView = serde_json::from_slice(&body).unwrap();
        assert_eq!((v.items.len(), v.skipped), (2, 2));
        assert_eq!(v.next_cursor.as_deref(), Some("01ab"));
        let empty = write_list("nd_x", &[], None, 0).unwrap();
        assert_eq!(
            String::from_utf8(empty).unwrap(),
            r#"{"node_id":"nd_x","authority_scope":"node","items":[],"next_cursor":null,"skipped":0}"#
        );
        // the exact member set, in wire order
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        let mut want = LIST_MEMBERS.to_vec();
        want.sort_unstable();
        assert_eq!(keys, want);
        let pos = |m: &str| text.find(&format!("\"{m}\":")).unwrap();
        assert!(LIST_MEMBERS.windows(2).all(|w| pos(w[0]) < pos(w[1])));
        // a response view tolerates an unknown member
        let extra = text.replacen(r#""node_id""#, r#""x":1,"node_id""#, 1);
        assert!(serde_json::from_str::<LogListView>(&extra).is_ok());
    }
}
