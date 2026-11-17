//! `backup status`, `billing status` and `platform status` (WP-D1-14 task 4): a family that is not installed or not
//! built yet shows its honest feature state, never an empty success.
//!
//! - **Request:** one `GET /v1/capabilities` with the session token, as `capabilities show` sends it.
//! - **Row:** the family's coverage-manifest feature in the served `features` list, looked up in [`FAMILIES`]: backup
//!   is API-B21, billing API-B25 and platform API-P13.
//! - **Tolerant reading:** the body must be JSON with a top-level `features` array, but unknown members anywhere are
//!   tolerated (the XO's ruling of 8 November 2026), so the row is read member by member, not through the strict
//!   `FeatureStatus` decoder.
//! - **Output:** `table` prints one row, FAMILY FEATURE STATE STAGE CODE, plus MISSING when the row has causes.
//!   `json` prints the served feature object byte-equal; when no row is served it prints the synthesized object
//!   `{"feature_id", "state": "absent", "stage", "code"}`.
//! - **Exit, never an empty success** (SEAM-20 §3.26):
//!   - `unavailable`: the served `code`'s kind, through the SEAM-20 registry (`feature_not_installed` and
//!     `unsupported_feature` 9, `dependency_unavailable` 10); a code that is no kind, or no code, is 9;
//!   - `planned`, or no row at all: the plan's honest code, [`Family::honest`] (`feature_not_installed` for backup,
//!     per SEAM-24 §9 DEV-1; `unsupported_feature` for billing, per SEAM-25 §9 DEV-1, and for the NVIDIA platform
//!     projections, per SEAM-17 INV-MGT-34), so 9;
//!   - `implemented-unqualified` or `qualified`: 0, with a stderr note that this nv-stxctl has no verbs for it yet;
//!   - any other state: 1, an answer this nv-stxctl cannot read;
//!   - a non-2xx answer exits by its problem, as every verb does; a transport failure is 13.

use std::io::Write;

use nv_stx_errors::map::cli::exit_code;
use nv_stx_errors::{Effect, ErrorKind};
use nv_stx_identity::tls::mgmt::MgmtPin;
use nv_stx_mgmt_api::discovery::CAPABILITIES_PATH;
use nv_stx_mgmt_api::health::get_request;
use serde::Serialize;
use serde_json::Value;

use super::{
    EXIT_INTERNAL, EXIT_USAGE, Output, Remote, USER_AGENT, exchange, print_body, print_identity,
    problem_exit, report_failure, request_error, transport_exit,
};

/// One family verb: its word, its coverage-manifest feature and stage, and the code the plan gives it until it is
/// installed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Family {
    /// The first word of the verb, e.g. `backup`.
    pub(crate) word: &'static str,
    /// The coverage-manifest feature, e.g. `API-B21`.
    pub(crate) feature_id: &'static str,
    /// The manifest stage of that feature (the stage of a synthesized row).
    pub(crate) stage: &'static str,
    /// The plan's honest code while the feature is planned or not served.
    pub(crate) honest: ErrorKind,
}

/// The family verbs, the one table every lookup reads.
pub(crate) static FAMILIES: [Family; 3] = [
    Family {
        word: "backup",
        feature_id: "API-B21",
        stage: "M1",
        honest: ErrorKind::FeatureNotInstalled,
    },
    Family {
        word: "billing",
        feature_id: "API-B25",
        stage: "M1",
        honest: ErrorKind::UnsupportedFeature,
    },
    Family {
        word: "platform",
        feature_id: "API-P13",
        stage: "M0",
        honest: ErrorKind::UnsupportedFeature,
    },
];

/// The family named `word`.
///
/// # Errors
/// A usage message for any other word.
pub(crate) fn family(word: &str) -> Result<&'static Family, String> {
    FAMILIES.iter().find(|f| f.word == word).ok_or_else(|| {
        format!("{word} status: the family status commands are `backup status`, `billing status` and `platform status`")
    })
}

/// The object `--output json` prints when the node serves no row for the feature.
#[derive(Serialize)]
struct Synthesized<'a> {
    feature_id: &'a str,
    state: &'a str,
    stage: &'a str,
    code: &'a str,
}

/// The served row, read member by member.
#[derive(Debug, PartialEq, Eq)]
struct Row {
    state: String,
    stage: String,
    code: Option<String>,
    missing: Vec<String>,
}

/// What the row says, and how the command exits.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// Implemented on the node: exit 0, with the note.
    Implemented,
    /// Not usable: the code to print and the exit.
    Refused { code: String, exit: u8 },
    /// A state this nv-stxctl does not know: exit 1.
    Unknown,
}

/// The exit of a feature code, through the SEAM-20 registry's kinds; a code that is no kind is 9 (not supported).
fn code_exit(code: &str) -> u8 {
    const EXIT_UNSUPPORTED: u8 = 9;
    (0u16..=255)
        .filter_map(ErrorKind::from_wire)
        .find(|k| k.public_code() == code)
        .and_then(|k| exit_code(k, Effect::None))
        .unwrap_or(EXIT_UNSUPPORTED)
}

/// The verdict of `row` (`None`: no row served) for `f`.
fn verdict(f: &Family, row: Option<&Row>) -> Verdict {
    let honest = || Verdict::Refused {
        code: f.honest.public_code().to_owned(),
        exit: code_exit(f.honest.public_code()),
    };
    match row.map(|r| r.state.as_str()) {
        None | Some("planned") => honest(),
        Some("unavailable") => {
            let code = row.and_then(|r| r.code.clone()).unwrap_or_default();
            Verdict::Refused {
                exit: code_exit(&code),
                code,
            }
        }
        Some("implemented-unqualified" | "qualified") => Verdict::Implemented,
        Some(_) => Verdict::Unknown,
    }
}

/// Index after the whitespace from `i`.
fn ws(b: &[u8], mut i: usize) -> usize {
    while b.get(i).is_some_and(u8::is_ascii_whitespace) {
        i = i.saturating_add(1);
    }
    i
}

/// Index after the JSON string that opens at `i`.
fn string_end(b: &[u8], i: usize) -> Option<usize> {
    if b.get(i) != Some(&b'"') {
        return None;
    }
    let mut j = i.checked_add(1)?;
    loop {
        match b.get(j)? {
            b'\\' => j = j.checked_add(2)?,
            b'"' => return j.checked_add(1),
            _ => j = j.checked_add(1)?,
        }
    }
}

/// Index after the JSON value that starts at `i`.
fn value_end(b: &[u8], i: usize) -> Option<usize> {
    match b.get(i)? {
        b'"' => string_end(b, i),
        b'{' | b'[' => {
            let (mut depth, mut j) = (0_usize, i);
            loop {
                match b.get(j)? {
                    b'"' => {
                        j = string_end(b, j)?;
                        continue;
                    }
                    b'{' | b'[' => depth = depth.checked_add(1)?,
                    b'}' | b']' => {
                        depth = depth.checked_sub(1)?;
                        if depth == 0 {
                            return j.checked_add(1);
                        }
                    }
                    _ => {}
                }
                j = j.checked_add(1)?;
            }
        }
        _ => {
            let mut j = i;
            while b
                .get(j)
                .is_some_and(|c| !matches!(c, b',' | b']' | b'}') && !c.is_ascii_whitespace())
            {
                j = j.checked_add(1)?;
            }
            Some(j)
        }
    }
}

/// The byte spans of the elements of the top-level `features` array of `body`, exactly as served; `None` when the
/// body is not JSON or has no such array.
fn feature_spans(body: &[u8]) -> Option<Vec<&[u8]>> {
    // the structural walk below runs only over a document serde_json accepted
    serde_json::from_slice::<Value>(body).ok()?;
    let mut i = ws(body, 0);
    if body.get(i) != Some(&b'{') {
        return None;
    }
    i = ws(body, i.checked_add(1)?);
    let mut features = None;
    while body.get(i) != Some(&b'}') {
        let key_end = string_end(body, i)?;
        let key: String = serde_json::from_slice(body.get(i..key_end)?).ok()?;
        i = ws(body, key_end);
        if body.get(i) != Some(&b':') {
            return None;
        }
        i = ws(body, i.checked_add(1)?);
        let end = value_end(body, i)?;
        if key == "features" {
            features = Some((i, end));
        }
        i = ws(body, end);
        if body.get(i) == Some(&b',') {
            i = ws(body, i.checked_add(1)?);
        }
    }
    let (start, end) = features?;
    if body.get(start) != Some(&b'[') {
        return None;
    }
    let mut spans = Vec::new();
    let mut i = ws(body, start.checked_add(1)?);
    while i < end && body.get(i) != Some(&b']') {
        let e = value_end(body, i)?;
        spans.push(body.get(i..e)?);
        i = ws(body, e);
        if body.get(i) == Some(&b',') {
            i = ws(body, i.checked_add(1)?);
        }
    }
    Some(spans)
}

/// The served object of `feature_id` in `body` and its row: `Ok(None)` when no row names it; `Err` when the body is
/// not a capabilities answer, the row has no `state` text, or two rows name the feature.
fn find_row<'b>(body: &'b [u8], feature_id: &str) -> Result<Option<(&'b [u8], Row)>, String> {
    let spans = feature_spans(body).ok_or("the answer is not a capabilities body")?;
    let mut found = None;
    for span in spans {
        let Ok(Value::Object(m)) = serde_json::from_slice::<Value>(span) else {
            continue;
        };
        if m.get("feature_id").and_then(Value::as_str) != Some(feature_id) {
            continue;
        }
        if found.is_some() {
            return Err(format!("the answer lists {feature_id} twice"));
        }
        let text = |k: &str| m.get(k).and_then(Value::as_str).map(str::to_owned);
        let state = text("state").ok_or_else(|| format!("{feature_id} has no state"))?;
        // each cause is `{"provider_role": …}` or `{"dependency": …}`; any member with a text value is shown
        let missing = m
            .get("missing")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_object)
                    .flat_map(|o| {
                        o.iter()
                            .filter_map(|(k, v)| v.as_str().map(|v| format!("{k}={v}")))
                    })
                    .collect()
            })
            .unwrap_or_default();
        found = Some((
            span,
            Row {
                state,
                stage: text("stage").unwrap_or_default(),
                code: text("code"),
                missing,
            },
        ));
    }
    Ok(found)
}

/// The one-row table: FAMILY FEATURE STATE STAGE CODE, plus MISSING when there are causes; `-` for an empty cell.
fn table(f: &Family, state: &str, stage: &str, code: &str, missing: &[String]) -> String {
    let dash = |s: &str| {
        if s.is_empty() {
            "-".to_owned()
        } else {
            s.to_owned()
        }
    };
    let mut head = vec!["FAMILY", "FEATURE", "STATE", "STAGE", "CODE"];
    let mut row = vec![
        f.word.to_owned(),
        f.feature_id.to_owned(),
        dash(state),
        dash(stage),
        dash(code),
    ];
    if !missing.is_empty() {
        head.push("MISSING");
        row.push(missing.join(","));
    }
    let head: Vec<String> = head.into_iter().map(str::to_owned).collect();
    let widths: Vec<usize> = head
        .iter()
        .zip(&row)
        .map(|(h, c)| h.len().max(c.len()))
        .collect();
    let mut s = String::new();
    for line in [&head, &row] {
        let cells: Vec<String> = line
            .iter()
            .zip(&widths)
            .map(|(c, w)| format!("{c:<w$}"))
            .collect();
        s.push_str(cells.join("  ").trim_end());
        s.push('\n');
    }
    s
}

/// Runs `<family> status`: one `GET /v1/capabilities` on the session, then the family's row.
pub(super) fn run(
    r: &Remote,
    pin: MgmtPin,
    host: &str,
    token: Option<&str>,
    f: &Family,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let req = match get_request(CAPABILITIES_PATH, host, token, USER_AGENT) {
        Ok(q) => q,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}", request_error(e, host));
            return EXIT_USAGE;
        }
    };
    let (status, body) = match exchange(r, pin, &[req.as_bytes()]) {
        Ok(a) => a,
        Err(e) => {
            report_failure(r, &e, err);
            return transport_exit(&e, false);
        }
    };
    print_identity(r, pin, err);
    if !(200..300).contains(&status) {
        print_body(r, &body, out);
        let _ = writeln!(err, "HTTP {status}");
        return problem_exit(&body);
    }
    let found = match find_row(&body, f.feature_id) {
        Ok(found) => found,
        Err(e) => {
            print_body(r, &body, out);
            let _ = writeln!(err, "nv-stxctl: HTTP {status}: {e}");
            return EXIT_INTERNAL;
        }
    };
    let (span, row) = match &found {
        Some((span, row)) => (Some(*span), Some(row)),
        None => (None, None),
    };
    let v = verdict(f, row);
    let state = row.map_or("absent", |r| r.state.as_str());
    let stage = row.map_or(f.stage, |r| r.stage.as_str());
    let code = match &v {
        Verdict::Refused { code, .. } => code.as_str(),
        Verdict::Implemented | Verdict::Unknown => {
            row.and_then(|r| r.code.as_deref()).unwrap_or("")
        }
    };
    match (r.output, span) {
        (Output::Json | Output::Agent | Output::Raw, Some(span)) => {
            let _ = out.write_all(span);
        }
        (Output::Json | Output::Agent | Output::Raw, None) => {
            let synth = Synthesized {
                feature_id: f.feature_id,
                state,
                stage,
                code,
            };
            match serde_json::to_vec(&synth) {
                Ok(b) => {
                    let _ = out.write_all(&b);
                }
                Err(_) => return EXIT_INTERNAL,
            }
        }
        (Output::Table, _) => {
            let missing = row.map_or(&[][..], |r| r.missing.as_slice());
            let _ = out.write_all(table(f, state, stage, code, missing).as_bytes());
        }
    }
    match v {
        Verdict::Implemented => {
            let _ = writeln!(
                err,
                "nv-stxctl: {} {}: implemented on the node; this nv-stxctl has no verbs for it yet",
                f.word, f.feature_id
            );
            0
        }
        Verdict::Refused { code, exit } => {
            let shown = if code.is_empty() { "no code" } else { &code };
            let _ = writeln!(
                err,
                "nv-stxctl: {} {}: {state}: {shown}",
                f.word, f.feature_id
            );
            exit
        }
        Verdict::Unknown => {
            let _ = writeln!(
                err,
                "nv-stxctl: {} {}: state {state} is not one this nv-stxctl knows",
                f.word, f.feature_id
            );
            EXIT_INTERNAL
        }
    }
}

#[cfg(test)]
mod tests;
