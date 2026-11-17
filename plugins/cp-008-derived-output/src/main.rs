//! CP-008 derived output (WP-D2-09, S3.9 slice 1): a post-commit job that writes one deterministic JSON summary of each
//! committed object as a derived output, under the destination grant the host names for the job (CPD §3 L139).
//!
//! Its `#[hook("object.committed")]` runs after the PUT was acknowledged, so its answer never changes that PUT (SEAM-16
//! INV-EXT-24). Run as a job, it opens the one output the host allows per job under [`CommittedEvent::output_grant`],
//! writes the summary, closes it with the bytes' SHA-256, and acknowledges; the host then publishes it through its
//! `PublicationSink`, rechecking the grant, authority, locks, retention, quota and the job fence (INV-EXT-26/33). The
//! output key is under `.nvstx-derived/`, so the committed feed never dispatches the output itself (no self-trigger).
//!
//! The summary is RFC 8785 canonical JSON. Slice 1 summarises what the event carries: bucket, key, length, content
//! type and the CP-007 `schema-version` user metadata when present. The source bytes' SHA-256, the version kind and
//! ordinal, and the top-level JSON keys need `source.read` and the version reference on the storage feed: later slices.
#![forbid(unsafe_code)]

use nv_stx_plugin_sdk::digest::{Sha256, sha256};
use nv_stx_plugin_sdk::prelude::*;

/// The generated prefix every derived output key starts with (SEAM-16 §3.15; `DerivedOutput::check`).
const GENERATED_PREFIX: &str = ".nvstx-derived/";
/// This package's directory under the generated prefix.
const OUTPUT_DIR: &str = "cp-008/";
/// The output key's suffix after the source key.
const OUTPUT_SUFFIX: &str = ".summary.json";
/// The output's content type.
const CONTENT_TYPE: &str = "application/json";
/// The summary format, written into every summary so a reader can tell formats apart.
const FORMAT: &str = "cp-008.summary.v1";
/// The CP-007 user metadata key whose value the summary records when present.
const SCHEMA_VERSION_KEY: &str = "schema-version";

/// Writes the committed object's summary as the job's derived output. An `Err` is an author error the host retries and
/// then dead-letters; it never changes the acknowledged PUT.
#[hook("object.committed")]
fn derive_on_commit(ev: &CommittedEvent) -> Result<(), Reason> {
    let Some(job) = ev.job() else {
        return Err(Reason::new(
            "not delivered as a job: no derived output can be written",
        ));
    };
    let Some(grant) = ev.output_grant() else {
        return Err(Reason::new("the job names no destination grant"));
    };
    let body = summary(ev);
    let key = output_key(ev.key());
    let mut idem = Sha256::new();
    idem.update(FORMAT.as_bytes());
    idem.update(&[0]);
    idem.update(&key);
    idem.update(&[0]);
    idem.update(body.as_bytes());
    let output = job
        .begin_output(grant, &key, CONTENT_TYPE, &idem.finish())
        .map_err(refused)?;
    job.write_output(&output, body.as_bytes())
        .map_err(refused)?;
    job.finish_output(&output, &sha256(body.as_bytes()))
        .map_err(refused)?;
    Ok(())
}

nv_stx_plugin_sdk::plugin!("nv-stx-cp-008-derived-output", derive_on_commit);

/// A host refusal as the hook's reason: its registered code only, never object data.
fn refused(e: HostError) -> Reason {
    Reason::new(&format!("output refused: {}", e.code()))
}

/// The output key of the source `key`: `.nvstx-derived/cp-008/<key>.summary.json`.
fn output_key(key: &str) -> Vec<u8> {
    [GENERATED_PREFIX, OUTPUT_DIR, key, OUTPUT_SUFFIX]
        .concat()
        .into_bytes()
}

/// The summary of `ev` as RFC 8785 canonical JSON: members sorted by key (all ASCII here, so byte order is the UTF-16
/// order JCS asks for), strings escaped as JCS does, the length an integer (exact as an IEEE double up to 2^53).
fn summary(ev: &CommittedEvent) -> String {
    let mut out = String::with_capacity(256);
    out.push('{');
    out.push_str("\"bucket\":");
    push_string(&mut out, ev.bucket());
    out.push_str(",\"content_type\":");
    push_string(&mut out, ev.content_type());
    out.push_str(",\"format\":");
    push_string(&mut out, FORMAT);
    out.push_str(",\"key\":");
    push_string(&mut out, ev.key());
    if let Some(v) = ev.user_metadata(SCHEMA_VERSION_KEY) {
        out.push_str(",\"schema_version\":");
        push_string(&mut out, v);
    }
    out.push_str(",\"size\":");
    out.push_str(&ev.size().to_string());
    out.push('}');
    out
}

/// `s` as a JCS string (RFC 8785 §3.2.2.2): `"` and `\` escaped, the C0 controls as `\b \t \n \f \r` or `\u00xx`
/// (lower-case hex), every other character as itself.
fn push_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Unit tests of this worker's own logic (SEAM-16 INV-EXT-58: built with `CommittedEvent::new` and nothing beyond the
/// SDK). They are never host or integration evidence (INV-EXT-68): the storage test
/// `s3_9_cp008_stages_its_summary_under_the_jobs_grant` runs this worker for real.
#[cfg(test)]
mod author_unit_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn ev(key: &str, size: u64, metadata: &[(&str, &str)], content_type: &str) -> CommittedEvent {
        let md: BTreeMap<String, String> = metadata
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        CommittedEvent::new("b1", key, size, md, content_type)
    }

    /// The golden expected output (`tests/golden/summary-v1.json`, no trailing newline): the summary of a 4096-byte
    /// `application/json` object `data/2026/report.json` of bucket `b1` with CP-007 `schema-version` `3`.
    #[test]
    fn unit_summary_matches_the_golden_output() {
        let golden = include_str!("../tests/golden/summary-v1.json");
        let e = ev(
            "data/2026/report.json",
            4096,
            &[("schema-version", "3"), ("owner", "team-a")],
            "application/json",
        );
        assert_eq!(summary(&e), golden);
    }

    /// Without `schema-version` the member is absent (never `null`), and the members stay sorted.
    #[test]
    fn unit_summary_without_a_schema_version() {
        let e = ev("k", 0, &[], "");
        assert_eq!(
            summary(&e),
            r#"{"bucket":"b1","content_type":"","format":"cp-008.summary.v1","key":"k","size":0}"#
        );
    }

    /// JCS string escaping: quote, backslash, the short C0 forms, other C0 as lower-case `\u00xx`, and non-ASCII and
    /// U+007F as themselves.
    #[test]
    fn unit_strings_are_escaped_as_jcs_does() {
        let mut s = String::new();
        push_string(&mut s, "a\"b\\c\u{08}\t\n\u{0c}\r\u{01}\u{1f}\u{7f}é✓");
        assert_eq!(s, "\"a\\\"b\\\\c\\b\\t\\n\\f\\r\\u0001\\u001f\u{7f}é✓\"");
    }

    #[test]
    fn unit_output_key_is_under_the_generated_prefix() {
        assert_eq!(
            output_key("data/x.csv"),
            b".nvstx-derived/cp-008/data/x.csv.summary.json".to_vec()
        );
    }

    /// DENY half: an event that is not a job writes nothing and is an author error (retried, then dead-lettered),
    /// never a silent success. (A job without a grant is the storage test's deny half: only the host builds a job.)
    #[test]
    fn unit_without_a_job_writes_nothing() {
        let e = ev("k", 1, &[], "text/plain");
        assert_eq!(
            derive_on_commit(&e),
            Err(Reason::new(
                "not delivered as a job: no derived output can be written"
            ))
        );
    }
}
