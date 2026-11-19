//! CP-007's `inspect-body` feature (WP-D2-08 §2.2, slice 8; M1 bounded inspection): the records of a PUT's body, one
//! flat JSON object per line, each checked against the same schema as the user metadata ([`schema::DEFAULT`]).
//!
//! The gate is shown the body's first window only (SEAM-16 §3.9 0x0002). When that window ends the object, every
//! record is checked, and a declared `record-count` must equal the number of records. When it does not, the bytes
//! after it are not inspected: coverage is incomplete, so the answer is Unsupported (Indeterminate) in both modes,
//! never a clean verdict over bytes the gate was not shown. A reason names the record's line number, the field and
//! the constraint, never a value.

use nv_stx_plugin_sdk::settings::{Fields, Rule};

use crate::Verdict;
use crate::schema::{self, FieldType};

/// The verdict on the window `bytes` at `offset` (`eos`: it ends the object) under `strict` mode, with the PUT's
/// declared `record-count` (`None`: not declared).
pub fn judge(
    bytes: &[u8],
    offset: u64,
    eos: bool,
    strict: bool,
    record_count: Option<&str>,
) -> Verdict {
    if offset != 0 || !eos {
        return Verdict::Unsupported(
            "body: longer than the one window inspected (incomplete coverage)".to_owned(),
        );
    }
    let mut records = 0u64;
    for (i, line) in bytes.split(|b| *b == b'\n').enumerate() {
        // a trailing newline ends the last record; an empty line is no record
        if line.is_empty() {
            continue;
        }
        records += 1;
        let n = i + 1;
        if let Err(v) = record(line, strict) {
            return match v {
                Bad::Invalid(why) => Verdict::Invalid(format!("body record {n}: {why}")),
                Bad::Unsupported(why) => Verdict::Unsupported(format!("body record {n}: {why}")),
            };
        }
    }
    if let Some(declared) = record_count.and_then(|c| c.parse::<u64>().ok())
        && declared != records
    {
        return Verdict::Invalid(
            "record-count: the body holds another number of records".to_owned(),
        );
    }
    Verdict::Conforms
}

/// Why one record fails.
enum Bad {
    Invalid(String),
    Unsupported(String),
}

/// One record: a flat JSON object whose fields match [`schema::DEFAULT`]; in `strict` mode, no other field.
fn record(line: &[u8], strict: bool) -> Result<(), Bad> {
    let text = std::str::from_utf8(line).map_err(|_| Bad::Invalid("not UTF-8".to_owned()))?;
    let mut f = Fields::parse(text)
        .map_err(|e| Bad::Invalid(format!("not a flat JSON object ({})", e.constraint())))?;
    let mut values = std::collections::BTreeMap::new();
    let any = Rule::default();
    for field in schema::DEFAULT {
        let v = match field.ty {
            FieldType::Integer => f
                .take::<Option<i64>>(field.key, &any)
                .map(|v| v.map(|n| n.to_string())),
            _ => f.take::<Option<String>>(field.key, &any),
        }
        .map_err(|e| Bad::Invalid(format!("{}: {}", field.key, e.constraint())))?;
        if let Some(v) = v {
            values.insert(field.key, v);
        }
    }
    schema::check(schema::DEFAULT, |k| values.get(k).map(String::as_str))
        .map_err(|v| Bad::Invalid(v.to_string()))?;
    if strict && f.finish().is_err() {
        return Err(Bad::Unsupported(
            "a field the schema does not declare (strict mode)".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &[u8] = b"{\"classification\":\"public\",\"dataset-id\":\"ds-7\",\"record-count\":3}\n{\"classification\":\"internal\",\"dataset-id\":\"ds-8\"}\n";

    /// ALLOW: every record matches the schema; the declared count matches; lenient mode ignores an extra field.
    /// DENY: a record missing a required field, of a wrong type, outside the enum or not JSON is invalid content
    /// naming its line and never its value; a count mismatch is invalid; strict mode makes an extra field unsupported;
    /// a body longer than the window is unsupported in both modes.
    #[test]
    fn unit_body_records_are_checked_against_the_schema() {
        assert_eq!(judge(GOOD, 0, true, false, None), Verdict::Conforms);
        assert_eq!(judge(GOOD, 0, true, true, Some("2")), Verdict::Conforms);
        let extra =
            b"{\"classification\":\"public\",\"dataset-id\":\"ds-7\",\"zz-note\":\"zz-secret\"}";
        assert_eq!(judge(extra, 0, true, false, None), Verdict::Conforms);
        for (body, want) in [
            (
                &b"{\"classification\":\"public\"}"[..],
                "body record 1: dataset-id: required",
            ),
            (
                b"\n{\"classification\":\"public\",\"dataset-id\":7}",
                "body record 2: dataset-id: must be a string",
            ),
            (
                b"{\"classification\":\"zz-secret\",\"dataset-id\":\"ds-7\"}",
                "body record 1: classification",
            ),
            (b"zz-secret,1,2", "body record 1: not a flat JSON object"),
            (b"\xff\xfe", "body record 1: not UTF-8"),
        ] {
            match judge(body, 0, true, false, None) {
                Verdict::Invalid(why) => {
                    assert!(why.starts_with(want), "{why}");
                    assert!(!why.contains("zz-"), "no value: {why}");
                }
                other => panic!("{want}: {other:?}"),
            }
        }
        assert_eq!(
            judge(GOOD, 0, true, false, Some("3")),
            Verdict::Invalid("record-count: the body holds another number of records".to_owned())
        );
        assert!(
            matches!(judge(extra, 0, true, true, None), Verdict::Unsupported(w) if w.contains("strict"))
        );
        for strict in [false, true] {
            assert!(
                matches!(judge(GOOD, 0, false, strict, None), Verdict::Unsupported(w) if w.contains("coverage"))
            );
        }
    }
}
