//! CP-007's `inspect-body` feature (WP-D2-08 §2.2, slice 8; M1 bounded inspection): the records of a PUT's body, one
//! flat JSON object per line, each checked against the same schema as the user metadata ([`schema::DEFAULT`]).
//!
//! The gate is shown the body's first window only (SEAM-16 §3.9 0x0002). When that window ends the object and holds
//! at most the binding's `max_inspect_bytes`, every record is checked, and a declared `record-count` must equal the
//! number of records. Otherwise bytes are left uninspected: coverage is incomplete, so the answer is Unsupported
//! (Indeterminate) in both modes, never a clean verdict over bytes the gate was not shown. A record longer than
//! `max_record_bytes` is invalid content. A reason names the record's line number, the field and the constraint, never
//! a value; each veto carries one of the package's declared `[[errors]]` codes.

use nv_stx_plugin_sdk::settings::{Fields, Rule};

use crate::schema::{self, FieldType};
use crate::{Verdict, codes};

/// The longest record when the binding sets no `max_record_bytes` (WP-D2-08 §2.2: at most 16 KiB, so two fragments and
/// a verdict fit one 64 KiB state value), and the setting's upper bound.
pub const MAX_RECORD_BYTES: u32 = 16 * 1024;

/// The upper bound of `max_inspect_bytes`: one nvwk/1 frame body (1 MiB), the most one window can carry to a worker.
pub const MAX_INSPECT_BYTES: u32 = 1 << 20;

/// The binding's inspection limits ([`crate::Settings`]): the longest record, and the most bytes inspected (`None`:
/// the whole window).
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_record_bytes: u32,
    pub max_inspect_bytes: Option<u32>,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_record_bytes: MAX_RECORD_BYTES,
            max_inspect_bytes: None,
        }
    }
}

/// The verdict on the window `bytes` at `offset` (`eos`: it ends the object) under `strict` mode and the binding's
/// `limits`, with the PUT's declared `record-count` (`None`: not declared).
pub fn judge(
    bytes: &[u8],
    offset: u64,
    eos: bool,
    strict: bool,
    limits: Limits,
    record_count: Option<&str>,
) -> Verdict {
    if offset != 0 || !eos {
        return Verdict::Unsupported(
            "body: longer than the one window inspected (incomplete coverage)".to_owned(),
        );
    }
    if let Some(max) = limits.max_inspect_bytes
        && bytes.len() > max as usize
    {
        return Verdict::Unsupported(format!(
            "body: longer than max_inspect_bytes ({max}; incomplete coverage)"
        ));
    }
    let mut records = 0u64;
    for (i, line) in bytes.split(|b| *b == b'\n').enumerate() {
        // a trailing newline ends the last record; an empty line is no record
        if line.is_empty() {
            continue;
        }
        records += 1;
        let n = i + 1;
        if line.len() > limits.max_record_bytes as usize {
            return Verdict::Invalid(
                codes::RECORD_LENGTH,
                format!(
                    "body record {n}: longer than max_record_bytes ({})",
                    limits.max_record_bytes
                ),
            );
        }
        if let Err(v) = record(line, strict) {
            return match v {
                Bad::Invalid(why) => {
                    Verdict::Invalid(codes::RECORD_SCHEMA, format!("body record {n}: {why}"))
                }
                Bad::Unsupported(why) => Verdict::Unsupported(format!("body record {n}: {why}")),
            };
        }
    }
    if let Some(declared) = record_count.and_then(|c| c.parse::<u64>().ok())
        && declared != records
    {
        return Verdict::Invalid(
            codes::RECORD_COUNT,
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
    const ANY: Limits = Limits {
        max_record_bytes: MAX_RECORD_BYTES,
        max_inspect_bytes: None,
    };

    /// ALLOW: every record matches the schema; the declared count matches; lenient mode ignores an extra field.
    /// DENY: a record missing a required field, of a wrong type, outside the enum or not JSON is invalid content
    /// (`record.schema`) naming its line and never its value; a count mismatch is `record.count`; strict mode makes an
    /// extra field unsupported; a body longer than the window is unsupported in both modes.
    #[test]
    fn unit_body_records_are_checked_against_the_schema() {
        assert_eq!(judge(GOOD, 0, true, false, ANY, None), Verdict::Conforms);
        assert_eq!(
            judge(GOOD, 0, true, true, ANY, Some("2")),
            Verdict::Conforms
        );
        let extra =
            b"{\"classification\":\"public\",\"dataset-id\":\"ds-7\",\"zz-note\":\"zz-secret\"}";
        assert_eq!(judge(extra, 0, true, false, ANY, None), Verdict::Conforms);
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
            match judge(body, 0, true, false, ANY, None) {
                Verdict::Invalid(code, why) => {
                    assert_eq!(code, codes::RECORD_SCHEMA, "{why}");
                    assert!(why.starts_with(want), "{why}");
                    assert!(!why.contains("zz-"), "no value: {why}");
                }
                other => panic!("{want}: {other:?}"),
            }
        }
        assert_eq!(
            judge(GOOD, 0, true, false, ANY, Some("3")),
            Verdict::Invalid(
                codes::RECORD_COUNT,
                "record-count: the body holds another number of records".to_owned()
            )
        );
        assert!(
            matches!(judge(extra, 0, true, true, ANY, None), Verdict::Unsupported(w) if w.contains("strict"))
        );
        for strict in [false, true] {
            assert!(
                matches!(judge(GOOD, 0, false, strict, ANY, None), Verdict::Unsupported(w) if w.contains("coverage"))
            );
        }
    }

    /// S3.8 limits. ALLOW: a record of exactly `max_record_bytes`, and a body of exactly `max_inspect_bytes`, are
    /// judged. DENY: one byte more of a record is invalid content (`record.length`), and one byte more of a body is
    /// incomplete coverage (Unsupported) in both modes; the default record bound is 16 KiB.
    #[test]
    fn unit_body_limits_bound_the_record_and_the_bytes_inspected() {
        let line = GOOD.split(|b| *b == b'\n').next().unwrap();
        let len = u32::try_from(line.len()).unwrap();
        let at = |r: u32, i: Option<u32>| Limits {
            max_record_bytes: r,
            max_inspect_bytes: i,
        };
        assert_eq!(
            judge(line, 0, true, false, at(len, None), None),
            Verdict::Conforms
        );
        assert_eq!(
            judge(line, 0, true, false, at(len - 1, None), None),
            Verdict::Invalid(
                codes::RECORD_LENGTH,
                format!("body record 1: longer than max_record_bytes ({})", len - 1)
            )
        );
        let body = u32::try_from(GOOD.len()).unwrap();
        assert_eq!(
            judge(GOOD, 0, true, false, at(MAX_RECORD_BYTES, Some(body)), None),
            Verdict::Conforms
        );
        for strict in [false, true] {
            assert!(matches!(
                judge(GOOD, 0, true, strict, at(MAX_RECORD_BYTES, Some(body - 1)), None),
                Verdict::Unsupported(w) if w.contains("max_inspect_bytes") && w.contains("coverage")
            ));
        }
        let long = [b"{\"dataset-id\":\"".as_slice(), &[b'a'; 16 * 1024], b"\"}"].concat();
        assert!(matches!(
            judge(&long, 0, true, false, Limits::default(), None),
            Verdict::Invalid(c, _) if c == codes::RECORD_LENGTH
        ));
    }
}
