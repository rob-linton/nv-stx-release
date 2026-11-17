//! CP-007's user-metadata schema and its pure validator (WP-D2-08 §2.1, slice 1; slice 2 adds the version the
//! pre-publish gate proposes). No SDK type appears here: the hooks in `main.rs` are thin adapters over [`check`].
//!
//! The schema is CP-007's built-in default. A binding cannot yet configure it, because the worker SDK does not
//! expose binding configuration (WP-D2-02 `#[config]`); when it does, the same [`Schema`] is built from the binding's
//! settings instead of [`DEFAULT`].

/// The type a metadata value must have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldType {
    /// Any non-empty text.
    Text,
    /// A non-negative decimal integer that fits in 64 bits: ASCII digits only, no sign, no spaces.
    Integer,
    /// Exactly one of the listed values (case-sensitive).
    OneOf(&'static [&'static str]),
}

/// One user-metadata key the schema constrains.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field {
    /// The key, as S3 delivers it (lower case, without the `x-amz-meta-` prefix).
    pub key: &'static str,
    /// A PUT without the key is refused.
    pub required: bool,
    /// The value's type, checked whenever the key is present.
    pub ty: FieldType,
}

/// A user-metadata schema: the constrained keys, checked in order. Keys it does not name are allowed.
pub type Schema = &'static [Field];

/// The metadata name under which `object.pre-publish` proposes [`SCHEMA_VERSION`] (WP-D2-08 slice 2). It is the
/// author's suffix: the kernel stores it as `x-nvstx-plugin-<binding>-schema-version` (SEAM-16 §3.10 merge rule).
pub const SCHEMA_VERSION_NAME: &str = "schema-version";

/// The version of [`DEFAULT`], the schema a published candidate was checked against.
pub const SCHEMA_VERSION: &str = "1";

/// The stored name of the [`SCHEMA_VERSION_NAME`] proposal, which `get.admit` reads (WP-D2-08 slice 4, `deny-read`).
/// `dev` is the binding label of storage's development bed, the only binding CP-007 runs under today: the SDK does not
/// tell a worker its own binding label, so the prefix cannot be built at run time.
pub const STORED_SCHEMA_VERSION_NAME: &str = "x-nvstx-plugin-dev-schema-version";

/// The allowed `classification` values.
pub const CLASSIFICATIONS: &[&str] = &["public", "internal", "restricted"];

/// CP-007's default schema: a required `dataset-id`, a required `classification` from [`CLASSIFICATIONS`], and an
/// optional integer `record-count`.
pub const DEFAULT: Schema = &[
    Field {
        key: "dataset-id",
        required: true,
        ty: FieldType::Text,
    },
    Field {
        key: "classification",
        required: true,
        ty: FieldType::OneOf(CLASSIFICATIONS),
    },
    Field {
        key: "record-count",
        required: false,
        ty: FieldType::Integer,
    },
];

/// Why metadata does not match the schema: the key and the constraint it broke. It never holds the value, so a
/// denial reason built from it carries no client content (SEAM-16 §3.12.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation {
    /// The key.
    pub key: &'static str,
    /// The broken constraint, in words.
    pub constraint: String,
}

impl std::fmt::Display for Violation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.key, self.constraint)
    }
}

/// Checks the metadata `get` returns against `schema`. The first violation in schema order is reported, so the same
/// metadata always gives the same reason.
pub fn check<'a>(schema: Schema, get: impl Fn(&str) -> Option<&'a str>) -> Result<(), Violation> {
    for field in schema {
        let violation = |constraint: String| Violation {
            key: field.key,
            constraint,
        };
        let Some(value) = get(field.key) else {
            if field.required {
                return Err(violation("required".to_owned()));
            }
            continue;
        };
        match field.ty {
            FieldType::Text if value.is_empty() => {
                return Err(violation("must not be empty".to_owned()));
            }
            FieldType::Integer
                if value.is_empty()
                    || !value.bytes().all(|b| b.is_ascii_digit())
                    || value.parse::<u64>().is_err() =>
            {
                return Err(violation(
                    "must be a non-negative decimal integer".to_owned(),
                ));
            }
            FieldType::OneOf(allowed) if !allowed.contains(&value) => {
                return Err(violation(format!("must be one of {}", allowed.join(", "))));
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn md(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn run(pairs: &[(&str, &str)]) -> Result<(), String> {
        let m = md(pairs);
        check(DEFAULT, |k| m.get(k).map(String::as_str)).map_err(|v| v.to_string())
    }

    #[test]
    fn valid_metadata_passes_with_and_without_the_optional_key() {
        assert_eq!(
            run(&[("dataset-id", "ds-7"), ("classification", "internal")]),
            Ok(())
        );
        assert_eq!(
            run(&[
                ("dataset-id", "ds-7"),
                ("classification", "public"),
                ("record-count", "0"),
                ("owner", "team-a"),
            ]),
            Ok(())
        );
        assert_eq!(
            run(&[
                ("dataset-id", "d"),
                ("classification", "restricted"),
                ("record-count", "18446744073709551615"),
            ]),
            Ok(())
        );
    }

    #[test]
    fn a_missing_required_key_names_the_key() {
        assert_eq!(
            run(&[("classification", "public")]),
            Err("dataset-id: required".into())
        );
        assert_eq!(
            run(&[("dataset-id", "ds-7")]),
            Err("classification: required".into())
        );
        assert_eq!(run(&[]), Err("dataset-id: required".into()));
    }

    #[test]
    fn a_wrong_type_names_the_constraint() {
        assert_eq!(
            run(&[("dataset-id", ""), ("classification", "public")]),
            Err("dataset-id: must not be empty".into())
        );
        for bad in [
            "",
            "-1",
            "+1",
            " 1",
            "1.5",
            "0x10",
            "18446744073709551616",
            "١",
        ] {
            assert_eq!(
                run(&[
                    ("dataset-id", "ds-7"),
                    ("classification", "public"),
                    ("record-count", bad),
                ]),
                Err("record-count: must be a non-negative decimal integer".into()),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_value_outside_the_enum_is_refused_case_sensitively() {
        for bad in ["secret", "Public", "public ", ""] {
            assert_eq!(
                run(&[("dataset-id", "ds-7"), ("classification", bad)]),
                Err("classification: must be one of public, internal, restricted".into()),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_reason_never_carries_the_value() {
        let secret = "do-not-echo-this-value";
        for pairs in [
            vec![("dataset-id", "ds-7"), ("classification", secret)],
            vec![
                ("dataset-id", "ds-7"),
                ("classification", "public"),
                ("record-count", secret),
            ],
        ] {
            let result = run(&pairs);
            assert!(
                matches!(&result, Err(reason) if !reason.contains(secret)),
                "{result:?}"
            );
        }
    }
}
