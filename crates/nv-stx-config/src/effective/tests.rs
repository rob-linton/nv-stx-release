//! The SEAM-19 §3.10 effective-config reader against the golden cases of the independent writer
//! `tools/fixture-ref/effective_config_ref.py`: each valid file parses (PRESERVE), and each file built to break one
//! rule is refused by that rule (DENY).
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use serde::Deserialize;

use super::*;

const CASES: &str = include_str!("../../tests/fixtures/effective-config.v1.tsv");

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Values {
    a: u64,
    net: Net,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Net {
    name: String,
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

// Which refusal each case is built to hit (stated from the case design, not from the code).
fn expected_variant(name: &str) -> fn(&ConfigError) -> bool {
    match name {
        "digest-mismatch" => |e| *e == ConfigError::Digest,
        "whitespace" | "keys-unsorted" | "trailing-newline" => |e| *e == ConfigError::NotCanonical,
        "float" => |e| matches!(e, ConfigError::Malformed(_)),
        "role-storage" => |e| *e == ConfigError::Role,
        "schema-other" => |e| *e == ConfigError::Schema,
        "generation-0" | "generation-not-decimal" => |e| *e == ConfigError::Envelope("generation"),
        "release-short" | "release-upper" => |e| *e == ConfigError::Envelope("release"),
        "values-missing" => |e| *e == ConfigError::Envelope("values"),
        "unknown-envelope-key"
        | "unknown-values-key"
        | "unknown-nested-key"
        | "values-wrong-type" => |e| matches!(e, ConfigError::Values(_)),
        other => panic!("no expectation for case {other}"),
    }
}

#[test]
fn golden_cases_from_the_independent_writer() {
    let (mut ok, mut refused) = (0, 0);
    for line in CASES
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let cols: Vec<&str> = line.split('\t').collect();
        let [name, body, expected] = cols[..] else {
            panic!("bad line {line:?}");
        };
        let got = EffectiveConfig::<Values>::parse(&hex(body), "lb");
        match (got, expected) {
            (Ok(c), "ok") => {
                assert_eq!(
                    c.values,
                    Values {
                        a: 7,
                        net: Net { name: "x-1".into() }
                    },
                    "{name}"
                );
                assert_eq!((c.role.as_str(), c.preset.as_str()), ("lb", "p1"), "{name}");
                assert_eq!(c.release, "ab".repeat(32), "{name}");
                ok += 1;
            }
            (Err(e), rule) if rule != "ok" => {
                assert_eq!(e.rule(), rule, "{name}: {e:?}");
                assert!(expected_variant(name)(&e), "{name}: {e:?}");
                refused += 1;
            }
            (got, _) => panic!("{name}: got {got:?}, expected {expected}"),
        }
    }
    assert_eq!((ok, refused), (2, 16));
}

#[test]
fn the_reader_and_the_digest_agree_on_a_valid_file() {
    // The first golden case: its generation, provenance and digest as the writer set them.
    let line = CASES
        .lines()
        .find(|l| l.starts_with("ok\t"))
        .expect("ok case");
    let body = hex(line.split('\t').nth(1).expect("body"));
    let c = EffectiveConfig::<Values>::parse(&body, "lb").expect("valid");
    assert_eq!(c.generation, 1);
    assert_eq!(c.provenance.get("a").map(String::as_str), Some("Default"));
    let Value::Object(o) = serde_json::from_slice::<Value>(&body).expect("json") else {
        panic!("object");
    };
    assert_eq!(digest_of(&o).expect("digest"), c.digest);
    // The same file read for another role is refused.
    assert_eq!(
        EffectiveConfig::<Values>::parse(&body, "storage"),
        Err(ConfigError::Role)
    );
}

#[test]
fn bounds_and_subset() {
    // Over the size bound: refused before parsing.
    let big = vec![b' '; MAX_FILE_BYTES + 1];
    assert_eq!(
        EffectiveConfig::<Values>::parse(&big, "lb"),
        Err(ConfigError::TooLarge)
    );
    // Not JSON, and JSON that is not an object.
    assert!(matches!(
        EffectiveConfig::<Values>::parse(b"{", "lb"),
        Err(ConfigError::Malformed(_))
    ));
    assert!(matches!(
        EffectiveConfig::<Values>::parse(b"[]", "lb"),
        Err(ConfigError::Malformed(_))
    ));
    // Non-ASCII and control characters are outside the accepted subset.
    for s in ["\"caf\u{e9}\"", "\"a\\nb\""] {
        let v: Value = serde_json::from_str(s).expect("json");
        assert!(canonical(&v).is_err(), "{s}");
    }
    // An escaped quote and backslash are inside it, with JSON's own escapes.
    let v: Value = serde_json::from_str(r#""a\"b\\c""#).expect("json");
    assert_eq!(canonical(&v).expect("ascii"), br#""a\"b\\c""#.to_vec());
}

#[test]
fn render_reproduces_the_independent_writer_byte_for_byte() {
    // The oracle is tools/fixture-ref/effective_config_ref.py's output, never this crate's own reader: every valid
    // golden file, taken apart and rendered again, must come back as the same bytes.
    let mut checked = 0;
    for line in CASES
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let cols: Vec<&str> = line.split('\t').collect();
        let [name, body, "ok"] = cols[..] else {
            continue;
        };
        let bytes = hex(body);
        let c = EffectiveConfig::<Value>::parse(&bytes, "lb").expect(name);
        let again = render(
            &c.role,
            c.generation,
            &c.release,
            &c.preset,
            c.values,
            &c.provenance,
        )
        .expect(name);
        assert_eq!(again, bytes, "{name}");
        checked += 1;
    }
    assert_eq!(checked, 2);
}

#[test]
fn render_refuses_what_the_reader_refuses() {
    let p = std::collections::BTreeMap::new();
    let v = serde_json::json!({"a": 7, "net": {"name": "x-1"}});
    let r = "ab".repeat(32);
    assert_eq!(
        render("lb", 0, &r, "p1", v.clone(), &p),
        Err(ConfigError::Envelope("generation"))
    );
    assert_eq!(
        render("lb", 1, &"AB".repeat(32), "p1", v.clone(), &p),
        Err(ConfigError::Envelope("release"))
    );
    assert_eq!(
        render("lb", 1, &r, "", v.clone(), &p),
        Err(ConfigError::Envelope("preset"))
    );
    assert_eq!(
        render("", 1, &r, "p1", v.clone(), &p),
        Err(ConfigError::Envelope("role"))
    );
    assert!(matches!(
        render("lb", 1, &r, "p1", serde_json::json!({"a": 1.5}), &p),
        Err(ConfigError::Malformed(_))
    ));
    // and what it accepts parses back, provenance included
    let mut prov = std::collections::BTreeMap::new();
    prov.insert("net.name".to_owned(), "bootstrap".to_owned());
    let b = render("lb", u64::MAX, &r, "p1", v, &prov).expect("valid");
    let c = EffectiveConfig::<Values>::parse(&b, "lb").expect("parses");
    assert_eq!((c.generation, c.provenance), (u64::MAX, prov));
    assert!(matches!(
        EffectiveConfig::<Values>::parse(&b, "storage"),
        Err(ConfigError::Role)
    ));
}
