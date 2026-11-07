//! SEAM-03 family registry: the generated code table agrees with `schemas/records/md/key-layout.v1.toml` entry for
//! entry, and every per-family golden key fixture (CT-MD-04 key part, one key per family) validates, while every
//! negative fixture is rejected. Both files are rendered from the seam document by `tools/fixture-ref/md_registry.py`
//! (`--check` compares them with SEAM-03 §3.4.4-§3.4.7).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_metadata::families::{Domain, Family, all, validate_key};
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// `(domain, tag, name, tuple "name:type" strings, shape, optional)` from the TOML registry.
fn toml_rows() -> Vec<(String, u8, String, Vec<String>, String, bool)> {
    let text =
        std::fs::read_to_string(root().join("schemas/records/md/key-layout.v1.toml")).unwrap();
    let v: toml::Table = text.parse().unwrap();
    v["family"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let t = f.as_table().unwrap();
            (
                t["domain"].as_str().unwrap().to_string(),
                u8::try_from(t["tag"].as_integer().unwrap()).unwrap(),
                t["name"].as_str().unwrap().to_string(),
                t["tuple"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|c| c.as_str().unwrap().to_string())
                    .collect(),
                t["shape"].as_str().unwrap().to_string(),
                t["optional"].as_bool().unwrap(),
            )
        })
        .collect()
}

fn code_row(f: &Family) -> (String, u8, String, Vec<String>, String, bool) {
    let shape = format!("{:?}", f.shape);
    // CamelCase shape names map to the TOML's kebab-case ("PolicyStripe" -> "policy-stripe")
    let mut kebab = String::new();
    for (i, ch) in shape.chars().enumerate() {
        if ch.is_uppercase() && i > 0 {
            kebab.push('-');
        }
        kebab.push(ch.to_ascii_lowercase());
    }
    (
        f.domain.name().to_string(),
        f.tag,
        f.name.to_string(),
        f.tuple
            .iter()
            .map(|(n, c)| format!("{n}:{}", c.name()))
            .collect(),
        kebab,
        f.optional,
    )
}

#[test]
fn code_table_equals_toml_registry() {
    let toml = toml_rows();
    let code: Vec<_> = all().iter().map(code_row).collect();
    assert_eq!(toml.len(), 134);
    assert_eq!(code, toml);
    // falsification: one perturbed entry is detected by the same comparison
    let mut perturbed = toml.clone();
    perturbed[10].1 ^= 0x01;
    assert_ne!(code, perturbed);
    // domains present in the expected proportions (SEAM-03 v0.1; 0.16 adds namespace 0x45 S3CredentialById; D37
    // K-6 adds namespace 0xE7 ObjectGroup)
    let count = |d: Domain| all().iter().filter(|f| f.domain == d).count();
    assert_eq!(
        (
            count(Domain::Namespace),
            count(Domain::Infrastructure),
            count(Domain::Administrative),
            count(Domain::Deployment)
        ),
        (68, 32, 26, 8)
    );
}

#[test]
fn ct_md_04_every_family_key_fixture() {
    let dir = root().join("schemas/records/md/fixtures/family-keys/v1");
    let mut seen = 0;
    let mut families_ok = std::collections::BTreeSet::new();
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        let text = std::fs::read_to_string(&p).unwrap();
        let expect = text
            .lines()
            .find_map(|l| l.strip_prefix("# expect: "))
            .unwrap()
            .to_string();
        let bytes: Vec<u8> = text
            .lines()
            .filter(|l| !l.starts_with('#'))
            .flat_map(|l| {
                l.split_whitespace()
                    .map(|t| u8::from_str_radix(t, 16).unwrap())
            })
            .collect();
        let r = validate_key(&bytes);
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        if expect == "ok" {
            let (_, f) = r.unwrap_or_else(|e| panic!("{name}: {e}"));
            families_ok.insert((f.domain.name(), f.tag));
        } else {
            assert_eq!(r.err().map(|e| e.code()), Some(expect.as_str()), "{name}");
        }
        seen += 1;
    }
    // 143 / 132 at SEAM-03 v0.1; 0.16 adds namespace 0x45 S3CredentialById and its key fixture; D37 K-6 adds
    // namespace 0xE7 ObjectGroup with its key fixture, one negative and one positive case
    assert_eq!(seen, 147, "fixture set changed or missing");
    assert_eq!(
        families_ok.len(),
        134,
        "every registered family has a validating key fixture"
    );
}
