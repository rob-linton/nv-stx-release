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
    assert_eq!(toml.len(), 162);
    assert_eq!(code, toml);
    // falsification: one perturbed entry is detected by the same comparison
    let mut perturbed = toml.clone();
    perturbed[10].1 ^= 0x01;
    assert_ne!(code, perturbed);
    // domains present in the expected proportions (SEAM-03 v0.1; 0.16 adds namespace 0x45 S3CredentialById; D37
    // K-6 adds namespace 0xE7 ObjectGroup; #1140 namespace 0x1A ReadLease; D37 K2 namespace 0x2B RecordOwner; WP-D2-04
    // namespace 0x86 JobIdempotencyIndex; q90 namespace 0x1B NodeWindow; P9 9b-1 administrative 0x2B ClusterBootstrap;
    // S6.23 C1 infrastructure 0x21 MemberLease; S6.23 M2 infrastructure 0x22 ClusterMembership; S6.23 infrastructure
    // 0x23 NodeMdCapabilities; S6.23 (b2) namespace 0x1C UnstampedDeleteMark and infrastructure 0x24 DeleteMarkFloor;
    // S4.2-C administrative 0x2C SystemFirstGrant; S4.19 namespace 0x64 UsageDelta; S4.2-D administrative 0x2D
    // SystemRoot; S6.23 MAJOR-B namespace 0x1D HeldKeyMarker; OQ-D0-17 (B) slice 3 infrastructure 0x25 MetaRollLease;
    // S4.20 P1b-1 administrative 0x14 IntakeCursor, 0x15 UsageBatch, 0x16 IntervalUsage and 0x1A GapRecord; S4.20 P2-2
    // administrative 0x17 IntervalStatus and 0x18 LevelCarry; S4.20 P2-5 administrative 0x1B UsageCorrection; S3.6
    // slice 1b administrative 0x2E NamespaceNameIndex; S4.10b2-1 namespace 0xC3 SecurityDomainRegistration; S4.20 P3
    // prerequisite administrative 0x1C Invoice and 0x1F BillingSystem; S4.20 P4a administrative 0x1E BillingDocument;
    // S4.20 P4b1 administrative 0x1D InvoiceInputPage)
    let count = |d: Domain| all().iter().filter(|f| f.domain == d).count();
    assert_eq!(
        (
            count(Domain::Namespace),
            count(Domain::Infrastructure),
            count(Domain::Administrative),
            count(Domain::Deployment)
        ),
        (76, 37, 41, 8)
    );
}

/// `md_registry.py --check-lead` against `doc` (the seam document when `None`): `(passed, output)`.
fn check_lead(doc: Option<&std::path::Path>) -> (bool, String) {
    let mut cmd = std::process::Command::new("python3");
    cmd.arg("-I")
        .arg(root().join("tools/fixture-ref/md_registry.py"))
        .arg("--check-lead");
    if let Some(d) = doc {
        cmd.arg("--doc").arg(d);
    }
    let out = cmd.output().expect("python3 runs");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (
        out.status.success() && text.contains("check-lead: ok"),
        text,
    )
}

/// The seam document with `edit` applied, in a file of its own.
fn doc_with(name: &str, edit: impl Fn(String) -> String) -> PathBuf {
    let doc =
        std::fs::read_to_string(root().join("PLANS/architecture/seams/SEAM-03-metadata-store.md"))
            .unwrap();
    let p = std::env::temp_dir().join(format!("ct-md-registry-{}-{name}.md", std::process::id()));
    std::fs::write(&p, edit(doc)).unwrap();
    p
}

/// The committed TOML and fixtures agree with every row the seam document has (`md_registry.py --check-lead`), and
/// the check is order-free: the document may lead the code, never disagree with it.
#[test]
fn the_generated_registry_agrees_with_the_seam_document() {
    let (ok, out) = check_lead(None);
    assert!(ok, "md_registry.py --check-lead: {out}");
    // ALLOW: a docs PR that lands first, with a new §3.4.4 family and a new Version, stays green
    let lead = doc_with("lead", |d| {
        let mut out = String::new();
        let (mut version, mut row) = (false, false);
        for line in d.lines() {
            if !version && line.starts_with("| Version | ") {
                out.push_str("| Version | 9.99 (a docs PR ahead of the code) |\n");
                version = true;
                continue;
            }
            out.push_str(line);
            out.push('\n');
            if !row && line.starts_with("| `0x10` | ObjectHead |") {
                out.push_str("| `0xE9` | LeadTest | `bucket_id`, `key:esc` | MD | a row with no code yet |\n");
                row = true;
            }
        }
        assert!(version && row, "the document's anchors moved");
        out
    });
    let (ok, out) = check_lead(Some(&lead));
    assert!(ok, "a document ahead of the code: {out}");
    // DENY: the document and the committed registry disagree on an existing row
    let renamed = doc_with("renamed", |d| {
        assert!(d.contains("| `0x10` | ObjectHead |"));
        d.replacen("| `0x10` | ObjectHead |", "| `0x10` | ObjectHeadX |", 1)
    });
    let (ok, out) = check_lead(Some(&renamed));
    assert!(!ok && out.contains("namespace 0x10 differs"), "{out}");
    // DENY: the committed registry has a row the document lacks (the §3.4.4 family row and its §3.6.11 body row both
    // go: a body row without its family is refused before the comparison)
    let dropped = doc_with("dropped", |d| {
        d.lines()
            .filter(|l| !l.starts_with("| `0x1A` | ReadLease "))
            .map(|l| format!("{l}\n"))
            .collect()
    });
    let (ok, out) = check_lead(Some(&dropped));
    assert!(
        !ok && out.contains("namespace 0x1A is not in the document"),
        "{out}"
    );
    for p in [lead, renamed, dropped] {
        let _ = std::fs::remove_file(p);
    }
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
    // namespace 0xE7 ObjectGroup with its key fixture, one negative and one positive case; ReadLease 0x1A adds its
    // family fixture, one more positive and two negatives; D37 K2 adds namespace 0x2B RecordOwner and its key fixture;
    // WP-D2-04 adds namespace 0x86 JobIdempotencyIndex and its key fixture; q90 adds namespace 0x1B NodeWindow and its
    // key fixture; P9 9b-1 administrative 0x2B ClusterBootstrap and its key fixture; S6.23 C1 infrastructure 0x21
    // MemberLease and its key fixture; S6.23 M2 infrastructure 0x22 ClusterMembership and its key fixture; S6.23
    // infrastructure 0x23 NodeMdCapabilities and its key fixture; S6.23 (b2) namespace 0x1C UnstampedDeleteMark and
    // infrastructure 0x24 DeleteMarkFloor and their key fixtures; S4.2-C administrative 0x2C SystemFirstGrant and its
    // key fixture; S4.19 namespace 0x64 UsageDelta and its key fixture; S4.2-D administrative 0x2D SystemRoot and its
    // key fixture; S6.23 MAJOR-B namespace 0x1D HeldKeyMarker and its key fixture; OQ-D0-17 (B) slice 3
    // infrastructure 0x25 MetaRollLease and its key fixture; S4.20 P1b-1 administrative 0x14, 0x15, 0x16 and 0x1A and
    // their key fixtures, one more positive (an anonymous IntervalUsage) and the reserved-tag negative moved to 0x10;
    // S4.20 P2-2 administrative 0x17 and 0x18 and their key fixtures, one more positive (an anonymous LevelCarry with
    // no bucket); S4.20 P2-5 administrative 0x1B UsageCorrection and its key fixture; S3.6 slice 1b administrative
    // 0x2E NamespaceNameIndex and its key fixture; S4.10b2-1 namespace 0xC3 SecurityDomainRegistration and its key
    // fixture; S4.20 P3 prerequisite administrative 0x1C Invoice and 0x1F BillingSystem and their key fixtures; S4.20
    // P4a administrative 0x1E BillingDocument and its key fixture; S4.20 P4b1 administrative 0x1D InvoiceInputPage and
    // its key fixture (and 0x1E's fixture re-keyed per invoice)
    assert_eq!(seen, 180, "fixture set changed or missing");
    assert_eq!(
        families_ok.len(),
        162,
        "every registered family has a validating key fixture"
    );
}
