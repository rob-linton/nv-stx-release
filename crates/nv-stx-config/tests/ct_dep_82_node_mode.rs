//! CT-DEP-82 (SEAM-19 §3.21): `nv_stx_config::devmode::NodeMode` carries exactly the states, `u8` tags and text forms
//! of the seam document's `pub enum NodeMode` block (between its `node-mode` markers). Two other sources must agree:
//! SEAM-17 §3.18.3's mode text list and SEAM-23's channel status field 12. The oracle is the documents, never this
//! crate's own list.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code; clippy.toml's allow-in-tests covers only #[test] bodies

use nv_stx_config::devmode::{NEVER_ENTERED, NodeMode};
use nv_stx_types::generation::DevelopmentEpoch;

fn seam(name: &str) -> String {
    let path = format!(
        "{}/../../PLANS/architecture/seams/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// `(Name, tag)` pairs from the enum between the SEAM-19 `node-mode` markers; `None` without both markers.
fn doc_variants(doc: &str) -> Option<Vec<(String, u8)>> {
    let (_, rest) = doc.split_once("<!-- node-mode:begin -->")?;
    let (block, _) = rest.split_once("<!-- node-mode:end -->")?;
    let (_, body) = block.split_once("pub enum NodeMode {")?;
    let (body, _) = body.split_once('}')?;
    Some(
        body.lines()
            .filter_map(|l| {
                let code = l.split("//").next().unwrap_or("").trim();
                let (name, tag) = code.trim_end_matches(',').split_once('=')?;
                Some((name.trim().to_string(), tag.trim().parse().ok()?))
            })
            .collect(),
    )
}

fn snake(name: &str) -> String {
    let mut s = String::new();
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                s.push('_');
            }
            s.push(c.to_ascii_lowercase());
        } else {
            s.push(c);
        }
    }
    s
}

#[test]
fn ct_dep_82_node_mode_matches_seam19_3_21() {
    let text = seam("SEAM-19-deployment-runtime.md");
    let doc = doc_variants(&text).expect("the §3.21 node-mode block");
    assert_eq!(doc.len(), 5, "§3.21 lists five modes: {doc:?}");
    let code: Vec<(String, u8)> = NodeMode::ALL
        .iter()
        .map(|m| (format!("{m:?}"), m.code()))
        .collect();
    // Both directions: the same names with the same tags, in the same order.
    assert_eq!(code, doc);
    for m in NodeMode::ALL {
        let (name, tag) = (format!("{m:?}"), m.code());
        assert_eq!(NodeMode::from_code(u64::from(tag)), Some(m));
        // The serde text is the SEAM-17 wire value: snake_case of the variant name, and it round-trips.
        let wire = snake(&name);
        assert_eq!(m.as_str(), wire);
        assert_eq!(serde_json::to_string(&m).unwrap(), format!("\"{wire}\""));
        assert_eq!(
            serde_json::from_str::<NodeMode>(&format!("\"{wire}\"")).unwrap(),
            m
        );
    }
}

#[test]
fn ct_dep_82_seam17_and_seam23_list_the_same_modes() {
    // §3.18.3 of SEAM-17: the mode field's text list, `// production | entering_development | ...`
    let s17 = seam("SEAM-17-management-api.md");
    let list = s17
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("// production |"))
        .expect("SEAM-17's mode text list");
    let texts: Vec<&str> = list
        .trim_start_matches("//")
        .split('|')
        .map(str::trim)
        .collect();
    let ours: Vec<&str> = NodeMode::ALL.iter().map(|m| m.as_str()).collect();
    assert_eq!(texts, ours, "SEAM-17 lists other modes");
    // The channel status field 12 of SEAM-23: `uint: 0 production, 1 entering_development, ...`
    let s23 = seam("SEAM-23-console-distribution.md");
    let row = s23
        .lines()
        .find(|l| l.starts_with("| 12 | `mode` |"))
        .expect("SEAM-23 channel status field 12");
    let (_, values) = row.split_once("uint:").expect("field 12 values");
    let values = values.split('|').next().unwrap_or("");
    let pairs: Vec<(u8, String)> = values
        .split(',')
        .map(|p| {
            let (n, t) = p.trim().split_once(' ').expect("`<tag> <text>`");
            (n.parse().expect("a u8 tag"), t.trim().to_string())
        })
        .collect();
    let ours: Vec<(u8, String)> = NodeMode::ALL
        .iter()
        .map(|m| (m.code(), m.as_str().to_string()))
        .collect();
    assert_eq!(pairs, ours, "SEAM-23 field 12 lists other modes or tags");
}

#[test]
fn ct_dep_82_unknown_tag_and_text_refused() {
    // never narrowed: 256 is not Production, nor is any value above 4
    for tag in [5, 6, 255, 256, 257, 1 << 32, u64::MAX] {
        assert_eq!(NodeMode::from_code(tag), None, "tag {tag}");
    }
    for bad in ["\"Production\"", "\"prod\"", "\"\"", "0"] {
        assert!(serde_json::from_str::<NodeMode>(bad).is_err(), "{bad}");
    }
}

#[test]
fn ct_dep_82_never_entered_is_production_epoch_1() {
    // §3.21 of SEAM-19: DevelopmentModeRecord.epoch "1 = never entered"; a journal without 0x8050 reads as this
    assert_eq!(NEVER_ENTERED.0, NodeMode::Production);
    // typed as the generation itself, so no reader re-checks a raw 1 (nv-stx3's review of #641)
    assert_eq!(NEVER_ENTERED.1, DevelopmentEpoch::FIRST);
    assert_eq!(NEVER_ENTERED.1.get(), 1);
}
