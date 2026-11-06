//! CT-ERR-02, the NET domain against its owner's text: every live row of SEAM-12 §6's `NET_*` table is registered in
//! domain 0x0C with the ordinal of its table position, the table's kind and the table's retry class, and the retired
//! row's ordinal is never registered (SEAM-20 0.15 §3.6 accepts SEAM-12 §6 as written). The table is read from the
//! seam document, so neither the fragment nor the hand-written golden fixture is this test's source.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_errors::registry::{entries, lookup_name};

/// The rows of the §6 table in document order: (name, kind, retry); kind and retry are `-` on a retired row.
fn seam12_rows() -> Vec<(String, String, String)> {
    let path = format!(
        "{}/../../PLANS/architecture/seams/SEAM-12-network-topology.md",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap();
    let start = text
        .find("| Code | Raised when | Kind | Retry | Surface |")
        .expect("SEAM-12 §6 NET table");
    text[start..]
        .lines()
        .skip(2) // the header and the separator row
        .take_while(|l| l.starts_with("| "))
        .map(|l| {
            let c: Vec<String> = l
                .trim_matches('|')
                .split('|')
                .map(|x| x.trim().trim_matches('`').to_owned())
                .collect();
            assert_eq!(c.len(), 5, "a §6 row has five cells: {l}");
            (c[0].clone(), c[2].clone(), c[3].clone())
        })
        .collect()
}

#[test]
fn ct_err_02_net_registry_equals_seam12_table() {
    let rows = seam12_rows();
    assert_eq!(
        rows.len(),
        28,
        "SEAM-12 §6 lists 28 rows, ordinals 1-28 in table order (0.8 appends 27 and 28)"
    );
    let mut live = 0;
    for (index, (name, kind, retry)) in rows.iter().enumerate() {
        let ordinal = u16::try_from(index + 1).unwrap();
        assert!(name.starts_with("NET_"), "row {ordinal} names {name}");
        let registered = lookup_name(name);
        if kind == "-" {
            // DENY: a retired-before-first-use row is never registered, by name or by ordinal.
            assert_eq!(retry, "-", "{name} is retired but names a retry class");
            assert!(registered.is_none(), "{name} is retired but registered");
            assert!(
                !entries().any(|e| e.code().domain() == 0x0C && e.code().ordinal() == ordinal),
                "retired NET ordinal {ordinal} is registered"
            );
            continue;
        }
        // PRESERVE: every live row is registered exactly as the owner's table says.
        let e = registered.unwrap_or_else(|| panic!("{name} is in SEAM-12 §6 but not registered"));
        assert_eq!(e.code().domain(), 0x0C, "{name} domain");
        assert_eq!(e.code().ordinal(), ordinal, "{name} ordinal");
        assert_eq!(e.kind().public_code(), kind, "{name} kind");
        assert_eq!(e.retry().name(), retry, "{name} retry");
        live += 1;
    }
    assert_eq!(live, 27);
    assert_eq!(
        entries().filter(|e| e.code().domain() == 0x0C).count(),
        live,
        "no NET code is registered outside SEAM-12 §6"
    );
}
