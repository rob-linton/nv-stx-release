//! CT-ERR-02, the IO domain against its owner's text (SEAM-20 0.21 §3.6 "(0.21) IO registration"). SEAM-05 §6 is
//! the single copy of the IO classification: row N of its table is ordinal N of domain 0x05, and its `Registered`
//! column says whether the row is registered (`0.4`, `0.5` for `IO_NOT_RELEASED`, or `1.0` for `IO_SELECTION_MOVED`,
//! appended as row 31 by S4.7 folder ACL slice B), held (`held`) or retired (`reserved`).
//!
//! Two tests:
//! - `ct_err_02_io_registry_equals_seam05_table` reads the table from the seam document, so neither the fragment
//!   nor the golden fixture is its source.
//! - `ct_err_02_io_no_ordinal_reused` enforces the held rule against two oracles, the document and the hand-written
//!   fixture's `positions`. A held row renamed, deleted or moved in the document, or a held ordinal given to another
//!   code, goes red here unless the fixture is hand-edited in the same change.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::{BTreeMap, BTreeSet};

use nv_stx_errors::registry::{CodeStatus, entries, lookup, lookup_name};
use nv_stx_errors::{ErrorCode, ErrorKind, RetryClass, io};

/// One row of the SEAM-05 §6 table.
struct Row {
    name: String,
    retired: bool,
    kind: String,
    retry: Vec<String>,
    registered: String,
}

const HEADER: &str = "| Code | Meaning | Kind | Retry | Registered | S3 mapping (SEAM-20 §3.20) | Client-visible effect |";

/// The rows of the SEAM-05 §6 table in document order.
fn seam05_rows() -> Vec<Row> {
    let path = format!(
        "{}/../../PLANS/architecture/seams/SEAM-05-object-io-protocol.md",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(
        text.matches(HEADER).count(),
        1,
        "SEAM-05 has exactly one §6 IO table"
    );
    let start = text.find(HEADER).unwrap();
    text[start..]
        .lines()
        .skip(2) // the header and the separator row
        .take_while(|l| l.starts_with("| "))
        .map(|l| {
            let c: Vec<&str> = l.trim_matches('|').split('|').map(str::trim).collect();
            assert_eq!(c.len(), 7, "a §6 row has seven cells: {l}");
            let name = c[0]
                .split_whitespace()
                .next()
                .unwrap()
                .trim_matches('`')
                .to_owned();
            Row {
                name,
                retired: c[0].contains("(Retired)"),
                kind: c[2].trim_matches('`').to_owned(),
                retry: c[3]
                    .split(',')
                    .map(|r| r.trim().trim_matches('`').to_owned())
                    .collect(),
                registered: c[4].to_owned(),
            }
        })
        .collect()
}

/// The fixture's `positions`: ordinal -> (name, state), every key a `0x05…` value.
fn fixture_positions() -> BTreeMap<u16, (String, String)> {
    let fixture = include_str!("../../../schemas/errors/fixtures/io/codes.v1.json");
    let mut out = BTreeMap::new();
    for line in fixture.lines() {
        let l = line.trim().trim_end_matches(',');
        let Some((k, v)) = l.split_once(": ") else {
            continue;
        };
        let k = k.trim_matches('"');
        if !k.starts_with("0x") {
            continue;
        }
        let wire = u32::from_str_radix(k.trim_start_matches("0x"), 16).expect("hex key");
        let code = ErrorCode::from_wire(wire).expect("valid layout");
        assert_eq!(code.domain(), 0x05, "{k} is not an IO position");
        let [name, state] = v.trim_matches('"').split(' ').collect::<Vec<_>>()[..] else {
            panic!("{k}: want \"<name> <registered|held|reserved>\"");
        };
        let prev = out.insert(code.ordinal(), (name.to_owned(), state.to_owned()));
        assert!(prev.is_none(), "ordinal {} pinned twice", code.ordinal());
    }
    out
}

fn io_code(ordinal: u16) -> ErrorCode {
    ErrorCode::from_wire(0x0500_0000 | u32::from(ordinal)).expect("valid layout")
}

fn at_ordinal(ordinal: u16) -> bool {
    entries().any(|e| e.code().domain() == 0x05 && e.code().ordinal() == ordinal)
}

#[test]
fn ct_err_02_io_registry_equals_seam05_table() {
    let rows = seam05_rows();
    assert_eq!(rows.len(), 31, "SEAM-05 §6 lists 31 rows, ordinals 1-31");
    let mut registered = 0;
    for (index, row) in rows.iter().enumerate() {
        let ordinal = u16::try_from(index + 1).unwrap();
        let name = row.name.as_str();
        assert!(name.starts_with("IO_"), "row {ordinal} names {name}");
        match row.registered.as_str() {
            "reserved" => {
                // DENY: a retired row's ordinal is reserved, and neither its name nor its ordinal is registered.
                assert!(row.retired, "{name}: only a Retired row is reserved");
                assert_eq!(
                    (row.kind.as_str(), row.retry.as_slice()),
                    ("-", &["-".to_owned()][..])
                );
                assert!(
                    lookup_name(name).is_none(),
                    "{name} is retired but registered"
                );
                assert!(
                    !at_ordinal(ordinal),
                    "retired IO ordinal {ordinal} is registered"
                );
                assert!(
                    io::RESERVED.contains(&ordinal),
                    "{name}: ordinal {ordinal} not reserved"
                );
                continue;
            }
            "held" | "0.4" | "0.5" | "1.0" => {}
            other => panic!("{name}: Registered `{other}` is not 0.4, 0.5, held or reserved"),
        }
        assert!(!row.retired, "{name}: a Retired row must be reserved");
        // Every live row, held or not, names a real kind and real retry classes.
        let kind = ErrorKind::ALL
            .iter()
            .find(|k| k.public_code() == row.kind)
            .unwrap_or_else(|| panic!("{name}: kind `{}` is not a §3.3 code", row.kind));
        let retry: Vec<RetryClass> = row
            .retry
            .iter()
            .map(|r| {
                *RetryClass::ALL
                    .iter()
                    .find(|c| c.name() == r)
                    .unwrap_or_else(|| panic!("{name}: retry `{r}` is not a RetryClass"))
            })
            .collect();
        if row.registered == "held" {
            // DENY: a held row is classified but not registered, by name or at its ordinal.
            assert!(lookup_name(name).is_none(), "{name} is held but registered");
            assert!(
                !at_ordinal(ordinal),
                "held IO ordinal {ordinal} is registered"
            );
            continue;
        }
        // PRESERVE: a `0.4`, `0.5` or `1.0` row is registered exactly as the owner's table says.
        let e = lookup_name(name).unwrap_or_else(|| {
            panic!(
                "{name} is {} in SEAM-05 §6 but not registered",
                row.registered
            )
        });
        assert_eq!(e.status(), CodeStatus::Active, "{name}");
        assert_eq!(e.code().domain(), 0x05, "{name} domain");
        assert_eq!(e.code().ordinal(), ordinal, "{name} ordinal");
        assert_eq!(e.kind(), *kind, "{name} kind");
        assert_eq!(e.retry(), retry[0], "{name} default retry");
        assert_eq!(e.retry_allowed(), retry.as_slice(), "{name} retry_allowed");
        // The §6 preamble: every row's effect is its kind's §3.3 default.
        assert_eq!(e.effect(), e.kind().default_effect(), "{name} effect");
        registered += 1;
    }
    assert_eq!(
        registered, 11,
        "SEAM-05 registers eleven IO codes (nine in 0.4, IO_NOT_RELEASED in 0.5, IO_SELECTION_MOVED in 1.0)"
    );
    assert_eq!(
        entries().filter(|e| e.code().domain() == 0x05).count(),
        registered,
        "no IO code is registered outside SEAM-05 §6"
    );
}

#[test]
fn ct_err_02_io_no_ordinal_reused() {
    let rows = seam05_rows();
    let pos = fixture_positions();
    assert_eq!(pos.len(), 31, "the fixture pins 31 positions");
    assert_eq!(
        pos.keys().copied().collect::<Vec<_>>(),
        (1..=31).collect::<Vec<u16>>(),
        "the fixture pins ordinals 1-31 with no gap"
    );
    assert_eq!(
        rows.len(),
        pos.len(),
        "document and fixture list the same positions"
    );
    let doc_names: BTreeSet<&str> = rows.iter().map(|r| r.name.as_str()).collect();
    let fix_names: BTreeSet<&str> = pos.values().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        doc_names.len(),
        rows.len(),
        "a name appears twice in SEAM-05 §6"
    );
    assert_eq!(
        fix_names.len(),
        pos.len(),
        "a name is pinned at two ordinals"
    );
    for (index, row) in rows.iter().enumerate() {
        let ordinal = u16::try_from(index + 1).unwrap();
        let (name, state) = &pos[&ordinal];
        // PRESERVE: the document row at position N names exactly the fixture's name for ordinal N, in the same state.
        assert_eq!(
            &row.name, name,
            "ordinal {ordinal}: document and fixture disagree"
        );
        let want = match row.registered.as_str() {
            "0.4" | "0.5" | "1.0" => "registered",
            other => other,
        };
        assert_eq!(state, want, "{name}: document and fixture states disagree");
        let at = lookup(io_code(ordinal));
        match state.as_str() {
            // PRESERVE: a registered position resolves to that name at that ordinal.
            "registered" => assert_eq!(at.map(|e| e.name()), Some(name.as_str()), "{name}"),
            // DENY: a held or reserved ordinal carries no code, and its name resolves nowhere.
            "held" | "reserved" => {
                assert!(
                    at.is_none(),
                    "{state} ordinal {ordinal} carries {:?}",
                    at.map(|e| e.name())
                );
                assert!(lookup_name(name).is_none(), "{state} {name} resolves");
            }
            other => panic!("{name}: fixture state `{other}`"),
        }
    }
    // DENY: every registered IO entry sits at a fixture position of the same name, so no ordinal carries two names
    // across document, fixture and registry, and no IO ordinal past the table exists.
    for e in entries().filter(|e| e.code().domain() == 0x05) {
        let o = e.code().ordinal();
        assert!(
            o <= 31,
            "{} at ordinal {o}, past the SEAM-05 §6 table",
            e.name()
        );
        assert_eq!(
            pos.get(&o).map(|(n, s)| (n.as_str(), s.as_str())),
            Some((e.name(), "registered")),
            "{} at ordinal {o}",
            e.name()
        );
    }
    assert!(
        lookup(io_code(32)).is_none(),
        "ordinal 32 is past the table"
    );
}
