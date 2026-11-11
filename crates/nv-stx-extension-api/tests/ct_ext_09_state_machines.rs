//! CT-EXT-09 (SEAM-16 §10, unit), the evidence and release halves (WP-D2-03 task 7). The evidence and release state
//! machines in `nv-stx-extension-api::lifecycle` equal `schemas/records/ext-state-machines.v1.json`, and both equal the
//! seam document: §3.16.2's diagram and §3.16.3's event rows, parsed here. The document is the independent oracle, and
//! a change to any one of the three fails. Then property tests walk random transition sequences (a seeded xorshift,
//! no new dependency): every observed move is an edge, every edge is observed, and the rules the seam states in prose
//! hold on every walk.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeSet;

use nv_stx_extension_api::lifecycle::StateMachine;
use nv_stx_types::processing::{EvidenceState, ReleaseState};
use serde_json::Value;

const SEAM: &str = include_str!("../../../PLANS/architecture/seams/SEAM-16-plugin-extension.md");
const JSON: &str = include_str!("../../../schemas/records/ext-state-machines.v1.json");

type Edges = BTreeSet<(String, String)>;

/// A machine's states, initial states and edges, by name.
#[derive(Debug, PartialEq, Eq)]
struct Shape {
    states: Vec<String>,
    initial: BTreeSet<String>,
    edges: Edges,
}

fn rust<M: StateMachine>() -> Shape {
    let mut edges = Edges::new();
    for &a in M::ALL {
        for &b in M::ALL {
            if a.allows(b) {
                edges.insert((a.name().to_owned(), b.name().to_owned()));
            }
        }
    }
    Shape {
        states: M::ALL.iter().map(|s| s.name().to_owned()).collect(),
        initial: M::INITIAL.iter().map(|s| s.name().to_owned()).collect(),
        edges,
    }
}

fn json(machine: &str) -> Shape {
    let v: Value = serde_json::from_str(JSON).unwrap();
    assert_eq!(v["x-nv-stx-seam"], "SEAM-16");
    let m = &v["machines"][machine];
    let names = |a: &Value, key: &str| -> Vec<String> {
        a.as_array()
            .unwrap()
            .iter()
            .map(|e| e[key].as_str().unwrap().to_owned())
            .collect()
    };
    assert!(
        m["final"].as_array().unwrap().is_empty(),
        "{machine}: no exit"
    );
    Shape {
        states: m["states"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_owned())
            .collect(),
        initial: names(&m["initial"], "state").into_iter().collect(),
        edges: names(&m["transitions"], "from")
            .into_iter()
            .zip(names(&m["transitions"], "to"))
            .collect(),
    }
}

/// The text of the section headed `heading`, up to the next heading of the same or a higher level.
fn section(heading: &str) -> &'static str {
    let start = SEAM.find(heading).unwrap_or_else(|| panic!("no {heading}"));
    let rest = &SEAM[start + heading.len()..];
    let end = rest
        .find("\n#### ")
        .or_else(|| rest.find("\n### "))
        .unwrap_or(rest.len());
    &rest[..end]
}

/// §3.16.2's mermaid diagram: `[*] --> s` entries and `a --> b` edges.
fn doc_evidence() -> (BTreeSet<String>, Edges) {
    let s = section("#### 3.16.2");
    let body = &s[s.find("```mermaid").unwrap()..];
    let body = &body[..3 + body[3..].find("```").unwrap()];
    let (mut initial, mut edges) = (BTreeSet::new(), Edges::new());
    for line in body.lines() {
        let Some((from, rest)) = line.trim().split_once(" --> ") else {
            continue;
        };
        let to = rest.split(':').next().unwrap().trim().to_owned();
        if from == "[*]" {
            initial.insert(to);
        } else {
            edges.insert((from.to_owned(), to));
        }
    }
    (initial, edges)
}

/// The backticked names in a table cell.
fn ticked(cell: &str) -> Vec<String> {
    cell.split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

/// §3.16.3's table: `(candidate)` rows are entries, rows from a named state are edges, `any` rows are not event edges.
fn doc_release() -> (BTreeSet<String>, Edges) {
    let s = section("#### 3.16.3");
    let (mut initial, mut edges) = (BTreeSet::new(), Edges::new());
    for line in s.lines().filter(|l| l.starts_with("| ")) {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        let (from, to) = (cells[1], cells[3]);
        if from == "From" || from.starts_with('-') || from == "any" {
            continue;
        }
        for t in ticked(to) {
            if from == "(candidate)" {
                initial.insert(t);
            } else {
                edges.insert((ticked(from).pop().unwrap(), t));
            }
        }
    }
    (initial, edges)
}

#[test]
fn ct_ext_09_evidence_machine_equals_the_document_and_the_json() {
    let r = rust::<EvidenceState>();
    assert_eq!(r, json("evidence"));
    let (initial, edges) = doc_evidence();
    assert_eq!((initial, edges), (r.initial, r.edges));
}

#[test]
fn ct_ext_09_release_machine_equals_the_document_and_the_json() {
    let r = rust::<ReleaseState>();
    assert_eq!(r, json("release"));
    let (initial, edges) = doc_release();
    assert_eq!((initial, edges), (r.initial, r.edges));
    // the disposition is a rule, never an event edge
    let v: Value = serde_json::from_str(JSON).unwrap();
    assert_eq!(v["machines"]["release"]["disposition"]["from"], "any");
}

/// xorshift64*, seeded: reproducible random walks without a property-test crate.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let x = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D);
        usize::try_from(x % u64::try_from(n).unwrap()).unwrap()
    }
}

/// Random walks: from a random entry, try a random target each step; a move that is not an edge is refused and the
/// state stays. Returns every move taken. Every observed move must be an edge, and every edge must be observed.
fn walks<M: StateMachine>(seed: u64) -> Vec<(M, M)> {
    let mut rng = Rng(seed);
    let mut moves = Vec::new();
    for _ in 0..2_000 {
        let mut s = M::INITIAL[rng.below(M::INITIAL.len())];
        for _ in 0..64 {
            let to = M::ALL[rng.below(M::ALL.len())];
            if s.allows(to) {
                moves.push((s, to));
                s = to;
            }
        }
    }
    let seen: Edges = moves
        .iter()
        .map(|(a, b)| (a.name().to_owned(), b.name().to_owned()))
        .collect();
    assert_eq!(
        seen,
        rust::<M>().edges,
        "{}: the walks are not vacuous",
        M::NAME
    );
    moves
}

#[test]
fn ct_ext_09_evidence_walks_keep_the_seam_s_rules() {
    use EvidenceState::*;
    for seed in [0x9E37_79B9_7F4A_7C15, 0xD1B5_4A32_D192_ED03, 7] {
        for (from, to) in walks::<EvidenceState>(seed) {
            assert_ne!(from, to, "no self edge");
            // nothing becomes clean except a pending gate's receipt: no outcome turns clean directly
            if to == Clean {
                assert_eq!(from, Pending);
            }
            // only a clean receipt expires
            if to == Expired {
                assert_eq!(from, Clean);
            }
            // every way out of an outcome other than clean is a revalidation back to pending
            if matches!(from, Malicious | Indeterminate | Error | Expired) {
                assert_eq!(to, Pending, "{from:?}");
            }
        }
    }
}

#[test]
fn ct_ext_09_release_walks_keep_the_seam_s_rules() {
    use ReleaseState::*;
    for seed in [0x9E37_79B9_7F4A_7C15, 0xD1B5_4A32_D192_ED03, 7] {
        for (from, to) in walks::<ReleaseState>(seed) {
            // a version is released only by its pending decision (or at commit, an entry)
            if to == Released {
                assert_eq!(from, Pending);
            }
            // no event returns a version to pending, and denied, indeterminate, error and expired leave only by an
            // authorised disposition, never an event (disabling never marks a version clean, MKT §7 L261)
            assert_ne!(to, Pending);
            assert!(
                !matches!(from, Denied | Indeterminate | Error | Expired),
                "{from:?}"
            );
        }
    }
}
