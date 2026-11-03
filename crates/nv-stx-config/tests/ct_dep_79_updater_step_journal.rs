//! CT-DEP-79: the core updater's step journal (SEAM-19 §3.18.3, INV-DEP-65): the `0x8042 UpdaterStep` codec against
//! the golden vectors of the independent reference `tools/fixture-ref/updater_step_ref.py`, the step table against the
//! seam document, the progress fold over journal frames and the file trust check.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_config::updater_journal::{
    Corrupt, Frame, JournalMeta, PAYLOAD_VERSION, RECORD_TYPE, Step, StepError, UpdaterProgress,
    UpdaterStepRecord, check_journal_meta, decode, encode, updater_progress,
};
use nv_stx_types::id::OperationId;

const VECTORS: &str = include_str!("vectors/updater-step-v1.txt");

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length in {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn vectors() -> Vec<(String, String, String, Vec<u8>)> {
    let v: Vec<_> = VECTORS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            assert_eq!(f.len(), 4, "vector line {l}");
            (f[0].to_owned(), f[1].to_owned(), f[2].to_owned(), hex(f[3]))
        })
        .collect();
    assert!(
        v.len() >= 30,
        "the vector file is read, never a vacuous pass"
    );
    v
}

#[test]
fn ct_dep_79_accept_vectors_round_trip() {
    let mut n = 0;
    for (kind, label, arg, bytes) in vectors() {
        if kind != "accept" {
            continue;
        }
        let r =
            decode(&bytes, PAYLOAD_VERSION).unwrap_or_else(|e| panic!("{label}: refused as {e}"));
        assert_eq!(
            u64::from(r.step.code()),
            arg.parse::<u64>().unwrap(),
            "{label}"
        );
        assert_eq!(encode(&r).unwrap(), bytes, "{label}: re-encoding differs");
        n += 1;
    }
    assert_eq!(n, 6);
}

#[test]
fn ct_dep_79_refuse_vectors_are_refused_by_class() {
    let mut n = 0;
    for (kind, label, arg, bytes) in vectors() {
        match kind.as_str() {
            "refuse" => {
                let e = decode(&bytes, PAYLOAD_VERSION).expect_err(&label);
                assert_eq!(e.class(), arg, "{label}: {e}");
            }
            "refuse-version" => {
                let v: u16 = arg.parse().unwrap();
                assert_eq!(
                    decode(&bytes, v),
                    Err(StepError::UnknownPayloadVersion(v)),
                    "{label}"
                );
            }
            _ => continue,
        }
        n += 1;
    }
    assert_eq!(n, 29);
}

fn id(b: u8) -> OperationId {
    OperationId::from_bytes([b; 16]).unwrap()
}

fn rec(upgrade: u8, request: u8, step: Step) -> UpdaterStepRecord {
    UpdaterStepRecord {
        upgrade_id: id(upgrade),
        request_id: id(request),
        step,
        to_digest: [0x77; 32],
        dep_code: (step == Step::Failed).then(|| "DEP_INSTALL_INCOMPLETE".to_owned()),
    }
}

/// `encode` refuses what `decode` refuses: dep_code on a non-failed step, none on failed, a malformed one.
#[test]
fn ct_dep_79_encode_refuses_what_decode_refuses() {
    let mut r = rec(1, 2, Step::Installed);
    r.dep_code = Some("DEP_INSTALL_INCOMPLETE".to_owned());
    assert_eq!(r.validate().unwrap_err().class(), "Rule");
    assert!(encode(&r).is_err());
    let mut f = rec(1, 2, Step::Failed);
    f.dep_code = None;
    assert!(encode(&f).is_err());
    f.dep_code = Some("DEP_bad".to_owned());
    assert!(encode(&f).is_err());
    assert!(encode(&rec(1, 2, Step::Failed)).is_ok());
}

/// The step table parsed from SEAM-19 §3.18.3 equals `Step`: the contract text, never the code.
#[test]
fn ct_dep_79_step_table_equals_the_seam_document() {
    let doc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../PLANS/architecture/seams/SEAM-19-deployment-runtime.md"
    ))
    .unwrap();
    let (start, end) = ("<!-- updater-steps:begin -->", "<!-- updater-steps:end -->");
    assert_eq!(
        (doc.matches(start).count(), doc.matches(end).count()),
        (1, 1),
        "markers"
    );
    let body = doc.split(start).nth(1).unwrap().split(end).next().unwrap();
    let rows: Vec<(u64, String)> = body
        .lines()
        .filter(|l| l.starts_with("| ") && l.as_bytes().get(2).is_some_and(u8::is_ascii_digit))
        .map(|l| {
            let c: Vec<&str> = l.split('|').map(str::trim).collect();
            (c[1].parse().unwrap(), c[2].trim_matches('`').to_owned())
        })
        .collect();
    assert_eq!(rows.len(), Step::ALL.len(), "row count");
    for (code, name) in rows {
        let s = Step::from_code(code).unwrap_or_else(|| panic!("code {code} not in Step"));
        assert_eq!(s.name(), name, "code {code}");
    }
    assert_eq!(Step::from_code(0), None);
    assert_eq!(Step::from_code(6), None);
}

/// Frames from records (encoded by the codec under test only to build inputs; the codec is proven above).
fn frames(records: &[UpdaterStepRecord]) -> Vec<Vec<u8>> {
    records.iter().map(|r| encode(r).unwrap()).collect()
}

fn fold(payloads: &[Vec<u8>], upgrade: u8) -> Result<UpdaterProgress, Corrupt> {
    let f: Vec<Frame<'_>> = payloads
        .iter()
        .map(|p| Frame::Record {
            record_type: RECORD_TYPE,
            payload_version: PAYLOAD_VERSION,
            payload: p,
        })
        .collect();
    updater_progress(&f, id(upgrade))
}

/// PRESERVE: the happy path, and every crash prefix gives its progress.
#[test]
fn ct_dep_79_progress_of_the_happy_path_and_each_crash_prefix() {
    use Step::*;
    let all = frames(&[
        rec(1, 2, Accepted),
        rec(1, 2, Installing),
        rec(1, 2, Installed),
        rec(1, 2, RestartRequested),
    ]);
    let full = fold(&all, 1).unwrap();
    assert_eq!(
        (full.last_step, full.boundary_passed, full.reached_installed),
        (Some(RestartRequested), true, true)
    );
    // crash after accepted: nothing passed
    let p = fold(&all[..1], 1).unwrap();
    assert_eq!(
        (p.last_step, p.boundary_passed, p.reached_installed),
        (Some(Accepted), false, false)
    );
    // crash after installing: the boundary is passed, the install is not known to have finished
    let p = fold(&all[..2], 1).unwrap();
    assert_eq!(
        (p.last_step, p.boundary_passed, p.reached_installed),
        (Some(Installing), true, false)
    );
    // crash after installed
    let p = fold(&all[..3], 1).unwrap();
    assert_eq!(
        (p.last_step, p.boundary_passed, p.reached_installed),
        (Some(Installed), true, true)
    );
    // an empty journal: the updater never wrote a step
    assert_eq!(fold(&[], 1).unwrap(), UpdaterProgress::default());
}

/// The values §3.18.2's R4 takes: installing-only is not installed (DEP_INSTALL_INCOMPLETE), installed is.
#[test]
fn ct_dep_79_composition_with_reconcile_inputs() {
    let installing = frames(&[rec(1, 2, Step::Accepted), rec(1, 2, Step::Installing)]);
    assert!(!fold(&installing, 1).unwrap().reached_installed);
    let installed = frames(&[rec(1, 2, Step::Installing), rec(1, 2, Step::Installed)]);
    assert!(fold(&installed, 1).unwrap().reached_installed);
    // a failed updater: its code is reported, and it never counts as installed unless installed was recorded
    let failed = frames(&[rec(1, 2, Step::Installing), rec(1, 2, Step::Failed)]);
    let p = fold(&failed, 1).unwrap();
    assert_eq!(
        (p.reached_installed, p.failed_code.as_deref()),
        (false, Some("DEP_INSTALL_INCOMPLETE"))
    );
}

/// Ignored, never corrupt: replays and other upgrades' records.
#[test]
fn ct_dep_79_replays_and_other_upgrades_are_ignored() {
    use Step::*;
    let j = frames(&[
        rec(9, 9, Accepted), // a previous upgrade's leftovers
        rec(9, 9, Installed),
        rec(1, 2, Accepted),
        rec(1, 2, Accepted), // replay
        rec(1, 2, Installing),
        rec(9, 9, Accepted), // out of order for upgrade 9, irrelevant to upgrade 1
        rec(1, 2, Installing), // replay
        rec(1, 2, Failed),
        rec(1, 2, Failed), // replay after failed
    ]);
    let p = fold(&j, 1).unwrap();
    assert_eq!(
        (p.last_step, p.boundary_passed, p.reached_installed),
        (Some(Failed), true, false)
    );
}

/// DENY: every order the rulings call corrupt.
#[test]
fn ct_dep_79_corrupt_orders_and_frames() {
    use Step::*;
    let back = frames(&[rec(1, 2, Installed), rec(1, 2, Installing)]);
    assert_eq!(fold(&back, 1), Err(Corrupt("a step out of order")));
    let skip_back = frames(&[
        rec(1, 2, Accepted),
        rec(1, 2, RestartRequested),
        rec(1, 3, Installed),
    ]);
    assert_eq!(fold(&skip_back, 1), Err(Corrupt("a step out of order")));
    // the same step again under another request_id is not a replay: steps strictly increase
    let repeated = frames(&[rec(1, 2, Installing), rec(1, 3, Installing)]);
    assert_eq!(fold(&repeated, 1), Err(Corrupt("a step out of order")));
    let after_failed = frames(&[rec(1, 2, Failed), rec(1, 2, Installed)]);
    assert_eq!(fold(&after_failed, 1), Err(Corrupt("a step after failed")));
    let mut other = rec(1, 2, Installing);
    other.to_digest = [0x66; 32];
    let digest = frames(&[rec(1, 2, Accepted), other]);
    assert_eq!(
        fold(&digest, 1),
        Err(Corrupt("to_digest changes within the upgrade"))
    );
    // a replay that names another core is corrupt, not ignored
    let mut replay = rec(1, 2, Accepted);
    replay.to_digest = [0x66; 32];
    let replayed = frames(&[rec(1, 2, Accepted), replay]);
    assert_eq!(
        fold(&replayed, 1),
        Err(Corrupt("to_digest changes within the upgrade"))
    );

    let good = encode(&rec(1, 2, Accepted)).unwrap();
    let ok = Frame::Record {
        record_type: RECORD_TYPE,
        payload_version: PAYLOAD_VERSION,
        payload: &good,
    };
    // a torn last frame is truncated (PRESERVE); a torn or bad-CRC frame before the end is corrupt (DENY)
    assert_eq!(
        updater_progress(&[ok, Frame::TornTail], id(1))
            .unwrap()
            .last_step,
        Some(Accepted)
    );
    assert_eq!(
        updater_progress(&[Frame::TornTail, ok], id(1)),
        Err(Corrupt("a torn frame before the end"))
    );
    assert_eq!(
        updater_progress(&[ok, Frame::BadCrc, ok], id(1)),
        Err(Corrupt("a frame with a bad CRC before the end"))
    );
    let misplaced = Frame::Record {
        record_type: 0x8041,
        payload_version: PAYLOAD_VERSION,
        payload: &good,
    };
    assert_eq!(
        updater_progress(&[misplaced], id(1)),
        Err(Corrupt("a frame of another record type"))
    );
    let garbage = [0xff_u8, 0x00];
    let bad = Frame::Record {
        record_type: RECORD_TYPE,
        payload_version: PAYLOAD_VERSION,
        payload: &garbage,
    };
    assert_eq!(
        updater_progress(&[bad], id(1)),
        Err(Corrupt("an undecodable record"))
    );
}

/// The file trust check: both halves.
#[test]
fn ct_dep_79_journal_trust_check() {
    let file = |uid, mode| check_journal_meta(JournalMeta { uid, mode }, false);
    let dir = |uid, mode| check_journal_meta(JournalMeta { uid, mode }, true);
    // PRESERVE: root:nvstx-agent 0640 file and 0750 directory
    assert_eq!(file(0, 0o100_640), Ok(()));
    assert_eq!(dir(0, 0o040_750), Ok(()));
    // DENY
    assert!(file(1000, 0o100_640).is_err(), "not root-owned");
    assert!(file(0, 0o100_660).is_err(), "group-writable");
    assert!(file(0, 0o100_642).is_err(), "other-writable");
    assert!(
        file(0, 0o040_750).is_err(),
        "a directory where the file belongs"
    );
    assert!(file(0, 0o120_777).is_err(), "a symlink");
    assert!(dir(0, 0o040_770).is_err(), "group-writable directory");
    assert!(
        dir(0, 0o100_640).is_err(),
        "a file where the directory belongs"
    );
}
