//! S5.4 slice 1: the verifier journal's open, append and recovery rules (module docs).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test module; SEAM-01 §3.11

use std::os::unix::fs::PermissionsExt as _;

use nv_stx_identity::revocation::Subject;

use super::*;

const TD: &str = "dev-journal";
const CL: [u8; 16] = [0xC1; 16];

/// A scratch directory removed on drop.
struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn dir(name: &str) -> Dir {
    let d = std::env::temp_dir().join(format!("nvstx-vj-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    Dir(d)
}

fn entry(id: u8, generation: u64) -> RevocationEntry {
    RevocationEntry {
        id: [id; 16],
        subject: Subject::Node {
            node_id: [0x2A; 16],
            below_key_epoch: Some(u64::from(id) + 1),
        },
        reason: 1,
        effective_generation: generation,
        effective_from_ms: generation,
        issued_by: [0x0B; 16],
    }
}

/// ALLOW: a new journal is created private; what was appended is what a reopen returns, in order.
#[test]
fn s54_appended_entries_survive_a_reopen_in_order() {
    let d = dir("roundtrip");
    let p = d.0.join("journal");
    let (mut j, got) = Journal::open(&p, TD, CL).unwrap();
    assert!(got.is_empty());
    assert_eq!(
        std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o600
    );
    j.append(&entry(1, 100)).unwrap();
    j.append(&entry(2, 200)).unwrap();
    drop(j);
    let (mut j, got) = Journal::open(&p, TD, CL).unwrap();
    assert_eq!(got, vec![entry(1, 100), entry(2, 200)]);
    // appending after a reopen continues the file
    j.append(&entry(3, 300)).unwrap();
    drop(j);
    assert_eq!(Journal::open(&p, TD, CL).unwrap().1.len(), 3);
}

/// A torn last append (cut short, or complete but not verifying, with nothing after it) is cut off at open and the
/// entries before it are kept.
#[test]
fn s54_a_torn_last_append_is_cut_off() {
    let d = dir("torn");
    let p = d.0.join("journal");
    let (mut j, _) = Journal::open(&p, TD, CL).unwrap();
    j.append(&entry(1, 100)).unwrap();
    drop(j);
    let good = std::fs::metadata(&p).unwrap().len();
    let whole = std::fs::read(&p).unwrap();
    // a second frame cut short: its first half only
    let mut torn = whole.clone();
    torn.extend_from_slice(&whole[..whole.len() / 2]);
    std::fs::write(&p, &torn).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(Journal::open(&p, TD, CL).unwrap().1, vec![entry(1, 100)]);
    assert_eq!(
        std::fs::metadata(&p).unwrap().len(),
        good,
        "the cut is on disk"
    );
    // a complete last frame whose payload does not verify
    let mut flipped = whole.clone();
    flipped.extend_from_slice(&whole);
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;
    std::fs::write(&p, &flipped).unwrap();
    assert_eq!(Journal::open(&p, TD, CL).unwrap().1, vec![entry(1, 100)]);
    // zero-filled bytes past the end (an extended but unwritten tail)
    let mut zeros = whole.clone();
    zeros.extend_from_slice(&[0u8; 37]);
    std::fs::write(&p, &zeros).unwrap();
    assert_eq!(Journal::open(&p, TD, CL).unwrap().1, vec![entry(1, 100)]);
}

/// DENY: damage before a verifying record is never repaired by cutting (an acknowledged entry would be lost): the
/// start is refused. So are records of another trust domain or cluster.
#[test]
fn s54_damage_before_a_good_record_or_a_foreign_record_refuses_the_start() {
    let d = dir("damage");
    let p = d.0.join("journal");
    let (mut j, _) = Journal::open(&p, TD, CL).unwrap();
    j.append(&entry(1, 100)).unwrap();
    j.append(&entry(2, 200)).unwrap();
    drop(j);
    let whole = std::fs::read(&p).unwrap();
    let mut bad = whole.clone();
    bad[HEADER_LEN + 3] ^= 0x40; // inside the first payload
    std::fs::write(&p, &bad).unwrap();
    assert!(matches!(
        Journal::open(&p, TD, CL),
        Err(JournalError::Damaged(_))
    ));
    assert_eq!(std::fs::read(&p).unwrap(), bad, "nothing was cut");
    std::fs::write(&p, &whole).unwrap();
    assert!(matches!(
        Journal::open(&p, "dev-other", CL),
        Err(JournalError::Damaged(_))
    ));
    assert!(matches!(
        Journal::open(&p, TD, [0xC2; 16]),
        Err(JournalError::Damaged(_))
    ));
    // PRESERVE: the same file still opens for its own domain and cluster
    assert_eq!(Journal::open(&p, TD, CL).unwrap().1.len(), 2);
}

/// DENY (SEAM-13 INV-ID-58): a journal readable by others, or not a regular file, is refused.
#[test]
fn s54_a_journal_that_is_not_private_is_refused() {
    let d = dir("private");
    let p = d.0.join("journal");
    drop(Journal::open(&p, TD, CL).unwrap());
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        Journal::open(&p, TD, CL),
        Err(JournalError::NotPrivate(_))
    ));
    let link = d.0.join("link");
    std::os::unix::fs::symlink(&p, &link).unwrap();
    assert!(matches!(
        Journal::open(&link, TD, CL),
        Err(JournalError::NotPrivate(_))
    ));
}

/// A poisoned journal (an earlier append failed) refuses every later append.
#[test]
fn s54_a_poisoned_journal_refuses_appends() {
    let d = dir("poison");
    let p = d.0.join("journal");
    let (mut j, _) = Journal::open(&p, TD, CL).unwrap();
    j.poisoned = true;
    assert_eq!(j.append(&entry(1, 100)), Err(JournalError::Poisoned));
    drop(j);
    assert!(Journal::open(&p, TD, CL).unwrap().1.is_empty());
}
