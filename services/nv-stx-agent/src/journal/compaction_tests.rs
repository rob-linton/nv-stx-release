//! CT-DEP-10 (compaction) and CT-DEP-86 (folding) at the store (SEAM-19 0.44; plan §8.10.8, §8.19.5-§8.19.8).
//!
//! Oracles: the pre-compaction `frames()` written by the append path (never by compaction); the frozen 0.43 reader
//! (`old_reader`); frames built field by field with `Frame::encode` for forged states. Every DENY compares both
//! directories byte for byte before and after.
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_journal::frame::{Decoded, FLAG_SNAPSHOT, FLAG_TOMBSTONE, decode as decode_frame};
use nv_stx_journal::tombstone::{self, Tombstone};

use super::failpoint::{self, Fault};
use super::tests::{restream, tier_event};
use super::*;
use crate::journal::fold::{self, FoldError, FoldKey, FoldOwner};
use crate::journal::layout::{self, Rule, audit_name, log_name, marker_tmp_name, snapshot_name};
use crate::journal::old_reader::{Old, assert_old_safe, open043};

const NODE: [u8; 16] = [7; 16];
/// Small segments: a fixture spans several `log-` files.
const SEG: u64 = 700;
const TOMBSTONE: u16 = tombstone::RECORD_TYPE;

type Rec = (u16, u16, Vec<u8>);
type Val = (u16, u16, u64, Vec<u8>);

// ---- directories ----

struct Dirs {
    j: PathBuf,
    a: PathBuf,
}
impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.j);
        let _ = fs::remove_dir_all(&self.a);
    }
}
fn dirs(tag: &str) -> Dirs {
    static N: AtomicU32 = AtomicU32::new(0);
    let p = super::tests::scratch_root().join(format!(
        "nvstx-compact-{}-{}-{tag}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&p);
    let a = audit_dir_of(&p);
    let _ = fs::remove_dir_all(&a);
    Dirs { j: p, a }
}
fn open(d: &Dirs) -> Store {
    let mut s = Store::open_settled(&d.j, NODE).unwrap();
    s.set_segment_max(SEG);
    s
}
fn open_with(d: &Dirs, b: Budgets) -> Store {
    let mut s = Store::open_settled_with(&d.j, NODE, b).unwrap();
    s.set_segment_max(SEG);
    s
}
/// Every file of both directories (`j/<name>`, `a/<name>`) with its bytes, the lock file aside.
fn files(d: &Dirs) -> Vec<(String, Vec<u8>)> {
    let mut v = Vec::new();
    for (tag, dir) in [("j", &d.j), ("a", &d.a)] {
        let Ok(rd) = fs::read_dir(dir) else { continue };
        for e in rd {
            let p = e.unwrap().path();
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            if name != "journal.lock" {
                v.push((format!("{tag}/{name}"), fs::read(&p).unwrap()));
            }
        }
    }
    v.sort();
    v
}
fn names(d: &Dirs) -> Vec<String> {
    files(d).into_iter().map(|(n, _)| n).collect()
}
fn copy_dirs(from: &Dirs, tag: &str) -> Dirs {
    let to = dirs(tag);
    fs::create_dir_all(&to.j).unwrap();
    for (n, b) in files(from) {
        let (dir, name) = n.split_at(2);
        let target = if dir == "j/" { &to.j } else { &to.a };
        fs::create_dir_all(target).unwrap();
        fs::write(target.join(name), b).unwrap();
    }
    to
}
fn log_seqs(d: &Dirs) -> Vec<u64> {
    let mut v: Vec<u64> = names(d)
        .iter()
        .filter_map(|n| n.strip_prefix("j/log-")?.strip_suffix(".nvj"))
        .map(|h| u64::from_str_radix(h, 16).unwrap())
        .collect();
    v.sort_unstable();
    v
}
fn snapshot_seqs(d: &Dirs) -> Vec<u64> {
    let mut v: Vec<u64> = names(d)
        .iter()
        .filter_map(|n| n.strip_prefix("j/snapshot-")?.strip_suffix(".nvj"))
        .map(|h| u64::from_str_radix(h, 16).unwrap())
        .collect();
    v.sort_unstable();
    v
}
fn audit_seqs(d: &Dirs) -> Vec<u64> {
    let mut v: Vec<u64> = names(d)
        .iter()
        .filter_map(|n| n.strip_prefix("a/audit-")?.strip_suffix(".nvj"))
        .map(|h| u64::from_str_radix(h, 16).unwrap())
        .collect();
    v.sort_unstable();
    v
}

// ---- frames on disk ----

fn read_frames(path: &Path) -> Vec<Frame> {
    let b = fs::read(path).unwrap();
    let mut off = 0;
    let mut v = Vec::new();
    while off < b.len() {
        match decode_frame(&b[off..]) {
            Decoded::Ok(f, n) => {
                v.push(f);
                off += n;
            }
            other => panic!("harness: {path:?} at {off}: {other:?}"),
        }
    }
    v
}
fn write_frames(path: &Path, frames: &[Frame]) {
    let b: Vec<u8> = frames.iter().flat_map(|f| f.encode().unwrap()).collect();
    fs::write(path, b).unwrap();
}
/// Rewrites a file's frames (CRCs recomputed: a forged, CRC-valid state).
fn forge(path: &Path, f: impl FnOnce(&mut Vec<Frame>)) {
    let mut v = read_frames(path);
    f(&mut v);
    write_frames(path, &v);
}
fn append_raw(path: &Path, frames: &[Frame]) {
    let b: Vec<u8> = frames.iter().flat_map(|f| f.encode().unwrap()).collect();
    let mut file = OpenOptions::new().append(true).open(path).unwrap();
    file.write_all(&b).unwrap();
}
fn header(seq: u64, flags: u16) -> Frame {
    Frame {
        flags,
        seq,
        record_type: JOURNAL_HEADER,
        payload_version: 1,
        payload: header_payload(&NODE, seq),
    }
}
fn one(seq: u64, rec: &Rec) -> Frame {
    let mut flags = FLAG_BATCH_START | FLAG_BATCH_END;
    if rec.0 == AUDIT_RECORD {
        flags |= FLAG_AUDIT;
    }
    Frame {
        flags,
        seq,
        record_type: rec.0,
        payload_version: rec.1,
        payload: rec.2.clone(),
    }
}

// ---- records and fixtures ----

/// A floors-like state record of key `key` (fake payload: the store never decodes it).
fn st(key: u8, n: u8) -> Rec {
    (0x8013, 1, vec![key, n, 0x5A, 0x5A])
}
fn ev(n: u8) -> Rec {
    (0x8050, 1, vec![n; 6])
}
fn aud(n: u8) -> Rec {
    (AUDIT_RECORD, 1, vec![n; 9])
}

/// `rounds` rounds of mixed batches: a state + event + audit mutation, a `0x0061` Keep frame, every other round a
/// teardown (with its own audit), and once a one-frame audit event outside a mutation.
fn fixture(s: &mut Store, rounds: u8, base: u8) {
    for r in 0..rounds {
        let n = base.wrapping_add(r);
        s.append_batch(&[st(r % 3, n), ev(n), aud(n)]).unwrap();
        s.append_batch(&[(0x0061, 1, vec![n; 5])]).unwrap();
        if r % 2 == 0 {
            s.append::<Teardown>(&[(0x8021, 1, vec![n; 4]), aud(n.wrapping_add(100))])
                .unwrap();
        }
        if r == 1 {
            let e = restream("kind-local-only-refused", NODE, StreamKind::J1);
            s.append_audit_event(&e).unwrap();
        }
    }
}

/// A journal of several segments built by [`fixture`]; returns the store's frames.
fn build(d: &Dirs, rounds: u8) -> Vec<Frame> {
    let mut s = open(d);
    fixture(&mut s, rounds, 0);
    let pre = s.frames().to_vec();
    assert!(log_seqs(d).len() >= 3, "harness: several segments");
    pre
}

/// The state frames (no header, audit or tombstone) as (type, version, seq, payload).
fn state_of(frames: &[Frame]) -> Vec<Val> {
    frames
        .iter()
        .filter(|f| ![JOURNAL_HEADER, AUDIT_RECORD, TOMBSTONE].contains(&f.record_type))
        .map(|f| (f.record_type, f.payload_version, f.seq, f.payload.clone()))
        .collect()
}
fn audit_in(frames: &[Frame]) -> Vec<Frame> {
    frames
        .iter()
        .filter(|f| f.record_type == AUDIT_RECORD)
        .cloned()
        .collect()
}
/// Every audit record the store holds: the moved ones (re-read from disk) and the live ones, by seq.
fn audit_of(s: &Store) -> Vec<Frame> {
    let mut v: Vec<Frame> = s.audit_frames().map(Result::unwrap).collect();
    v.extend(audit_in(s.frames()));
    v.sort_by_key(|f| f.seq);
    v
}
/// The fold-invariant values under [`LAST`]: the last `0x8013` (seq, payload) per key, and every other state frame.
type Values = (BTreeMap<u8, (u64, Vec<u8>)>, Vec<Val>);
/// A forgery applied to one file's decoded frames.
type Forge = Box<dyn Fn(&mut Vec<Frame>)>;

/// The fold-invariant values under [`LAST`]: the last `0x8013` payload per key, and every other state frame.
fn values(frames: &[Frame]) -> Values {
    let mut last = BTreeMap::new();
    let mut rest = Vec::new();
    for v in state_of(frames) {
        if v.0 == 0x8013 {
            last.insert(v.3[0], (v.2, v.3.clone()));
        } else {
            rest.push(v);
        }
    }
    (last, rest)
}

// ---- owners ----

/// A store-level owner: keys a claimed type by its first payload byte, drops every superseded frame.
struct Last(&'static [u16]);
impl FoldOwner for Last {
    fn record_types(&self) -> &'static [u16] {
        self.0
    }
    fn key(&self, f: &Frame) -> Result<Option<FoldKey>, FoldError> {
        let k = f
            .payload
            .first()
            .ok_or(FoldError::Undecodable("empty payload"))?;
        Ok(Some(FoldKey(vec![*k])))
    }
    fn may_drop(&self, _: &Frame, _: &Frame) -> Result<bool, FoldError> {
        Ok(true)
    }
    fn check(&self, _: &[&Frame], _: &[&Frame]) -> Result<(), FoldError> {
        Ok(())
    }
}
const LAST: Last = Last(&[0x8013]);

/// An owner that refuses in one of its methods.
struct Refuses(u8);
impl FoldOwner for Refuses {
    fn record_types(&self) -> &'static [u16] {
        &[0x8013]
    }
    fn key(&self, f: &Frame) -> Result<Option<FoldKey>, FoldError> {
        if self.0 == 0 {
            return Err(FoldError::Undecodable("refused key"));
        }
        LAST.key(f)
    }
    fn may_drop(&self, _: &Frame, _: &Frame) -> Result<bool, FoldError> {
        if self.0 == 1 {
            return Err(FoldError::Refused("refused may_drop"));
        }
        Ok(true)
    }
    fn check(&self, _: &[&Frame], _: &[&Frame]) -> Result<(), FoldError> {
        if self.0 == 2 {
            return Err(FoldError::Refused("refused check"));
        }
        Ok(())
    }
}

/// The marker segment's first two frames.
fn marker_of(d: &Dirs, s: u64) -> (Frame, Frame) {
    let v = read_frames(&d.j.join(log_name(s + 1)));
    (v[0].clone(), v[1].clone())
}

/// The snapshot `compact(&[])` must write for `pre` (every frame covered): written here field by field from the
/// pre-compaction frames: header seq S (flags bit0), every state frame with flags exactly bit0, and one `0x8001` run
/// over the covered headers (flags bit0|bit2, seq = its last), in seq order.
fn verbatim_snapshot(pre: &[Frame]) -> Vec<u8> {
    let s = pre.last().unwrap().seq;
    let headers: Vec<u64> = pre
        .iter()
        .filter(|f| f.record_type == JOURNAL_HEADER)
        .map(|f| f.seq)
        .collect();
    let run = Tombstone {
        family: JOURNAL_HEADER,
        first_seq: headers[0],
        last_seq: *headers.last().unwrap(),
        dropped: headers.len() as u64,
    };
    let mut body: Vec<Frame> = pre
        .iter()
        .filter(|f| f.record_type != JOURNAL_HEADER && f.record_type != AUDIT_RECORD)
        .map(|f| Frame {
            flags: FLAG_SNAPSHOT,
            ..f.clone()
        })
        .collect();
    body.push(Frame {
        flags: FLAG_SNAPSHOT | FLAG_TOMBSTONE,
        seq: run.last_seq,
        record_type: TOMBSTONE,
        payload_version: 1,
        payload: tombstone::encode(&run),
    });
    body.sort_by_key(|f| f.seq);
    let mut out = header(s, FLAG_SNAPSHOT).encode().unwrap();
    for f in body {
        out.extend(f.encode().unwrap());
    }
    out
}

/// Opens `d` and asserts it is read-only and both directories are byte-unchanged.
fn assert_read_only_unchanged(d: &Dirs, what: &str) -> Option<ReadOnlyReason> {
    let before = files(d);
    let s = Store::open_settled(&d.j, NODE).unwrap();
    let why = s.read_only().cloned();
    assert!(why.is_some(), "{what}: read-only");
    drop(s);
    assert_eq!(files(d), before, "{what}: nothing written or deleted");
    why
}

// ---- the crash matrix machinery ----

/// The state left by a crash before the `nth` (0-based) step labelled `label` of a compaction of a copy of `template`.
fn crash_before(
    template: &Dirs,
    owners: &[&dyn FoldOwner],
    label: &str,
    nth: usize,
    tag: &str,
) -> Dirs {
    let mut seen = 0;
    for k in 1..400u64 {
        let d = copy_dirs(template, &format!("{tag}-{k}"));
        let mut s = open(&d);
        failpoint::arm(k);
        let r = s.compact(owners);
        let labels = failpoint::labels();
        failpoint::arm(0);
        drop(s);
        assert!(
            labels.len() as u64 >= k,
            "harness: no step {label} #{nth} (ran {labels:?}, {r:?})"
        );
        if labels[k as usize - 1] == label {
            if seen == nth {
                return d;
            }
            seen += 1;
        }
    }
    panic!("harness: no step {label}");
}

/// Every crash state of one compaction of a copy of `template`, with the step it stopped before.
fn crash_states(template: &Dirs, owners: &[&dyn FoldOwner], tag: &str) -> Vec<(String, Dirs)> {
    let mut out = Vec::new();
    for k in 1..400u64 {
        let d = copy_dirs(template, &format!("{tag}-{k}"));
        let mut s = open(&d);
        failpoint::arm(k);
        let r = s.compact(owners);
        let labels = failpoint::labels();
        failpoint::arm(0);
        drop(s);
        if (labels.len() as u64) < k {
            assert!(
                matches!(r, Ok(Some(_))),
                "harness: the uncrashed compaction completes: {r:?}"
            );
            break;
        }
        assert!(r.is_err(), "a crash before step {k} stops the run: {r:?}");
        out.push((format!("{k}:{}", labels[k as usize - 1]), d));
    }
    assert!(
        out.len() >= 15,
        "harness: the compaction ticks through every step ({} steps)",
        out.len()
    );
    out
}

/// One crash state: exactly one open rule holds and it is not rule 5; the 0.43 reader is safe; every crash of the
/// open's own recovery steps reopens safely; the reopen is read-write with `want`'s values and audit records.
fn check_state(
    label: &str,
    d: &Dirs,
    old_pre: &[Frame],
    want: &Values,
    want_audit: &[Frame],
) -> Rule {
    let held = layout::rules_holding(&d.j, &d.a).unwrap();
    assert_eq!(
        held.len(),
        1,
        "{label}: exactly one open rule holds: {held:?}"
    );
    assert_ne!(
        held[0],
        Rule::Five,
        "{label}: a crash state is never rule 5"
    );
    assert_old_safe(&d.j, old_pre, label);
    for j in 1..100u64 {
        let e = copy_dirs(d, "open-crash");
        failpoint::arm(j);
        let r = Store::open_settled(&e.j, NODE);
        let ticked = failpoint::labels();
        failpoint::arm(0);
        let crashed = ticked.len() as u64 >= j;
        if !crashed {
            assert!(r.is_ok(), "{label}: the uncrashed open succeeds");
            break;
        }
        assert!(
            r.is_err(),
            "{label}: an open crashed before {} fails",
            ticked[j as usize - 1]
        );
        drop(r);
        let what = format!("{label} / open crash before {}", ticked[j as usize - 1]);
        let held = layout::rules_holding(&e.j, &e.a).unwrap();
        assert_eq!(held.len(), 1, "{what}: exactly one rule: {held:?}");
        assert_ne!(held[0], Rule::Five, "{what}");
        assert_old_safe(&e.j, old_pre, &what);
        let s = Store::open_settled(&e.j, NODE).unwrap();
        assert_eq!(s.read_only(), None, "{what}");
        assert_eq!(values(s.frames()), *want, "{what}: values");
        assert_eq!(audit_of(&s), want_audit, "{what}: audit records");
    }
    let s = Store::open_settled(&d.j, NODE).unwrap();
    assert_eq!(s.read_only(), None, "{label}: reopens read-write");
    assert_eq!(
        s.open_rule(),
        held[0],
        "{label}: the open took the classified rule"
    );
    assert_eq!(values(s.frames()), *want, "{label}: every value equal");
    assert_eq!(
        audit_of(&s),
        want_audit,
        "{label}: every audit record equal"
    );
    held[0]
}

// ======================================================================================================== tests ====

/// T1/V9 PRESERVE/V10 (CT-DEP-10, CT-DEP-86). `compact(&[])` writes `snapshot-S` byte-equal to the verbatim snapshot
/// built from the pre-compaction frames, `audit-S` holding the covered `0x0100` frames byte-equal, the marker segment
/// `log-<S+1>` (header S+1, marker S+2 {0x8002, 1, S, Σdropped}), and unlinks every covered `log-`. Values, audit
/// records and `audit_used` are unchanged; the journal share is the snapshot and the marker segment; the next append
/// is S+3; a reopen takes rule 1 and is equal; a second `compact()` with nothing closed writes nothing; the 0.43
/// reader opens the result read-only.
#[test]
fn ct_dep_10_compaction_moves_audit_and_keeps_every_seq() {
    let d = dirs("basic");
    let mut s = open(&d);
    fixture(&mut s, 8, 0);
    let pre = s.frames().to_vec();
    let pre_usage = s.usage();
    let covered = log_seqs(&d);
    assert!(covered.len() >= 3, "harness: segments {covered:?}");
    let big_s = pre.last().unwrap().seq;
    assert!(s.compaction_due());
    let r = s.compact(&[]).unwrap().expect("compacted");
    assert_eq!(r.snapshot_seq, big_s);
    assert_eq!(r.dropped, covered.len() as u64, "the covered headers");
    assert_eq!(r.moved, audit_in(&pre).len() as u64);
    assert_eq!(s.snapshot_seq(), big_s);
    assert_eq!(snapshot_seqs(&d), vec![big_s]);
    assert_eq!(audit_seqs(&d), vec![big_s]);
    assert_eq!(log_seqs(&d), vec![big_s + 1], "every covered log- is gone");
    assert_eq!(
        fs::read(d.j.join(snapshot_name(big_s))).unwrap(),
        verbatim_snapshot(&pre),
        "V9: compact(&[]) is the verbatim snapshot"
    );
    assert_eq!(
        read_frames(&d.a.join(audit_name(big_s))),
        audit_in(&pre),
        "audit- holds the covered 0x0100 frames, flags included"
    );
    let (h, m) = marker_of(&d, big_s);
    assert_eq!(h, header(big_s + 1, 0));
    assert_eq!(
        (m.seq, m.flags, m.record_type, m.payload_version),
        (big_s + 2, 0, TOMBSTONE, 1)
    );
    assert_eq!(
        tombstone::decode(&m.payload),
        Ok(Tombstone {
            family: TOMBSTONE,
            first_seq: 1,
            last_seq: big_s,
            dropped: r.dropped
        })
    );
    assert_eq!(state_of(s.frames()), state_of(&pre));
    assert_eq!(audit_of(&s), audit_in(&pre));
    assert!(
        s.frames()
            .iter()
            .all(|f| f.record_type != TOMBSTONE && f.flags & FLAG_TOMBSTONE == 0),
        "V10: tombstones and the marker are hidden from frames()"
    );
    assert_eq!(
        s.tombstones(),
        &[Tombstone {
            family: JOURNAL_HEADER,
            first_seq: 1,
            last_seq: *pre
                .iter()
                .filter(|f| f.record_type == JOURNAL_HEADER)
                .map(|f| f.seq)
                .collect::<Vec<_>>()
                .last()
                .unwrap(),
            dropped: covered.len() as u64
        }]
    );
    let u = s.usage();
    assert_eq!(
        u.audit_used, pre_usage.audit_used,
        "moving audit frees no audit share"
    );
    let file_len = |p: PathBuf| fs::metadata(p).unwrap().len();
    assert_eq!(
        u.journal_used,
        file_len(d.j.join(snapshot_name(big_s))) + file_len(d.j.join(log_name(big_s + 1)))
    );
    // a second compaction with nothing closed writes nothing
    let before = files(&d);
    assert_eq!(s.compact(&[]).unwrap(), None);
    assert_eq!(files(&d), before);
    assert_eq!(
        open043(&d.j),
        Old::ReadOnly,
        "V12: the 0.43 reader fails closed"
    );
    assert_eq!(s.append_batch(&[st(9, 9)]).unwrap(), big_s + 3);
    let frames = s.frames().to_vec();
    let usage = s.usage();
    drop(s);
    let s = Store::open_settled(&d.j, NODE).unwrap();
    assert_eq!((s.read_only(), s.open_rule()), (None, Rule::One));
    assert_eq!(s.frames(), frames.as_slice());
    assert_eq!(s.usage(), usage);
    assert_eq!(audit_of(&s), audit_in(&pre));
}

/// V2 (CT-DEP-86, MED-1, H2, L1). DENY: an owner claiming any never-fold or Keep type (G3, 12 types) or `0x0100`
/// (G5) is refused, nothing written, writable. PRESERVE: on three segments with two or more instances of each never-fold
/// and Keep type, every instance is kept verbatim while `0x8013` folds to its last frame per key.
#[test]
fn ct_dep_86_event_records_never_fold() {
    const REFUSED: [u16; 13] = [
        0x8050, 0x8020, 0x8012, 0x80A2, 0x8001, 0x8021, 0x8011, 0x0061, 0x8032, 0x0040, 0x0042,
        0x8002, 0x0100,
    ];
    let d = dirs("never-fold");
    let mut s = open(&d);
    for r in 0..4u8 {
        for ty in [
            0x8050u16, 0x8020, 0x8012, 0x80A2, 0x8021, 0x8011, 0x0061, 0x8032, 0x0040, 0x0042,
        ] {
            s.append_batch(&[(ty, 1, vec![r, 1, 2]), st(r % 2, r)])
                .unwrap();
        }
        s.append_batch(&[aud(r), st(r % 2, r + 10)]).unwrap();
    }
    assert!(log_seqs(&d).len() >= 3, "harness: segments");
    let pre = s.frames().to_vec();
    for ty in REFUSED {
        let types: &'static [u16] = Box::leak(Box::new([ty]));
        let before = files(&d);
        let e = s.compact(&[&Last(types)]);
        assert!(matches!(e, Err(PersistError::Invalid)), "{ty:#06x}: {e:?}");
        assert_eq!(files(&d), before, "{ty:#06x}: nothing written");
        assert_eq!(s.read_only(), None, "{ty:#06x}: writable");
    }
    let r = s.compact(&[&LAST]).unwrap().expect("compacted");
    let after = state_of(s.frames());
    let mut want: Vec<Val> = state_of(&pre)
        .into_iter()
        .filter(|v| v.0 != 0x8013)
        .collect();
    let (last, _) = values(&pre);
    want.extend(last.values().map(|(seq, p)| (0x8013, 1, *seq, p.clone())));
    want.sort_by_key(|v| v.2);
    assert_eq!(
        after, want,
        "never-fold and Keep frames verbatim, 0x8013 folded"
    );
    let dropped_8013 = state_of(&pre).iter().filter(|v| v.0 == 0x8013).count() - last.len();
    assert!(dropped_8013 > 0, "harness: a non-zero fold");
    assert!(
        s.tombstones()
            .iter()
            .any(|t| t.family == 0x8013 && t.dropped == dropped_8013 as u64)
    );
    assert_eq!(r.snapshot_seq, pre.last().unwrap().seq);
}

/// V9 (CT-DEP-86, MED-1). DENY: duplicate owners of one type, an owner of `0x8021` beside `0x8013`, and owners whose
/// `key`, `may_drop` or `check` refuse are each refused, nothing written, writable. The post-condition, run alone,
/// refuses a drop set holding a never-fold frame, an audit frame, a key's max-seq frame or a seq outside the base, and
/// accepts the plan's own drops.
#[test]
fn ct_dep_86_owner_contract_fails_closed() {
    let d = dirs("owners");
    let pre = build(&d, 6);
    let mut s = open(&d);
    let both = Last(&[0x8013, 0x8021]);
    let (r0, r1, r2) = (Refuses(0), Refuses(1), Refuses(2));
    let cases: [(&str, Vec<&dyn FoldOwner>); 5] = [
        ("duplicate owners", vec![&LAST as &dyn FoldOwner, &LAST]),
        ("an owner of 0x8021", vec![&both as &dyn FoldOwner]),
        ("key refuses", vec![&r0 as &dyn FoldOwner]),
        ("may_drop refuses", vec![&r1 as &dyn FoldOwner]),
        ("check refuses", vec![&r2 as &dyn FoldOwner]),
    ];
    for (what, owners) in cases {
        let before = files(&d);
        let e = s.compact(&owners);
        assert!(matches!(e, Err(PersistError::Invalid)), "{what}: {e:?}");
        assert_eq!(files(&d), before, "{what}: nothing written");
        assert_eq!(s.read_only(), None, "{what}");
    }
    let base: Vec<Frame> = pre
        .iter()
        .filter(|f| f.record_type != JOURNAL_HEADER && f.record_type != AUDIT_RECORD)
        .cloned()
        .collect();
    let owners: [&dyn FoldOwner; 1] = [&LAST];
    let seq_of = |ty: u16, key: Option<u8>, max: bool| {
        let it = base
            .iter()
            .filter(|f| f.record_type == ty && key.is_none_or(|k| f.payload[0] == k))
            .map(|f| f.seq);
        if max {
            it.max().unwrap()
        } else {
            it.min().unwrap()
        }
    };
    let set = |v: &[(u64, u16)]| v.iter().copied().collect::<BTreeSet<_>>();
    let audit_seq = audit_in(&pre)[0].seq;
    for (what, drop_set) in [
        (
            "a never-fold 0x8050",
            set(&[(seq_of(0x8050, None, false), 0x8050)]),
        ),
        ("an audit frame", set(&[(audit_seq, AUDIT_RECORD)])),
        (
            "a key's max-seq frame",
            set(&[(seq_of(0x8013, Some(0), true), 0x8013)]),
        ),
        ("a seq outside the base", set(&[(9_999, 0x8013)])),
    ] {
        assert!(
            fold::postcondition(&base, &owners, &drop_set).is_err(),
            "post-condition refuses {what}"
        );
    }
    let plan = fold::plan(&base, &owners).unwrap();
    assert!(!plan.dropped.is_empty(), "harness: the plan drops");
    assert_eq!(fold::postcondition(&base, &owners, &plan.dropped), Ok(()));
    assert!(
        plan.dropped
            .contains(&(seq_of(0x8013, Some(0), false), 0x8013))
    );
}

/// V11 (M3): frames are grouped by (record type, key). An owner of two types with one constant key keeps the last
/// frame of each type; a key-only grouping would drop the last `0x8013` beside a later `0x8060`.
#[test]
fn ct_dep_86_groups_are_per_record_type() {
    struct Const;
    impl FoldOwner for Const {
        fn record_types(&self) -> &'static [u16] {
            &[0x8013, 0x8060]
        }
        fn key(&self, _: &Frame) -> Result<Option<FoldKey>, FoldError> {
            Ok(Some(FoldKey(vec![0])))
        }
        fn may_drop(&self, _: &Frame, _: &Frame) -> Result<bool, FoldError> {
            Ok(true)
        }
        fn check(&self, _: &[&Frame], _: &[&Frame]) -> Result<(), FoldError> {
            Ok(())
        }
    }
    let d = dirs("per-type");
    let mut s = open(&d);
    for n in 0..5u8 {
        s.append_batch(&[st(1, n)]).unwrap();
    }
    for n in 0..5u8 {
        s.append_batch(&[(0x8060, 1, vec![2, n])]).unwrap();
    }
    let pre = s.frames().to_vec();
    s.compact(&[&Const]).unwrap().expect("compacted");
    let last_of = |ty: u16| state_of(&pre).into_iter().rfind(|v| v.0 == ty).unwrap();
    assert_eq!(state_of(s.frames()), vec![last_of(0x8013), last_of(0x8060)]);
}

/// V10 (MED-5, M4, F6). DENY, each on a compacted journal and each read-only with both directories unchanged: bit2 on
/// a kept snapshot frame; a `0x8002` run without bit2; a bit2 frame appended to `log-`; a bit2 frame in `audit-`.
/// PRESERVE: the intact journal opens read-write with the tombstones hidden.
#[test]
fn ct_dep_86_tombstone_type_rules() {
    let d = dirs("tomb");
    build(&d, 6);
    let mut s = open(&d);
    let big_s = s.compact(&[]).unwrap().unwrap().snapshot_seq;
    drop(s);
    let snap = d.j.join(snapshot_name(big_s));
    let audit = d.a.join(audit_name(big_s));
    let marker = d.j.join(log_name(big_s + 1));
    let cases: [(&str, &Path, Forge); 4] = [
        (
            "bit2 on a kept frame",
            &snap,
            Box::new(|v: &mut Vec<Frame>| v[1].flags |= FLAG_TOMBSTONE),
        ),
        (
            "0x8002 without bit2",
            &snap,
            Box::new(|v: &mut Vec<Frame>| {
                let t = v.iter_mut().find(|f| f.record_type == TOMBSTONE).unwrap();
                t.flags = FLAG_SNAPSHOT;
            }),
        ),
        (
            "bit2 in log-",
            &marker,
            Box::new(move |v: &mut Vec<Frame>| {
                v.push(Frame {
                    flags: FLAG_TOMBSTONE | FLAG_BATCH_START | FLAG_BATCH_END,
                    seq: big_s + 3,
                    record_type: 0x8013,
                    payload_version: 1,
                    payload: vec![1],
                });
            }),
        ),
        (
            "bit2 in audit-",
            &audit,
            Box::new(|v: &mut Vec<Frame>| v[0].flags |= FLAG_TOMBSTONE),
        ),
    ];
    for (what, path, f) in cases {
        let e = copy_dirs(&d, "tomb-forged");
        let p = e.j.join(path.file_name().unwrap());
        let p = if p.exists() {
            p
        } else {
            e.a.join(path.file_name().unwrap())
        };
        forge(&p, |v| f(v));
        assert_read_only_unchanged(&e, what);
    }
    let s = Store::open_settled(&d.j, NODE).unwrap();
    assert_eq!(s.read_only(), None);
    assert!(s.frames().iter().all(|f| f.record_type != TOMBSTONE));
    assert!(!s.tombstones().is_empty());
}

/// V8 `ct_dep_85_audit_status_never_ok_at_a_floor` (Q-E4). DENY: an exporter at `mutation-floor` is
/// `FullExportPending`, never `Ok`. PRESERVE: an exporter at `warn` is `Ok`; none at the floor is `FullNoExporter`.
#[test]
fn ct_dep_85_audit_status_never_ok_at_a_floor() {
    let b = Budgets {
        journal: 64 << 10,
        audit: 1000,
        reserve: 500,
    };
    let at = |used: usize, exporter: Option<bool>| {
        let d = dirs("qe4");
        let mut s = open_with(&d, b);
        s.append_batch(&[(AUDIT_RECORD, 1, vec![1; used - HEADER_LEN])])
            .unwrap();
        EXPORTER_OVERRIDE.with(|o| o.set(exporter));
        let st = s.audit_status();
        EXPORTER_OVERRIDE.with(|o| o.set(None));
        (s.audit_tier(), st)
    };
    assert_eq!(
        at(900, Some(true)),
        (
            ReserveTier::MutationFloor,
            AuditShareStatus::FullExportPending
        )
    );
    assert_eq!(
        AuditShareStatus::FullExportPending.reason(),
        Some(AUDIT_FULL_EXPORT_PENDING_REASON)
    );
    assert_eq!(
        at(1000, Some(true)),
        (
            ReserveTier::RecoveryFloor,
            AuditShareStatus::FullExportPending
        )
    );
    assert_eq!(
        at(800, Some(true)),
        (ReserveTier::Warn, AuditShareStatus::Ok)
    );
    assert_eq!(
        at(900, Some(false)),
        (ReserveTier::MutationFloor, AuditShareStatus::FullNoExporter)
    );
}

/// W1 (D6). DENY: at `recovery-floor` an Ordinary batch is `AuditReserveFull`. PRESERVE: `compact()` commits there,
/// and `audit_used`, the tier and the status are unchanged after it and after a reopen.
#[test]
fn ct_dep_10_compaction_is_reserve_relief() {
    let b = Budgets {
        journal: 64 << 10,
        audit: 1000,
        reserve: 500,
    };
    let d = dirs("relief");
    let mut s = open_with(&d, b);
    for n in 0..20u8 {
        s.append_batch(&[st(n % 2, n), ev(n)]).unwrap();
    }
    s.append_batch(&[(AUDIT_RECORD, 1, vec![1; 1000 - HEADER_LEN])])
        .unwrap();
    assert_eq!(s.audit_tier(), ReserveTier::RecoveryFloor, "harness: floor");
    assert!(matches!(
        s.append_batch(&[st(1, 1)]),
        Err(PersistError::AuditReserveFull)
    ));
    let (used, tier, status) = (s.usage().audit_used, s.audit_tier(), s.audit_status());
    s.compact(&[&LAST])
        .unwrap()
        .expect("compacted at recovery-floor");
    assert_eq!(
        (s.usage().audit_used, s.audit_tier(), s.audit_status()),
        (used, tier, status)
    );
    drop(s);
    let s = open_with(&d, b);
    assert_eq!(s.read_only(), None);
    assert_eq!(
        (s.usage().audit_used, s.audit_tier(), s.audit_status()),
        (used, tier, status)
    );
}

/// W2 (MED-6). A journal share full of never-fold `0x8050` frames: `compact()` keeps every one (it frees headers
/// only); DENY: an Ordinary batch that does not fit is `Budget`, both directories unchanged; PRESERVE: a recovery
/// batch commits from the reserve.
#[test]
fn ct_dep_10_a_share_full_of_never_fold_frames() {
    let b = Budgets {
        journal: 3000,
        audit: 1000,
        reserve: 4000,
    };
    let d = dirs("never-fold-full");
    let mut s = open_with(&d, b);
    let mut n = 0u8;
    while s.append_batch(&[ev(n)]).is_ok() {
        n = n.wrapping_add(1);
    }
    let pre = state_of(s.frames());
    assert!(log_seqs(&d).len() >= 3, "harness: segments");
    s.compact(&[&LAST]).unwrap().expect("compacted");
    assert_eq!(state_of(s.frames()), pre, "nothing dropped");
    let left = b.journal.saturating_sub(s.usage().journal_used);
    let before = files(&d);
    assert!(matches!(
        s.append_batch(&[(0x8050, 1, vec![0; left as usize])]),
        Err(PersistError::Budget)
    ));
    assert_eq!(files(&d), before);
    s.append::<RecoveryAction>(&[ev(1), aud(1)]).unwrap();
}

/// W3 (MED-3, T1 mutant). The transient (the new `audit-`, snapshot and marker segment, measured on a twin's completed
/// compaction) must fit the total less the file sum. DENY: one byte short is `Budget`, nothing written, writable.
/// PRESERVE: exactly enough compacts.
#[test]
fn ct_dep_10_transient_ceiling() {
    let d = dirs("transient");
    build(&d, 6);
    let file_sum: u64 = files(&d).iter().map(|(_, b)| b.len() as u64).sum();
    let twin = copy_dirs(&d, "transient-twin");
    let mut t = open(&twin);
    let big_s = t.compact(&[&LAST]).unwrap().unwrap().snapshot_seq;
    drop(t);
    let len = |p: PathBuf| fs::metadata(p).unwrap().len();
    let transient = len(twin.j.join(snapshot_name(big_s)))
        + len(twin.a.join(audit_name(big_s)))
        + len(twin.j.join(log_name(big_s + 1)));
    let audit_used = open(&d).usage().audit_used;
    let budgets = |total: u64| Budgets {
        journal: total - audit_used,
        audit: audit_used,
        reserve: 0,
    };
    let mut s = open_with(&d, budgets(file_sum + transient - 1));
    let before = files(&d);
    assert!(matches!(s.compact(&[&LAST]), Err(PersistError::Budget)));
    assert_eq!(files(&d), before);
    assert_eq!(s.read_only(), None);
    drop(s);
    let mut s = open_with(&d, budgets(file_sum + transient));
    assert!(s.compact(&[&LAST]).unwrap().is_some());
}

/// W4 (FP1/FP2, L6, H-B). Each fault on a fresh fixture: (1) the `audit-` read-back fails: writable, the orphan is
/// kept, and the next open proves and unlinks it; (2) the journal fsync after the snapshot rename fails: read-only
/// until reopen, which rolls forward; (3) ENOSPC writing `audit-`: only that compaction fails, appends continue and a
/// later compaction succeeds; (4a) the `audit/` fsync after the rename fails, appends move S on, and the next
/// compaction's in-session orphan pass leaves exactly one `audit-` file per record; (4b) the same with the orphan
/// forged to hold a record not in `log-`: read-only, the file kept.
#[test]
fn ct_dep_10_compaction_order_and_recovery() {
    let fresh = |tag: &str| {
        let d = dirs(tag);
        let pre = build(&d, 6);
        (d, pre)
    };
    // (1)
    let (d, pre) = fresh("w4-readback");
    let mut s = open(&d);
    failpoint::inject(Some(Fault::AuditReadBack));
    let e = s.compact(&[&LAST]);
    failpoint::inject(None);
    assert!(matches!(e, Err(PersistError::Io(_))), "{e:?}");
    assert_eq!(s.read_only(), None, "(1) writable (L6)");
    assert_eq!(audit_seqs(&d).len(), 1, "(1) the orphan stays");
    assert!(snapshot_seqs(&d).is_empty());
    drop(s);
    let s = open(&d);
    assert_eq!((s.read_only(), s.open_rule()), (None, Rule::Zero));
    assert!(
        audit_seqs(&d).is_empty(),
        "(1) the proven orphan is unlinked at open"
    );
    assert_eq!(s.frames(), pre.as_slice());
    drop(s);
    // (2)
    let (d, pre) = fresh("w4-snapsync");
    let mut s = open(&d);
    failpoint::inject(Some(Fault::SnapshotDirSync));
    let e = s.compact(&[&LAST]);
    failpoint::inject(None);
    assert!(matches!(e, Err(PersistError::Io(_))), "{e:?}");
    assert_eq!(s.read_only(), Some(&ReadOnlyReason::AfterIoError));
    assert!(matches!(
        s.append_batch(&[st(1, 1)]),
        Err(PersistError::ReadOnly)
    ));
    drop(s);
    let s = open(&d);
    assert_eq!((s.read_only(), s.open_rule()), (None, Rule::Two));
    assert_eq!(values(s.frames()), values(&pre));
    assert_eq!(audit_of(&s), audit_in(&pre));
    drop(s);
    // (3)
    let (d, pre) = fresh("w4-enospc");
    let mut s = open(&d);
    failpoint::inject(Some(Fault::AuditWrite));
    let e = s.compact(&[&LAST]);
    failpoint::inject(None);
    assert!(matches!(e, Err(PersistError::Io(_))), "{e:?}");
    assert_eq!(s.read_only(), None);
    assert!(audit_seqs(&d).is_empty() && snapshot_seqs(&d).is_empty());
    assert_eq!(state_of(s.frames()), state_of(&pre));
    s.append_batch(&[st(1, 77)]).unwrap();
    assert!(s.compact(&[&LAST]).unwrap().is_some());
    drop(s);
    // (4a)
    let (d, pre) = fresh("w4-hb");
    let mut s = open(&d);
    failpoint::inject(Some(Fault::AuditDirSync));
    let e = s.compact(&[&LAST]);
    failpoint::inject(None);
    assert!(matches!(e, Err(PersistError::Io(_))), "{e:?}");
    assert_eq!(s.read_only(), None, "(4a) writable");
    assert_eq!(audit_seqs(&d).len(), 1);
    fixture(&mut s, 4, 50);
    let all_audit = audit_in(s.frames());
    assert_eq!(all_audit.len(), audit_in(&pre).len() + 7, "harness");
    let used = s.usage().audit_used;
    let r = s.compact(&[&LAST]).unwrap().expect("compacted");
    assert_eq!(audit_seqs(&d), vec![r.snapshot_seq], "(4a) one audit- file");
    assert_eq!(audit_of(&s), all_audit);
    assert_eq!(s.usage().audit_used, used);
    drop(s);
    let s = open(&d);
    assert_eq!(s.read_only(), None);
    assert_eq!(audit_of(&s), all_audit);
    drop(s);
    // (4b): the in-session orphan forged to hold a record not in log-
    let (d, _) = fresh("w4-hb-forged");
    let mut s = open(&d);
    failpoint::inject(Some(Fault::AuditDirSync));
    let e = s.compact(&[&LAST]);
    failpoint::inject(None);
    assert!(matches!(e, Err(PersistError::Io(_))), "{e:?}");
    let orphan = audit_seqs(&d);
    assert_eq!(orphan.len(), 1);
    let path = d.a.join(audit_name(orphan[0]));
    forge(&path, |v| v[0].payload[0] ^= 1);
    let forged = fs::read(&path).unwrap();
    fixture(&mut s, 2, 60);
    let e = s.compact(&[&LAST]);
    assert!(e.is_err(), "(4b) {e:?}");
    assert_eq!(s.read_only(), Some(&ReadOnlyReason::AfterIoError));
    assert_eq!(
        fs::read(&path).unwrap(),
        forged,
        "(4b) the unproven orphan is kept"
    );
    assert!(snapshot_seqs(&d).is_empty(), "(4b) nothing else written");
    drop(s);
    // (5) ENOSPC writing the snapshot temp file: before the rename, so writable (L6); no snapshot or temp file is left,
    // the renamed audit- is an orphan the next open proves and unlinks
    let (d, pre) = fresh("w4-snapwrite");
    let mut s = open(&d);
    failpoint::inject(Some(Fault::SnapshotWrite));
    let e = s.compact(&[&LAST]);
    failpoint::inject(None);
    assert!(matches!(e, Err(PersistError::Io(_))), "{e:?}");
    assert_eq!(s.read_only(), None, "(5) writable (L6)");
    assert!(snapshot_seqs(&d).is_empty());
    assert!(
        files(&d).iter().all(|(n, _)| !n.ends_with(".tmp")),
        "(5) no temp file left"
    );
    assert_eq!(audit_seqs(&d).len(), 1, "(5) the orphan stays");
    drop(s);
    let s = open(&d);
    assert_eq!((s.read_only(), s.open_rule()), (None, Rule::Zero));
    assert!(audit_seqs(&d).is_empty());
    assert_eq!(s.frames(), pre.as_slice());
    drop(s);
    // (6) LOW-7: the snapshot read-back (step 5) differs: after the rename, so read-only until reopen, nothing past
    // step 5 written (no marker, every log- kept); the reopen rolls forward (rule 2) from the durable snapshot
    let (d, pre) = fresh("w4-snapreadback");
    let logs = log_seqs(&d);
    let mut s = open(&d);
    failpoint::inject(Some(Fault::SnapshotReadBack));
    let e = s.compact(&[&LAST]);
    failpoint::inject(None);
    assert!(matches!(e, Err(PersistError::Io(_))), "{e:?}");
    assert_eq!(s.read_only(), Some(&ReadOnlyReason::AfterIoError));
    assert_eq!(log_seqs(&d), logs, "(6) no marker, no unlink");
    drop(s);
    let s = open(&d);
    assert_eq!((s.read_only(), s.open_rule()), (None, Rule::Two));
    assert_eq!(values(s.frames()), values(&pre));
    assert_eq!(audit_of(&s), audit_in(&pre));
}

/// W5 (F3) and W5b (M7, M2). DENY: a kept frame removed from the snapshot, and a run shortened with the marker's sum
/// adjusted (both CRC-valid), are `ReadOnly(SnapshotCoverage)` with the directories unchanged; a second compaction's
/// run count off by one (marker adjusted) is read-only. PRESERVE: the intact journal opens read-write; a second
/// compaction folds frames the first snapshot kept, and its runs merge (Σdropped(S2) = Σdropped(S1) + this fold).
#[test]
fn ct_dep_10_snapshot_coverage() {
    let d = dirs("coverage");
    build(&d, 6);
    let mut s = open(&d);
    let r1 = s.compact(&[&LAST]).unwrap().unwrap();
    drop(s);
    let s1 = r1.snapshot_seq;
    let e = copy_dirs(&d, "cov-kept");
    forge(&e.j.join(snapshot_name(s1)), |v| {
        let i = v.iter().position(|f| f.record_type == 0x8050).unwrap();
        v.remove(i);
    });
    assert_eq!(
        assert_read_only_unchanged(&e, "a kept frame removed"),
        Some(ReadOnlyReason::SnapshotCoverage)
    );
    let e = copy_dirs(&d, "cov-run");
    forge(&e.j.join(snapshot_name(s1)), |v| {
        let t = v.iter_mut().find(|f| f.record_type == TOMBSTONE).unwrap();
        let mut run = tombstone::decode(&t.payload).unwrap();
        run.dropped -= 1;
        t.payload = tombstone::encode(&run);
    });
    forge(&e.j.join(log_name(s1 + 1)), |v| {
        let mut m = tombstone::decode(&v[1].payload).unwrap();
        m.dropped -= 1;
        v[1].payload = tombstone::encode(&m);
    });
    assert_eq!(
        assert_read_only_unchanged(&e, "a run shortened"),
        Some(ReadOnlyReason::SnapshotCoverage)
    );
    // W5b: a second compaction folding S1-kept frames
    let mut s = open(&d);
    assert_eq!(s.read_only(), None);
    let before = values(s.frames());
    fixture(&mut s, 3, 40);
    let want = values(s.frames());
    let s1_runs: u64 = s.tombstones().iter().map(|t| t.dropped).sum();
    let s1_kept: Vec<u64> = state_of(s.frames())
        .iter()
        .filter(|v| v.0 == 0x8013 && v.2 <= s1)
        .map(|v| v.2)
        .collect();
    let r2 = s.compact(&[&LAST]).unwrap().unwrap();
    let after: Vec<u64> = state_of(s.frames()).iter().map(|v| v.2).collect();
    assert!(
        s1_kept.iter().any(|q| !after.contains(q)),
        "harness: a non-zero fold of S1-kept frames"
    );
    let s2_runs: u64 = s.tombstones().iter().map(|t| t.dropped).sum();
    assert_eq!(s2_runs, r2.dropped);
    assert!(s2_runs > s1_runs);
    assert_eq!(values(s.frames()), want);
    assert_ne!(before, want);
    drop(s);
    let e = copy_dirs(&d, "cov-2");
    let s2 = r2.snapshot_seq;
    forge(&e.j.join(snapshot_name(s2)), |v| {
        let t = v.iter_mut().find(|f| f.record_type == TOMBSTONE).unwrap();
        let mut run = tombstone::decode(&t.payload).unwrap();
        run.dropped += 1;
        t.payload = tombstone::encode(&run);
    });
    forge(&e.j.join(log_name(s2 + 1)), |v| {
        let mut m = tombstone::decode(&v[1].payload).unwrap();
        m.dropped += 1;
        v[1].payload = tombstone::encode(&m);
    });
    assert!(assert_read_only_unchanged(&e, "a second run off by one").is_some());
    let s = open(&d);
    assert_eq!(s.read_only(), None);
    assert_eq!(values(s.frames()), want);
}

/// W6 (M6, §8.14 d, §8.19.5 MED-5 property, H-A, R7-1). Every crash point of a first and of a second compaction
/// (with non-zero folds), on copies: exactly one open rule holds and it is never rule 5; the 0.43 reader sees the
/// whole chain or opens read-only; every crash of the open's own recovery steps reopens safely; the reopen is
/// read-write with every value and audit record equal. The first compaction reaches rules 0, 2, 1b and 1; the second
/// 1, 4, 1b and 1 (never 2 or 3; and 1b, never 4, once its marker is linked).
#[test]
fn ct_dep_10_every_crash_point_reopens_safely() {
    let t = dirs("w6-first");
    let pre = build(&t, 6);
    let want = values(&pre);
    let want_audit = audit_in(&pre);
    let mut first = BTreeSet::new();
    for (label, d) in crash_states(&t, &[&LAST], "w6a") {
        first.insert(check_state(&label, &d, &pre, &want, &want_audit));
    }
    assert_eq!(
        first,
        [Rule::Zero, Rule::One, Rule::OneB, Rule::Two]
            .into_iter()
            .collect(),
        "the first compaction's crash states"
    );
    // a journal compacted once, then a second compaction folding S1-kept frames
    let t2 = dirs("w6-second");
    build(&t2, 6);
    let mut s = open(&t2);
    s.compact(&[&LAST]).unwrap().unwrap();
    fixture(&mut s, 4, 30);
    let pre2 = s.frames().to_vec();
    let want2 = values(&pre2);
    let want_audit2 = audit_of(&s);
    drop(s);
    let mut second = BTreeSet::new();
    for (label, d) in crash_states(&t2, &[&LAST], "w6b") {
        assert_eq!(
            open043(&d.j),
            Old::ReadOnly,
            "{label}: the 0.43 reader fails closed"
        );
        second.insert(check_state(&label, &d, &pre2, &want2, &want_audit2));
    }
    assert_eq!(
        second,
        [Rule::One, Rule::OneB, Rule::Four].into_iter().collect(),
        "the second compaction's crash states"
    );
}

/// MED-1, R7-2, MED-5: after the marker link (first and second compaction), every non-empty subset of the covered
/// segments unlinked (non-prefix subsets included; gaps between leftovers are normal) gives rule 1b (rule 1 when all are
/// gone) and reopens read-write with every value equal; the 0.43 reader is safe in each.
#[test]
fn ct_dep_10_any_subset_of_the_unlink_window_reopens() {
    for second in [false, true] {
        let t = dirs("subsets");
        let pre = build(&t, 5);
        let (old_pre, want, want_audit) = if second {
            let mut s = open(&t);
            s.compact(&[&LAST]).unwrap().unwrap();
            // enough rounds for three covered segments beside the first marker segment
            fixture(&mut s, 5, 30);
            let f = s.frames().to_vec();
            let a = audit_of(&s);
            (f.clone(), values(&f), a)
        } else {
            (pre.clone(), values(&pre), audit_in(&pre))
        };
        let window = crash_before(&t, &[&LAST], "unlink.log", 0, "subsets-window");
        let marker = *log_seqs(&window).last().unwrap();
        let covered: Vec<u64> = log_seqs(&window)
            .into_iter()
            .filter(|q| *q != marker)
            .collect();
        assert!(covered.len() >= 3, "harness: covered segments {covered:?}");
        let n = covered.len().min(6);
        for mask in 1u32..(1 << n) {
            let e = copy_dirs(&window, "subset");
            for (i, q) in covered.iter().enumerate().take(n) {
                if mask & (1 << i) != 0 {
                    fs::remove_file(e.j.join(log_name(*q))).unwrap();
                }
            }
            let all_gone = n == covered.len() && mask == (1 << n) - 1;
            let want_rule = if all_gone { Rule::One } else { Rule::OneB };
            assert_eq!(
                layout::classify(&e.j, &e.a).unwrap(),
                want_rule,
                "second={second} mask {mask:b}"
            );
            let label = format!("second={second} mask {mask:b}");
            check_state(&label, &e, &old_pre, &want, &want_audit);
        }
    }
}

/// HIGH-1. PRESERVE: a torn frame 1 after a roll is a torn tail, truncated, read-write: (i) no snapshot; (ii) above a
/// marker segment; (iii) `log-<S+1>` above a whole chain (a rule-2 state), which truncates and then rolls back (rule
/// 3). DENY: frame 1 or frame 0 of a marker segment damaged with no chain below is read-only, unchanged.
#[test]
fn ct_dep_10_a_torn_frame_1_after_a_roll() {
    let tear = |p: &Path| {
        let len = fs::metadata(p).unwrap().len();
        OpenOptions::new()
            .write(true)
            .open(p)
            .unwrap()
            .set_len(len - 3)
            .unwrap();
    };
    // (i)
    let d = dirs("h1-i");
    let pre = build(&d, 6);
    let last = *log_seqs(&d).last().unwrap();
    let path = d.j.join(log_name(last));
    let frames = read_frames(&path);
    write_frames(&path, &frames[..2]);
    tear(&path);
    let s = open(&d);
    assert_eq!((s.read_only(), s.open_rule()), (None, Rule::Zero));
    assert_eq!(
        s.frames(),
        &pre[..pre.iter().position(|f| f.seq == frames[0].seq).unwrap() + 1]
    );
    drop(s);
    // (ii)
    let d = dirs("h1-ii");
    build(&d, 6);
    let mut s = open(&d);
    s.compact(&[&LAST]).unwrap().unwrap();
    fixture(&mut s, 4, 10);
    let want = s.frames().to_vec();
    drop(s);
    let last = *log_seqs(&d).last().unwrap();
    assert!(
        log_seqs(&d).len() >= 2,
        "harness: a segment above the marker segment"
    );
    let path = d.j.join(log_name(last));
    let frames = read_frames(&path);
    write_frames(&path, &frames[..2]);
    tear(&path);
    let s = open(&d);
    assert_eq!((s.read_only(), s.open_rule()), (None, Rule::One));
    let cut = want.iter().position(|f| f.seq == frames[0].seq).unwrap() + 1;
    assert_eq!(s.frames(), &want[..cut]);
    drop(s);
    // (iii)
    let t = dirs("h1-iii");
    let pre = build(&t, 6);
    let d = crash_before(&t, &[&LAST], "marker.tmp.write", 0, "h1-iii");
    let big_s = snapshot_seqs(&d)[0];
    let p = d.j.join(log_name(big_s + 1));
    write_frames(&p, &[header(big_s + 1, 0), one(big_s + 2, &st(1, 1))]);
    tear(&p);
    assert_eq!(layout::classify(&d.j, &d.a).unwrap(), Rule::Three);
    let s = open(&d);
    assert_eq!((s.read_only(), s.open_rule()), (None, Rule::Three));
    assert!(snapshot_seqs(&d).is_empty() && audit_seqs(&d).is_empty());
    let mut want = pre.clone();
    want.push(header(big_s + 1, 0));
    assert_eq!(s.frames(), want.as_slice());
    drop(s);
    // DENY: a marker segment (the last one, no chain below) whose frame 1 is torn (0.43 would cut it as a torn tail)
    // or whose frame 0 is damaged
    let t = dirs("h1-deny");
    build(&t, 6);
    let mut s = open(&t);
    let big_s = s.compact(&[&LAST]).unwrap().unwrap().snapshot_seq;
    drop(s);
    let e = copy_dirs(&t, "h1-deny-1");
    tear(&e.j.join(log_name(big_s + 1)));
    assert_read_only_unchanged(&e, "a torn marker frame 1");
    let e = copy_dirs(&t, "h1-deny-0");
    let p = e.j.join(log_name(big_s + 1));
    let mut b = fs::read(&p).unwrap();
    b[40] ^= 0x01;
    fs::write(&p, b).unwrap();
    assert_read_only_unchanged(&e, "a damaged marker frame 0");
}

/// HIGH-3, R8-3. DENY: a snapshot with no `log-` at all, and `audit-` files with no `log-` and no snapshot, are
/// read-only with nothing written (C16b: no unmarked segment is created). PRESERVE: a truly empty journal directory
/// (tmp files only) opens with a fresh segment, read-write.
#[test]
fn ct_dep_10_no_log_beside_a_snapshot_or_audit_is_read_only() {
    let t = dirs("h3");
    build(&t, 6);
    let mut s = open(&t);
    s.compact(&[&LAST]).unwrap().unwrap();
    drop(s);
    let e = copy_dirs(&t, "h3-nolog");
    for q in log_seqs(&e) {
        fs::remove_file(e.j.join(log_name(q))).unwrap();
    }
    assert_read_only_unchanged(&e, "a snapshot without log-");
    let e = copy_dirs(&t, "h3-audit-only");
    for q in log_seqs(&e) {
        fs::remove_file(e.j.join(log_name(q))).unwrap();
    }
    for q in snapshot_seqs(&e) {
        fs::remove_file(e.j.join(snapshot_name(q))).unwrap();
    }
    assert_eq!(audit_seqs(&e).len(), 1, "harness");
    assert_read_only_unchanged(&e, "audit- without log-");
    let d = dirs("h3-empty");
    fs::create_dir_all(&d.j).unwrap();
    fs::write(d.j.join("log-0000000000000001.nvj.tmp"), b"x").unwrap();
    fs::write(d.j.join(marker_tmp_name(2)), b"x").unwrap();
    let s = Store::open_settled(&d.j, NODE).unwrap();
    assert_eq!((s.read_only(), s.open_rule()), (None, Rule::Zero));
    assert_eq!(names(&d), vec![format!("j/{}", log_name(1))]);
}

/// MED-4, M-b, M-a, R8-2 (forged states; each read-only with the directories unchanged, rule 5):
/// - a marker naming a missing `snapshot-S2` while S1 is present (`audit-S2` untouched, even with every covered segment
///   present, so a pass unlinking orphans before classifying would remove it);
/// - an orphan `audit-` above T holding a record not in `log-` (kept);
/// - a leftover below the marker at a seq the snapshot keeps, one payload byte changed (nothing unlinked);
/// - rule 4's clause (ii) failing: the marker names a missing S1;
/// - clause (iii) failing: a seq gap in (S1, S2];
/// - clause (iv) failing: a kept frame ≤ S1 changed in snapshot-S2.
///
/// PRESERVE: the unforged rule-4 state classifies `Four` and reopens read-write with every value equal; the forged
/// rule-4 roll-back (frames above S2) reopens in the rule-1 state of S1 with every value equal.
#[test]
fn ct_dep_10_forged_states_are_read_only() {
    let t = dirs("forged");
    build(&t, 6);
    let mut s = open(&t);
    let s1 = s.compact(&[&LAST]).unwrap().unwrap().snapshot_seq;
    fixture(&mut s, 4, 30);
    let pre2 = s.frames().to_vec();
    let want2 = values(&pre2);
    let want_audit2 = audit_of(&s);
    drop(s);
    // M-b / MED-4: M1 + chain + M2 with snapshot-S2 deleted, every covered segment present
    let e = crash_before(&t, &[&LAST], "unlink.log", 0, "forged-mb");
    let s2 = *snapshot_seqs(&e).last().unwrap();
    fs::remove_file(e.j.join(snapshot_name(s2))).unwrap();
    assert_eq!(layout::classify(&e.j, &e.a).unwrap(), Rule::Five);
    assert!(matches!(
        assert_read_only_unchanged(&e, "a marker naming a missing snapshot"),
        Some(ReadOnlyReason::Layout(_))
    ));
    // MED-4: an orphan above T with a record not in log-
    let e = copy_dirs(&t, "forged-orphan");
    fs::write(
        e.a.join(audit_name(9_000)),
        one(8_999, &aud(0xEE)).encode().unwrap(),
    )
    .unwrap();
    assert!(matches!(
        assert_read_only_unchanged(&e, "an unproven orphan"),
        Some(ReadOnlyReason::OrphanUnproven(9_000))
    ));
    // M-a: a leftover at a kept seq, one payload byte changed
    let e = crash_before(&t, &[&LAST], "unlink.log", 0, "forged-ma");
    let s2 = *snapshot_seqs(&e).last().unwrap();
    let kept: BTreeSet<u64> = read_frames(&e.j.join(snapshot_name(s2)))
        .iter()
        .skip(1)
        .filter(|f| f.record_type != TOMBSTONE)
        .map(|f| f.seq)
        .collect();
    let leftover = log_seqs(&e)
        .into_iter()
        .find(|q| {
            read_frames(&e.j.join(log_name(*q)))
                .iter()
                .any(|f| kept.contains(&f.seq) && f.seq > s1)
        })
        .unwrap();
    forge(&e.j.join(log_name(leftover)), |v| {
        let f = v.iter_mut().find(|f| kept.contains(&f.seq)).unwrap();
        f.payload[0] ^= 1;
    });
    assert_eq!(layout::classify(&e.j, &e.a).unwrap(), Rule::Five);
    assert_read_only_unchanged(&e, "a leftover differing from the kept frame");
    // the rule-4 state (crash after the S2 snapshot is durable, before M2)
    let r4 = crash_before(&t, &[&LAST], "marker.tmp.write", 0, "forged-r4");
    assert_eq!(layout::classify(&r4.j, &r4.a).unwrap(), Rule::Four);
    let s2 = *snapshot_seqs(&r4).last().unwrap();
    // (ii) the marker names a missing S1
    let e = copy_dirs(&r4, "forged-ii");
    fs::remove_file(e.j.join(snapshot_name(s1))).unwrap();
    assert_eq!(layout::classify(&e.j, &e.a).unwrap(), Rule::Five, "(ii)");
    assert_read_only_unchanged(&e, "(ii)");
    // (ii') two marker segments: a second marker segment forged above the chain
    let e = copy_dirs(&r4, "forged-ii2");
    let top = *log_seqs(&e).last().unwrap();
    let last_seq = read_frames(&e.j.join(log_name(top))).last().unwrap().seq;
    let m = Tombstone {
        family: TOMBSTONE,
        first_seq: 1,
        last_seq,
        dropped: 1,
    };
    write_frames(
        &e.j.join(log_name(last_seq + 1)),
        &[
            header(last_seq + 1, 0),
            Frame {
                flags: 0,
                seq: last_seq + 2,
                record_type: TOMBSTONE,
                payload_version: 1,
                payload: tombstone::encode(&m),
            },
        ],
    );
    assert_eq!(layout::classify(&e.j, &e.a).unwrap(), Rule::Five, "(ii')");
    assert_read_only_unchanged(&e, "(ii')");
    // (ii'') a stray marker segment below M1: the fixture in which clause (ii) alone fails (R8-2). In (ii) the missing
    // S1 also fails (iv)'s base, and in (ii') the upper marker also fails (i) and (iii), so neither isolates (ii)
    let e = copy_dirs(&r4, "forged-ii3");
    assert!(log_seqs(&e)[0] > 3, "harness: room below M1");
    let low = Tombstone {
        family: TOMBSTONE,
        first_seq: 1,
        last_seq: 1,
        dropped: 1,
    };
    write_frames(
        &e.j.join(log_name(2)),
        &[
            header(2, 0),
            Frame {
                flags: 0,
                seq: 3,
                record_type: TOMBSTONE,
                payload_version: 1,
                payload: tombstone::encode(&low),
            },
        ],
    );
    assert_eq!(layout::classify(&e.j, &e.a).unwrap(), Rule::Five, "(ii'')");
    assert_read_only_unchanged(&e, "(ii'')");
    // (iii) a seq gap in (S1, S2]: a middle segment of the live run removed
    let e = copy_dirs(&r4, "forged-iii");
    let live = log_seqs(&e);
    assert!(live.len() >= 3, "harness: live run {live:?}");
    fs::remove_file(e.j.join(log_name(live[1]))).unwrap();
    assert_eq!(layout::classify(&e.j, &e.a).unwrap(), Rule::Five, "(iii)");
    assert_read_only_unchanged(&e, "(iii)");
    // (iv) a kept frame <= S1 changed in snapshot-S2
    let e = copy_dirs(&r4, "forged-iv");
    forge(&e.j.join(snapshot_name(s2)), |v| {
        let f = v
            .iter_mut()
            .skip(1)
            .find(|f| f.seq <= s1 && f.record_type != TOMBSTONE)
            .unwrap();
        f.payload[0] ^= 1;
    });
    assert_eq!(layout::classify(&e.j, &e.a).unwrap(), Rule::Five, "(iv)");
    assert_read_only_unchanged(&e, "(iv)");
    // PRESERVE: rule 4 forward
    check_state(
        "rule 4",
        &copy_dirs(&r4, "r4-fwd"),
        &pre2,
        &want2,
        &want_audit2,
    );
    // PRESERVE: the forged rule-4 roll-back: frames above S2 in the live run
    let e = copy_dirs(&r4, "forged-r4-back");
    let top = *log_seqs(&e).last().unwrap();
    let extra = [one(s2 + 1, &st(2, 0xAB)), one(s2 + 2, &aud(0xAC))];
    append_raw(&e.j.join(log_name(top)), &extra);
    assert_eq!(layout::classify(&e.j, &e.a).unwrap(), Rule::Four);
    let s = Store::open_settled(&e.j, NODE).unwrap();
    assert_eq!((s.read_only(), s.open_rule()), (None, Rule::Four));
    assert_eq!(
        snapshot_seqs(&e),
        vec![s1],
        "rolled back to S1's rule-1 state"
    );
    assert_eq!(audit_seqs(&e), vec![s1]);
    let mut all = pre2.clone();
    all.extend(extra.iter().cloned());
    assert_eq!(values(s.frames()), values(&all));
    let mut audit = want_audit2.clone();
    audit.push(extra[1].clone());
    assert_eq!(audit_of(&s), audit);
    drop(s);
    assert_eq!(layout::classify(&e.j, &e.a).unwrap(), Rule::One);
}

/// HIGH-2 (forged twins; the real-0.43 golden fixtures are `ct_dep_10_real_0_43_downgrade_appends_roll_back`). A
/// first compaction's snapshot with no marker, and frames appended above S by a downgraded reader: (a) inside `log-n`;
/// (b) in a rolled `log-<S+1>`. Rule 3 rolls back: frames 1..S+k present and contiguous, `snapshot-S` and `audit-S`
/// gone, read-write.
#[test]
fn ct_dep_10_frames_above_an_unmarked_snapshot_roll_back() {
    let t = dirs("h2");
    let pre = build(&t, 6);
    for shape in ["a", "b"] {
        let d = crash_before(&t, &[&LAST], "marker.tmp.write", 0, "h2");
        let big_s = snapshot_seqs(&d)[0];
        let extra: Vec<Frame> = match shape {
            "a" => {
                let top = *log_seqs(&d).last().unwrap();
                let f = vec![one(big_s + 1, &st(1, 0xA1)), one(big_s + 2, &aud(0xA2))];
                append_raw(&d.j.join(log_name(top)), &f);
                f
            }
            _ => {
                let f = vec![header(big_s + 1, 0), one(big_s + 2, &st(1, 0xB1))];
                write_frames(&d.j.join(log_name(big_s + 1)), &f);
                f
            }
        };
        assert_eq!(
            layout::classify(&d.j, &d.a).unwrap(),
            Rule::Three,
            "{shape}"
        );
        let s = Store::open_settled(&d.j, NODE).unwrap();
        assert_eq!(
            (s.read_only(), s.open_rule()),
            (None, Rule::Three),
            "{shape}"
        );
        assert!(
            snapshot_seqs(&d).is_empty() && audit_seqs(&d).is_empty(),
            "{shape}"
        );
        let mut want = pre.clone();
        want.extend(extra);
        assert_eq!(s.frames(), want.as_slice(), "{shape}");
    }
}

/// H-C. A rule-2 state whose `log-n` ends in a torn frame (a downgrade batch torn by a crash), opened with a crash
/// between the marker link and the unlinks: the truncation came first, so the reopen is read-write and equal.
#[test]
fn ct_dep_10_phase_b_truncates_before_the_action() {
    let t = dirs("hc");
    let pre = build(&t, 6);
    let d = crash_before(&t, &[&LAST], "marker.tmp.write", 0, "hc");
    let top = *log_seqs(&d).last().unwrap();
    let big_s = snapshot_seqs(&d)[0];
    let torn = one(big_s + 1, &st(1, 0xC1)).encode().unwrap();
    let mut f = OpenOptions::new()
        .append(true)
        .open(d.j.join(log_name(top)))
        .unwrap();
    f.write_all(&torn[..torn.len() - 2]).unwrap();
    drop(f);
    let mut hit = false;
    for j in 1..50u64 {
        let e = copy_dirs(&d, "hc-open");
        failpoint::arm(j);
        let r = Store::open_settled(&e.j, NODE);
        let labels = failpoint::labels();
        failpoint::arm(0);
        if (labels.len() as u64) < j {
            break;
        }
        if labels[j as usize - 1] != "unlink.log" {
            continue;
        }
        hit = true;
        assert!(r.is_err());
        drop(r);
        let s = Store::open_settled(&e.j, NODE).unwrap();
        assert_eq!(s.read_only(), None);
        assert_eq!(values(s.frames()), values(&pre));
        break;
    }
    assert!(hit, "harness: the open reached step 7");
}

/// W7 (C1). Two compactions: every `0x0100` seq is present before and after a reopen, and both `audit-` files remain
/// (compaction never unlinks an `audit-` at or below the previous snapshot).
#[test]
fn ct_dep_10_compaction_never_drops_audit() {
    let d = dirs("w7");
    build(&d, 5);
    let mut s = open(&d);
    let s1 = s.compact(&[&LAST]).unwrap().unwrap().snapshot_seq;
    fixture(&mut s, 5, 20);
    let all = audit_of(&s);
    let s2 = s.compact(&[&LAST]).unwrap().unwrap().snapshot_seq;
    assert_eq!(audit_seqs(&d), vec![s1, s2]);
    assert_eq!(audit_of(&s), all);
    drop(s);
    let s = open(&d);
    assert_eq!(audit_of(&s), all);
}

/// U6 and T7 (§7.7 L3, MED-T3C-3). The door's tier-changed event, moved to `audit-`, keeps both batch flags and bit1
/// byte for byte; the announced tier is derived from `audit-` too, so no crossing is pending again after the
/// compaction or after a reopen.
#[test]
fn ct_dep_85_a_moved_tier_event_keeps_its_flags_and_still_announces() {
    let b = Budgets {
        journal: 64 << 10,
        audit: 1000,
        reserve: 500,
    };
    let d = dirs("door");
    let mut s = open_with(&d, b);
    s.append_batch(&[st(1, 1), (AUDIT_RECORD, 1, vec![1; 1000 - HEADER_LEN])])
        .unwrap();
    assert_eq!(
        s.pending_crossing(),
        Some((ReserveTier::Normal, ReserveTier::RecoveryFloor)),
        "harness: pending"
    );
    let ev = tier_event(
        NODE,
        ReserveTier::Normal,
        ReserveTier::RecoveryFloor,
        AuditReserve::HostJournalShare,
    );
    s.append_audit_event(&ev).unwrap();
    assert_eq!(s.pending_crossing(), None);
    let door = s.frames().last().unwrap().clone();
    assert_eq!(door.flags, FLAG_BATCH_START | FLAG_BATCH_END | FLAG_AUDIT);
    s.compact(&[]).unwrap().expect("compacted");
    assert!(
        s.audit_frames().map(Result::unwrap).any(|f| f == door),
        "U6"
    );
    assert_eq!(s.pending_crossing(), None, "T7: live");
    drop(s);
    let s = open_with(&d, b);
    assert_eq!(s.read_only(), None);
    assert_eq!(s.pending_crossing(), None, "T7: after reopen");
}

/// T14 (CT-DEP-10's `audit-` half, unit level; the real-card half is NOT RUN). DENY: EIO reading `audit-` at open is
/// `Err(Io)` rendered `MGT_LOCAL_PERSIST_FAILED` at open, nothing changed; a corrupt `audit-` is read-only, an append
/// is refused and rendered `MGT_LOCAL_PERSIST_FAILED`, frames kept for diagnosis; a real unreadable `audit-` (EISDIR, no
/// failpoint) fails the open the same way, nothing changed. PRESERVE: the twin opens read-write, and the unreadable
/// copy opens read-write once its file is back (the failed open is never latched; §3.20 Recovery).
#[test]
fn ct_dep_10_audit_half_open_failures() {
    let d = dirs("t14");
    build(&d, 5);
    let mut s = open(&d);
    let big_s = s.compact(&[&LAST]).unwrap().unwrap().snapshot_seq;
    drop(s);
    let before = files(&d);
    failpoint::inject(Some(Fault::OpenAuditRead));
    let r = Store::open_settled(&d.j, NODE);
    failpoint::inject(None);
    let Err(e) = r else {
        panic!("EIO at open must fail the open")
    };
    assert!(matches!(e, PersistError::Io(_)));
    assert_eq!(e.code(PersistPhase::Open), mgt::MGT_LOCAL_PERSIST_FAILED);
    assert_eq!(files(&d), before);
    let e = copy_dirs(&d, "t14-corrupt");
    let p = e.a.join(audit_name(big_s));
    let mut b = fs::read(&p).unwrap();
    b[40] ^= 0x01;
    fs::write(&p, b).unwrap();
    let mut s = Store::open_settled(&e.j, NODE).unwrap();
    assert!(
        matches!(s.read_only(), Some(ReadOnlyReason::Audit { .. })),
        "{:?}",
        s.read_only()
    );
    let err = s.append_batch(&[st(1, 1)]).unwrap_err();
    assert_eq!(
        err.code(PersistPhase::Append),
        mgt::MGT_LOCAL_PERSIST_FAILED
    );
    assert!(!s.frames().is_empty(), "frames kept for diagnosis");
    let s = Store::open_settled(&d.j, NODE).unwrap();
    assert_eq!(s.read_only(), None);
    drop(s);
    // A real unreadable `audit-` (no failpoint; a directory under the file's name reads EISDIR, root included): DENY the
    // open fails with Io and writes nothing; PRESERVE once the file is back the next open is writable (never latched).
    let u = copy_dirs(&d, "t14-unreadable");
    let before = files(&u);
    let p = u.a.join(audit_name(big_s));
    let bytes = fs::read(&p).unwrap();
    fs::remove_file(&p).unwrap();
    fs::create_dir(&p).unwrap();
    let Err(e) = Store::open_settled(&u.j, NODE) else {
        panic!("an unreadable audit- must fail the open")
    };
    assert!(
        matches!(&e, PersistError::Io(io) if io.kind() == std::io::ErrorKind::IsADirectory),
        "{e:?}"
    );
    assert_eq!(e.code(PersistPhase::Open), mgt::MGT_LOCAL_PERSIST_FAILED);
    assert_eq!(fs::read_dir(&p).unwrap().count(), 0, "nothing written");
    fs::remove_dir(&p).unwrap();
    fs::write(&p, bytes).unwrap();
    assert_eq!(files(&u), before, "the failed open changed nothing");
    let s = Store::open_settled(&u.j, NODE).unwrap();
    assert_eq!(s.read_only(), None, "not latched: the retry opens writable");
}

/// Gate LOW (`write_audit`): a compaction stopped before the `audit-` rename (the `audit.rename` failpoint) leaves
/// `audit-<S>.nvj.tmp` behind. DENY-side oracle: the temp file is there and the store stays writable. PRESERVE: a retry
/// in the same session, at the same S, compacts (before the fix it failed `create_new` with EEXIST until the next open)
/// and leaves no temp file; the reopen is writable with every audit record kept.
#[test]
fn ct_dep_10_a_retry_after_a_failed_audit_rename_compacts() {
    let d = dirs("rename-retry");
    build(&d, 6);
    // the step number of `audit.rename`, from an uncrashed run on a copy
    let k = {
        let c = copy_dirs(&d, "rename-retry-probe");
        let mut s = open(&c);
        failpoint::arm(u64::MAX);
        s.compact(&[&LAST])
            .unwrap()
            .expect("harness: the probe compacts");
        let labels = failpoint::labels();
        failpoint::arm(0);
        labels.iter().position(|l| *l == "audit.rename").unwrap() as u64 + 1
    };
    let mut s = open(&d);
    let pre_audit = audit_of(&s);
    failpoint::arm(k);
    let r = s.compact(&[&LAST]);
    let labels = failpoint::labels();
    failpoint::arm(0);
    assert_eq!(labels.last(), Some(&"audit.rename"), "harness: {labels:?}");
    assert!(matches!(r, Err(PersistError::Io(_))), "{r:?}");
    assert_eq!(
        s.read_only(),
        None,
        "a failure before the snapshot stays writable"
    );
    let tmps = |d: &Dirs| -> Vec<String> {
        fs::read_dir(&d.a)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".nvj.tmp"))
            .collect()
    };
    assert_eq!(
        tmps(&d).len(),
        1,
        "harness: the failed rename leaves its temp file"
    );
    let report = s
        .compact(&[&LAST])
        .unwrap()
        .expect("the same-session retry compacts");
    assert!(tmps(&d).is_empty(), "no temp file left");
    assert_eq!(audit_seqs(&d), vec![report.snapshot_seq]);
    assert_eq!(audit_of(&s), pre_audit);
    drop(s);
    let s = open(&d);
    assert_eq!(s.read_only(), None);
    assert_eq!(
        audit_of(&s),
        pre_audit,
        "every audit record kept across the reopen"
    );
}

/// The max pairing of U8 (plan §8.2): the largest `0x8060` golden (273-byte frame) as a template with the offset of
/// its one generation field, and the largest J1 golden event (587-byte frame).
fn max_pairing() -> (Vec<u8>, usize, Vec<u8>) {
    use super::tests::{j1_mutation_events, state_records};
    let st = state_records()
        .into_iter()
        .rfind(|r| r.1 == 0x8060)
        .unwrap();
    let au = j1_mutation_events().last().unwrap().clone();
    assert_eq!(
        (frame_cost(&st.2), frame_cost(&au.1)),
        (273, 587),
        "harness: the max pairing"
    );
    let at: Vec<usize> =
        st.2.windows(3)
            .enumerate()
            .filter(|(_, w)| *w == [0x06, 0x01, 0x07])
            .map(|(i, _)| i)
            .collect();
    assert_eq!(at.len(), 1, "harness: one generation field");
    (st.2, at[0], au.1)
}

/// The `0x8060` template of [`max_pairing`] with its generation byte-patched to `g` (decoded back as a check).
fn account_with_gen(template: &[u8], at: usize, g: u64) -> Vec<u8> {
    let mut p = template[..=at].to_vec();
    match g {
        0..=23 => p.push(g as u8),
        24..=255 => p.extend([0x18, g as u8]),
        _ => p.extend([0x19, (g >> 8) as u8, g as u8]),
    }
    p.extend_from_slice(&template[at + 2..]);
    let rec = nv_stx_auth::node::journal::decode_account(&p, 1).unwrap();
    assert_eq!(
        rec.record.generation.get(),
        g,
        "harness: the patched generation decodes"
    );
    p
}

/// U8 (Q9 after folding; plan §8.2, §8.10.8). The max pairing (the largest `0x8060` golden, 273-byte frame, with its
/// generation byte-patched to rise per mutation, and the largest J1 golden, 587-byte frame), 9,647 mutations under
/// the product shares: the audit share enters `mutation-floor` (`FullNoExporter`, `audit_used` = 5,662,789). DENY:
/// folding does not exit Q9 (status and `audit_used` unchanged by `compact()`). PRESERVE: the rising-generation
/// `0x8060` frames fold to the last one, and `journal_used` ≤ 333,174 + T (T ≤ 271) after the compaction. (The
/// equal-generation branch is V5's: at the floor no further mutation is admitted.)
///
/// The journal compacts whenever [`Store::compaction_due`] after a commit (the Q-D4 caller model), as §8.10.6's figures
/// assume ("covered audit copy" 715,553 B per compaction). One compaction after all 9,647 mutations would copy the whole
/// 5,662,789-byte audit share at once, which MED-3's transient rule (W3) refuses with `Budget`
/// (`ct_dep_10_a_refused_compaction_fails_closed_and_reopens_identically`).
#[test]
fn ct_dep_86_q9_figures_hold_after_folding() {
    use crate::bootstrap_store::BootstrapFold;
    let (tpl, at, au) = max_pairing();
    let with_gen = |g: u64| account_with_gen(&tpl, at, g);
    let d = dirs("u8");
    let mut s = Store::open_settled(&d.j, NODE).unwrap();
    let mut compactions = 0;
    for g in 1..=9_647u64 {
        s.append_batch(&[(0x8060, 1, with_gen(g)), (AUDIT_RECORD, 1, au.clone())])
            .unwrap();
        if g < 9_647 && s.compaction_due() {
            s.compact(&[&BootstrapFold]).unwrap().expect("compacted");
            compactions += 1;
        }
    }
    assert!(compactions > 0, "harness: compactions during the run");
    assert_eq!(s.audit_status(), AuditShareStatus::FullNoExporter);
    assert_eq!(s.usage().audit_used, 5_662_789);
    s.compact(&[&BootstrapFold]).unwrap().expect("compacted");
    assert_eq!(
        s.audit_status(),
        AuditShareStatus::FullNoExporter,
        "folding does not exit Q9"
    );
    assert_eq!(s.usage().audit_used, 5_662_789);
    assert!(s.usage().journal_used <= 333_174 + 271, "{:?}", s.usage());
    let accounts: Vec<&Frame> = s
        .frames()
        .iter()
        .filter(|f| f.record_type == 0x8060)
        .collect();
    assert_eq!(accounts.len(), 1, "the rising generations fold to the last");
    assert_eq!(accounts[0].payload, with_gen(9_647));
}

/// U8 (b) (nv-stx's ruling (1) (b) on t3c-2): one deferred compaction over a full audit share. U8's max pairing, 9,647
/// mutations under the product shares with no compaction between them (a caller that deferred it): the audit share is
/// at `mutation-floor` and a compaction is due. DENY: `compact()` is refused by the transient bound with `Budget` and
/// writes nothing (a second attempt too: the transient only grows); the next ordinary mutation, with or without its
/// audit record, is refused with `AuditReserveFull` (`TEL_AUDIT_RESERVE_FULL`) by the audit share's tier gate, nothing
/// written (the store keeps no memory of the refused compaction). PRESERVE: the store stays writable and not read-only;
/// a reopen finds every file, every frame and the usage identical and opens under rule 0; a recovery batch still
/// commits (its tier rule).
#[test]
fn ct_dep_10_a_refused_compaction_fails_closed_and_reopens_identically() {
    use crate::bootstrap_store::BootstrapFold;
    let (tpl, at, au) = max_pairing();
    let with_gen = |g: u64| account_with_gen(&tpl, at, g);
    let d = dirs("u8b");
    let mut s = Store::open_settled(&d.j, NODE).unwrap();
    for g in 1..=9_647u64 {
        s.append_batch(&[(0x8060, 1, with_gen(g)), (AUDIT_RECORD, 1, au.clone())])
            .unwrap();
    }
    let usage = s.usage();
    assert_eq!(usage.audit_used, 5_662_789, "harness: U8's audit share");
    assert_eq!(s.audit_tier(), ReserveTier::MutationFloor, "harness: floor");
    assert_eq!(s.audit_status(), AuditShareStatus::FullNoExporter);
    assert!(s.compaction_due(), "harness: a compaction is due");
    // harness: the copy of the covered audit share alone does not fit beside the files
    assert!(
        usage.journal_used + 2 * usage.audit_used > BUDGETS.total(),
        "harness: the transient is over the total: {usage:?}"
    );
    let before = files(&d);
    let frames = s.frames().to_vec();
    assert!(matches!(
        s.compact(&[&BootstrapFold]),
        Err(PersistError::Budget)
    ));
    assert_eq!(files(&d), before, "a refused compaction writes nothing");
    assert_eq!(
        s.read_only(),
        None,
        "a refused compaction keeps the store writable"
    );
    assert_eq!(s.usage(), usage);
    let e = s
        .append_batch(&[(0x8060, 1, with_gen(9_648)), (AUDIT_RECORD, 1, au.clone())])
        .unwrap_err();
    assert!(matches!(e, PersistError::AuditReserveFull), "{e:?}");
    assert_eq!(e.code(PersistPhase::Append), tel::TEL_AUDIT_RESERVE_FULL);
    assert!(matches!(
        s.append_batch(&[(0x8060, 1, with_gen(9_648))]),
        Err(PersistError::AuditReserveFull)
    ));
    assert!(matches!(
        s.compact(&[&BootstrapFold]),
        Err(PersistError::Budget)
    ));
    assert_eq!(files(&d), before, "nothing written after the refusal");
    drop(s);
    let mut s = Store::open_settled(&d.j, NODE).unwrap();
    assert_eq!(s.read_only(), None);
    assert_eq!(s.open_rule(), Rule::Zero);
    assert_eq!(s.frames(), frames.as_slice());
    assert_eq!(s.usage(), usage);
    assert_eq!(s.audit_status(), AuditShareStatus::FullNoExporter);
    assert_eq!(files(&d), before, "the reopen is identical");
    s.append::<RecoveryAction>(&[(0x8060, 1, with_gen(9_648)), (AUDIT_RECORD, 1, au.clone())])
        .unwrap();
}

/// The agent's layout (SEAM-19 §3.20): [`Store::open_agent`] keeps `log-` and `snapshot-` files in
/// `state_root/journal` and `audit-` files in `state_root/audit`; a reopen finds the moved records there.
#[test]
fn ct_dep_10_the_agent_layout_is_journal_and_audit_under_the_state_root() {
    let tmp = dirs("agent-root");
    let root = tmp.j.clone();
    let d = Dirs {
        j: root.join("journal"),
        a: root.join("audit"),
    };
    let mut s = Store::open_agent(&root, NODE).unwrap();
    s.set_segment_max(SEG);
    assert_eq!(s.audit_dir(), d.a.as_path());
    fixture(&mut s, 4, 0);
    let audit = s
        .frames()
        .iter()
        .filter(|f| f.record_type == AUDIT_RECORD)
        .cloned()
        .collect::<Vec<_>>();
    assert!(!audit.is_empty(), "harness: audit frames");
    let big_s = s.compact(&[]).unwrap().expect("compacted").snapshot_seq;
    assert!(d.j.join(snapshot_name(big_s)).exists());
    assert!(d.a.join(audit_name(big_s)).exists());
    drop(s);
    let s = Store::open_agent(&root, NODE).unwrap();
    assert_eq!(s.read_only(), None);
    assert_eq!(audit_of(&s), audit);
    drop(s);
    drop(d);
    drop(tmp);
}

// ---- the real 0.43 oracle (HIGH-2, §8.17 N-3, §8.19.4) ----

/// The F5 state (a first compaction's snapshot renamed, no marker: rule 2) of a small journal: six `[0x8013, 0x0100]`
/// batches in segments of 200 B. The real-0.43 golden's shape (a) was produced from exactly these bytes.
fn f5_small() -> Dirs {
    let t = dirs("oracle-small");
    {
        let mut s = Store::open_settled(&t.j, NODE).unwrap();
        s.set_segment_max(200);
        for k in 0..6u8 {
            s.append_batch(&[st(k % 2, k), aud(k)]).unwrap();
        }
    }
    let f5 = crash_before(&t, &[&LAST], "marker.tmp.write", 0, "oracle-f5s");
    assert_eq!(layout::classify(&f5.j, &f5.a).unwrap(), Rule::Two);
    f5
}

/// The F5 state of a journal whose one `log-` is 1,048,560 B (16 below [`SEGMENT_MAX`]), so 0.43's next batch rolls.
/// The golden's shape (b) was produced from exactly these bytes.
fn f5_big() -> Dirs {
    let t = dirs("oracle-big");
    {
        let mut s = Store::open_settled(&t.j, NODE).unwrap();
        for k in 0..3u8 {
            s.append_batch(&[st(k % 2, k), aud(k)]).unwrap();
        }
        let target: u64 = (1 << 20) - 16;
        loop {
            let last = t.j.join(log_name(*log_seqs(&t).last().unwrap()));
            let r = target - fs::metadata(&last).unwrap().len();
            if r == 0 {
                break;
            }
            let p = if r >= 65_568 + 33 {
                65_536
            } else if r > 65_568 {
                r - 32 - 33
            } else {
                r - 32
            };
            s.append_batch(&[(0x8021, 1, vec![0x21; p as usize])])
                .unwrap();
        }
        assert_eq!(log_seqs(&t).len(), 1, "harness: one segment");
    }
    let f5 = crash_before(&t, &[&LAST], "marker.tmp.write", 0, "oracle-f5b");
    assert_eq!(layout::classify(&f5.j, &f5.a).unwrap(), Rule::Two);
    f5
}

/// The W6 crash states the real 0.43 open was run over, named as in the manifest (`w6a/<k>-<step>` for the first
/// compaction of `build(6)`, `w6b/...` for the second after `fixture(4, 30)`).
fn oracle_states() -> Vec<(String, Dirs)> {
    let name = |set: &str, label: &str| {
        let (k, l) = label.split_once(':').unwrap();
        format!("{set}/{:03}-{l}", k.parse::<u32>().unwrap())
    };
    let t = dirs("oracle-w6a");
    build(&t, 6);
    let mut out: Vec<(String, Dirs)> = crash_states(&t, &[&LAST], "oracle-w6a")
        .into_iter()
        .map(|(l, d)| (name("w6a", &l), d))
        .collect();
    let t2 = dirs("oracle-w6b");
    build(&t2, 6);
    {
        let mut s = open(&t2);
        s.compact(&[&LAST]).unwrap().unwrap();
        fixture(&mut s, 4, 30);
    }
    out.extend(
        crash_states(&t2, &[&LAST], "oracle-w6b")
            .into_iter()
            .map(|(l, d)| (name("w6b", &l), d)),
    );
    out
}

/// What the real 12bfd9671 `Store::open` made of a copy of each state (slice 1105-223343-ad4533; manifest): its
/// `read_only()` or, when writable, its frame count and last seq.
const REAL_043: [(&str, &str); 43] = [
    ("f5-small", "writable n=18 last=18"),
    ("f5-big", "writable n=23 last=23"),
    ("w6a/001-audit.mkdir", "writable n=34 last=34"),
    ("w6a/002-audit.tmp.write", "writable n=34 last=34"),
    ("w6a/003-audit.tmp.sync", "writable n=34 last=34"),
    ("w6a/004-audit.rename", "writable n=34 last=34"),
    ("w6a/005-audit.dirsync", "writable n=34 last=34"),
    ("w6a/006-audit.readback", "writable n=34 last=34"),
    ("w6a/007-snapshot.tmp.write", "writable n=34 last=34"),
    ("w6a/008-snapshot.tmp.sync", "writable n=34 last=34"),
    ("w6a/009-snapshot.rename", "writable n=34 last=34"),
    ("w6a/010-snapshot.dirsync", "writable n=34 last=34"),
    ("w6a/011-snapshot.readback", "writable n=34 last=34"),
    ("w6a/012-marker.tmp.write", "writable n=34 last=34"),
    ("w6a/013-marker.tmp.sync", "writable n=34 last=34"),
    ("w6a/014-marker.link", "writable n=34 last=34"),
    (
        "w6a/015-marker.tmp.unlink",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6a/016-marker.dirsync",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6a/017-unlink.log",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6a/018-unlink.log",
        "read-only Scan(SeqGap { segment: 2, offset: 0, expected: 23, found: 35 })",
    ),
    (
        "w6a/019-unlink.log",
        "read-only Scan(SeqGap { segment: 1, offset: 0, expected: 12, found: 35 })",
    ),
    (
        "w6a/020-unlink.dirsync",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6b/001-audit.tmp.write",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6b/002-audit.tmp.sync",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6b/003-audit.rename",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6b/004-audit.dirsync",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6b/005-audit.readback",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6b/006-snapshot.tmp.write",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6b/007-snapshot.tmp.sync",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6b/008-snapshot.rename",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6b/009-snapshot.dirsync",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6b/010-snapshot.readback",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6b/011-marker.tmp.write",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6b/012-marker.tmp.sync",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6b/013-marker.link",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6b/014-marker.tmp.unlink",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6b/015-marker.dirsync",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6b/016-unlink.log",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6b/017-unlink.log",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6b/018-unlink.log",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6b/019-unlink.dirsync",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6b/020-snapshot.unlink",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
    (
        "w6b/021-snapshot.unlink.dirsync",
        "read-only Scan(UnknownCritical { record_type: 32770 })",
    ),
];

/// N-3 (§8.17, §8.19.4): the hand-written 0.43 model ([`open043`]) agrees with the real 0.43 `Store::open` on every
/// state it was run over: the same states, regenerated here, give the recorded outcome class (writable with the same
/// frame count and last seq, or read-only), and never `Fresh`.
#[test]
fn ct_dep_10_the_0_43_model_agrees_with_the_real_0_43_open() {
    let mut states = vec![
        ("f5-small".to_owned(), f5_small()),
        ("f5-big".to_owned(), f5_big()),
    ];
    states.extend(oracle_states());
    let got: Vec<String> = states.iter().map(|(n, _)| n.clone()).collect();
    let want: Vec<String> = REAL_043.iter().map(|(n, _)| (*n).to_owned()).collect();
    assert_eq!(
        got, want,
        "harness: the same states, in the manifest's order"
    );
    for ((name, d), (_, real)) in states.iter().zip(REAL_043) {
        let model = match open043(&d.j) {
            Old::Writable(v) => format!(
                "writable n={} last={}",
                v.len(),
                v.last().map_or(0, |f| f.1)
            ),
            Old::ReadOnly => "read-only".to_owned(),
            Old::Fresh => "fresh".to_owned(),
        };
        let real_class = if real.starts_with("read-only") {
            "read-only"
        } else {
            real
        };
        assert_eq!(
            model, real_class,
            "{name}: the model against the real 0.43 open"
        );
    }
}

/// One file of the real-0.43 golden: its path under the shape (`journal/<name>` or `audit/<name>`) and its bytes.
type Golden = Vec<(String, String, Vec<u8>)>;

/// Rebuilds the golden's files (fixtures/real-0.43-downgrade.v1.txt) as `(shape, path, bytes)`, each checked against its
/// recorded length and git blob id.
fn real_043_golden() -> Golden {
    let text = include_str!("fixtures/real-0.43-downgrade.v1.txt");
    let mut out = Vec::new();
    let mut cur: Option<(String, usize, String, Vec<u8>)> = None;
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let mut w = line.split(' ');
        match w.next().unwrap() {
            "file" => {
                let path = w.next().unwrap().to_owned();
                let len = w.next().unwrap().parse().unwrap();
                let blob = w.next().unwrap().to_owned();
                cur = Some((path, len, blob, Vec::new()));
            }
            "h" => {
                let hex = w.next().unwrap();
                let b = &mut cur.as_mut().unwrap().3;
                for i in (0..hex.len()).step_by(2) {
                    b.push(u8::from_str_radix(&hex[i..i + 2], 16).unwrap());
                }
            }
            "r" => {
                let n: usize = w.next().unwrap().parse().unwrap();
                let byte = u8::from_str_radix(w.next().unwrap(), 16).unwrap();
                cur.as_mut().unwrap().3.extend(std::iter::repeat_n(byte, n));
            }
            "end" => {
                let (path, len, blob, bytes) = cur.take().unwrap();
                assert_eq!(bytes.len(), len, "{path}: length");
                assert_eq!(
                    crate::journal::old_reader::blob_id(&bytes),
                    blob,
                    "{path}: git blob id"
                );
                let (shape, rest) = path.split_once('/').unwrap();
                out.push((shape.to_owned(), rest.to_owned(), bytes));
            }
            other => panic!("golden: unknown line kind {other:?}"),
        }
    }
    assert!(cur.is_none(), "golden: an unterminated file");
    out
}

/// HIGH-2 (§8.19.5, §8.19.6 M-c) on the REAL 0.43 bytes: a downgraded 0.43 reader opened a copy of the F5 state and
/// appended one batch, (a) inside `log-n`, (b) in a rolled `log-<S+1>`. The golden is exactly this test's F5 plus the
/// 0.43 append (every other file byte-equal). The 0.44 open takes rule 3 (roll back): `snapshot-S` and `audit-S` gone,
/// read-write, frames 1..S+k contiguous and equal to the chain the 0.43 model reads, the 0.43 batch last.
#[test]
fn ct_dep_10_real_0_43_downgrade_appends_roll_back() {
    let golden = real_043_golden();
    for (shape, f5, byte, last) in [
        ("shape-a", f5_small(), 0xA1u8, 19u64),
        ("shape-b", f5_big(), 0xB1, 25),
    ] {
        let mine: Vec<&(String, String, Vec<u8>)> =
            golden.iter().filter(|g| g.0 == shape).collect();
        let f5_files: BTreeMap<String, Vec<u8>> = files(&f5)
            .into_iter()
            .map(|(n, b)| {
                (
                    n.replacen("j/", "journal/", 1).replacen("a/", "audit/", 1),
                    b,
                )
            })
            .collect();
        let mut appended = 0;
        for (_, path, bytes) in &mine {
            match f5_files.get(path) {
                Some(b) if b == bytes => {}
                // the one log- 0.43 appended to: the F5 bytes, then the batch
                Some(b) if bytes.starts_with(b) && bytes.len() > b.len() => appended += 1,
                // the one log- 0.43 rolled to
                None if path.starts_with("journal/log-") => appended += 1,
                _ => panic!("{shape}/{path}: not the F5 state plus a 0.43 append"),
            }
        }
        assert_eq!(appended, 1, "{shape}: one log- touched by 0.43");
        assert_eq!(
            mine.len(),
            f5_files.len() + usize::from(shape == "shape-b"),
            "{shape}: no file lost"
        );
        let d = dirs(&format!("real043-{shape}"));
        fs::create_dir_all(&d.j).unwrap();
        fs::create_dir_all(&d.a).unwrap();
        for (_, path, bytes) in &mine {
            let (dir, name) = path.split_once('/').unwrap();
            let target = if dir == "journal" { &d.j } else { &d.a };
            fs::write(target.join(name), bytes).unwrap();
        }
        let Old::Writable(chain) = open043(&d.j) else {
            panic!("{shape}: the 0.43 model reads the chain")
        };
        assert_eq!(
            layout::classify(&d.j, &d.a).unwrap(),
            Rule::Three,
            "{shape}"
        );
        let s = Store::open_settled(&d.j, NODE).unwrap();
        assert_eq!(
            (s.read_only(), s.open_rule()),
            (None, Rule::Three),
            "{shape}"
        );
        assert!(
            snapshot_seqs(&d).is_empty() && audit_seqs(&d).is_empty(),
            "{shape}: rolled back"
        );
        let seqs: Vec<u64> = s.frames().iter().map(|f| f.seq).collect();
        assert_eq!(
            seqs,
            (1..=last).collect::<Vec<_>>(),
            "{shape}: 1..S+k contiguous"
        );
        let frames: Vec<(u16, u64, u16, u16, Vec<u8>)> = s
            .frames()
            .iter()
            .map(|f| {
                (
                    f.flags,
                    f.seq,
                    f.record_type,
                    f.payload_version,
                    f.payload.clone(),
                )
            })
            .collect();
        assert_eq!(frames, chain, "{shape}: the chain 0.43 wrote");
        assert_eq!(
            s.frames().last().unwrap().payload,
            vec![1, byte, 0x5A, 0x5A],
            "{shape}: the 0.43 batch"
        );
    }
}
