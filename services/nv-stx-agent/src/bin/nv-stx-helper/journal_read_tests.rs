//! The helper's read-only host-journal view (SEAM-19 §3.20, §3.21): the floor reading of `0x8050` over real NVJ1
//! segments written with `nv_stx_journal`'s own codec. ALLOW: no record reads as `NEVER_ENTERED`, the last record
//! wins, a `Disabling` completed by `ProductionIneligible` at its epoch, a second segment, an open tail batch and a
//! `*.nvj.tmp` left unread. DENY: every way the journal cannot be read whole and trusted refuses, never a mode.

use super::*;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_config::devmode_record::DevelopmentModeRecord;
use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START, JOURNAL_HEADER};
use nv_stx_journal::header::header_payload;

/// The `0x8001` frame's `payload_version` (the payload's own format is key 1 inside it).
const HEADER_VERSION: u16 = 1;
use rustix::fs::{Mode, OFlags};

use crate::accounts::AgentIds;

static SEQ: AtomicU32 = AtomicU32::new(0);

const BATCH: u16 = FLAG_BATCH_START | FLAG_BATCH_END;

fn frame(
    flags: u16,
    seq: u64,
    record_type: u16,
    payload_version: u16,
    payload: Vec<u8>,
) -> Vec<u8> {
    Frame {
        flags,
        seq,
        record_type,
        payload_version,
        payload,
    }
    .encode()
    .unwrap()
}

/// A `0x8050` frame of `(mode, epoch)` at `seq`, one batch.
pub(crate) fn mode_frame(seq: u64, mode: NodeMode, epoch: u64) -> Vec<u8> {
    let rec = DevelopmentModeRecord {
        mode,
        development_epoch: DevelopmentEpoch::new(epoch).unwrap(),
        actor_uid: 0,
        actor_tty: None,
    };
    frame(
        BATCH,
        seq,
        mode_rec::RECORD_TYPE,
        mode_rec::PAYLOAD_VERSION,
        mode_rec::encode(&rec).unwrap(),
    )
}

/// A segment's header frame at `seq` (a lone frame, flags 0, as the agent writes it).
pub(crate) fn header_frame(seq: u64) -> Vec<u8> {
    frame(
        0,
        seq,
        JOURNAL_HEADER,
        HEADER_VERSION,
        header_payload(&[7; 16], seq),
    )
}

/// Writes `/var/lib/nv-stx/agent/journal/log-<seq 1>.nvj` beneath `root`: a header, then one `0x8050` batch per
/// `(mode, epoch)`, beside the agent's `journal.lock`; the directory 0700 and the files as the agent leaves them.
pub(crate) fn write_journal(root: &Path, modes: &[(NodeMode, u64)]) -> PathBuf {
    let dir = root.join(JOURNAL_REL);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut b = header_frame(1);
    for (i, (m, e)) in modes.iter().enumerate() {
        b.extend(mode_frame(2 + u64::try_from(i).unwrap(), *m, *e));
    }
    // the running agent's appender lock, as `Store::open` leaves it (0600 under its UMask=0077)
    let lock = dir.join(AGENT_LOCK);
    std::fs::write(&lock, b"").unwrap();
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600)).unwrap();
    let seg = dir.join(format!("log-{:016x}.nvj", 1));
    std::fs::write(&seg, b).unwrap();
    std::fs::set_permissions(&seg, std::fs::Permissions::from_mode(0o640)).unwrap();
    seg
}

struct Bed {
    dir: PathBuf,
    host: Host,
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn bed() -> Bed {
    let dir = std::env::temp_dir().join(format!(
        "jr-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let probe = dir.join(".own");
    std::fs::write(&probe, b"").unwrap();
    let m = std::fs::metadata(&probe).unwrap();
    std::fs::remove_file(&probe).unwrap();
    use std::os::unix::fs::MetadataExt;
    let (uid, gid) = (m.uid(), m.gid());
    let root = rustix::fs::open(
        dir.as_path(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    Bed {
        host: Host {
            root,
            root_path: dir.clone(),
            root_uid: uid,
            agent: Ok(AgentIds { uid, gid }),
        },
        dir,
    }
}

fn epoch(n: u64) -> DevelopmentEpoch {
    DevelopmentEpoch::new(n).unwrap()
}

fn refused(b: &Bed, cause: &str) {
    let e = persisted_mode(&b.host).unwrap_err();
    assert!(
        e.detail.contains(cause),
        "{:?} does not name {cause:?}",
        e.detail
    );
}

#[test]
fn the_journal_mode_is_the_floor_reading_of_its_0x8050_records() {
    // no record: never entered
    let b = bed();
    write_journal(&b.dir, &[]);
    assert_eq!(persisted_mode(&b.host), Ok(NEVER_ENTERED));
    // the last record wins
    let b = bed();
    write_journal(
        &b.dir,
        &[
            (NodeMode::Development, 2),
            (NodeMode::Disabling, 3),
            (NodeMode::Development, 4),
        ],
    );
    assert_eq!(
        persisted_mode(&b.host),
        Ok((NodeMode::Development, epoch(4)))
    );
    // ProductionIneligible completes a Disabling at its epoch
    let b = bed();
    write_journal(
        &b.dir,
        &[
            (NodeMode::Development, 2),
            (NodeMode::Disabling, 3),
            (NodeMode::ProductionIneligible, 3),
        ],
    );
    assert_eq!(
        persisted_mode(&b.host),
        Ok((NodeMode::ProductionIneligible, epoch(3)))
    );
}

#[test]
fn a_second_segment_an_open_tail_batch_and_a_tmp_segment_are_read_as_the_agent_would() {
    let b = bed();
    let seg = write_journal(&b.dir, &[(NodeMode::Development, 2)]);
    // a second segment continues the seq: header at 3, Disabling at 4, Development at 5
    let mut s2 = header_frame(3);
    s2.extend(mode_frame(4, NodeMode::Disabling, 3));
    s2.extend(mode_frame(5, NodeMode::Development, 4));
    // the agent mid-append: a batch started and not ended is not committed, so not read
    s2.extend(frame(
        FLAG_BATCH_START,
        6,
        mode_rec::RECORD_TYPE,
        mode_rec::PAYLOAD_VERSION,
        mode_rec::encode(&DevelopmentModeRecord {
            mode: NodeMode::Disabling,
            development_epoch: epoch(5),
            actor_uid: 0,
            actor_tty: None,
        })
        .unwrap(),
    ));
    let s2p = seg.with_file_name(format!("log-{:016x}.nvj", 3));
    std::fs::write(&s2p, s2).unwrap();
    std::fs::set_permissions(&s2p, std::fs::Permissions::from_mode(0o640)).unwrap();
    // a segment the agent is still creating
    std::fs::write(
        seg.with_file_name(format!("log-{:016x}.nvj.tmp", 7)),
        b"partial",
    )
    .unwrap();
    assert_eq!(
        persisted_mode(&b.host),
        Ok((NodeMode::Development, epoch(4)))
    );
}

#[test]
fn a_mode_record_that_does_not_decode_or_rolls_back_is_refused_never_read_as_a_mode() {
    // a rollback: the epoch falls
    let b = bed();
    write_journal(
        &b.dir,
        &[(NodeMode::Development, 4), (NodeMode::Development, 3)],
    );
    refused(&b, "does not follow the one before it");
    // the same epoch twice (only Disabling -> ProductionIneligible may repeat it)
    let b = bed();
    write_journal(
        &b.dir,
        &[(NodeMode::Development, 3), (NodeMode::Disabling, 3)],
    );
    refused(&b, "does not follow the one before it");
    // an undecodable payload, CRC-valid
    let b = bed();
    let seg = write_journal(&b.dir, &[]);
    let mut bytes = std::fs::read(&seg).unwrap();
    bytes.extend(frame(
        BATCH,
        2,
        mode_rec::RECORD_TYPE,
        mode_rec::PAYLOAD_VERSION,
        vec![0xff, 0x00],
    ));
    std::fs::write(&seg, bytes).unwrap();
    refused(&b, "does not decode");
    // an unknown payload_version
    let b = bed();
    let seg = write_journal(&b.dir, &[]);
    let mut bytes = std::fs::read(&seg).unwrap();
    let rec = mode_rec::encode(&DevelopmentModeRecord {
        mode: NodeMode::Development,
        development_epoch: epoch(2),
        actor_uid: 0,
        actor_tty: None,
    })
    .unwrap();
    bytes.extend(frame(BATCH, 2, mode_rec::RECORD_TYPE, 9, rec));
    std::fs::write(&seg, bytes).unwrap();
    refused(&b, "does not decode");
}

#[test]
fn a_journal_the_helper_cannot_read_whole_and_trust_is_refused() {
    // absent
    let b = bed();
    refused(&b, "does not exist");
    // a seq gap: read-only for this version
    let b = bed();
    let seg = write_journal(&b.dir, &[]);
    let mut bytes = std::fs::read(&seg).unwrap();
    bytes.extend(mode_frame(3, NodeMode::Development, 2));
    std::fs::write(&seg, bytes).unwrap();
    refused(&b, "read-only for this version");
    // a damaged frame before the tail: read-only
    let b = bed();
    let seg = write_journal(
        &b.dir,
        &[(NodeMode::Development, 2), (NodeMode::Disabling, 3)],
    );
    let mut bytes = std::fs::read(&seg).unwrap();
    let at = header_frame(1).len() + 40;
    bytes[at] ^= 0x01;
    std::fs::write(&seg, bytes).unwrap();
    let e = persisted_mode(&b.host).unwrap_err();
    assert!(
        e.detail.contains("read-only for this version") || e.detail.contains("does not decode"),
        "{}",
        e.detail
    );
    // compacted: a snapshot, or a marker temporary
    for name in [
        format!("snapshot-{:016x}.nvj", 1),
        format!(".tmp-marker-{:016x}", 2),
    ] {
        let b = bed();
        let seg = write_journal(&b.dir, &[(NodeMode::Development, 2)]);
        std::fs::write(seg.with_file_name(name), b"").unwrap();
        refused(&b, "compacted read owed");
    }
    // an unexpected name
    let b = bed();
    let seg = write_journal(&b.dir, &[(NodeMode::Development, 2)]);
    std::fs::write(seg.with_file_name("log-1.nvj"), b"").unwrap();
    refused(&b, "unexpected file");
    // the directory group-writable
    let b = bed();
    write_journal(&b.dir, &[(NodeMode::Development, 2)]);
    std::fs::set_permissions(
        b.dir.join(JOURNAL_REL),
        std::fs::Permissions::from_mode(0o770),
    )
    .unwrap();
    refused(&b, "group- or other-writable");
    // a segment other-writable
    let b = bed();
    let seg = write_journal(&b.dir, &[(NodeMode::Development, 2)]);
    std::fs::set_permissions(&seg, std::fs::Permissions::from_mode(0o646)).unwrap();
    refused(&b, "group- or other-writable");
    // a segment that is a symlink to a real one
    let b = bed();
    let seg = write_journal(&b.dir, &[(NodeMode::Development, 2)]);
    let real = b.dir.join("elsewhere.nvj");
    std::fs::rename(&seg, &real).unwrap();
    std::os::unix::fs::symlink(&real, &seg).unwrap();
    refused(&b, "is a symlink");
    // the journal directory a symlink
    let b = bed();
    write_journal(&b.dir, &[(NodeMode::Development, 2)]);
    let j = b.dir.join(JOURNAL_REL);
    let moved = b.dir.join("journal-real");
    std::fs::rename(&j, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &j).unwrap();
    refused(&b, "not a plain directory");
    // owned by someone other than the agent
    let mut b = bed();
    write_journal(&b.dir, &[(NodeMode::Development, 2)]);
    let ids = b.host.agent.clone().unwrap();
    b.host.agent = Ok(AgentIds {
        uid: ids.uid.wrapping_add(1),
        gid: ids.gid,
    });
    refused(&b, "not the agent's");
    // no segment at all
    let b = bed();
    let seg = write_journal(&b.dir, &[]);
    std::fs::remove_file(seg).unwrap();
    refused(&b, "has no segment");
}

#[test]
fn log_segment_names_are_exactly_sixteen_lowercase_hex() {
    assert_eq!(log_seq("log-0000000000000001.nvj"), Some(1));
    assert_eq!(log_seq("log-00000000000000ff.nvj"), Some(255));
    for bad in [
        "log-1.nvj",
        "log-00000000000000FF.nvj",
        "log-0000000000000001.nvj.tmp",
        "log-00000000000000001.nvj",
        "snapshot-0000000000000001.nvj",
        "log-000000000000000g.nvj",
    ] {
        assert_eq!(log_seq(bad), None, "{bad}");
    }
}
