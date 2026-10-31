//! Versioned binary codec for the consensus adapter's persisted values (WP-M0-16 task 1).
//!
//! The adapter stores openraft log entries, votes, memberships and state-machine snapshots in redb. openraft's own
//! serialization needs `serde` plus a format crate, and the workspace's only serde format crate (`serde_json`) is a
//! tool-class dependency, so these few types are encoded by hand. Every value starts with the magic `"KCE1"` and a
//! version byte; an unknown magic, version or tag, a truncated value or trailing bytes are rejected (never guessed).
//! All integers are big-endian. This is the engine-harness store format of the OD-KMS-02 candidate, not the SEAM-22
//! §3.12 state-store family format, which arrives with `state/codec.rs`.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use openraft::{
    CommittedLeaderId, EmptyNode, Entry, EntryPayload, LogId, Membership, StoredMembership, Vote,
};

use super::adapter::{KmsCommand, KmsRaftConfig};

/// Magic of every value written by this codec.
pub const MAGIC: [u8; 4] = *b"KCE1";
/// The only version this build writes and reads.
pub const VERSION: u8 = 1;

const KIND_ENTRY: u8 = 1;
const KIND_VOTE: u8 = 2;
const KIND_LOG_ID: u8 = 3;
const KIND_MEMBERSHIP: u8 = 4;
const KIND_SNAPSHOT: u8 = 5;

const PAYLOAD_BLANK: u8 = 0;
const PAYLOAD_NORMAL: u8 = 1;
const PAYLOAD_MEMBERSHIP: u8 = 2;

/// Limits that keep a corrupt length from turning into a huge allocation.
const MAX_COMMAND: usize = 16 * 1024 * 1024;
const MAX_SET: usize = 4096;

/// Decoding failure. Carries no value bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CodecError {
    /// The value does not start with `"KCE1"`.
    BadMagic,
    /// A version other than [`VERSION`].
    UnknownVersion(u8),
    /// A kind other than the expected one.
    WrongKind(u8),
    /// An unknown entry-payload tag.
    UnknownPayload(u8),
    /// The value ended early.
    Truncated,
    /// Bytes remain after the value.
    TrailingBytes,
    /// A length exceeds its limit.
    TooLarge,
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CodecError::BadMagic => f.write_str("KCE1: bad magic"),
            CodecError::UnknownVersion(v) => write!(f, "KCE1: unknown version {v}"),
            CodecError::WrongKind(k) => write!(f, "KCE1: unexpected kind {k}"),
            CodecError::UnknownPayload(t) => write!(f, "KCE1: unknown payload tag {t}"),
            CodecError::Truncated => f.write_str("KCE1: truncated value"),
            CodecError::TrailingBytes => f.write_str("KCE1: trailing bytes"),
            CodecError::TooLarge => f.write_str("KCE1: length over limit"),
        }
    }
}

impl std::error::Error for CodecError {}

struct Writer(Vec<u8>);

impl Writer {
    fn new(kind: u8) -> Self {
        let mut v = Vec::with_capacity(64);
        v.extend_from_slice(&MAGIC);
        v.push(VERSION);
        v.push(kind);
        Writer(v)
    }
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        // lengths are bounded by MAX_COMMAND on the read side; a writer never produces more than u32::MAX
        self.u32(u32::try_from(b.len()).unwrap_or(u32::MAX));
        self.0.extend_from_slice(b);
    }
    fn log_id(&mut self, id: &LogId<u64>) {
        self.u64(id.leader_id.term);
        self.u64(id.leader_id.node_id);
        self.u64(id.index);
    }
    fn opt_log_id(&mut self, id: &Option<LogId<u64>>) {
        match id {
            None => self.u8(0),
            Some(id) => {
                self.u8(1);
                self.log_id(id);
            }
        }
    }
    fn membership(&mut self, m: &Membership<u64, EmptyNode>) {
        let configs = m.get_joint_config();
        self.u32(u32::try_from(configs.len()).unwrap_or(u32::MAX));
        for c in configs {
            self.u32(u32::try_from(c.len()).unwrap_or(u32::MAX));
            for id in c {
                self.u64(*id);
            }
        }
        let nodes: Vec<u64> = m.nodes().map(|(id, _)| *id).collect();
        self.u32(u32::try_from(nodes.len()).unwrap_or(u32::MAX));
        for id in nodes {
            self.u64(id);
        }
    }
    fn stored_membership(&mut self, m: &StoredMembership<u64, EmptyNode>) {
        self.opt_log_id(m.log_id());
        self.membership(m.membership());
    }
}

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8], kind: u8) -> Result<Self, CodecError> {
        let mut r = Reader { b };
        if r.take(4)? != MAGIC {
            return Err(CodecError::BadMagic);
        }
        let v = r.u8()?;
        if v != VERSION {
            return Err(CodecError::UnknownVersion(v));
        }
        let k = r.u8()?;
        if k != kind {
            return Err(CodecError::WrongKind(k));
        }
        Ok(r)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        if self.b.len() < n {
            return Err(CodecError::Truncated);
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }
    fn u8(&mut self) -> Result<u8, CodecError> {
        self.take(1)?.first().copied().ok_or(CodecError::Truncated)
    }
    fn u32(&mut self) -> Result<u32, CodecError> {
        let mut a = [0u8; 4];
        a.copy_from_slice(self.take(4)?);
        Ok(u32::from_be_bytes(a))
    }
    fn u64(&mut self) -> Result<u64, CodecError> {
        let mut a = [0u8; 8];
        a.copy_from_slice(self.take(8)?);
        Ok(u64::from_be_bytes(a))
    }
    fn len(&mut self, max: usize) -> Result<usize, CodecError> {
        let n = usize::try_from(self.u32()?).map_err(|_| CodecError::TooLarge)?;
        if n > max {
            return Err(CodecError::TooLarge);
        }
        Ok(n)
    }
    fn bytes(&mut self) -> Result<Vec<u8>, CodecError> {
        let n = self.len(MAX_COMMAND)?;
        Ok(self.take(n)?.to_vec())
    }
    fn log_id(&mut self) -> Result<LogId<u64>, CodecError> {
        let term = self.u64()?;
        let node = self.u64()?;
        let index = self.u64()?;
        Ok(LogId::new(CommittedLeaderId::new(term, node), index))
    }
    fn opt_log_id(&mut self) -> Result<Option<LogId<u64>>, CodecError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.log_id()?)),
            t => Err(CodecError::UnknownPayload(t)),
        }
    }
    fn membership(&mut self) -> Result<Membership<u64, EmptyNode>, CodecError> {
        let nc = self.len(MAX_SET)?;
        let mut configs = Vec::with_capacity(nc);
        for _ in 0..nc {
            let n = self.len(MAX_SET)?;
            let mut set = BTreeSet::new();
            for _ in 0..n {
                set.insert(self.u64()?);
            }
            configs.push(set);
        }
        let nn = self.len(MAX_SET)?;
        let mut nodes = BTreeMap::new();
        for _ in 0..nn {
            nodes.insert(self.u64()?, EmptyNode {});
        }
        Ok(Membership::new(configs, nodes))
    }
    fn stored_membership(&mut self) -> Result<StoredMembership<u64, EmptyNode>, CodecError> {
        let id = self.opt_log_id()?;
        Ok(StoredMembership::new(id, self.membership()?))
    }
    fn finish(self) -> Result<(), CodecError> {
        if self.b.is_empty() {
            Ok(())
        } else {
            Err(CodecError::TrailingBytes)
        }
    }
}

/// Encodes a log entry. Refuses a command over 16 MiB or a membership over 4096 configs or nodes, the limits the
/// decoder enforces, so nothing is written that could not be read back.
pub fn encode_entry(e: &Entry<KmsRaftConfig>) -> Result<Vec<u8>, CodecError> {
    let mut w = Writer::new(KIND_ENTRY);
    w.log_id(&e.log_id);
    match &e.payload {
        EntryPayload::Blank => w.u8(PAYLOAD_BLANK),
        EntryPayload::Normal(c) => {
            if c.0.len() > MAX_COMMAND {
                return Err(CodecError::TooLarge);
            }
            w.u8(PAYLOAD_NORMAL);
            w.bytes(&c.0);
        }
        EntryPayload::Membership(m) => {
            let configs = m.get_joint_config();
            if configs.len() > MAX_SET
                || configs.iter().any(|c| c.len() > MAX_SET)
                || m.nodes().count() > MAX_SET
            {
                return Err(CodecError::TooLarge);
            }
            w.u8(PAYLOAD_MEMBERSHIP);
            w.membership(m);
        }
    }
    Ok(w.0)
}

/// Decodes a log entry.
pub fn decode_entry(b: &[u8]) -> Result<Entry<KmsRaftConfig>, CodecError> {
    let mut r = Reader::new(b, KIND_ENTRY)?;
    let log_id = r.log_id()?;
    let payload = match r.u8()? {
        PAYLOAD_BLANK => EntryPayload::Blank,
        PAYLOAD_NORMAL => EntryPayload::Normal(KmsCommand(r.bytes()?)),
        PAYLOAD_MEMBERSHIP => EntryPayload::Membership(r.membership()?),
        t => return Err(CodecError::UnknownPayload(t)),
    };
    r.finish()?;
    Ok(Entry { log_id, payload })
}

/// Encodes a vote.
pub fn encode_vote(v: &Vote<u64>) -> Vec<u8> {
    let mut w = Writer::new(KIND_VOTE);
    w.u64(v.leader_id.term);
    w.u64(v.leader_id.node_id);
    w.u8(u8::from(v.committed));
    w.0
}

/// Decodes a vote.
pub fn decode_vote(b: &[u8]) -> Result<Vote<u64>, CodecError> {
    let mut r = Reader::new(b, KIND_VOTE)?;
    let term = r.u64()?;
    let node = r.u64()?;
    let committed = match r.u8()? {
        0 => false,
        1 => true,
        t => return Err(CodecError::UnknownPayload(t)),
    };
    r.finish()?;
    Ok(if committed {
        Vote::new_committed(term, node)
    } else {
        Vote::new(term, node)
    })
}

/// Encodes an optional log ID (committed index, purge point, last applied).
pub fn encode_opt_log_id(id: &Option<LogId<u64>>) -> Vec<u8> {
    let mut w = Writer::new(KIND_LOG_ID);
    w.opt_log_id(id);
    w.0
}

/// Decodes an optional log ID.
pub fn decode_opt_log_id(b: &[u8]) -> Result<Option<LogId<u64>>, CodecError> {
    let mut r = Reader::new(b, KIND_LOG_ID)?;
    let id = r.opt_log_id()?;
    r.finish()?;
    Ok(id)
}

/// Encodes a stored membership.
pub fn encode_stored_membership(m: &StoredMembership<u64, EmptyNode>) -> Vec<u8> {
    let mut w = Writer::new(KIND_MEMBERSHIP);
    w.stored_membership(m);
    w.0
}

/// Decodes a stored membership.
pub fn decode_stored_membership(b: &[u8]) -> Result<StoredMembership<u64, EmptyNode>, CodecError> {
    let mut r = Reader::new(b, KIND_MEMBERSHIP)?;
    let m = r.stored_membership()?;
    r.finish()?;
    Ok(m)
}

/// The full state-machine image carried by a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotImage {
    /// Snapshot identifier (openraft `SnapshotId`).
    pub snapshot_id: String,
    /// Last log ID included.
    pub last_applied: Option<LogId<u64>>,
    /// Membership as of `last_applied`.
    pub membership: StoredMembership<u64, EmptyNode>,
    /// Applied commands by log index.
    pub applied: BTreeMap<u64, Vec<u8>>,
}

/// Encodes a snapshot image.
pub fn encode_snapshot(s: &SnapshotImage) -> Vec<u8> {
    let mut w = Writer::new(KIND_SNAPSHOT);
    w.bytes(s.snapshot_id.as_bytes());
    w.opt_log_id(&s.last_applied);
    w.stored_membership(&s.membership);
    w.u64(u64::try_from(s.applied.len()).unwrap_or(u64::MAX));
    for (i, c) in &s.applied {
        w.u64(*i);
        w.bytes(c);
    }
    w.0
}

/// Decodes a snapshot image.
pub fn decode_snapshot(b: &[u8]) -> Result<SnapshotImage, CodecError> {
    let mut r = Reader::new(b, KIND_SNAPSHOT)?;
    let snapshot_id =
        String::from_utf8(r.bytes()?).map_err(|_| CodecError::UnknownPayload(0xFF))?;
    let last_applied = r.opt_log_id()?;
    let membership = r.stored_membership()?;
    let n = r.u64()?;
    let mut applied = BTreeMap::new();
    for _ in 0..n {
        let i = r.u64()?;
        applied.insert(i, r.bytes()?);
    }
    r.finish()?;
    Ok(SnapshotImage {
        snapshot_id,
        last_applied,
        membership,
        applied,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lid(t: u64, n: u64, i: u64) -> LogId<u64> {
        LogId::new(CommittedLeaderId::new(t, n), i)
    }

    fn members() -> Membership<u64, EmptyNode> {
        Membership::new(
            vec![BTreeSet::from([1, 2, 3]), BTreeSet::from([2, 3, 4])],
            BTreeMap::from([
                (1, EmptyNode {}),
                (2, EmptyNode {}),
                (3, EmptyNode {}),
                (4, EmptyNode {}),
            ]),
        )
    }

    #[test]
    fn codec_round_trips() {
        for payload in [
            EntryPayload::Blank,
            EntryPayload::Normal(KmsCommand(b"grant".to_vec())),
            EntryPayload::Membership(members()),
        ] {
            let e = Entry::<KmsRaftConfig> {
                log_id: lid(7, 2, 42),
                payload,
            };
            let d = decode_entry(&encode_entry(&e).unwrap()).unwrap();
            assert_eq!(d.log_id, e.log_id);
            assert_eq!(format!("{:?}", d.payload), format!("{:?}", e.payload));
        }
        for v in [Vote::new(3 << 40, 1), Vote::new_committed(9, 2)] {
            assert_eq!(decode_vote(&encode_vote(&v)).unwrap(), v);
        }
        for id in [None, Some(lid(1, 1, 1))] {
            assert_eq!(decode_opt_log_id(&encode_opt_log_id(&id)).unwrap(), id);
        }
        let sm = StoredMembership::new(Some(lid(1, 1, 3)), members());
        assert_eq!(
            decode_stored_membership(&encode_stored_membership(&sm)).unwrap(),
            sm
        );
        let img = SnapshotImage {
            snapshot_id: "1-1-3-0".into(),
            last_applied: Some(lid(1, 1, 3)),
            membership: sm,
            applied: BTreeMap::from([(2, b"a".to_vec()), (3, b"bc".to_vec())]),
        };
        assert_eq!(decode_snapshot(&encode_snapshot(&img)).unwrap(), img);
    }

    #[test]
    fn codec_rejects_unknown_and_truncated() {
        let good = encode_vote(&Vote::new(1, 1));
        let mut bad = good.clone();
        bad[0] = b'X';
        assert_eq!(decode_vote(&bad), Err(CodecError::BadMagic));
        let mut v2 = good.clone();
        v2[4] = 2;
        assert_eq!(decode_vote(&v2), Err(CodecError::UnknownVersion(2)));
        let mut kind = good.clone();
        kind[5] = KIND_ENTRY;
        assert_eq!(decode_vote(&kind), Err(CodecError::WrongKind(KIND_ENTRY)));
        assert_eq!(
            decode_vote(&good[..good.len() - 1]),
            Err(CodecError::Truncated)
        );
        let mut long = good.clone();
        long.push(0);
        assert_eq!(decode_vote(&long), Err(CodecError::TrailingBytes));
        let e = encode_entry(&Entry::<KmsRaftConfig> {
            log_id: lid(1, 1, 1),
            payload: EntryPayload::Blank,
        })
        .unwrap();
        let mut tag = e.clone();
        let last = tag.len() - 1;
        tag[last] = 9;
        assert_eq!(
            decode_entry(&tag).map(|_| ()),
            Err(CodecError::UnknownPayload(9))
        );
        // A corrupt length cannot request a huge allocation.
        let mut huge = encode_entry(&Entry::<KmsRaftConfig> {
            log_id: lid(1, 1, 1),
            payload: EntryPayload::Normal(KmsCommand(vec![1])),
        })
        .unwrap();
        let at = 6 + 24 + 1;
        huge[at..at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(decode_entry(&huge).map(|_| ()), Err(CodecError::TooLarge));
    }

    #[test]
    fn codec_refuses_to_write_what_it_could_not_read() {
        // DENY: a command over the decoder's limit is refused at write time, never written with a clamped length.
        let big = Entry::<KmsRaftConfig> {
            log_id: lid(1, 1, 1),
            payload: EntryPayload::Normal(KmsCommand(vec![0; MAX_COMMAND + 1])),
        };
        assert_eq!(encode_entry(&big), Err(CodecError::TooLarge));
        // PRESERVE: a command exactly at the limit round-trips.
        let max = Entry::<KmsRaftConfig> {
            log_id: lid(1, 1, 2),
            payload: EntryPayload::Normal(KmsCommand(vec![7; MAX_COMMAND])),
        };
        let back = decode_entry(&encode_entry(&max).unwrap()).unwrap();
        assert!(
            matches!(back.payload, EntryPayload::Normal(KmsCommand(ref c)) if c.len() == MAX_COMMAND)
        );
    }
}
