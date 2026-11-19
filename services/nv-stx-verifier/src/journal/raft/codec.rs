//! Versioned binary codec of the replicated journal's persisted openraft values (S5.4 slice 2).
//!
//! A trimmed copy of the KMS consensus harness's codec (pattern only: the verifier never links nv-stx-kms-core,
//! SEAM-01 INV-WS-19), with its own magic so a file of one can never be read as the other. openraft's own
//! serialization needs `serde` plus a format crate, so these few types are encoded by hand. Every value starts with
//! the magic `"VJR1"`, a version byte and a kind byte; an unknown magic, version, kind or tag, a truncated value or
//! trailing bytes are refused, never guessed. Integers are big-endian. The journal record itself (the payload of a
//! normal entry) is the slice 1 record, a single-entry §3.16 feed payload, carried as opaque bytes here.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use openraft::{
    CommittedLeaderId, EmptyNode, Entry, EntryPayload, LogId, Membership, StoredMembership, Vote,
};

use super::{JournalRecord, VerifierRaft};

/// Magic of every value this codec writes.
pub(crate) const MAGIC: [u8; 4] = *b"VJR1";
/// The only version this build writes and reads.
pub(crate) const VERSION: u8 = 1;

const KIND_ENTRY: u8 = 1;
const KIND_VOTE: u8 = 2;
const KIND_LOG_ID: u8 = 3;
const KIND_MEMBERSHIP: u8 = 4;
const KIND_SNAPSHOT: u8 = 5;

const PAYLOAD_BLANK: u8 = 0;
const PAYLOAD_NORMAL: u8 = 1;
const PAYLOAD_MEMBERSHIP: u8 = 2;

/// A record is a §3.16 feed payload (at most `FEED_CAP`); a corrupt length never turns into a huge allocation.
const MAX_RECORD: usize = 1 << 20;
/// Members and joint configurations.
const MAX_SET: usize = 64;
/// Records in one snapshot image.
const MAX_RECORDS: u64 = 1 << 20;

/// Why a value did not decode. Carries no value bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CodecError {
    /// The value does not start with `"VJR1"`.
    BadMagic,
    /// A version other than [`VERSION`].
    UnknownVersion(u8),
    /// A kind other than the expected one.
    WrongKind(u8),
    /// An unknown tag.
    UnknownTag(u8),
    /// The value ended early.
    Truncated,
    /// Bytes remain after the value.
    TrailingBytes,
    /// A length or count exceeds its limit.
    TooLarge,
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CodecError::BadMagic => f.write_str("VJR1: bad magic"),
            CodecError::UnknownVersion(v) => write!(f, "VJR1: unknown version {v}"),
            CodecError::WrongKind(k) => write!(f, "VJR1: unexpected kind {k}"),
            CodecError::UnknownTag(t) => write!(f, "VJR1: unknown tag {t}"),
            CodecError::Truncated => f.write_str("VJR1: truncated value"),
            CodecError::TrailingBytes => f.write_str("VJR1: trailing bytes"),
            CodecError::TooLarge => f.write_str("VJR1: length over limit"),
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
    /// Bytes of at most [`MAX_RECORD`] (every caller checks first, so the length always fits).
    fn bytes(&mut self, b: &[u8]) {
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

fn membership_fits(m: &Membership<u64, EmptyNode>) -> bool {
    let configs = m.get_joint_config();
    configs.len() <= MAX_SET
        && configs.iter().all(|c| c.len() <= MAX_SET)
        && m.nodes().count() <= MAX_SET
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
        let n = self.len(MAX_RECORD)?;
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
            t => Err(CodecError::UnknownTag(t)),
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

/// Encodes a log entry. Refuses what the decoder would refuse (a record over 1 MiB, a membership over 64 members or
/// configurations), so nothing is written that could not be read back.
pub(crate) fn encode_entry(e: &Entry<VerifierRaft>) -> Result<Vec<u8>, CodecError> {
    let mut w = Writer::new(KIND_ENTRY);
    w.log_id(&e.log_id);
    match &e.payload {
        EntryPayload::Blank => w.u8(PAYLOAD_BLANK),
        EntryPayload::Normal(rec) => {
            if rec.0.len() > MAX_RECORD {
                return Err(CodecError::TooLarge);
            }
            w.u8(PAYLOAD_NORMAL);
            w.bytes(&rec.0);
        }
        EntryPayload::Membership(m) => {
            if !membership_fits(m) {
                return Err(CodecError::TooLarge);
            }
            w.u8(PAYLOAD_MEMBERSHIP);
            w.membership(m);
        }
    }
    Ok(w.0)
}

/// Decodes a log entry.
pub(crate) fn decode_entry(b: &[u8]) -> Result<Entry<VerifierRaft>, CodecError> {
    let mut r = Reader::new(b, KIND_ENTRY)?;
    let log_id = r.log_id()?;
    let payload = match r.u8()? {
        PAYLOAD_BLANK => EntryPayload::Blank,
        PAYLOAD_NORMAL => EntryPayload::Normal(JournalRecord(r.bytes()?)),
        PAYLOAD_MEMBERSHIP => EntryPayload::Membership(r.membership()?),
        t => return Err(CodecError::UnknownTag(t)),
    };
    r.finish()?;
    Ok(Entry { log_id, payload })
}

/// Encodes a vote.
pub(crate) fn encode_vote(v: &Vote<u64>) -> Vec<u8> {
    let mut w = Writer::new(KIND_VOTE);
    w.u64(v.leader_id.term);
    w.u64(v.leader_id.node_id);
    w.u8(u8::from(v.committed));
    w.0
}

/// Decodes a vote.
pub(crate) fn decode_vote(b: &[u8]) -> Result<Vote<u64>, CodecError> {
    let mut r = Reader::new(b, KIND_VOTE)?;
    let term = r.u64()?;
    let node = r.u64()?;
    let committed = match r.u8()? {
        0 => false,
        1 => true,
        t => return Err(CodecError::UnknownTag(t)),
    };
    r.finish()?;
    Ok(if committed {
        Vote::new_committed(term, node)
    } else {
        Vote::new(term, node)
    })
}

/// Encodes an optional log ID (committed, purged, last applied).
pub(crate) fn encode_opt_log_id(id: &Option<LogId<u64>>) -> Vec<u8> {
    let mut w = Writer::new(KIND_LOG_ID);
    w.opt_log_id(id);
    w.0
}

/// Decodes an optional log ID.
pub(crate) fn decode_opt_log_id(b: &[u8]) -> Result<Option<LogId<u64>>, CodecError> {
    let mut r = Reader::new(b, KIND_LOG_ID)?;
    let id = r.opt_log_id()?;
    r.finish()?;
    Ok(id)
}

/// Encodes a stored membership.
pub(crate) fn encode_stored_membership(m: &StoredMembership<u64, EmptyNode>) -> Vec<u8> {
    let mut w = Writer::new(KIND_MEMBERSHIP);
    w.stored_membership(m);
    w.0
}

/// Decodes a stored membership.
pub(crate) fn decode_stored_membership(
    b: &[u8],
) -> Result<StoredMembership<u64, EmptyNode>, CodecError> {
    let mut r = Reader::new(b, KIND_MEMBERSHIP)?;
    let m = r.stored_membership()?;
    r.finish()?;
    Ok(m)
}

/// The state machine's image a snapshot carries: every applied record by log index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SnapshotImage {
    /// openraft's snapshot identifier.
    pub(crate) snapshot_id: String,
    /// The last log ID included.
    pub(crate) last_applied: Option<LogId<u64>>,
    /// The membership as of `last_applied`.
    pub(crate) membership: StoredMembership<u64, EmptyNode>,
    /// The applied journal records by log index.
    pub(crate) applied: BTreeMap<u64, Vec<u8>>,
}

/// Encodes a snapshot image (the records are ones the state machine accepted, so each fits [`MAX_RECORD`]).
pub(crate) fn encode_snapshot(s: &SnapshotImage) -> Vec<u8> {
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
pub(crate) fn decode_snapshot(b: &[u8]) -> Result<SnapshotImage, CodecError> {
    let mut r = Reader::new(b, KIND_SNAPSHOT)?;
    let snapshot_id = String::from_utf8(r.bytes()?).map_err(|_| CodecError::UnknownTag(0xFF))?;
    let last_applied = r.opt_log_id()?;
    let membership = r.stored_membership()?;
    let n = r.u64()?;
    if n > MAX_RECORDS {
        return Err(CodecError::TooLarge);
    }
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
