//! The verifier journal (SEAM-13 §3.2 `src/journal/`, OD-ID-03 (a); S5.4 slice 1, WP-D4-04 task 0): this member's
//! revocation-feed entries on disk, so a restart serves every entry it published before.
//!
//! Slice 1 is one member (OD-ID-03 allows one in development). Slice 2's [`raft`] replicates the same record stream
//! among members through openraft over redb ([`FeedJournal`] is the feed's choice of the two). The journal is independent of TiKV/PD and of nv-stx-kms (§3.21 "Verifier state and
//! HA").
//!
//! **Records.** The file is a sequence of frames, each `"NVJ1"` ‖ `len` (u32 big-endian) ‖ the first 16 bytes of
//! SHA-256(payload) ‖ payload. The payload is the §3.16 feed payload (`revocation::encode_unsigned`) of a snapshot
//! carrying exactly one entry, at that entry's `effective_generation`, so the journal reuses the feed's CDDL and its
//! decoder's checks and adds only the framing.
//!
//! **Durability.** [`Journal::append`] writes one frame and `fdatasync`s before it returns; the feed publishes an
//! entry only after that, so a published entry is on disk. A write or sync that fails poisons the journal: every later
//! append is refused (the file's tail is unknown) until a restart reopens it.
//!
//! **Open.** [`Journal::open`] reads every frame. An incomplete or unverifiable frame **at the end** (what is left fits
//! one frame and no frame after it verifies) is a torn append, never acknowledged: it is cut off and the cut is synced.
//! An unverifiable frame with a verifying frame after it, a record of
//! another trust domain or cluster, or a payload that is not one entry is damage, and the start is refused: nothing
//! is repaired by guessing. The file is created 0600 when absent and used only when it is a regular file owned by
//! this process and private (SEAM-13 INV-ID-58, as `--member-key`).
//!
//! Nothing here logs an entry: only counts and offsets.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use aws_lc_rs::digest;
use nv_stx_identity::revocation::{
    FEED_CAP, RevocationEntry, RevocationFeed, decode_unsigned, encode_unsigned,
};

/// A frame's magic.
const MAGIC: &[u8; 4] = b"NVJ1";
/// Magic, length and digest.
const HEADER_LEN: usize = 4 + 4 + 16;
/// The largest journal a start reads (a full feed's entries many times over; bounds the start's memory).
pub(crate) const MAX_FILE: u64 = 64 << 20;

/// Why the journal refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JournalError {
    /// The file could not be opened, read, written or synced.
    Io(String),
    /// The file is not this process's private regular file.
    NotPrivate(String),
    /// A frame before the end does not verify, or a record does not belong here.
    Damaged(String),
    /// An earlier append failed; nothing more is written until a restart.
    Poisoned,
    /// The entry does not encode as one feed payload, or (S5.4 slice 2) the replicated journal's state machine
    /// refused its record.
    Entry(String),
    /// (S5.4 slice 2) The replicated journal did not commit the entry (no quorum within the append timeout, not the
    /// leader, or the engine stopped) or did not start; nothing was acknowledged.
    Unavailable(String),
}

impl core::fmt::Display for JournalError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            JournalError::Io(e) => write!(f, "journal: {e}"),
            JournalError::NotPrivate(e) => write!(f, "journal: {e}"),
            JournalError::Damaged(e) => write!(f, "journal damaged: {e}"),
            JournalError::Poisoned => f.write_str("journal: an earlier append failed"),
            JournalError::Entry(e) => write!(f, "journal: entry: {e}"),
            JournalError::Unavailable(e) => write!(f, "journal: not committed: {e}"),
        }
    }
}

/// The record of `e`: the §3.16 feed payload of a snapshot carrying exactly that entry, at its
/// `effective_generation` (module docs, "Records"; the replicated journal's records are the same bytes).
pub(crate) fn encode_record(
    trust_domain: &str,
    cluster_id: [u8; 16],
    e: &RevocationEntry,
) -> Result<Vec<u8>, JournalError> {
    encode_unsigned(&RevocationFeed {
        cluster_id,
        trust_domain: trust_domain.to_owned(),
        generation: e.effective_generation,
        base_generation: 0,
        issued_at_ms: e.effective_from_ms,
        entries: vec![e.clone()],
        trust_bundle_generation: 0,
        heartbeat: false,
    })
    .map_err(|err| JournalError::Entry(format!("{err:?}")))
}

/// The entry of `payload` when it is a record of `trust_domain` and `cluster_id` carrying exactly one entry; otherwise
/// why not (no entry content).
pub(crate) fn decode_record(
    payload: &[u8],
    trust_domain: &str,
    cluster_id: [u8; 16],
) -> Result<RevocationEntry, String> {
    if payload.len() > FEED_CAP {
        return Err("over the feed's size cap".into());
    }
    let f: RevocationFeed = decode_unsigned(payload).map_err(|e| format!("{e:?}"))?;
    if f.trust_domain != trust_domain || f.cluster_id != cluster_id {
        return Err("another trust domain's or cluster's".into());
    }
    let [e] = <[RevocationEntry; 1]>::try_from(f.entries)
        .map_err(|_| "not exactly one entry".to_owned())?;
    Ok(e)
}

/// (S5.4) Where the feed makes an entry durable before publishing it: slice 1's file journal (`serve --journal`) or
/// slice 2's replicated journal (`serve --journal-raft`). Same contract: `Ok` only once the entry is durable (synced,
/// or committed by a majority and applied), and an error acknowledges nothing.
#[derive(Debug)]
pub(crate) enum FeedJournal {
    /// Slice 1, one file.
    File(Journal),
    /// Slice 2, openraft over redb.
    Replicated(raft::ReplicatedJournal),
}

impl FeedJournal {
    /// Makes `e` durable (the variant's contract).
    pub(crate) fn append(&mut self, e: &RevocationEntry) -> Result<(), JournalError> {
        match self {
            FeedJournal::File(j) => j.append(e),
            FeedJournal::Replicated(j) => j.append(e),
        }
    }
}

impl From<Journal> for FeedJournal {
    fn from(j: Journal) -> Self {
        FeedJournal::File(j)
    }
}

impl From<raft::ReplicatedJournal> for FeedJournal {
    fn from(j: raft::ReplicatedJournal) -> Self {
        FeedJournal::Replicated(j)
    }
}

/// The open journal of one trust domain and cluster.
pub(crate) struct Journal {
    path: PathBuf,
    file: File,
    trust_domain: String,
    cluster_id: [u8; 16],
    poisoned: bool,
}

impl core::fmt::Debug for Journal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Journal")
            .field("path", &self.path)
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

/// The first 16 bytes of SHA-256(`payload`).
fn check(payload: &[u8]) -> [u8; 16] {
    let d = digest::digest(&digest::SHA256, payload);
    let mut out = [0u8; 16];
    out.copy_from_slice(d.as_ref().get(..16).unwrap_or(&[0; 16]));
    out
}

/// One frame of `payload`.
fn frame(payload: &[u8]) -> Result<Vec<u8>, JournalError> {
    let len = u32::try_from(payload.len()).map_err(|_| JournalError::Entry("too large".into()))?;
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&check(payload));
    out.extend_from_slice(payload);
    Ok(out)
}

/// What [`parse`] found: the entries of every good frame and where the good prefix ends.
struct Parsed {
    entries: Vec<RevocationEntry>,
    good_len: usize,
}

/// The payload of a frame that verifies at the start of `rest`, if one does.
fn verified_frame(rest: &[u8]) -> Option<&[u8]> {
    let header = rest.get(..HEADER_LEN)?;
    let (magic, tail) = header.split_at(4);
    let (len, digest_bytes) = tail.split_at(4);
    let len = u32::from_be_bytes(len.try_into().ok()?) as usize;
    if magic != MAGIC || len == 0 || len > FEED_CAP {
        return None;
    }
    let payload = rest.get(HEADER_LEN..HEADER_LEN + len)?;
    (check(payload).as_slice() == digest_bytes).then_some(payload)
}

/// The frames of `bytes` for `trust_domain` and `cluster_id` (module docs, "Open"). A frame that does not verify is
/// the torn last append (its offset is [`Parsed::good_len`]) only when what is left could be one frame and no frame
/// after it verifies; otherwise it is damage, so an acknowledged record is never cut off.
fn parse(bytes: &[u8], trust_domain: &str, cluster_id: [u8; 16]) -> Result<Parsed, JournalError> {
    let mut entries = Vec::new();
    let mut at = 0usize;
    while at < bytes.len() {
        let rest = bytes.get(at..).unwrap_or_default();
        let Some(payload) = verified_frame(rest) else {
            let later = (1..rest.len()).any(|i| {
                rest.get(i..)
                    .is_some_and(|r| r.starts_with(MAGIC) && verified_frame(r).is_some())
            });
            if rest.len() <= HEADER_LEN + FEED_CAP && !later {
                break;
            }
            return Err(JournalError::Damaged(format!(
                "the frame at {at} does not verify and records follow it"
            )));
        };
        let len = payload.len();
        let e = decode_record(payload, trust_domain, cluster_id)
            .map_err(|e| JournalError::Damaged(format!("record at {at}: {e}")))?;
        entries.push(e);
        at += HEADER_LEN + len;
    }
    Ok(Parsed {
        entries,
        good_len: at,
    })
}

impl Journal {
    /// Opens (or creates 0600) the journal at `path` for `trust_domain` and `cluster_id` and returns it with every
    /// entry it holds, in append order (module docs, "Open").
    pub(crate) fn open(
        path: &Path,
        trust_domain: &str,
        cluster_id: [u8; 16],
    ) -> Result<(Journal, Vec<RevocationEntry>), JournalError> {
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
        let io = |e: std::io::Error| JournalError::Io(format!("{}: {e}", path.display()));
        let not_private =
            |what: &str| JournalError::NotPrivate(format!("{}: {what}", path.display()));
        match std::fs::symlink_metadata(path) {
            Ok(l) if !l.file_type().is_file() => return Err(not_private("not a regular file")),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)
                    .map_err(io)?;
                f.sync_all().map_err(io)?;
                if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                    File::open(dir).and_then(|d| d.sync_all()).map_err(io)?;
                }
            }
            Err(e) => return Err(io(e)),
        }
        let l = std::fs::symlink_metadata(path).map_err(io)?;
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(io)?;
        let m = file.metadata().map_err(io)?;
        // the opened file is the one checked (no swap between the lstat and the open)
        if (m.dev(), m.ino()) != (l.dev(), l.ino()) || !m.is_file() {
            return Err(not_private("changed while opening"));
        }
        // SEAM-13 INV-ID-58: a verifier state file is used only when this process owns it, through the store's rule
        nv_stx_identity::keystore::check_owned_by_process(&m)
            .map_err(|e| not_private(&e.to_string()))?;
        if m.mode() & 0o077 != 0 {
            return Err(not_private("readable or writable by group or others"));
        }
        if m.len() > MAX_FILE {
            return Err(JournalError::Damaged(format!(
                "{} bytes, over {MAX_FILE}",
                m.len()
            )));
        }
        let mut bytes = Vec::new();
        (&mut file)
            .take(MAX_FILE + 1)
            .read_to_end(&mut bytes)
            .map_err(io)?;
        let parsed = parse(&bytes, trust_domain, cluster_id)?;
        if parsed.good_len < bytes.len() {
            // an append that never returned, so never acknowledged: cut off, and the cut synced
            tracing::warn!(
                journal.cut_at = parsed.good_len,
                journal.dropped_bytes = bytes.len() - parsed.good_len,
                journal.entries = parsed.entries.len(),
                "verifier journal: a torn last append is cut off"
            );
            file.set_len(parsed.good_len as u64).map_err(io)?;
            file.sync_all().map_err(io)?;
        }
        file.seek(SeekFrom::End(0)).map_err(io)?;
        tracing::info!(
            journal.entries = parsed.entries.len(),
            journal.bytes = parsed.good_len,
            "verifier journal opened"
        );
        Ok((
            Journal {
                path: path.to_owned(),
                file,
                trust_domain: trust_domain.to_owned(),
                cluster_id,
                poisoned: false,
            },
            parsed.entries,
        ))
    }

    /// Appends `e` and syncs it (module docs, "Durability"). On any failure the journal is poisoned.
    pub(crate) fn append(&mut self, e: &RevocationEntry) -> Result<(), JournalError> {
        if self.poisoned {
            return Err(JournalError::Poisoned);
        }
        let payload = encode_record(&self.trust_domain, self.cluster_id, e)?;
        let bytes = frame(&payload)?;
        if let Err(err) = self
            .file
            .write_all(&bytes)
            .and_then(|()| self.file.sync_data())
        {
            self.poisoned = true;
            tracing::error!(
                journal.path = %self.path.display(),
                error = %err,
                "verifier journal: an append failed; the journal is poisoned until a restart"
            );
            return Err(JournalError::Io(err.to_string()));
        }
        Ok(())
    }
}

pub(crate) mod raft;
#[cfg(test)]
mod tests;
