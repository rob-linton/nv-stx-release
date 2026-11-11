//! The S1 node spool's files (SEAM-18 §3.7 "S1, the node protected spool", §3.8 "The spool segment"; SEAM-19 0.46
//! §3.20 "The node spool", §3.9 spool rule). Synchronous: only the writer thread ([`super::writer`]) calls it.
//!
//! Open, in order (each failure leaves the spool unopened, so audited work is refused and readiness names it):
//! 1. List the directory from its descriptor (storage resolved and verified it: `openat2` beneath the verified pool
//!    mount, owner and mode through SEAM-13 INV-ID-58's rule). A name of the temporary form is a crash leftover:
//!    `unlinkat`, then the directory is `fsync`ed. A segment name is read. In a bed build only, the six fixed bed
//!    file names are skipped unread (nv-stx3's ruling D1); any other name is corruption.
//! 2. Read every segment with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` and check it: an `fstat` regular file the owner
//!    rule accepts; the first frame a format 2 kind 2 `JournalHeader` naming this node whose `created_seq` equals its
//!    own frame's seq and the name's; every other frame one `0x0100` audit record as a one-frame batch; seqs +1 across
//!    a boot's segments, the boot's first at 1. A torn final frame of a boot's last segment is truncated; anything
//!    else is corruption. Each segment's preallocation beyond its end is released (ruling D3).
//! 3. Choose the boot, `max(boot_seq, 1 + highest on disk)`, and write it back to `boot-seq` (temporary file,
//!    `fdatasync`, rename, directory `fsync`) before the boot's first segment.
//! 4. Create the boot's one segment (no rolling in this slice, ruling D3; owed): the temporary with `O_EXCL`, its
//!    header frame, `fdatasync`, `linkat` without replacement (`EEXIST` is corruption), `unlinkat` of the temporary,
//!    directory `fsync`. Reserve the rest of the budget on it with `fallocate(KEEP_SIZE)`; a refused reservation
//!    leaves the spool unopened, never an unreserved write.
//!
//! Append: frames are written in order and covered by one `fdatasync` (group commit). A frame that would pass the
//! budget is not written (the caller counts it). A write or `fdatasync` error makes the spool read-only: nothing more
//! is written and the caller treats every frame of that batch as not admitted.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};

use nv_stx_journal::frame::{
    self, AUDIT_RECORD, Decoded, FLAG_AUDIT, FLAG_BATCH_END, FLAG_BATCH_START, Frame,
    JOURNAL_HEADER,
};
use nv_stx_journal::header::{self, Kind, Reader};
use nv_stx_telemetry::audit::proto::ReserveTier;
use nv_stx_telemetry::audit::reserve::tier_of;
use nv_stx_telemetry::audit::s1::{self, SpoolName};
use rustix::fs::{
    AtFlags, Dir, FallocateFlags, FileType, Mode, OFlags, Stat, fallocate, fdatasync, fstat, fsync,
    ftruncate, linkat, openat, renameat, unlinkat,
};

/// The `0x0100` record's payload version.
const AUDIT_PAYLOAD_VERSION: u16 = 1;
/// The `0x8001` header's payload version (SEAM-19 0.46: 1 for both formats).
const HEADER_PAYLOAD_VERSION: u16 = 1;
/// One audit frame's flags: the audit bit and a one-frame batch.
const EVENT_FLAGS: u16 = FLAG_AUDIT | FLAG_BATCH_START | FLAG_BATCH_END;
/// The producer epoch counter's file in `producers/<account>/` (SEAM-19 §3.9, text `u32`).
const BOOT_SEQ: &str = "boot-seq";
/// Its temporary while it is rewritten.
const BOOT_SEQ_TMP: &str = ".boot-seq.tmp";

/// Why the spool did not open. Every one refuses audited work; none reads as "full" (SEAM-19 0.46 "Fail closed").
#[derive(Debug)]
pub enum OpenError {
    /// The directory could not be listed, a name could not be `stat`ed or a segment could not be read, or a leftover
    /// could not be removed.
    Io(&'static str, io::Error),
    /// The spool's content is not what this writer wrote: the spool is read-only (§3.8; SEAM-19 §3.20 recovery).
    Corrupt(String),
    /// The boot would pass `u32::MAX`.
    BootOverflow,
    /// The budget could not be reserved (an unsupported filesystem, `ENOSPC`): ruling D3.
    Reserve(io::Error),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(what, e) => write!(f, "{what}: {e}"),
            Self::Corrupt(why) => write!(f, "corrupt: {why}"),
            Self::BootOverflow => f.write_str("the boot would pass u32::MAX"),
            Self::Reserve(e) => write!(f, "the spool budget could not be reserved: {e}"),
        }
    }
}

/// Why an append wrote nothing more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppendError {
    /// A write or `fdatasync` failed, now or before: the spool is read-only.
    ReadOnly,
}

/// What the spool's open needs besides the two directories.
pub struct SpoolConfig<'a> {
    /// This node's `NodeId`.
    pub node: [u8; 16],
    /// The budget in bytes (SEAM-18 §3.9: 256 MiB per node).
    pub budget: u64,
    /// Names skipped unread at open: the bed's six fixed files in a bed build, empty in a product build (ruling D1).
    pub skip_names: &'a [&'a str],
    /// The owner rule for a segment's `fstat` (storage passes SEAM-13's `check_owned_by_process`, INV-ID-58).
    pub owner_ok: &'a dyn Fn(&Stat) -> bool,
}

/// An open spool: the boot's one segment, appended at its end.
pub struct Spool {
    file: File,
    node: [u8; 16],
    boot: u32,
    next_seq: u64,
    used: u64,
    budget: u64,
    read_only: bool,
}

impl std::fmt::Debug for Spool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Spool")
            .field("boot", &self.boot)
            .field("next_seq", &self.next_seq)
            .field("used", &self.used)
            .field("budget", &self.budget)
            .field("read_only", &self.read_only)
            .finish_non_exhaustive()
    }
}

fn corrupt(why: impl Into<String>) -> OpenError {
    OpenError::Corrupt(why.into())
}

fn read_all(fd: OwnedFd) -> io::Result<Vec<u8>> {
    let mut v = Vec::new();
    File::from(fd).read_to_end(&mut v)?;
    Ok(v)
}

/// One segment as listed.
struct Listed {
    name: String,
    boot: u32,
    created_seq: u64,
}

/// The highest seq a segment's frames reach, after its header and audit frames were checked; truncates a torn final
/// frame when `last_of_boot`.
fn check_segment(
    dir: &OwnedFd,
    seg: &Listed,
    node: &[u8; 16],
    expect_first: Option<u64>,
    last_of_boot: bool,
    owner_ok: &dyn Fn(&Stat) -> bool,
) -> Result<(u64, u64), OpenError> {
    let fd = openat(
        dir,
        seg.name.as_str(),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| OpenError::Io("open a segment", e.into()))?;
    let st = fstat(&fd).map_err(|e| OpenError::Io("fstat a segment", e.into()))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || !owner_ok(&st) {
        return Err(corrupt(format!(
            "{} is not a regular file of this account",
            seg.name
        )));
    }
    let bytes = read_all(fd).map_err(|e| OpenError::Io("read a segment", e))?;
    let mut at = 0usize;
    let mut last_seq: Option<u64> = None;
    let mut valid_end = 0usize;
    while at < bytes.len() {
        let rest = bytes.get(at..).unwrap_or_default();
        let (f, len) = match frame::decode(rest) {
            Decoded::Ok(f, len) => (f, len),
            // a short or damaged final frame: torn when nothing follows the extent it declares
            Decoded::Short => break,
            // the journal's own torn-tail rule (recover.rs): the damaged frame's declared extent reaches the end, or,
            // with a damaged header, nothing but zeros follows
            Decoded::Invalid { extent, .. } => {
                let torn = match extent {
                    Some(x) => at.checked_add(x).is_none_or(|e| e >= bytes.len()),
                    None => rest.iter().all(|&b| b == 0),
                };
                if torn {
                    break;
                }
                return Err(corrupt(format!("{}: a damaged frame mid-file", seg.name)));
            }
        };
        match last_seq {
            None => {
                if f.record_type != JOURNAL_HEADER {
                    return Err(corrupt(format!("{}: no JournalHeader first", seg.name)));
                }
                let h = header::parse(&f.payload)
                    .map_err(|e| corrupt(format!("{}: header {e:?}", seg.name)))?;
                if !Reader::Spool.accepts(&h) || h.node_id != *node {
                    return Err(corrupt(format!(
                        "{}: not this node's spool header",
                        seg.name
                    )));
                }
                if h.created_seq != f.seq || f.seq != seg.created_seq {
                    return Err(corrupt(format!("{}: created_seq disagrees", seg.name)));
                }
                if let Some(want) = expect_first
                    && f.seq != want
                {
                    return Err(corrupt(format!(
                        "boot {}: missing seqs before {}",
                        seg.boot, f.seq
                    )));
                }
            }
            Some(prev) => {
                if f.record_type != AUDIT_RECORD || f.flags != EVENT_FLAGS {
                    return Err(corrupt(format!(
                        "{}: a frame that is not an audit record",
                        seg.name
                    )));
                }
                if Some(f.seq) != prev.checked_add(1) {
                    return Err(corrupt(format!("{}: a missing seq after {prev}", seg.name)));
                }
            }
        }
        last_seq = Some(f.seq);
        at = at
            .checked_add(len)
            .ok_or_else(|| corrupt("segment length"))?;
        valid_end = at;
    }
    let Some(last) = last_seq else {
        return Err(corrupt(format!("{}: no header frame", seg.name)));
    };
    let mut size = u64::try_from(bytes.len()).map_err(|_| corrupt("segment length"))?;
    let valid = u64::try_from(valid_end).map_err(|_| corrupt("segment length"))?;
    // §3.7 S1 "Failure": a torn final frame is truncated on open, only at a boot's end; earlier it is a lost range
    let wfd = openat(
        dir,
        seg.name.as_str(),
        OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| OpenError::Io("open a segment to trim", e.into()))?;
    if valid < size {
        if !last_of_boot {
            return Err(corrupt(format!(
                "{}: a torn frame before the boot's end",
                seg.name
            )));
        }
        ftruncate(&wfd, valid).map_err(|e| OpenError::Io("truncate a torn frame", e.into()))?;
        fdatasync(&wfd).map_err(|e| OpenError::Io("truncate a torn frame", e.into()))?;
        size = valid;
    }
    // ruling D3: an earlier boot's reservation beyond its end goes back to the pool
    match fallocate(
        &wfd,
        FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE,
        size,
        u64::from(u32::MAX),
    ) {
        Ok(()) | Err(rustix::io::Errno::OPNOTSUPP) => {}
        Err(e) => return Err(OpenError::Io("release a segment's reservation", e.into())),
    }
    Ok((last, size))
}

/// Reads `boot-seq` (text `u32`, an optional final newline). Missing or unreadable reads as 0 (SEAM-18 §3.18: the
/// counter restarts), and the disk's boots still keep every position unique.
fn read_boot_seq(producers: &OwnedFd) -> u32 {
    let Ok(fd) = openat(
        producers,
        BOOT_SEQ,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return 0;
    };
    let Ok(bytes) = read_all(fd) else {
        return 0;
    };
    std::str::from_utf8(&bytes)
        .ok()
        .map(|s| s.strip_suffix('\n').unwrap_or(s))
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0)
}

/// Writes `boot` back to `boot-seq` under its own rule: temporary file, `fdatasync`, rename, directory `fsync`.
fn write_boot_seq(producers: &OwnedFd, boot: u32) -> io::Result<()> {
    let fd = openat(
        producers,
        BOOT_SEQ_TMP,
        OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )?;
    let mut f = File::from(fd);
    f.write_all(format!("{boot}\n").as_bytes())?;
    fdatasync(&f)?;
    renameat(producers, BOOT_SEQ_TMP, producers, BOOT_SEQ)?;
    fsync(producers)?;
    Ok(())
}

impl Spool {
    /// Opens the spool in `dir` (the verified `nv-stx-spool/storage/` directory, opened `O_RDONLY | O_DIRECTORY`),
    /// with `producers` the role's `producers/<account>/` directory.
    ///
    /// # Errors
    /// [`OpenError`]: the spool stays unopened and audited work is refused.
    pub fn open(
        dir: OwnedFd,
        producers: &OwnedFd,
        cfg: &SpoolConfig<'_>,
    ) -> Result<Self, OpenError> {
        let mut segments: Vec<Listed> = Vec::new();
        let mut removed = false;
        {
            let mut d =
                Dir::read_from(&dir).map_err(|e| OpenError::Io("list the spool", e.into()))?;
            while let Some(e) = d.read() {
                let e = e.map_err(|e| OpenError::Io("list the spool", e.into()))?;
                let raw = e.file_name().to_bytes();
                if raw == b"." || raw == b".." {
                    continue;
                }
                let name = String::from_utf8_lossy(raw).into_owned();
                match s1::classify(raw) {
                    SpoolName::Segment { boot, created_seq } => segments.push(Listed {
                        name,
                        boot,
                        created_seq,
                    }),
                    // §3.8 "Names": a crash leftover from create; it never held an AuditRef
                    SpoolName::Temp { .. } => {
                        unlinkat(&dir, name.as_str(), AtFlags::empty())
                            .map_err(|e| OpenError::Io("remove a leftover temporary", e.into()))?;
                        removed = true;
                    }
                    SpoolName::Other if cfg.skip_names.contains(&name.as_str()) => {}
                    SpoolName::Other => return Err(corrupt(format!("unexpected name {name:?}"))),
                }
            }
        }
        if removed {
            fsync(&dir).map_err(|e| OpenError::Io("fsync the spool directory", e.into()))?;
        }
        segments.sort_by_key(|s| (s.boot, s.created_seq));
        let mut used = 0u64;
        let mut i = 0usize;
        while let Some(first) = segments.get(i) {
            let boot = first.boot;
            let n = segments
                .iter()
                .skip(i)
                .take_while(|s| s.boot == boot)
                .count();
            // §3.8: a boot whose lowest created_seq is above 1 lost its first segment (nothing forwards yet)
            let mut expect = Some(1u64);
            for k in 0..n {
                let idx = i.checked_add(k).ok_or_else(|| corrupt("segment count"))?;
                let seg = segments.get(idx).ok_or_else(|| corrupt("segment count"))?;
                let last_of_boot = k.checked_add(1) == Some(n);
                let (last, size) =
                    check_segment(&dir, seg, &cfg.node, expect, last_of_boot, cfg.owner_ok)?;
                used = used
                    .checked_add(size)
                    .ok_or_else(|| corrupt("spool size"))?;
                expect = last.checked_add(1);
            }
            i = i.checked_add(n).ok_or_else(|| corrupt("segment count"))?;
        }
        let highest = segments.last().map(|s| s.boot);
        let boot =
            s1::choose_boot(read_boot_seq(producers), highest).ok_or(OpenError::BootOverflow)?;
        write_boot_seq(producers, boot).map_err(|e| OpenError::Io("write boot-seq back", e))?;
        // the boot's one segment, header frame seq 1
        let header = Frame {
            flags: 0,
            seq: 1,
            record_type: JOURNAL_HEADER,
            payload_version: HEADER_PAYLOAD_VERSION,
            payload: header::header_payload_v2(&cfg.node, 1, Kind::Spool),
        }
        .encode()
        .map_err(|_| corrupt("header frame"))?;
        let name = s1::segment_name(boot, 1);
        let tmp = s1::temp_name(boot, 1);
        let fd = openat(
            &dir,
            tmp.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|e| match e {
            rustix::io::Errno::EXIST => corrupt(format!("{tmp} exists after cleanup")),
            e => OpenError::Io("create the segment", e.into()),
        })?;
        let mut file = File::from(fd);
        file.write_all(&header)
            .and_then(|()| fdatasync(&file).map_err(io::Error::from))
            .map_err(|e| OpenError::Io("write the segment header", e))?;
        // §3.7 S1 "Durable": linked without replacement, so an existing segment is never overwritten
        linkat(&dir, tmp.as_str(), &dir, name.as_str(), AtFlags::empty()).map_err(|e| match e {
            rustix::io::Errno::EXIST => corrupt(format!("{name} exists")),
            e => OpenError::Io("link the segment", e.into()),
        })?;
        unlinkat(&dir, tmp.as_str(), AtFlags::empty())
            .map_err(|e| OpenError::Io("remove the temporary", e.into()))?;
        fsync(&dir).map_err(|e| OpenError::Io("fsync the spool directory", e.into()))?;
        let header_len = u64::try_from(header.len()).map_err(|_| corrupt("header length"))?;
        used = used
            .checked_add(header_len)
            .ok_or_else(|| corrupt("spool size"))?;
        // ruling D3: the budget is reserved before the first event; refused means the spool does not open
        let rest = cfg.budget.saturating_sub(used);
        if rest > 0 {
            fallocate(&file, FallocateFlags::KEEP_SIZE, header_len, rest)
                .map_err(|e| OpenError::Reserve(e.into()))?;
        }
        Ok(Self {
            file,
            node: cfg.node,
            boot,
            next_seq: 2,
            used,
            budget: cfg.budget,
            read_only: false,
        })
    }

    /// The spool's boot.
    #[must_use]
    pub fn boot(&self) -> u32 {
        self.boot
    }

    /// This node's `NodeId`.
    #[must_use]
    pub fn node(&self) -> [u8; 16] {
        self.node
    }

    /// The §3.9 tier of the spool now.
    #[must_use]
    pub fn tier(&self) -> ReserveTier {
        tier_of(self.used, self.budget)
    }

    /// Whether a write or `fdatasync` failed.
    #[must_use]
    pub fn read_only(&self) -> bool {
        self.read_only
    }

    /// Appends `events` (exact `nvstx.audit.v1` bytes, each with whether it stops at the recovery floor) as one-frame
    /// batches, in order, and covers them with one `fdatasync`. Returns each event's frame seq, or `None` for one
    /// that was not written: it would pass the budget, or it stops at the floor and the spool, with the frames before
    /// it, has reached `recovery-floor` (§3.9: a refusal kind is never admitted there, even mid-batch).
    ///
    /// # Errors
    /// [`AppendError::ReadOnly`]: nothing of this call is durable.
    pub fn append(&mut self, events: &[(Vec<u8>, bool)]) -> Result<Vec<Option<u64>>, AppendError> {
        if self.read_only {
            return Err(AppendError::ReadOnly);
        }
        let mut buf = Vec::new();
        let mut seqs = Vec::with_capacity(events.len());
        let (mut seq, mut used) = (self.next_seq, self.used);
        for (ev, floor_bound) in events {
            // SEAM-18 INV-TEL-03: the floor is checked per frame, so one batch never writes a refusal past it
            if *floor_bound && matches!(tier_of(used, self.budget), ReserveTier::RecoveryFloor) {
                seqs.push(None);
                continue;
            }
            let enc = Frame {
                flags: EVENT_FLAGS,
                seq,
                record_type: AUDIT_RECORD,
                payload_version: AUDIT_PAYLOAD_VERSION,
                payload: ev.clone(),
            }
            .encode()
            .ok();
            let after = enc
                .as_ref()
                .and_then(|e| u64::try_from(e.len()).ok())
                .and_then(|n| used.checked_add(n))
                .filter(|n| *n <= self.budget);
            match (enc, after) {
                (Some(e), Some(n)) => {
                    buf.extend_from_slice(&e);
                    used = n;
                    seqs.push(Some(seq));
                    seq = seq.checked_add(1).ok_or(AppendError::ReadOnly)?;
                }
                _ => seqs.push(None),
            }
        }
        if !buf.is_empty() {
            // SEAM-18 INV-TEL-02: a frame is reported durable only after the fdatasync that covers it
            let wrote = self
                .file
                .write_all(&buf)
                .and_then(|()| fdatasync(self.file.as_fd()).map_err(io::Error::from));
            if let Err(e) = wrote {
                tracing::error!(error = %e, boot = self.boot, "audit spool: a write or fdatasync failed; the spool is read-only");
                self.read_only = true;
                return Err(AppendError::ReadOnly);
            }
        }
        self.next_seq = seq;
        self.used = used;
        Ok(seqs)
    }
}
