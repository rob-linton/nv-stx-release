//! `xfs-durability-probe`: WP-M0-12 task 1 durable-I/O probe (test tooling, never a product binary; §9.2.5).
//! Method: `tests/benchmarks/m0/xfs-METHOD.md` §2. One invocation measures one matrix cell.
//!
//! Every variant runs the SEAM-04 §3.15 write path with the real v1 framing from `nv-stx-format` (`frame.rs`):
//! a store-owned aligned buffer, block CRCs and payload CRC, the §3.8 prefix and trailer, a §3.7 segment header,
//! `fallocate` preallocation (4 MiB doubling to 64 MiB), whole-span writes, group commit, receipt, and the §3.7 seal
//! (seal-index record + seal block) on roll, on poison and at the end. A durable latency is taken only after the
//! covering barrier returned success. After the timed window every live segment is read back and every listed record
//! is decoded and checked (framing and receipt bookkeeping, never a media-durability claim). Output is JSON, not a
//! SEAM-01 `RunRecord` (WP-M0-03). Results from `/mnt/kingston1tb` are development storage evidence only (D24);
//! `--allow-offcard-dir` results are off-card.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a command-line tool reports on its own streams

mod frame;
mod logic;

use frame::{Framed, OWNER};
use logic::{Aligned, Commit, Crc32c, percentile};
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::IoSlice;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const CARD_DATA_MOUNT: &str = "/mnt/kingston1tb";
const BLOCK: u64 = 4096;
const PREALLOC_MIN: u64 = 4 << 20;
const PREALLOC_MAX: u64 = 64 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Variant {
    BufPool,
    DirectPool,
    DsyncWrite,
    NosyncReference,
}

impl Variant {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "buf-pool" => Self::BufPool,
            "direct-pool" => Self::DirectPool,
            "dsync-write" => Self::DsyncWrite,
            "nosync-reference" => Self::NosyncReference,
            _ => return None,
        })
    }
    fn name(self) -> &'static str {
        match self {
            Self::BufPool => "buf-pool",
            Self::DirectPool => "direct-pool",
            Self::DsyncWrite => "dsync-write",
            Self::NosyncReference => "nosync-reference",
        }
    }
    fn barrier(self) -> &'static str {
        match self {
            Self::BufPool | Self::DirectPool => {
                "fdatasync(segment) per group; header fdatasync + fsync(lane dir) per new segment"
            }
            Self::DsyncWrite => {
                "pwritev2(RWF_DSYNC) per span; header fdatasync + fsync(lane dir) per new segment"
            }
            Self::NosyncReference => "none (non-durable reference, never a durable result)",
        }
    }
}

#[derive(Clone, Debug)]
struct Opts {
    dir: PathBuf,
    expected_source: String,
    variant: Variant,
    lanes: u32,
    record_bytes: u64,
    window: Duration,
    batch_bytes: u64,
    seconds: u64,
    warmup: u64,
    segment_bytes: u64,
    space_cap: u64,
    fail_sync_at: Option<u64>,
    /// Test tooling: stop each lane after this many records (0 = time-bound only). Makes a functional test
    /// volume-bound, so it never depends on the host's throughput (no card run plan sets it).
    max_records: u64,
    /// Test tooling: end each lane's warm-up after its first N records instead of at `--warmup-seconds` (0 = the time
    /// rule). The boundary is then a record, which a loaded host cannot move records across (a startup fsync stalled
    /// past a 1 s warm-up made every record post-warm-up, 19 Nov); no card run plan sets it.
    warmup_records: u64,
    allow_offcard: bool,
    keep: bool,
    self_test: bool,
}

const USAGE: &str = "usage: xfs-durability-probe --dir <dir> --expected-source <dev> --variant \
buf-pool|direct-pool|dsync-write|nosync-reference [--lanes 4] [--record-bytes 1048576] [--window-ms 2] \
[--batch-bytes 8388608] [--seconds 60] [--warmup-seconds 10] [--segment-bytes 268435456] \
[--space-cap-bytes 68719476736] [--fail-sync-at N] [--max-records N] [--warmup-records N] [--allow-offcard-dir] [--keep] [--self-test]";

fn parse(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        dir: PathBuf::new(),
        expected_source: String::new(),
        variant: Variant::BufPool,
        lanes: 4,
        record_bytes: 1 << 20,
        window: Duration::from_millis(2),
        batch_bytes: 8 << 20,
        seconds: 60,
        warmup: 10,
        segment_bytes: 256 << 20,
        space_cap: 64 << 30,
        fail_sync_at: None,
        max_records: 0,
        warmup_records: 0,
        allow_offcard: false,
        keep: false,
        self_test: false,
    };
    let mut variant_set = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{a} needs a value"))
        };
        let num = |v: String| v.parse::<u64>().map_err(|_| format!("{a}: not a number"));
        match a.as_str() {
            "--dir" => o.dir = PathBuf::from(val()?),
            "--expected-source" => o.expected_source = val()?,
            "--variant" => {
                o.variant = Variant::parse(&val()?).ok_or("unknown variant")?;
                variant_set = true;
            }
            "--lanes" => o.lanes = u32::try_from(num(val()?)?).map_err(|_| "lanes too large")?,
            "--record-bytes" => o.record_bytes = num(val()?)?,
            "--window-ms" => o.window = Duration::from_millis(num(val()?)?),
            "--batch-bytes" => o.batch_bytes = num(val()?)?,
            "--seconds" => o.seconds = num(val()?)?,
            "--warmup-seconds" => o.warmup = num(val()?)?,
            "--segment-bytes" => o.segment_bytes = num(val()?)?,
            "--space-cap-bytes" => o.space_cap = num(val()?)?,
            "--fail-sync-at" => o.fail_sync_at = Some(num(val()?)?),
            "--max-records" => o.max_records = num(val()?)?,
            "--warmup-records" => o.warmup_records = num(val()?)?,
            "--allow-offcard-dir" => o.allow_offcard = true,
            "--keep" => o.keep = true,
            "--self-test" => o.self_test = true,
            _ => return Err(format!("unknown argument {a}")),
        }
    }
    if o.dir.as_os_str().is_empty()
        || !variant_set
        || (!o.allow_offcard && o.expected_source.is_empty())
    {
        return Err(USAGE.into());
    }
    if o.lanes == 0 || o.lanes > 64 || o.record_bytes == 0 || o.record_bytes > (16 << 20) {
        return Err("lanes must be 1..=64 and record-bytes 1..=16 MiB (SEAM-04 §3.22 max_record_payload bound)".into());
    }
    let s = sizes(&o)?;
    if o.segment_bytes < BLOCK + 2 * s.span + s.seal_reserve {
        return Err("segment-bytes too small for two records and the seal".into());
    }
    Ok(o)
}

/// The run's record layout (constant for one record size) and the room a full segment keeps for its §3.7 seal.
#[derive(Clone, Copy, Debug)]
struct Sizes {
    prefix_len: usize,
    span: u64,
    seal_reserve: u64,
}

fn sizes(o: &Opts) -> Result<Sizes, String> {
    let (prefix_len, span) = frame::layout(&OWNER, o.record_bytes)?;
    // the largest seal index this segment size can need: 80-byte header + 40 bytes per record that fits
    let max_entries = o.segment_bytes / span;
    let ix_payload = 80 + 40 * max_entries;
    let (_, ix_span) = frame::layout(&OWNER, ix_payload)?;
    Ok(Sizes {
        prefix_len,
        span,
        seal_reserve: ix_span + BLOCK,
    })
}

/// Mount gate (method §2.2): XFS from the expected device, or an off-card dry run on a host without the card mount.
/// `--dir` exists, is a directory and accepts a new file: one probe file is created (`create_new`, never overwriting)
/// and removed again. Only `--dir` itself is touched, never the mount root.
fn writable_dir(dir: &Path) -> Result<(), String> {
    let md = std::fs::metadata(dir).map_err(|e| format!("--dir {}: {e}", dir.display()))?;
    if !md.is_dir() {
        return Err(format!("--dir {} is not a directory", dir.display()));
    }
    let probe = dir.join(format!(".nv-stx-write-check-{}", std::process::id()));
    File::options()
        .write(true)
        .create_new(true)
        .open(&probe)
        .map_err(|e| format!("--dir {} is not writable: {e}", dir.display()))?;
    std::fs::remove_file(&probe).map_err(|e| format!("--dir write check {}: {e}", probe.display()))
}

fn mount_gate(o: &Opts) -> Result<String, String> {
    if o.allow_offcard {
        if Path::new(CARD_DATA_MOUNT).exists() {
            return Err(format!(
                "--allow-offcard-dir is refused on a host with {CARD_DATA_MOUNT}"
            ));
        }
        return Ok("offcard".into());
    }
    let mi = std::fs::read_to_string("/proc/self/mountinfo").map_err(|e| e.to_string())?;
    let dir = o.dir.to_string_lossy();
    let mut best: Option<(String, String, String)> = None;
    for line in mi.lines() {
        let Some((l, r)) = line.split_once(" - ") else {
            continue;
        };
        let Some(mp) = l.split(' ').nth(4) else {
            continue;
        };
        let mut rr = r.split(' ');
        let (Some(fs), Some(src)) = (rr.next(), rr.next()) else {
            continue;
        };
        let inside = dir == mp || mp == "/" || dir.starts_with(&format!("{mp}/"));
        if inside && best.as_ref().is_none_or(|b| mp.len() >= b.0.len()) {
            best = Some((mp.to_string(), fs.to_string(), src.to_string()));
        }
    }
    let (mp, fs, src) = best.ok_or("no mount for --dir")?;
    if fs != "xfs" || src != o.expected_source {
        return Err(format!(
            "--dir is on {mp} ({fs} from {src}); need xfs from {}",
            o.expected_source
        ));
    }
    Ok(mp)
}

fn sync_dir(p: &Path) -> Result<(), String> {
    File::open(p)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("fsync dir {}: {e}", p.display()))
}

fn write_full(f: &File, mut buf: &[u8], mut off: u64, dsync: bool) -> std::io::Result<()> {
    while !buf.is_empty() {
        let n = if dsync {
            rustix::io::pwritev2(
                f,
                &[IoSlice::new(buf)],
                off,
                rustix::io::ReadWriteFlags::DSYNC,
            )?
        } else {
            rustix::io::pwrite(f, buf, off)?
        };
        if n == 0 {
            return Err(std::io::Error::other("short write"));
        }
        buf = &buf[n..];
        off += n as u64;
    }
    Ok(())
}

#[derive(Default)]
struct LaneResult {
    durable_us: Vec<f64>,
    nondurable_us: Vec<f64>,
    sync_us: Vec<f64>,
    receipted_records: u64,
    receipted_payload: u64,
    measured_payload: u64,
    bytes_written: u64,
    flush_failed_records: u64,
    poisoned_segments: u64,
    segments_created: u64,
    segments_deleted: u64,
    alloc_bytes_live: u64,
    payload_live: u64,
    /// §3.7 seals written (roll, poison, end of run) and their duration and bytes, never part of durable latency.
    seal_us: Vec<f64>,
    seal_bytes_written: u64,
    /// Records the seal indexes of this lane's live segments list (what the read-back must find).
    listed_live: u64,
}

struct Shared {
    syncs: AtomicU64,
    live: AtomicU64,
}

struct Segment {
    file: File,
    path: PathBuf,
    id: [u8; 16],
    /// Every record written, in offset order; the first `receipted` of them are covered by a successful barrier.
    written: Vec<(u64, Framed)>,
    receipted: usize,
    offset: u64,
    prealloc: u64,
    step: u64,
    commit: Commit,
    /// Each pending record's submission time and whether it counts toward throughput ([`measured`]).
    submitted: VecDeque<(Instant, bool)>,
    pending_bytes: u64,
    payload: u64,
}

fn open_segment(o: &Opts, dir: &Path, idx: u64) -> Result<Segment, String> {
    let path = dir.join(format!("seg-{idx:06}.dat"));
    let mut oo = OpenOptions::new();
    oo.write(true).create_new(true);
    if o.variant == Variant::DirectPool {
        oo.custom_flags(rustix::fs::OFlags::DIRECT.bits() as i32);
    }
    let file = oo
        .open(&path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let id = frame::random_id()?;
    let image = frame::segment_header(&OWNER, id, o.segment_bytes)?;
    let mut hdr = Aligned::new(BLOCK as usize, BLOCK as usize);
    hdr.as_mut().copy_from_slice(&image);
    write_full(&file, hdr.as_slice(), 0, false).map_err(|e| format!("header write: {e}"))?;
    // SEAM-04 INV-PF-11: the header is durable, and the directory entry too, before any record (§3.15 step 6)
    file.sync_data()
        .map_err(|e| format!("header fdatasync: {e}"))?;
    sync_dir(dir)?;
    Ok(Segment {
        file,
        path,
        id,
        written: Vec::new(),
        receipted: 0,
        offset: BLOCK,
        prealloc: BLOCK,
        step: PREALLOC_MIN / 2,
        commit: Commit::new(BLOCK),
        submitted: VecDeque::new(),
        pending_bytes: 0,
        payload: 0,
    })
}

/// Whether a lane's `n`-th record (1-based), submitted at `at`, counts toward throughput and durable latency: with
/// `--warmup-records` past that many records, otherwise submitted at or after the warm-up's end `warm`.
fn measured(o: &Opts, warm: Instant, at: Instant, n: u64) -> bool {
    if o.warmup_records > 0 {
        n > o.warmup_records
    } else {
        at >= warm
    }
}

fn run_lane(
    o: &Opts,
    run_dir: &Path,
    lane: u32,
    sh: &Shared,
    deadline: Instant,
    warm: Instant,
) -> Result<LaneResult, String> {
    let dir = run_dir.join(format!("lane-{lane:03}"));
    std::fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    sync_dir(run_dir)?;
    let s = sizes(o)?;
    let rec = s.span;
    let rec_us = usize::try_from(rec).map_err(|_| "record too large")?;
    let payload_len = usize::try_from(o.record_bytes).map_err(|_| "record too large")?;
    let mut buf = Aligned::new(rec_us, BLOCK as usize);
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15 ^ u64::from(lane);
    for chunk in buf.as_mut().chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let b = x.to_le_bytes();
        chunk.copy_from_slice(&b[..chunk.len()]);
    }
    let mut r = LaneResult::default();
    let mut idx = 0u64;
    let mut seg = open_segment(o, &dir, idx)?;
    r.segments_created += 1;
    // path, allocated bytes, payload, records its seal index lists
    let mut sealed: VecDeque<(PathBuf, u64, u64, u64)> = VecDeque::new();
    let mut seq: u64 = 0;
    let do_sync = |seg: &mut Segment, r: &mut LaneResult| -> Result<bool, String> {
        let n = sh.syncs.fetch_add(1, Ordering::SeqCst) + 1;
        let fail = o.fail_sync_at == Some(n);
        let t = Instant::now();
        let file = &seg.file;
        let res = seg.commit.commit(|| {
            if fail {
                Err(std::io::Error::other("injected fdatasync failure"))
            } else {
                file.sync_data()
            }
        });
        r.sync_us.push(t.elapsed().as_secs_f64() * 1e6);
        match res {
            Ok(k) => {
                let now = Instant::now();
                for (st, counts) in seg.submitted.drain(..k) {
                    if counts {
                        r.durable_us
                            .push(now.duration_since(st).as_secs_f64() * 1e6);
                        r.measured_payload += o.record_bytes; // throughput counts post-warm-up submissions only
                    }
                    r.receipted_records += 1;
                    r.receipted_payload += o.record_bytes;
                    seg.payload += o.record_bytes;
                }
                seg.receipted += k;
                seg.pending_bytes = 0;
                Ok(true)
            }
            Err(k) => {
                // poison: no receipt, no retry; truncate to the synced prefix and seal (SEAM-04 §3.15 step 8)
                r.flush_failed_records += k as u64;
                r.poisoned_segments += 1;
                seg.file
                    .set_len(seg.commit.synced_len)
                    .map_err(|e| format!("truncate poisoned: {e}"))?;
                Ok(false)
            }
        }
    };
    let mut records_written = 0u64;
    while Instant::now() < deadline && (o.max_records == 0 || records_written < o.max_records) {
        // §3.15 step 3: a span that would leave no room for the seal below target_size_bytes seals the segment first
        if seg.offset + rec + s.seal_reserve > o.segment_bytes || seg.commit.poisoned {
            if !seg.commit.poisoned
                && !seg.commit.pending.is_empty()
                && o.variant != Variant::NosyncReference
            {
                do_sync(&mut seg, &mut r)?;
            }
            let listed = seal(&mut seg, &mut r, &mut seq)?;
            let alloc = seg.file.metadata().map(|m| m.blocks() * 512).unwrap_or(0);
            sealed.push_back((seg.path.clone(), alloc, seg.payload, listed));
            idx += 1;
            seg = open_segment(o, &dir, idx)?;
            r.segments_created += 1;
        }
        if seg.offset + rec > seg.prealloc {
            seg.step = (seg.step * 2).clamp(PREALLOC_MIN, PREALLOC_MAX);
            let len = seg
                .step
                .min(o.segment_bytes.saturating_sub(seg.prealloc))
                .max(rec);
            rustix::fs::fallocate(
                &seg.file,
                rustix::fs::FallocateFlags::empty(),
                seg.prealloc,
                len,
            )
            .map_err(|e| format!("fallocate: {e}"))?;
            seg.prealloc += len;
        }
        seq += 1;
        records_written += 1;
        let framed = {
            let b = buf.as_mut();
            let pl = s.prefix_len;
            let stamp = seq.to_le_bytes();
            let n = stamp.len().min(payload_len);
            b[pl..pl + n].copy_from_slice(&stamp[..n]); // every record's payload differs
            // §3.15 steps 2-3 with the real v1 framing: block CRCs, payload CRC, prefix, trailer, random record_id
            frame::frame_in_place(&OWNER, b, pl, payload_len, frame::random_id()?, seq)?
        };
        let t = Instant::now();
        write_full(
            &seg.file,
            buf.as_slice(),
            seg.offset,
            o.variant == Variant::DsyncWrite,
        )
        .map_err(|e| format!("write: {e}"))?;
        r.bytes_written += rec;
        let (from, to) = (seg.offset, seg.offset + rec);
        seg.offset = to;
        seg.written.push((from, framed));
        match o.variant {
            Variant::DsyncWrite => {
                // the RWF_DSYNC write returned the full span: it is its own barrier
                if measured(o, warm, t, records_written) {
                    r.durable_us.push(t.elapsed().as_secs_f64() * 1e6);
                    r.measured_payload += o.record_bytes;
                }
                r.receipted_records += 1;
                r.receipted_payload += o.record_bytes;
                seg.payload += o.record_bytes;
                seg.receipted += 1;
            }
            Variant::NosyncReference => r.nondurable_us.push(t.elapsed().as_secs_f64() * 1e6),
            Variant::BufPool | Variant::DirectPool => {
                seg.commit.completed(from, to);
                seg.submitted
                    .push_back((t, measured(o, warm, t, records_written)));
                seg.pending_bytes += rec;
                let first = seg.submitted.front().map_or(t, |&(s, _)| s);
                if seg.pending_bytes >= o.batch_bytes || first.elapsed() >= o.window {
                    do_sync(&mut seg, &mut r)?;
                }
            }
        }
        // space cap: delete this lane's oldest sealed segment, whole-file only (mirrors CP-014 reclaim)
        if sh.live.fetch_add(rec, Ordering::SeqCst) + rec > o.space_cap
            && let Some((p, alloc, _, _)) = sealed.pop_front()
        {
            std::fs::remove_file(&p).map_err(|e| format!("unlink {}: {e}", p.display()))?;
            sync_dir(&dir)?;
            sh.live
                .fetch_sub(alloc.min(sh.live.load(Ordering::SeqCst)), Ordering::SeqCst);
            r.segments_deleted += 1;
        }
    }
    if matches!(o.variant, Variant::BufPool | Variant::DirectPool)
        && !seg.commit.pending.is_empty()
        && !seg.commit.poisoned
    {
        do_sync(&mut seg, &mut r)?;
    }
    // the last segment is sealed too, so every live segment the read-back opens has a seal
    let listed = seal(&mut seg, &mut r, &mut seq)?;
    let alloc = seg.file.metadata().map(|m| m.blocks() * 512).unwrap_or(0);
    sealed.push_back((seg.path.clone(), alloc, seg.payload, listed));
    r.alloc_bytes_live = sealed.iter().map(|s| s.1).sum();
    r.payload_live = sealed.iter().map(|s| s.2).sum();
    r.listed_live = sealed.iter().map(|s| s.3).sum();
    Ok(r)
}

/// §3.7 seal: the seal-index record and the seal block written after the listed records, the file truncated so the
/// seal block ends it (releasing preallocation), then one `fdatasync`. Returns the number of records listed.
/// Every image is a whole number of 4096-byte blocks at a 4096-aligned offset from an aligned buffer, so the same
/// writes go through an O_DIRECT descriptor (`direct-pool`).
fn seal(seg: &mut Segment, r: &mut LaneResult, seq: &mut u64) -> Result<u64, String> {
    let t = Instant::now();
    // SEAM-04 INV-PF-12: a poisoned segment is sealed at synced_len and lists only the records a successful barrier
    // covered; nothing after the failed sync is listed, read back or receipted
    let (sealed_length, listed) = if seg.commit.poisoned {
        (seg.commit.synced_len, seg.receipted)
    } else {
        (seg.offset, seg.written.len())
    };
    let records = seg
        .written
        .get(..listed)
        .ok_or("seal lists more records than were written")?;
    if let Some((off, f)) = records.last()
        && off + u64::from(f.span) > sealed_length
    {
        return Err("a listed record extends past sealed_length".into());
    }
    *seq += 1;
    let (ix, blk) = frame::seal_images(&OWNER, seg.id, sealed_length, records, *seq)?;
    let mut img = Aligned::new(ix.len() + blk.len(), BLOCK as usize);
    img.as_mut()[..ix.len()].copy_from_slice(&ix);
    img.as_mut()[ix.len()..].copy_from_slice(&blk);
    let end = sealed_length + img.as_slice().len() as u64;
    write_full(&seg.file, img.as_slice(), sealed_length, false)
        .map_err(|e| format!("seal write: {e}"))?;
    seg.file
        .set_len(end)
        .map_err(|e| format!("seal truncate: {e}"))?;
    // §3.15 step 8: a failing sealing fdatasync fails the pool; the probe stops the lane, it never retries
    seg.file
        .sync_data()
        .map_err(|e| format!("seal fdatasync: {e}"))?;
    r.seal_us.push(t.elapsed().as_secs_f64() * 1e6);
    r.seal_bytes_written += img.as_slice().len() as u64;
    Ok(listed as u64)
}

/// C4 read-back (method §2.7): every live segment of every lane is read and checked by `frame::verify_segment`; the
/// records found must equal the records the seals listed. Runs after the timed window, on synced data only.
fn verify_run(run_dir: &Path, expected: u64) -> serde_json::Value {
    let t = Instant::now();
    let (mut segments, mut records, mut bytes) = (0u64, 0u64, 0u64);
    let mut error: Option<String> = None;
    let mut paths: Vec<PathBuf> = Vec::new();
    if let Ok(lanes) = std::fs::read_dir(run_dir) {
        for l in lanes.flatten() {
            if let Ok(files) = std::fs::read_dir(l.path()) {
                paths.extend(files.flatten().map(|f| f.path()).filter(|p| {
                    p.file_name()
                        .is_some_and(|n| n.to_string_lossy().starts_with("seg-"))
                }));
            }
        }
    }
    paths.sort();
    for p in &paths {
        match std::fs::read(p) {
            Ok(b) => {
                bytes += b.len() as u64;
                segments += 1;
                match frame::verify_segment(&b) {
                    Ok(n) => records += n,
                    Err(e) => {
                        error.get_or_insert(format!("{}: {e}", p.display()));
                    }
                }
            }
            Err(e) => {
                error.get_or_insert(format!("read {}: {e}", p.display()));
            }
        }
    }
    if error.is_none() && records != expected {
        error = Some(format!(
            "read back {records} records, the seals listed {expected}"
        ));
    }
    serde_json::json!({"ok": error.is_none(), "segments": segments, "records": records, "expected_records": expected,
                       "bytes": bytes, "us": t.elapsed().as_secs_f64() * 1e6, "error": error,
                       "proves": "framing and receipt bookkeeping of synced data; never media durability"})
}

fn next_seq() -> u64 {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    SEQ.fetch_add(1, Ordering::SeqCst)
}

fn cpu_ticks_self() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/stat").ok()?;
    let f: Vec<&str> = s[s.rfind(')')? + 1..].split_whitespace().collect();
    Some(f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?)
}

/// The harness-unhealthy result (method §2.7): with `--self-test`, an unmet precondition or a failed pre self-test is
/// NO DATA, reported on stdout with exit 0. The run plan's `workload_health` check keys on `"harness": "unhealthy"`
/// (`tests/benchmarks/m0/runs/`).
fn unhealthy(o: &Opts, reason: &str) -> serde_json::Value {
    serde_json::json!({"tool": "xfs-durability-probe", "harness": "unhealthy", "reason": reason,
                       "offcard": o.allow_offcard})
}

/// Self-test (method §2.7): write one 1 MiB record, `fdatasync`, read it back and verify its CRC32C, then delete it.
/// SEAM-04 INV-PF-12: only data whose `fdatasync` returned success is read back.
fn self_test(dir: &Path, n: u32) -> Result<(), String> {
    let p = dir.join(format!("self-test-{n}"));
    let data: Vec<u8> = (0u32..1 << 20)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    let crc = Crc32c::new();
    let want = crc.checksum(&data);
    let r = (|| {
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&p)
            .map_err(|e| format!("create: {e}"))?;
        write_full(&f, &data, 0, false).map_err(|e| format!("write: {e}"))?;
        f.sync_data().map_err(|e| format!("fdatasync: {e}"))?;
        sync_dir(dir)?;
        let back = std::fs::read(&p).map_err(|e| format!("read back: {e}"))?;
        if back.len() != data.len() || crc.checksum(&back) != want {
            return Err("read-back CRC32C differs from what was written".to_string());
        }
        Ok(())
    })();
    let _ = std::fs::remove_file(&p);
    r.map_err(|e| format!("self-test {n}: {e}"))
}

fn run(o: &Opts) -> Result<serde_json::Value, String> {
    // Window 3 (1 November 2026): the mount root is root-owned and the probe runs as `ubuntu`, so --dir is the
    // pre-created `/mnt/kingston1tb/nv-stx-dev` (R05). A missing or read-only --dir means the harness cannot produce
    // data: with --self-test it is NO DATA (`"harness": "unhealthy"`), never an error exit scored as a product failure
    if let Err(e) = writable_dir(&o.dir) {
        return if o.self_test {
            Ok(unhealthy(o, &e))
        } else {
            Err(e)
        };
    }
    let mount = match mount_gate(o) {
        Ok(m) => m,
        Err(e) if o.self_test => return Ok(unhealthy(o, &format!("mount gate: {e}"))),
        Err(e) => return Err(e),
    };
    let st = match rustix::fs::statvfs(&o.dir) {
        Ok(st) => st,
        Err(e) if o.self_test => return Ok(unhealthy(o, &format!("statvfs: {e}"))),
        Err(e) => return Err(format!("statvfs: {e}")),
    };
    let (total, avail) = (
        st.f_blocks.saturating_mul(st.f_frsize),
        st.f_bavail.saturating_mul(st.f_frsize),
    );
    if u128::from(avail) * 100 < u128::from(total) * 5 {
        let why = "free space below the 5 % floor (method §3.6)";
        return if o.self_test {
            Ok(unhealthy(o, why))
        } else {
            Err(why.into())
        };
    }
    // unique per invocation: process id plus a per-process counter (no wall clock; create_dir also refuses reuse)
    let run_dir = o.dir.join(format!(
        "nv-stx-m0-xfs-{}-{}",
        std::process::id(),
        next_seq()
    ));
    std::fs::create_dir(&run_dir).map_err(|e| format!("{}: {e}", run_dir.display()))?;
    sync_dir(&o.dir)?;
    if o.self_test
        && let Err(e) = self_test(&run_dir, 0)
    {
        let _ = std::fs::remove_dir_all(&run_dir);
        let _ = sync_dir(&o.dir);
        return Ok(unhealthy(o, &e));
    }
    let sh = Arc::new(Shared {
        syncs: AtomicU64::new(0),
        live: AtomicU64::new(0),
    });
    let start = Instant::now();
    let warm = start + Duration::from_secs(o.warmup);
    let deadline = warm + Duration::from_secs(o.seconds);
    let cpu0 = cpu_ticks_self();
    let results: Vec<Result<LaneResult, String>> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..o.lanes)
            .map(|lane| {
                let (sh, rd) = (Arc::clone(&sh), run_dir.clone());
                s.spawn(move || run_lane(o, &rd, lane, &sh, deadline, warm))
            })
            .collect();
        hs.into_iter()
            .map(|h| h.join().unwrap_or_else(|_| Err("lane panicked".into())))
            .collect()
    });
    let elapsed = start.elapsed().as_secs_f64();
    let cpu1 = cpu_ticks_self();
    let post_test = if o.self_test {
        Some(self_test(&run_dir, 1))
    } else {
        None
    };
    // a lane that failed has no trustworthy listing: its error is returned below, and nothing is read back
    let expected: Option<u64> = results
        .iter()
        .map(|r| r.as_ref().ok().map(|l| l.listed_live))
        .sum();
    let verify = expected.map(|e| verify_run(&run_dir, e));
    if !o.keep {
        let _ = std::fs::remove_dir_all(&run_dir);
        let _ = sync_dir(&o.dir);
    }
    let mut all = LaneResult::default();
    for r in results {
        let r = r?;
        all.durable_us.extend(r.durable_us);
        all.nondurable_us.extend(r.nondurable_us);
        all.sync_us.extend(r.sync_us);
        all.receipted_records += r.receipted_records;
        all.receipted_payload += r.receipted_payload;
        all.measured_payload += r.measured_payload;
        all.bytes_written += r.bytes_written;
        all.flush_failed_records += r.flush_failed_records;
        all.poisoned_segments += r.poisoned_segments;
        all.segments_created += r.segments_created;
        all.segments_deleted += r.segments_deleted;
        all.alloc_bytes_live += r.alloc_bytes_live;
        all.payload_live += r.payload_live;
        all.seal_us.extend(r.seal_us);
        all.seal_bytes_written += r.seal_bytes_written;
        all.listed_live += r.listed_live;
    }
    let s = sizes(o)?;
    for v in [
        &mut all.durable_us,
        &mut all.nondurable_us,
        &mut all.sync_us,
        &mut all.seal_us,
    ] {
        v.sort_by(f64::total_cmp);
    }
    let pct = |v: &[f64]| serde_json::json!({"n": v.len(), "p50": percentile(v, 50.0), "p99": percentile(v, 99.0), "p999": percentile(v, 99.9)});
    // a volume-bound run (--max-records) can end before its deadline: divide by the seconds it actually measured
    let measured_s = if o.max_records > 0 {
        (elapsed - o.warmup as f64).max(1e-3)
    } else {
        o.seconds.max(1) as f64
    };
    let durable = o.variant != Variant::NosyncReference;
    Ok(serde_json::json!({
        "tool": "xfs-durability-probe", "method": "tests/benchmarks/m0/xfs-METHOD.md",
        "labels": if o.allow_offcard { vec!["offcard"] } else { vec!["single-card", "data-disk-nvme-of-host-exported"] },
        "offcard": o.allow_offcard, "mount": mount, "durable": durable,
        "harness": match &post_test {
            None => "not-checked",
            Some(Ok(())) => "healthy",
            Some(Err(_)) => "unhealthy",
        },
        "self_test_pre": if o.self_test { serde_json::json!("ok") } else { serde_json::Value::Null },
        "self_test_post": match &post_test {
            None => serde_json::Value::Null,
            Some(Ok(())) => serde_json::json!("ok"),
            Some(Err(e)) => serde_json::json!(e),
        },
        "framing": {"format": "SEAM-04 v1 (nv-stx-format)", "seam_version": nv_stx_format::SEAM_VERSION,
                    "record_prefix_bytes": s.prefix_len, "check_block_size": frame::CHECK_BLOCK,
                    "record_alignment": frame::ALIGN, "seal": "seal-index record + seal block, fdatasync"},
        "cell": {"variant": o.variant.name(), "barrier_set": o.variant.barrier(), "lanes": o.lanes,
                 "record_payload_bytes": o.record_bytes, "record_on_disk_bytes": s.span,
                 "window_ms": o.window.as_millis() as u64, "batch_bytes": o.batch_bytes, "seconds": o.seconds,
                 "warmup_seconds": o.warmup, "warmup_records": o.warmup_records, "segment_bytes": o.segment_bytes, "space_cap_bytes": o.space_cap,
                 "fail_sync_at": o.fail_sync_at},
        "durable_latency_us": if durable { pct(&all.durable_us) } else { serde_json::Value::Null },
        "nondurable_latency_us": if durable { serde_json::Value::Null } else { pct(&all.nondurable_us) },
        "fdatasync_us": pct(&all.sync_us),
        "receipted_records": all.receipted_records,
        // receipted payload of records submitted after warm-up, over the measured seconds
        "durable_mib_per_s": if durable { all.measured_payload as f64 / measured_s / f64::from(1u32 << 20) } else { 0.0 },
        "receipted_payload_bytes": all.receipted_payload,
        "measured_payload_bytes": all.measured_payload,
        "bytes_written": all.bytes_written, "flush_failed_records": all.flush_failed_records,
        "poisoned_segments": all.poisoned_segments, "segments_created": all.segments_created,
        "segments_deleted": all.segments_deleted,
        "seal_us": pct(&all.seal_us), "seal_bytes_written": all.seal_bytes_written,
        "verify": verify,
        "amplification": if all.payload_live > 0 { Some(all.alloc_bytes_live as f64 / all.payload_live as f64) } else { None },
        "cpu_ticks": cpu0.zip(cpu1).map(|(a, b)| b.saturating_sub(a)), "elapsed_s": elapsed,
    }))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse(&args).and_then(|o| run(&o)) {
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            // a receipted record that does not read back is a product fault: the run fails (the plans' exit0 check)
            if v["verify"]["ok"] == false {
                eprintln!("xfs-durability-probe: read-back verification failed");
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e) => {
            eprintln!("xfs-durability-probe: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(extra: &[&str]) -> Result<Opts, String> {
        let mut a: Vec<String> = [
            "--dir",
            "/tmp",
            "--variant",
            "buf-pool",
            "--expected-source",
            "/dev/x",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
        a.extend(extra.iter().map(|s| (*s).to_string()));
        parse(&a)
    }

    #[test]
    fn argument_bounds() {
        assert!(opts(&[]).is_ok());
        assert!(opts(&["--lanes", "0"]).is_err());
        assert!(opts(&["--lanes", "65"]).is_err());
        assert!(opts(&["--record-bytes", "17000000"]).is_err());
        assert!(opts(&["--segment-bytes", "4096"]).is_err());
        assert!(parse(&["--dir".into(), "/tmp".into()]).is_err());
        assert!(opts(&["--variant", "fast"]).is_err());
    }

    #[test]
    fn mount_gate_refuses_a_non_xfs_dir() {
        // /proc is never xfs from /dev/x: the gate must refuse (falsification of the mount gate)
        let o = Opts {
            dir: PathBuf::from("/proc"),
            ..opts(&[]).unwrap()
        };
        assert!(mount_gate(&o).is_err());
    }

    /// A functional run that is **volume-bound**: 48 records per lane (4 segments of at most 14 records at
    /// 1 MiB / 69,632-byte spans), with a 120 s deadline only as a safety stop. A loaded host (a `-j 8` workspace test
    /// beside another build) slows it down but never changes what it writes, so no assertion depends on throughput
    /// (the aarch64 CI-leg finding of 1 November 2026: `segments_created > 2` failed in a 1-second run).
    fn tmp_run(variant: &str, extra: &[&str]) -> serde_json::Value {
        if Path::new(CARD_DATA_MOUNT).exists() {
            return serde_json::json!({"skipped": "card host"});
        }
        // one directory per call: tests run in parallel and must never share or delete each other's run
        let d = std::env::temp_dir().join(format!(
            "xfs-probe-test-{}-{variant}-{}",
            std::process::id(),
            next_seq()
        ));
        std::fs::create_dir_all(&d).unwrap();
        let mut a: Vec<String> = [
            "--dir",
            d.to_str().unwrap(),
            "--variant",
            variant,
            "--allow-offcard-dir",
            "--lanes",
            "2",
            "--record-bytes",
            "65536",
            "--max-records",
            "48",
            "--seconds",
            "120",
            "--warmup-seconds",
            "0",
            "--segment-bytes",
            "1048576",
            "--batch-bytes",
            "262144",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
        a.extend(extra.iter().map(|s| (*s).to_string()));
        let v = run(&parse(&a).unwrap()).unwrap();
        let _ = std::fs::remove_dir_all(&d);
        v
    }

    /// Method §2.7 both halves: with `--self-test` a healthy run reports `"harness": "healthy"` and both self-tests
    /// ok; an unmet precondition (here the mount gate: a temp dir is not XFS from the expected device) is reported
    /// as `"harness": "unhealthy"` on stdout (Ok, exit 0), the NO DATA marker the run plans key on.
    #[test]
    fn self_test_reports_harness_health_both_ways() {
        let ok = tmp_run("buf-pool", &["--self-test"]);
        if ok.get("skipped").is_some() {
            return;
        }
        assert_eq!(ok["harness"], "healthy");
        assert_eq!(
            (&ok["self_test_pre"], &ok["self_test_post"]),
            (&serde_json::json!("ok"), &serde_json::json!("ok"))
        );
        let pretty = serde_json::to_string_pretty(&ok).unwrap();
        assert!(pretty.contains("\"harness\": \"healthy\""), "{pretty}");
        assert!(pretty.contains("\"poisoned_segments\": 0"), "{pretty}");
        // without the flag the field says it was not checked (existing callers unchanged)
        assert_eq!(tmp_run("buf-pool", &[])["harness"], "not-checked");
        // an unmet precondition with --self-test is NO DATA on stdout, not an error
        let d = std::env::temp_dir();
        let a: Vec<String> = [
            "--dir",
            d.to_str().unwrap(),
            "--variant",
            "buf-pool",
            "--expected-source",
            "/dev/nv-stx-not-this-one",
            "--self-test",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
        let v = run(&parse(&a).unwrap()).unwrap();
        assert_eq!(v["harness"], "unhealthy");
        let pretty = serde_json::to_string_pretty(&v).unwrap();
        assert!(pretty.contains("\"harness\": \"unhealthy\""), "{pretty}");
        // the same precondition without --self-test stays an error (existing behaviour)
        let a: Vec<String> = a.into_iter().filter(|s| s != "--self-test").collect();
        assert!(run(&parse(&a).unwrap()).is_err());
    }

    #[test]
    fn self_test_detects_a_read_back_mismatch() {
        if Path::new(CARD_DATA_MOUNT).exists() {
            return;
        }
        let d = std::env::temp_dir().join(format!(
            "xfs-probe-selftest-{}-{}",
            std::process::id(),
            next_seq()
        ));
        std::fs::create_dir_all(&d).unwrap();
        assert!(self_test(&d, 7).is_ok(), "positive control");
        // a directory named like the self-test file makes create_new fail: the self-test must fail, not pass
        std::fs::create_dir_all(d.join("self-test-8")).unwrap();
        assert!(self_test(&d, 8).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Window 3 both halves: a missing or read-only --dir is NO DATA with --self-test (`"harness": "unhealthy"`, Ok,
    /// nothing created) and an error without it (existing callers unchanged); a writable --dir runs healthy.
    #[test]
    fn missing_or_read_only_dir_is_no_data_and_a_writable_one_runs() {
        use std::os::unix::fs::PermissionsExt;
        if Path::new(CARD_DATA_MOUNT).exists() {
            return;
        }
        let base = std::env::temp_dir().join(format!(
            "xfs-probe-dir-{}-{}",
            std::process::id(),
            next_seq()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let args = |dir: &Path, self_test: bool| {
            let mut a: Vec<String> = [
                "--dir",
                dir.to_str().unwrap(),
                "--variant",
                "buf-pool",
                "--allow-offcard-dir",
                "--seconds",
                "1",
                "--warmup-seconds",
                "0",
            ]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
            if self_test {
                a.push("--self-test".into());
            }
            parse(&a).unwrap()
        };
        // DENY: missing
        let missing = base.join("nv-stx-dev");
        let v = run(&args(&missing, true)).unwrap();
        assert_eq!(v["harness"], "unhealthy", "{v}");
        assert!(!missing.exists(), "the probe never creates --dir");
        assert!(run(&args(&missing, false)).is_err());
        // DENY: read-only (the window-3 case)
        let ro = base.join("ro");
        std::fs::create_dir(&ro).unwrap();
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
        assert!(
            File::create(ro.join("x")).is_err(),
            "tests run with privileges that ignore 0555: the read-only half cannot be shown here"
        );
        let v = run(&args(&ro, true)).unwrap();
        assert_eq!(v["harness"], "unhealthy", "{v}");
        assert!(
            v["reason"].as_str().unwrap().contains("not writable"),
            "{v}"
        );
        assert!(
            std::fs::read_dir(&ro).unwrap().next().is_none(),
            "no cell created"
        );
        // PRESERVE: a writable --dir passes the check and the run is healthy; no probe file is left behind
        let ok = base.join("ok");
        std::fs::create_dir(&ok).unwrap();
        let v = run(&args(&ok, true)).unwrap();
        assert_eq!(v["harness"], "healthy", "{v}");
        assert!(
            std::fs::read_dir(&ok).unwrap().next().is_none(),
            "cells and the probe file are removed"
        );
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn fault_hook_suppresses_receipts_and_the_paired_run_receipts() {
        let ok = tmp_run("buf-pool", &[]);
        if ok.get("skipped").is_some() {
            return;
        }
        // volume-bound: 2 lanes x 48 records, all receipted, whatever the host's speed
        assert_eq!(ok["receipted_records"], 96);
        assert_eq!(ok["flush_failed_records"], 0);
        assert!(
            ok["segments_created"].as_u64().unwrap() > 2,
            "segment roll exercised"
        );
        let bad = tmp_run("buf-pool", &["--fail-sync-at", "1", "--lanes", "1"]);
        assert!(bad["flush_failed_records"].as_u64().unwrap() > 0);
        assert_eq!(bad["poisoned_segments"], 1);
        // the run plans assert this exact text; the trailing comma stops `1` matching 10..19 (a false Pass)
        let pretty = serde_json::to_string_pretty(&bad).unwrap();
        assert!(pretty.contains("\"poisoned_segments\": 1,"), "{pretty}");
        let pretty = serde_json::to_string_pretty(&ok).unwrap();
        assert!(pretty.contains("\"poisoned_segments\": 0,"), "{pretty}");
        // records lost to the poisoned segment were never receipted; later segments still receipt normally
        let written = bad["bytes_written"].as_u64().unwrap()
            / bad["cell"]["record_on_disk_bytes"].as_u64().unwrap();
        assert_eq!(
            bad["receipted_records"].as_u64().unwrap()
                + bad["flush_failed_records"].as_u64().unwrap(),
            written
        );
        assert_eq!(written, 48, "one lane, 48 records");
    }

    #[test]
    fn throughput_excludes_warm_up_receipts() {
        // volume-bound with the warm-up ending at a record (`--warmup-records`), so no host load can move a record
        // across the boundary: the time-bound form went red on loaded gates (19 Nov, u436 and u450: the run took 4.5 s
        // and every record was submitted after its 1 s warm-up). Both accounting paths: the batched barrier and RWF_DSYNC
        for variant in ["buf-pool", "dsync-write"] {
            let v = tmp_run(
                variant,
                &[
                    "--lanes",
                    "1",
                    "--max-records",
                    "6",
                    "--warmup-records",
                    "2",
                ],
            );
            if v.get("skipped").is_some() {
                return;
            }
            assert_eq!(v["receipted_records"], 6, "{variant}");
            assert_eq!(v["receipted_payload_bytes"], 6 * 65536, "{variant}");
            assert_eq!(
                v["measured_payload_bytes"],
                4 * 65536,
                "{variant}: the 2 warm-up records' receipts must not count"
            );
            assert_eq!(v["durable_latency_us"]["n"], 4, "{variant}");
            assert!(v["durable_mib_per_s"].as_f64().unwrap() > 0.0, "{variant}");
        }
    }

    /// The warm-up split on fixed instants (no clock read): the time rule the card runs use counts a record submitted
    /// at or after the warm-up's end only; with `--warmup-records` the record count decides, whatever the time.
    #[test]
    fn the_warm_up_split_is_the_warm_up_instant_or_the_record_count() {
        let args = |extra: &[&str]| -> Vec<String> {
            [
                "--dir",
                "/nonexistent",
                "--variant",
                "buf-pool",
                "--allow-offcard-dir",
            ]
            .iter()
            .chain(extra)
            .map(|s| (*s).to_string())
            .collect()
        };
        let o = parse(&args(&[])).unwrap();
        let warm = Instant::now();
        let before = warm.checked_sub(Duration::from_millis(1)).unwrap();
        let after = warm + Duration::from_millis(1);
        assert!(
            !measured(&o, warm, before, 1_000),
            "a record submitted in the warm-up never counts"
        );
        assert!(measured(&o, warm, warm, 1));
        assert!(measured(&o, warm, after, 1));
        let o = parse(&args(&["--warmup-records", "2"])).unwrap();
        assert!(!measured(&o, warm, after, 2), "the record count decides");
        assert!(measured(&o, warm, before, 3), "the record count decides");
    }

    #[test]
    fn nosync_reference_is_never_durable() {
        let v = tmp_run("nosync-reference", &[]);
        if v.get("skipped").is_some() {
            return;
        }
        assert_eq!(v["durable"], false);
        assert!(v["durable_latency_us"].is_null());
        assert_eq!(v["receipted_records"], 0);
    }

    /// T1 (a): every variant writes real SEAM-04 v1 segments. Each live segment is sealed, and the read-back finds
    /// exactly the records its seals list (more than zero, across several rolls). For a durable variant, with no
    /// segment deleted, the listed records are exactly the receipted ones.
    #[test]
    fn every_variant_reads_back_as_v1_segments() {
        for variant in ["buf-pool", "direct-pool", "dsync-write", "nosync-reference"] {
            let v = tmp_run(variant, &["--space-cap-bytes", "1073741824"]);
            if v.get("skipped").is_some() {
                return;
            }
            let ver = &v["verify"];
            assert_eq!(ver["ok"], true, "{variant}: {ver}");
            let n = ver["records"].as_u64().unwrap();
            assert!(n > 0, "{variant}: nothing read back");
            assert_eq!(n, ver["expected_records"].as_u64().unwrap(), "{variant}");
            assert_eq!(
                v["segments_deleted"], 0,
                "{variant}: the cap must not delete here"
            );
            assert_eq!(
                ver["segments"].as_u64().unwrap(),
                v["segments_created"].as_u64().unwrap(),
                "{variant}: every segment is read"
            );
            assert!(
                v["segments_created"].as_u64().unwrap() > 2,
                "{variant}: rolls exercised"
            );
            if variant != "nosync-reference" {
                assert_eq!(n, v["receipted_records"].as_u64().unwrap(), "{variant}");
            }
            assert_eq!(v["framing"]["format"], "SEAM-04 v1 (nv-stx-format)");
            assert_eq!(
                v["cell"]["record_on_disk_bytes"], 69_632,
                "64 KiB payload: 248 + 65536 + 48 -> 69632"
            );
            assert!(v["seal_us"]["n"].as_u64().unwrap() >= v["segments_created"].as_u64().unwrap());
        }
    }

    /// T1 (b): under the fault hook the poisoned segment is sealed at `synced_len`. The read-back finds every
    /// receipted record and none of the failed ones (SEAM-04 INV-PF-12).
    #[test]
    fn a_poisoned_segment_is_sealed_at_synced_len_and_reads_back() {
        let v = tmp_run("buf-pool", &["--fail-sync-at", "3", "--lanes", "1"]);
        if v.get("skipped").is_some() {
            return;
        }
        assert_eq!(v["poisoned_segments"], 1);
        assert!(v["flush_failed_records"].as_u64().unwrap() > 0);
        let ver = &v["verify"];
        assert_eq!(ver["ok"], true, "{ver}");
        assert_eq!(ver["records"], v["receipted_records"], "{ver}");
    }

    /// T1 (c) falsification at run level: a kept run reads back clean, and the same run with one payload byte flipped
    /// in a sealed segment does not.
    #[test]
    fn a_flipped_byte_in_a_kept_run_fails_the_read_back() {
        if Path::new(CARD_DATA_MOUNT).exists() {
            return;
        }
        let d = std::env::temp_dir().join(format!(
            "xfs-probe-keep-{}-{}",
            std::process::id(),
            next_seq()
        ));
        std::fs::create_dir_all(&d).unwrap();
        let a: Vec<String> = [
            "--dir",
            d.to_str().unwrap(),
            "--variant",
            "buf-pool",
            "--allow-offcard-dir",
            "--lanes",
            "1",
            "--record-bytes",
            "65536",
            "--max-records",
            "48",
            "--seconds",
            "120",
            "--warmup-seconds",
            "0",
            "--segment-bytes",
            "1048576",
            "--keep",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
        let v = run(&parse(&a).unwrap()).unwrap();
        let expected = v["verify"]["expected_records"].as_u64().unwrap();
        let run_dir = std::fs::read_dir(&d)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert_eq!(
            verify_run(&run_dir, expected)["ok"],
            true,
            "positive control"
        );
        let seg = run_dir.join("lane-000").join("seg-000000.dat");
        let mut b = std::fs::read(&seg).unwrap();
        b[4096 + 1000] ^= 0x01; // inside the first record's payload (prefix 248 bytes)
        std::fs::write(&seg, &b).unwrap();
        let bad = verify_run(&run_dir, expected);
        assert_eq!(bad["ok"], false, "{bad}");
        assert!(bad["error"].as_str().unwrap().contains("payload"), "{bad}");
        // a count that differs from what the seals listed is also a failure, never a pass
        b[4096 + 1000] ^= 0x01;
        std::fs::write(&seg, &b).unwrap();
        assert_eq!(verify_run(&run_dir, expected + 1)["ok"], false);
        let _ = std::fs::remove_dir_all(&d);
    }
}
