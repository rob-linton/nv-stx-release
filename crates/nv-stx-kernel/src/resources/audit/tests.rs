//! The S1 spool and writer, end to end on a real directory: every record is read back from the segment's bytes
//! through the NVJ1 frame decoder and `nv_stx_telemetry::audit::decode` (SEAM-18 §3.7, §3.8, §3.9; nv-stx3's rulings
//! 1-6 and D1-D4 of 10 November 2026). CT-TEL-62 (segments), CT-TEL-63 (tiers), CT-TEL-64 (folding), unit level.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use nv_stx_journal::frame::{self, AUDIT_RECORD, Decoded, Frame, JOURNAL_HEADER};
use nv_stx_journal::header::{self, Kind};
use nv_stx_telemetry::audit::decode;
use nv_stx_telemetry::audit::kinds::{
    EXT_HOOK_DENIED, IO_PUBLICATION_SUPERSEDED, RPC_REQUEST_REJECTED,
    TEL_AUDIT_RESERVE_TIER_CHANGED,
};
use nv_stx_telemetry::audit::proto::{
    AuditEvent, ReserveTier, RpcRejectReason, ScopeKind, StreamKind, actor::Actor,
    audit_details::Details, audit_outcome::Outcome,
};
use nv_stx_telemetry::audit::s1;
use nv_stx_types::DomainError;
use nv_stx_types::id::IdEntropy;
use rustix::fs::{CWD, Mode, OFlags, openat};

use super::spool::{OpenError, Spool, SpoolConfig};
use super::writer::{HookDenial, QUEUE, Rejection, S1Audit, Superseded};

const NODE: [u8; 16] = [0x4e; 16];
/// Small budgets keep the builder's disk free; the tier rule is the same at 256 MiB (`tier_of`).
const BUDGET: u64 = 64 * 1024;
/// The bed's six fixed names (ruling D1).
const BED: [&str; 6] = [
    "stage-meter.v1.jsonl",
    "stage-meter.v1.jsonl.1",
    "log.v1.jsonl",
    "log.v1.jsonl.1",
    "span.v1.jsonl",
    "span.v1.jsonl.1",
];

/// A fixed wall clock: the writer reads none of its own.
fn wall() -> i64 {
    1_762_732_800_000_000_000
}

/// Distinct IDs per draw, so no two events share an `event_id`.
struct Counter(u64);
impl IdEntropy for Counter {
    fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> {
        self.0 = self.0.wrapping_add(1);
        out[..8].copy_from_slice(&self.0.to_be_bytes());
        out[8..].copy_from_slice(&[0x5a; 8]);
        Ok(())
    }
}

struct Bed {
    root: PathBuf,
}

static NEXT: AtomicU64 = AtomicU64::new(0);

impl Bed {
    fn new(name: &str) -> Self {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("nvstx-s1-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("spool")).unwrap();
        std::fs::create_dir_all(root.join("producers")).unwrap();
        Self { root }
    }
    fn spool_dir(&self) -> PathBuf {
        self.root.join("spool")
    }
    fn open_dir(p: &Path) -> OwnedFd {
        openat(
            CWD,
            p,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap()
    }
    fn open_with(
        &self,
        skip: &[&str],
        owner_ok: &dyn Fn(&rustix::fs::Stat) -> bool,
    ) -> Result<Spool, OpenError> {
        let cfg = SpoolConfig {
            node: NODE,
            budget: BUDGET,
            skip_names: skip,
            owner_ok,
        };
        Spool::open(
            Self::open_dir(&self.spool_dir()),
            &Self::open_dir(&self.root.join("producers")),
            &cfg,
        )
    }
    fn open(&self) -> Result<Spool, OpenError> {
        self.open_with(&[], &|_| true)
    }
    /// A spool with a 4 MiB budget: room for a full `ext.hook.denied` fold table's records at `normal`.
    fn open_big(&self) -> Result<Spool, OpenError> {
        let cfg = SpoolConfig {
            node: NODE,
            budget: 4 << 20,
            skip_names: &[],
            owner_ok: &|_| true,
        };
        Spool::open(
            Self::open_dir(&self.spool_dir()),
            &Self::open_dir(&self.root.join("producers")),
            &cfg,
        )
    }
    fn segment(&self, boot: u32) -> PathBuf {
        self.spool_dir().join(s1::segment_name(boot, 1))
    }
    fn boot_seq(&self) -> String {
        std::fs::read_to_string(self.root.join("producers/boot-seq")).unwrap()
    }
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Every frame of a segment, through the journal's own decoder; a torn or invalid frame fails the test.
fn frames(path: &Path) -> Vec<Frame> {
    let bytes = std::fs::read(path).unwrap();
    let mut at = 0;
    let mut out = Vec::new();
    while at < bytes.len() {
        match frame::decode(&bytes[at..]) {
            Decoded::Ok(f, len) => {
                out.push(f);
                at += len;
            }
            other => panic!("frame at {at}: {other:?}"),
        }
    }
    out
}

/// The segment's audit events, decoded by the envelope codec (its kind rules included).
fn events(path: &Path) -> Vec<AuditEvent> {
    let fs = frames(path);
    let first = fs.first().expect("a header frame");
    assert_eq!(first.record_type, JOURNAL_HEADER);
    assert_eq!(first.seq, 1);
    let h = header::parse(&first.payload).unwrap();
    assert_eq!(
        (h.format_version, h.kind, h.node_id, h.created_seq),
        (2, Some(Kind::Spool), NODE, 1)
    );
    fs.iter()
        .skip(1)
        .enumerate()
        .map(|(i, f)| {
            assert_eq!(f.record_type, AUDIT_RECORD);
            assert_eq!(f.seq, i as u64 + 2, "seqs +1 from the header");
            decode(&f.payload)
                .expect("the envelope codec accepts it")
                .event()
                .clone()
        })
        .collect()
}

fn rejection(peer: u8, rq: u8) -> Rejection {
    Rejection {
        listener: 1,
        reason: RpcRejectReason::CapabilityInvalid,
        peer: [peer; 16],
        peer_role: "nv-stx-lb",
        action: 0x0103,
        code: "RPC_CAPABILITY_INVALID",
        request_id: [rq; 16],
    }
}

fn superseded(commit: u8) -> Superseded {
    Superseded {
        commit_id: [commit; 16],
        refusal_code: "LK_FENCED",
        action: 0x0103,
        request_id: Some([0x71; 16]),
    }
}

const TENANT: [u8; 16] = [0x71; 16];
const NAMESPACE: [u8; 16] = [0x6e; 16];

fn hook(bucket: [u8; 16], rq: u8) -> HookDenial {
    HookDenial {
        tenant: TENANT,
        namespace: NAMESPACE,
        bucket,
        hook: "put.admit",
        code: "EXT_HOOK_DENIED",
        request_id: [rq; 16],
    }
}

fn kinds(evs: &[AuditEvent]) -> Vec<u32> {
    evs.iter().map(|e| e.kind_code).collect()
}

/// §3.7 "Visible loss" (ruling 4; #1853 review HIGH): an occurrence the full queue refuses is counted under its key and
/// written by that key's next admitted event, a rejection as `folded` and an alarm as `unadmitted`. Without the
/// per-key side table neither key would be in the stream at all.
#[test]
fn a_full_queue_counts_each_lost_occurrence_under_its_key_and_writes_it_next() {
    let bed = Bed::new("queue-full");
    let (open, gate) = std::sync::mpsc::channel::<()>();
    let w = S1Audit::start_gated(
        Some(bed.open().unwrap()),
        NODE,
        Counter(0),
        wall,
        Some(gate),
    )
    .unwrap();
    // the writer waits at its gate, so peer 0x11's rejections fill the queue
    for i in 0..QUEUE {
        // a RequestId is never all zero (the codec refuses it), so the filler's start at 1
        w.rejected(rejection(0x11, u8::try_from(1 + i % 250).unwrap()));
    }
    assert_eq!(w.counters().queue_full.load(Ordering::Relaxed), 0);
    w.rejected(rejection(0x22, 0xb1));
    w.rejected(rejection(0x22, 0xb2));
    w.rejected(rejection(0x22, 0xb3));
    w.superseded(superseded(7));
    w.superseded(superseded(7));
    assert_eq!(
        w.counters().queue_full.load(Ordering::Relaxed),
        5,
        "the five occurrences after the fill were refused by the full queue"
    );
    drop(open);
    w.stop();
    let evs = events(&bed.segment(1));
    let rejected = |peer: u8| -> Vec<(u64, Vec<u8>, Vec<u8>)> {
        evs.iter()
            .filter_map(|e| match e.details.as_ref()?.details.as_ref()? {
                Details::RpcRequestRejected(d) if d.peer_node_id == vec![peer; 16] => Some((
                    d.folded,
                    d.first_request_id.clone(),
                    d.last_request_id.clone(),
                )),
                _ => None,
            })
            .collect()
    };
    assert_eq!(
        rejected(0x22),
        [(3, vec![0xb1; 16], vec![0xb3; 16])],
        "the lost rejections are one record of their own key, folded 3"
    );
    assert_eq!(
        rejected(0x11).iter().map(|r| r.0).sum::<u64>(),
        u64::try_from(QUEUE).unwrap(),
        "the queued ones are all counted"
    );
    let alarms: Vec<_> = evs
        .iter()
        .filter_map(|e| match e.details.as_ref()?.details.as_ref()? {
            Details::IoPublicationSuperseded(d) => Some((d.commit_id.clone(), d.unadmitted)),
            _ => None,
        })
        .collect();
    assert_eq!(
        alarms,
        [(vec![7; 16], 2)],
        "the lost alarm is written once, carrying its two lost occurrences"
    );
}

#[test]
fn ct_tel_64_a_rejection_is_written_at_once_and_its_window_summarized_read_back() {
    let bed = Bed::new("readback");
    let spool = bed.open().unwrap();
    assert_eq!(spool.boot(), 1);
    assert_eq!(
        bed.boot_seq(),
        "1\n",
        "boot-seq is written back before the first segment"
    );
    let w = S1Audit::start(Some(spool), NODE, Counter(0), wall).unwrap();
    w.rejected(rejection(0x11, 0xa1));
    w.rejected(rejection(0x11, 0xa2));
    w.rejected(rejection(0x11, 0xa3));
    assert!(w.flush());
    // the first refusal of the window is written at once; the other two wait for the window's summary
    let evs = events(&bed.segment(1));
    assert_eq!(kinds(&evs), [RPC_REQUEST_REJECTED]);
    w.stop();
    let evs = events(&bed.segment(1));
    assert_eq!(
        kinds(&evs),
        [RPC_REQUEST_REJECTED, RPC_REQUEST_REJECTED],
        "a clean stop writes the summary"
    );
    let first = &evs[0];
    assert_eq!(first.request_id, vec![0xa1; 16]);
    assert_eq!(first.action, 0x0103);
    let stream = first.stream.as_ref().unwrap();
    assert_eq!(stream.stream_kind, StreamKind::S1 as i32);
    assert!(stream.partition.is_empty());
    assert_eq!(stream.scope.as_ref().unwrap().node_id, NODE.to_vec());
    match first.outcome.as_ref().unwrap().outcome.as_ref().unwrap() {
        Outcome::Denied(d) => assert_eq!(d.reason, "RPC_CAPABILITY_INVALID"),
        o => panic!("{o:?}"),
    }
    let Some(Details::RpcRequestRejected(d)) = evs[1].details.as_ref().unwrap().details.clone()
    else {
        panic!("details")
    };
    assert_eq!(
        (d.folded, d.first_request_id, d.last_request_id),
        (2, vec![0xa2; 16], vec![0xa3; 16])
    );
    assert_eq!(d.peer_node_id, vec![0x11; 16]);
    assert!(d.peer_verified);
}

#[test]
fn superseded_is_deduped_by_commit_id() {
    let bed = Bed::new("dedupe");
    let w = S1Audit::start(Some(bed.open().unwrap()), NODE, Counter(0), wall).unwrap();
    w.superseded(superseded(1));
    w.superseded(superseded(1));
    w.superseded(superseded(2));
    w.stop();
    let evs = events(&bed.segment(1));
    assert_eq!(
        kinds(&evs),
        [IO_PUBLICATION_SUPERSEDED, IO_PUBLICATION_SUPERSEDED]
    );
    let Some(Details::IoPublicationSuperseded(d)) =
        evs[0].details.as_ref().unwrap().details.clone()
    else {
        panic!("details")
    };
    assert_eq!(
        (d.commit_id, d.refusal_code.as_str(), d.unadmitted),
        (vec![1; 16], "LK_FENCED", 0)
    );
    assert_eq!(evs[0].request_id, vec![0x71; 16]);
    assert_eq!(evs[0].action, 0x0103);
}

#[test]
fn an_unavailable_spool_counts_and_writes_nothing() {
    let w = S1Audit::start(None, NODE, Counter(0), wall).unwrap();
    w.rejected(rejection(0x11, 1));
    w.superseded(superseded(1));
    assert!(w.flush());
    assert_eq!(w.counters().not_admitted.load(Ordering::Relaxed), 2);
    assert_eq!(w.counters().admitted.load(Ordering::Relaxed), 0);
}

#[test]
fn ct_tel_63_refusals_stop_at_the_recovery_floor_counted_and_tier_changes_are_written() {
    let bed = Bed::new("tiers");
    let w = S1Audit::start(Some(bed.open().unwrap()), NODE, Counter(0), wall).unwrap();
    // distinct peers: each refusal is its key's first, so each is a record of its own
    let n: u32 = 400;
    for i in 0..n {
        let mut r = rejection(0, 0);
        r.peer[..4].copy_from_slice(&i.to_be_bytes());
        r.request_id[..4].copy_from_slice(&i.to_be_bytes());
        w.rejected(r);
    }
    assert!(w.flush());
    let evs = events(&bed.segment(1));
    let rejected = evs
        .iter()
        .filter(|e| e.kind_code == RPC_REQUEST_REJECTED)
        .count() as u64;
    let tiers: Vec<(i32, i32)> = evs
        .iter()
        .filter_map(|e| match e.details.as_ref()?.details.as_ref()? {
            Details::TelAuditReserveTierChanged(t) => Some((t.from_tier, t.to_tier)),
            _ => None,
        })
        .collect();
    assert_eq!(
        tiers,
        [
            (ReserveTier::Normal as i32, ReserveTier::Warn as i32),
            (ReserveTier::Warn as i32, ReserveTier::MutationFloor as i32),
            (
                ReserveTier::MutationFloor as i32,
                ReserveTier::RecoveryFloor as i32
            ),
        ]
    );
    assert!(
        evs.iter()
            .any(|e| e.kind_code == TEL_AUDIT_RESERVE_TIER_CHANGED)
    );
    let not_admitted = w.counters().not_admitted.load(Ordering::Relaxed);
    assert!(
        rejected > 0 && not_admitted > 0,
        "{rejected} written, {not_admitted} counted"
    );
    // §3.7 "Visible loss": every refusal is either on disk or counted
    assert_eq!(rejected + not_admitted, u64::from(n));
    assert!(std::fs::metadata(bed.segment(1)).unwrap().len() <= BUDGET);
}

#[test]
fn ct_tel_62_open_removes_a_temporary_and_takes_the_next_boot() {
    let bed = Bed::new("boots");
    drop(bed.open().unwrap());
    let tmp = bed.spool_dir().join(s1::temp_name(2, 1));
    std::fs::write(&tmp, b"partial").unwrap();
    let s = bed.open().unwrap();
    assert_eq!(s.boot(), 2);
    assert!(!tmp.exists(), "a crash leftover is removed");
    assert!(bed.segment(1).exists() && bed.segment(2).exists());
    assert_eq!(bed.boot_seq(), "2\n");
    drop(s);
    // a higher counter wins over the disk
    std::fs::write(bed.root.join("producers/boot-seq"), b"9\n").unwrap();
    assert_eq!(bed.open().unwrap().boot(), 9);
    // an unreadable counter reads as 0 and the disk still moves the boot on
    std::fs::write(bed.root.join("producers/boot-seq"), b"garbage").unwrap();
    assert_eq!(bed.open().unwrap().boot(), 10);
}

#[test]
fn ct_tel_62_a_torn_tail_is_truncated_and_mid_file_damage_is_corrupt() {
    let bed = Bed::new("torn");
    let w = S1Audit::start(Some(bed.open().unwrap()), NODE, Counter(0), wall).unwrap();
    w.superseded(superseded(1));
    w.superseded(superseded(2));
    w.stop();
    let path = bed.segment(1);
    let good = std::fs::read(&path).unwrap();
    // a torn final frame: half of a copy of the last frame
    let mut torn = good.clone();
    torn.extend_from_slice(&good[good.len() - 40..good.len() - 20]);
    std::fs::write(&path, &torn).unwrap();
    let s = bed.open().unwrap();
    assert_eq!(
        std::fs::read(&path).unwrap(),
        good,
        "the torn tail is truncated"
    );
    drop(s);
    // a damaged byte inside the first audit frame, with a frame after it: corruption, never truncated
    let hdr_len = match frame::decode(&good) {
        Decoded::Ok(_, len) => len,
        o => panic!("{o:?}"),
    };
    let mut bad = good.clone();
    bad[hdr_len + 40] ^= 0xff;
    std::fs::write(&path, &bad).unwrap();
    assert!(matches!(bed.open(), Err(OpenError::Corrupt(_))));
    assert_eq!(std::fs::read(&path).unwrap(), bad, "nothing is rewritten");
}

#[test]
fn ct_tel_62_a_boot_without_its_first_segment_is_corrupt() {
    let bed = Bed::new("gap");
    drop(bed.open().unwrap());
    std::fs::rename(bed.segment(1), bed.spool_dir().join(s1::segment_name(1, 5))).unwrap();
    assert!(matches!(bed.open(), Err(OpenError::Corrupt(_))));
}

#[test]
fn ct_tel_62_names_product_refuses_bed_files_bed_skips_exactly_six() {
    let bed = Bed::new("names");
    for n in BED {
        std::fs::write(bed.spool_dir().join(n), b"{}\n").unwrap();
    }
    // a product build skips nothing: a bed file is corruption
    assert!(matches!(bed.open(), Err(OpenError::Corrupt(_))));
    // a bed build skips the six unread
    assert_eq!(bed.open_with(&BED, &|_| true).unwrap().boot(), 1);
    // and still refuses a seventh name
    std::fs::write(bed.spool_dir().join("stray.txt"), b"x").unwrap();
    assert!(matches!(
        bed.open_with(&BED, &|_| true),
        Err(OpenError::Corrupt(_))
    ));
}

#[test]
fn ct_tel_62_a_segment_the_owner_rule_refuses_is_corrupt() {
    let bed = Bed::new("owner");
    drop(bed.open().unwrap());
    assert!(matches!(
        bed.open_with(&[], &|_| false),
        Err(OpenError::Corrupt(_))
    ));
    assert!(bed.open_with(&[], &|_| true).is_ok());
}

#[test]
fn ct_tel_62_another_nodes_segment_is_corrupt() {
    let bed = Bed::new("node");
    drop(bed.open().unwrap());
    let cfg = SpoolConfig {
        node: [0x99; 16],
        budget: BUDGET,
        skip_names: &[],
        owner_ok: &|_| true,
    };
    let r = Spool::open(
        Bed::open_dir(&bed.spool_dir()),
        &Bed::open_dir(&bed.root.join("producers")),
        &cfg,
    );
    assert!(matches!(r, Err(OpenError::Corrupt(_))));
}

/// S3.7 task 4b DENY (nv-stx3's SEAM-18 ruling, S1 point 5): N refusals of one (namespace, bucket, hook, code) in a
/// window are one `ext.hook.denied` record, written at the window's end (here the clean stop), naming the first
/// refusal with `suppressed = N - 1`; nothing is written while the window is open. Read back through the envelope
/// codec (its kind rules: S1, the namespace's scope, no resource, the code as the reason, storage's system actor).
#[test]
fn ext_hook_denied_n_refusals_are_one_record_with_suppressed_n_minus_1_read_back() {
    let bed = Bed::new("hook-denied");
    let w = S1Audit::start(Some(bed.open().unwrap()), NODE, Counter(0), wall).unwrap();
    for rq in 1..=5 {
        w.hook_denied(hook([0xb1; 16], rq));
    }
    assert!(w.flush());
    assert!(
        !bed.segment(1).exists() || events(&bed.segment(1)).is_empty(),
        "the window is open: nothing written yet"
    );
    w.stop();
    let evs = events(&bed.segment(1));
    assert_eq!(kinds(&evs), [EXT_HOOK_DENIED]);
    let ev = &evs[0];
    assert_eq!((ev.request_id.clone(), ev.action), (vec![1; 16], 132));
    let stream = ev.stream.as_ref().unwrap();
    assert_eq!(stream.stream_kind, StreamKind::S1 as i32);
    assert!(stream.partition.is_empty());
    let scope = stream.scope.as_ref().unwrap();
    assert_eq!(scope.kind, ScopeKind::Namespace as i32);
    assert_eq!(
        (scope.tenant_id.clone(), scope.namespace_id.clone()),
        (TENANT.to_vec(), NAMESPACE.to_vec())
    );
    match ev.outcome.as_ref().unwrap().outcome.as_ref().unwrap() {
        Outcome::Denied(d) => assert_eq!(d.reason, "EXT_HOOK_DENIED"),
        o => panic!("{o:?}"),
    }
    assert!(matches!(
        ev.actor.as_ref().unwrap().actor.as_ref(),
        Some(Actor::System(s)) if s.service == "nv-stx-storage"
    ));
    let Some(Details::ExtHookDenied(d)) = ev.details.as_ref().unwrap().details.clone() else {
        panic!("details")
    };
    assert_eq!(
        (
            d.hook.as_str(),
            d.refusal_code.as_str(),
            d.bucket_id,
            d.suppressed,
            d.overflow
        ),
        ("put.admit", "EXT_HOOK_DENIED", vec![0xb1; 16], 4, false)
    );
}

/// S3.7 task 4b DENY (S1 point 2, bounded table, never silent): past the fold table's 1,024 keys a new key's refusal
/// is counted into the hook's overflow record, node-scoped with no bucket, so no namespace sees another's count.
#[test]
fn ext_hook_denied_a_full_table_writes_a_node_scoped_overflow_record() {
    let bed = Bed::new("hook-overflow");
    let w = S1Audit::start(Some(bed.open_big().unwrap()), NODE, Counter(0), wall).unwrap();
    let keys = nv_stx_telemetry::audit::s1::HOOK_DENIAL_KEYS;
    for i in 0..=keys {
        let mut b = [0xb0; 16];
        b[..8].copy_from_slice(&(i as u64).to_le_bytes());
        w.hook_denied(hook(b, 2));
    }
    w.stop();
    let evs = events(&bed.segment(1));
    assert_eq!(
        evs.len(),
        keys + 1,
        "1,024 key records and one overflow record"
    );
    let over: Vec<_> = evs
        .iter()
        .filter_map(|e| match e.details.as_ref()?.details.as_ref()? {
            Details::ExtHookDenied(d) if d.overflow => Some((e, d.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(over.len(), 1);
    let (ev, d) = &over[0];
    assert!(d.bucket_id.is_empty());
    assert_eq!(d.suppressed, 0, "one refusal of one new key");
    let scope = ev.stream.as_ref().unwrap().scope.as_ref().unwrap();
    assert_eq!(
        (scope.kind, scope.node_id.clone()),
        (ScopeKind::Node as i32, NODE.to_vec())
    );
    assert!(scope.namespace_id.is_empty() && scope.tenant_id.is_empty());
}

/// S3.7 task 4b (S1 point 4): an unavailable spool admits nothing and counts the record it could not write; the
/// hand-over never blocks or fails, so the producer's refusal is untouched.
#[test]
fn ext_hook_denied_on_an_unavailable_spool_is_counted_and_never_written() {
    let w = S1Audit::start(None, NODE, Counter(0), wall).unwrap();
    let counters = w.counters_shared();
    w.hook_denied(hook([0xb1; 16], 1));
    w.hook_denied(hook([0xb1; 16], 2));
    w.stop();
    assert_eq!(
        counters.not_admitted.load(Ordering::Relaxed),
        1,
        "one record, not admitted"
    );
    assert_eq!(counters.admitted.load(Ordering::Relaxed), 0);
}
