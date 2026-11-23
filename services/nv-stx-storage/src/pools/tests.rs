//! D9 E2b, storage half: the open pass, its driver in the step-8 loop, and the GET engine's hosting (plan §3
//! "Storage"). The `PoolLifecycle` double records its calls and registrations; the discovery double serves records or
//! fails; the step-8 loop is the product `serve_until_stop`, with a channel for its stop source. Timed tests run on
//! tokio's paused clock, so a bound is checked in virtual time and never waits.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use nv_stx_config::readiness::{DataReady, ReasonCode};
use nv_stx_encoded_store::pool::{
    DescriptorPresence, DeviceIdKind, DeviceIdentity, FabricTransport, MediaClass,
};
use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::{EncodedRecord, ReadRequest, StoreScope, WriteBatch};
use nv_stx_errors::{err, pf};
use nv_stx_metadata::authority::{MdError, MetadataScope, ReadSnapshot, SnapshotRecord, Versioned};
use nv_stx_object_io::pipeline::health::Health;
use nv_stx_runtime::service::{SignalEvent, StopSignal};
use tokio::sync::{mpsc, watch};

use super::*;
use crate::serve::{StopSource, serve_until_stop};

// ---- doubles --------------------------------------------------------------------------------------------------

/// An opened pool, with its registration's pool ID: never read here (engine health needs no read).
struct TestPool([u8; 16]);

impl crate::drives::PoolIdOf for TestPool {
    fn pool_id(&self) -> [u8; 16] {
        self.0
    }
    // s627q C1: counters with a value in each field the drain line names, so the test reads each one back
    #[cfg(feature = "provider-cp-014")]
    fn data_io_stats(&self) -> Option<nv_stx_cp_014_xfs_store::data_io::DataIoStats> {
        Some(nv_stx_cp_014_xfs_store::data_io::DataIoStats {
            direct_write_opens: 2,
            direct_writes: 7,
            direct_write_unaligned: 3,
            direct_write_refused: true,
            direct_write_refusal_warns: 1,
            write_dontneed_batches: 11,
            buffered_below_min: 13,
            buffered_direct_off: 17,
            buffered_other: 19,
            direct_write_bytes: 23,
            buffered_write_bytes: 29,
            write_size_hist: [31, 37, 41, 43, 47, 53, 59, 61],
            ..Default::default()
        })
    }
}

impl EncodedStore for TestPool {
    async fn write_records(
        &self,
        _: &StoreScope,
        _: WriteBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, PfError> {
        Err(NvStxError::builder(pf::PF_POOL_UNAVAILABLE).build())
    }

    async fn read_record<'b>(
        &self,
        _: &StoreScope,
        _: ReadRequest,
        _: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
        Err(NvStxError::builder(pf::PF_POOL_UNAVAILABLE).build())
    }
}

#[derive(Clone, Copy)]
enum Act {
    Open,
    Refuse,
    /// Never completes (a pass stuck in `open`).
    Hang,
}

/// Set when a hanging `open` future is dropped, i.e. its pass was aborted.
struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[derive(Clone, Default)]
struct Calls(Arc<Mutex<Vec<(PathBuf, PoolRegistration)>>>);

impl Calls {
    fn of(&self, m: &str) -> usize {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| p == Path::new(m))
            .count()
    }

    fn total(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

struct Lc {
    acts: HashMap<PathBuf, Act>,
    calls: Calls,
    dropped: Arc<AtomicBool>,
}

impl Lc {
    fn new(acts: &[(&str, Act)]) -> (Self, Calls, Arc<AtomicBool>) {
        let calls = Calls::default();
        let dropped = Arc::new(AtomicBool::new(false));
        (
            Self {
                acts: acts.iter().map(|(m, a)| (PathBuf::from(m), *a)).collect(),
                calls: calls.clone(),
                dropped: Arc::clone(&dropped),
            },
            calls,
            dropped,
        )
    }
}

impl PoolLifecycle for Lc {
    type Pool = TestPool;

    async fn open(&self, mount: &Path, reg: &PoolRegistration) -> Result<TestPool, PfError> {
        self.calls
            .0
            .lock()
            .unwrap()
            .push((mount.to_path_buf(), *reg));
        match self.acts.get(mount).copied().unwrap_or(Act::Refuse) {
            Act::Open => Ok(TestPool(reg.pool_id)),
            Act::Refuse => Err(NvStxError::builder(pf::PF_POOL_UNAVAILABLE).build()),
            Act::Hang => {
                let _flag = DropFlag(Arc::clone(&self.dropped));
                std::future::pending::<Result<TestPool, PfError>>().await
            }
        }
    }
}

struct Disc {
    fail_first: usize,
    calls: Arc<AtomicUsize>,
    records: Vec<StorageDiscovery>,
}

impl Disc {
    fn new(fail_first: usize, records: Vec<StorageDiscovery>) -> (Self, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        (
            Self {
                fail_first,
                calls: Arc::clone(&calls),
                records,
            },
            calls,
        )
    }
}

impl Discover for Disc {
    fn discover(&self) -> Result<Vec<StorageDiscovery>, NvStxError> {
        if self.calls.fetch_add(1, Ordering::SeqCst) < self.fail_first {
            return Err(NvStxError::builder(pf::PF_IO).build());
        }
        Ok(self.records.clone())
    }
}

/// Hosts with a ready health source, standing in for the GET engine; counts its calls.
struct TestHost(Arc<AtomicUsize>);

impl Host<TestPool> for TestHost {
    fn host(&mut self, pools: Vec<TestPool>) -> Hosted {
        self.0.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = watch::channel(Health::Ready);
        Hosted {
            sources: Sources {
                read: Some(rx),
                write: None,
            },
            keep: Box::new((pools, tx)),
        }
    }
}

/// A metadata source that is never opened (engine health needs no snapshot).
enum NoSnap {}

impl ReadSnapshot for NoSnap {
    fn scope(&self) -> &MetadataScope {
        match *self {}
    }

    fn snapshot_version(&self) -> core::num::NonZeroU64 {
        match *self {}
    }

    #[allow(
        unreachable_code,
        reason = "NoSnap is uninhabited: no snapshot is ever opened"
    )]
    fn get<R: SnapshotRecord>(
        &mut self,
        _: &R::Key,
    ) -> impl Future<Output = Result<Option<Versioned<R>>, MdError>> + Send {
        std::future::ready::<Result<Option<Versioned<R>>, MdError>>(match *self {})
    }
}

struct NoMeta;

impl SnapshotSource for NoMeta {
    type Snap<'a> = NoSnap;

    fn open_snapshot<'a>(
        &'a self,
        _: &'a MetadataScope,
    ) -> impl Future<Output = Result<NoSnap, NvStxError>> + Send + 'a {
        std::future::ready(Err(NvStxError::builder(err::ERR_INTERNAL).build()))
    }
}

impl StopSource for mpsc::UnboundedReceiver<SignalEvent> {
    fn next_stop(&mut self) -> impl Future<Output = Option<SignalEvent>> {
        self.recv()
    }
}

// ---- fixtures -------------------------------------------------------------------------------------------------

const A: &str = "/pools/a";
const B: &str = "/pools/b";
const C: &str = "/pools/c";

fn record(mount: &str, attachment: Attachment) -> StorageDiscovery {
    StorageDiscovery {
        mount_ref: mount.to_owned(),
        fs_uuid: None,
        device: DeviceIdentity {
            kind: DeviceIdKind::None,
            id: Vec::new(),
            serial: String::new(),
        },
        attachment,
        size_bytes: 1,
        free_bytes: 1,
        media_class: MediaClass::Nvme,
        descriptor: DescriptorPresence::None,
        occupied: false,
        qualification: attachment.discovery_qualification(),
        excluded: None,
    }
}

/// The node the test storage was admitted as; every `row` names it.
const OWN: [u8; 16] = [2; 16];

fn row(mount: &str, pool: u8, declared: AttachmentClass) -> ConfiguredRow {
    ConfiguredRow {
        mount: PathBuf::from(mount),
        declared,
        cluster_id: [1; 16],
        node_id: OWN,
        pool_id: [pool; 16],
        fs_uuid: [pool.wrapping_add(100); 16],
        pool_generation: None,
        source: RowSource::Catalog,
    }
}

/// E4 (multi-node bed): the bed file lists every node's pool rows, and storage opens only its own. ALLOW: this node's
/// row of a mount opens even when another node's row names the same mount path (another host's filesystem). DENY: a
/// mount only another node's row names is `foreign-node`, never opened. Red with the single-node `row_for` (two rows
/// for one mount were `duplicate-mount`).
#[test]
fn e4_row_for_opens_only_this_nodes_row_of_a_mount() {
    let theirs = |mount: &str, pool: u8| ConfiguredRow {
        node_id: [9; 16],
        ..row(mount, pool, AttachmentClass::DpuPcie)
    };
    let rows = vec![
        theirs(A, 2),
        row(A, 1, AttachmentClass::DpuPcie),
        theirs(B, 3),
    ];
    assert_eq!(row_for(Path::new(A), &rows, OWN).unwrap().pool_id, [1; 16]);
    assert_eq!(
        row_for(Path::new(B), &rows, OWN).err(),
        Some("foreign-node")
    );
    assert_eq!(
        row_for(Path::new("/pools/none"), &rows, OWN).err(),
        Some("no-registration-row")
    );
}

fn mounts(ms: &[&str]) -> Vec<PathBuf> {
    ms.iter().map(PathBuf::from).collect()
}

fn pcie(ms: &[&str]) -> Vec<StorageDiscovery> {
    ms.iter().map(|m| record(m, Attachment::DpuPcie)).collect()
}

fn not_open() -> DataReady {
    DataReady::NotReady {
        reasons: vec![ReasonCode::PoolsNotOpen],
    }
}

fn no_worker() -> DataReady {
    DataReady::NotReady {
        reasons: vec![ReasonCode::EngineStageNoWorker],
    }
}

struct Run {
    statuses: Vec<DataReady>,
    hosted: Option<Box<dyn Any + Send>>,
    elapsed: Duration,
}

/// Runs the product step-8 loop with `open` until a stop sent after `stop_after`, recording every STATUS readiness.
/// Bounded: a loop that does not serve the stop within a minute past it fails the test.
async fn run_until<O: OpenDriver>(open: &mut O, pools: usize, stop_after: Duration) -> Run {
    let (tx, mut rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        tokio::time::sleep(stop_after).await;
        let _ = tx.send(SignalEvent::Stop(StopSignal::Terminate));
    });
    let mut statuses = Vec::new();
    let start = Instant::now();
    let hosted = tokio::time::timeout(
        stop_after + Duration::from_secs(60),
        serve_until_stop(
            &mut rx,
            open,
            pools,
            &mut |d| statuses.push(d.clone()),
            &|| {},
        ),
    )
    .await
    .expect("the step-8 loop served the stop");
    Run {
        statuses,
        hosted,
        elapsed: start.elapsed(),
    }
}

fn opening(
    lc: Lc,
    disc: Disc,
    ms: &[&str],
    rows: Vec<ConfiguredRow>,
) -> (Opening<Lc, Disc, TestHost>, Arc<AtomicUsize>) {
    let hosted = Arc::new(AtomicUsize::new(0));
    (
        Opening {
            opener: Opener::start(lc, disc, mounts(ms), rows, OWN, Handle::current()),
            host: TestHost(Arc::clone(&hosted)),
        },
        hosted,
    )
}

// ---- sizes and IDs --------------------------------------------------------------------------------------------

/// SEAM-02 INV-DM-24: storage's segment IDs come from the kernel minter, never zero and never repeated.
#[test]
fn kernel_segment_ids_are_fresh_and_never_zero() {
    let ids = KernelSegmentIds::new();
    let a = ids.segment_id().unwrap();
    let b = ids.segment_id().unwrap();
    assert_ne!(a, [0; 16]);
    assert_ne!(b, [0; 16]);
    assert_ne!(a, b, "two draws are distinct");
}

/// The sizes (§2 task 8): the slot is the PUT path's record size, derived; on the card 192 slots of it (D9-4c: 32
/// streams, each reading 4 records ahead plus the one at its digest thread and the one its consumer holds), 768 MiB;
/// on a big generic host (q114, [`get_pool_for`]`(true)`) 288 slots for 48 streams, 1152 MiB; 4 read runtime workers;
/// 16 store reads in flight.
#[test]
fn the_get_sizes_are_derived_from_the_record_size() {
    assert_eq!(GET_SLOT_BYTES, 4 << 20);
    assert_eq!(GET_POOL.slot_bytes, EngineLimits::DEFAULT.record_size);
    assert_eq!(GET_READAHEAD, 4);
    assert_eq!(GET_READ.readahead, GET_READAHEAD);
    assert_eq!(GET_POOL.slots, 192);
    assert_eq!(GET_POOL_BYTES, 768 << 20);
    assert_eq!(GET_READ.max_streams, 32);
    assert_eq!(get_pool_for(true).slots, 288);
    assert_eq!(get_read_for(true).max_streams, 48);
    assert_eq!(READ_WORKERS.get(), 4);
    assert_eq!(GET_READ.read_workers, 16);
}

/// Rule (SEAM-18 §3.12.1, the SEAM-18 owner's ruling of 8 November 2026): the GET read path's
/// exported stages declare their most work at once, the workers plus the streams whose one-window
/// GETs read in place: on the card read 16 + 32 = 48; on a generic host (q114) 16 + 48 = 64.
#[test]
fn the_get_read_stages_declare_workers_plus_streams() {
    use nv_stx_object_io::pipeline::read::ReadMeters;
    use nv_stx_telemetry::stage::StageMeter;
    let m = ReadMeters {
        read: std::sync::Arc::new(StageMeter::new()),
        verify: std::sync::Arc::new(StageMeter::new()),
        decode: std::sync::Arc::new(StageMeter::new()),
        emit: std::sync::Arc::new(StageMeter::new()),
    };
    for (read, streams) in [(GET_READ, 32), (get_read_for(true), 48)] {
        let declared: Vec<u32> = m
            .sources(&read)
            .iter()
            .map(|s| s.concurrency.get())
            .collect();
        assert_eq!(
            declared,
            vec![16 + streams, 2 + streams, 1 + streams, 1 + streams]
        );
    }
}

// ---- logging --------------------------------------------------------------------------------------------------

/// §8a, §8b LOW 3: a mount is logged escaped. DENY: a newline or an escape never reaches the log raw. PRESERVE: an
/// ordinary path, and a space and a backslash, read as themselves.
#[test]
fn a_mount_is_logged_escaped() {
    let t = mount_text(Path::new("/pools/a\nforged line\u{1b}[2J"));
    assert!(!t.contains('\n') && !t.contains('\u{1b}'), "{t}");
    assert!(t.contains("\\n"), "{t}");
    assert_eq!(mount_text(Path::new("/pools/a b")), "\"/pools/a b\"");
    assert_eq!(mount_text(Path::new("/pools/a\\b")), "\"/pools/a\\\\b\"");
}

/// nv-stx's LOW on #697: a refusal line carries the row (pool ID, declared class) and the observed class, so an
/// attachment-differs line shows both classes; with no row every field is `none`. `only_row` gives the mount's row
/// to the lines logged before `row_for` chose one (foreign-node, duplicate-pool, discovery-failed), and none when
/// zero or two rows name the mount. The call sites themselves are covered by construction only: storage's tests
/// install no tracing subscriber (plan §11).
#[test]
fn a_refusal_line_carries_the_row_and_the_observed_class() {
    let r = row(A, 7, AttachmentClass::DpuPcie);
    let (pool, declared, observed) = refusal_fields(Some(&r), Some(AttachmentClass::HostExported));
    assert_eq!(pool, "07".repeat(16));
    assert_eq!(declared, format!("{:?}", AttachmentClass::DpuPcie));
    assert_eq!(observed, format!("{:?}", AttachmentClass::HostExported));
    assert_ne!(declared, observed, "both classes are on the line");
    assert_eq!(
        refusal_fields(None, None),
        ("none".to_owned(), "none".to_owned(), "none".to_owned())
    );
    let rows = vec![
        r.clone(),
        row(B, 8, AttachmentClass::DpuPcie),
        row(B, 9, AttachmentClass::DpuPcie),
    ];
    assert_eq!(
        only_row(Path::new(A), &rows).map(|x| x.pool_id),
        Some([7; 16])
    );
    assert!(
        only_row(Path::new(B), &rows).is_none(),
        "two rows for one mount: none"
    );
    assert!(only_row(Path::new(C), &rows).is_none(), "no row: none");
}

/// A refusal is logged once per (mount, kind) transition: the same kind again is silent, a new kind logs, and an
/// opened pool forgets its last kind.
#[test]
fn a_refusal_is_logged_once_per_transition() {
    let mut log = RefusalLog::default();
    let a = Path::new(A);
    assert!(log.transition(a, "discovery-failed"));
    assert!(!log.transition(a, "discovery-failed"));
    assert!(
        log.transition(Path::new(B), "discovery-failed"),
        "per mount"
    );
    assert!(log.transition(a, "mount-absent"));
    assert!(log.transition(a, "discovery-failed"), "a change back logs");
    log.opened(a);
    assert!(log.transition(a, "discovery-failed"));
}

// ---- the open pass in the step-8 loop -------------------------------------------------------------------------

/// PRESERVE: every configured pool opens, the host is called once, and the role reaches `Ready`; the registration is
/// the row's, carrying the attachment discovery observed (not the declared class).
#[tokio::test(start_paused = true)]
async fn every_pool_opened_and_hosted_is_ready() {
    let (lc, calls, _) = Lc::new(&[(A, Act::Open), (B, Act::Open)]);
    let observed = Attachment::HostExported {
        transport: FabricTransport::Rdma,
    };
    let (disc, _) = Disc::new(0, vec![record(A, Attachment::DpuPcie), record(B, observed)]);
    let (mut o, hosted) = opening(
        lc,
        disc,
        &[A, B],
        vec![
            row(A, 1, AttachmentClass::DpuPcie),
            row(B, 2, AttachmentClass::HostExported),
        ],
    );
    let r = run_until(&mut o, 2, Duration::from_secs(1)).await;
    assert_eq!(r.statuses.first(), Some(&not_open()), "{:?}", r.statuses);
    assert_eq!(
        r.statuses.last(),
        Some(&DataReady::Ready),
        "{:?}",
        r.statuses
    );
    assert_eq!(hosted.load(Ordering::SeqCst), 1);
    assert!(r.hosted.is_some());
    let regs = calls.0.lock().unwrap().clone();
    assert_eq!(regs.len(), 2);
    let b = regs.iter().find(|(m, _)| m == Path::new(B)).unwrap().1;
    assert_eq!(
        b,
        PoolRegistration {
            cluster_id: [1; 16],
            node_id: [2; 16],
            pool_id: [2; 16],
            fs_uuid: [102; 16],
            attachment: observed,
            pool_generation: None,
        }
    );
}

/// DENY: a pool that fails to open keeps the role `pools_not_open`, nothing is hosted, and the refusal is not retried
/// (SEAM-04 §3.4 `failed`): discovery and `open` each ran once after three retry intervals.
#[tokio::test(start_paused = true)]
async fn a_pool_that_fails_to_open_keeps_the_role_not_ready() {
    let (lc, calls, _) = Lc::new(&[(A, Act::Refuse)]);
    let (disc, dcalls) = Disc::new(0, pcie(&[A]));
    let (mut o, hosted) = opening(lc, disc, &[A], vec![row(A, 1, AttachmentClass::DpuPcie)]);
    let r = run_until(&mut o, 1, POOL_RETRY_INTERVAL * 3).await;
    assert_eq!(r.statuses, vec![not_open()]);
    assert!(r.hosted.is_none());
    assert_eq!(
        hosted.load(Ordering::SeqCst),
        0,
        "no engine after a refused open"
    );
    assert_eq!((calls.total(), dcalls.load(Ordering::SeqCst)), (1, 1));
}

/// DENY: one refused pool of two keeps the role not ready (every pool must open). PRESERVE: the other pool's `open`
/// still ran.
#[tokio::test(start_paused = true)]
async fn one_refused_pool_of_two_keeps_the_role_not_ready() {
    let (lc, calls, _) = Lc::new(&[(A, Act::Open), (B, Act::Refuse)]);
    let (disc, _) = Disc::new(0, pcie(&[A, B]));
    let (mut o, hosted) = opening(
        lc,
        disc,
        &[A, B],
        vec![
            row(A, 1, AttachmentClass::DpuPcie),
            row(B, 2, AttachmentClass::DpuPcie),
        ],
    );
    let r = run_until(&mut o, 2, Duration::from_secs(5)).await;
    assert_eq!(r.statuses, vec![not_open()]);
    assert_eq!(hosted.load(Ordering::SeqCst), 0);
    assert_eq!((calls.of(A), calls.of(B)), (1, 1));
}

/// §7 M4, each DENY with its PRESERVE: a mount with no row, a mount named by two rows, two rows naming one pool ID, and
/// a row naming another node than storage's verified own (plan §10 MED-3) each leave that pool not open with zero
/// `open` calls for it, while a well-formed pool of storage's own node beside them is opened.
#[tokio::test(start_paused = true)]
async fn the_m4_rows_never_open_and_the_rest_still_do() {
    for (case, rows, refused) in [
        ("no row", vec![row(A, 1, AttachmentClass::DpuPcie)], vec![B]),
        (
            "a row for another node",
            vec![
                row(A, 1, AttachmentClass::DpuPcie),
                ConfiguredRow {
                    node_id: [9; 16],
                    ..row(B, 2, AttachmentClass::DpuPcie)
                },
            ],
            vec![B],
        ),
        (
            "two rows for one mount",
            vec![
                row(A, 1, AttachmentClass::DpuPcie),
                row(B, 2, AttachmentClass::DpuPcie),
                row(B, 3, AttachmentClass::DpuPcie),
            ],
            vec![B],
        ),
        (
            "two rows for one pool",
            vec![
                row(A, 1, AttachmentClass::DpuPcie),
                row(B, 2, AttachmentClass::DpuPcie),
                row(C, 2, AttachmentClass::DpuPcie),
            ],
            vec![B, C],
        ),
    ] {
        let ms: Vec<&str> = if refused.contains(&C) {
            vec![A, B, C]
        } else {
            vec![A, B]
        };
        let (lc, calls, _) = Lc::new(&[(A, Act::Open), (B, Act::Open), (C, Act::Open)]);
        let (disc, _) = Disc::new(0, pcie(&ms));
        let (mut o, hosted) = opening(lc, disc, &ms, rows);
        let r = run_until(&mut o, ms.len(), Duration::from_secs(5)).await;
        assert_eq!(r.statuses, vec![not_open()], "{case}");
        assert_eq!(hosted.load(Ordering::SeqCst), 0, "{case}");
        assert_eq!(calls.of(A), 1, "{case}: the well-formed pool is opened");
        for m in refused {
            assert_eq!(calls.of(m), 0, "{case}: {m} is never opened");
        }
    }
}

/// §8a: an attachment that differs, and a mount discovery does not have, are refused before `open` and never retried.
/// PRESERVE (control): the same fixture with a matching class opens.
#[tokio::test(start_paused = true)]
async fn attachment_refusals_are_not_retried() {
    let host = Attachment::HostExported {
        transport: FabricTransport::Tcp,
    };
    for (case, records, opens) in [
        ("attachment-differs", vec![record(A, host)], false),
        ("mount-absent", vec![record(B, Attachment::DpuPcie)], false),
        ("control", vec![record(A, Attachment::DpuPcie)], true),
    ] {
        let (lc, calls, _) = Lc::new(&[(A, Act::Open)]);
        let (disc, dcalls) = Disc::new(0, records);
        let (mut o, _) = opening(lc, disc, &[A], vec![row(A, 1, AttachmentClass::DpuPcie)]);
        let r = run_until(&mut o, 1, POOL_RETRY_INTERVAL * 3).await;
        assert_eq!(
            r.statuses.last() == Some(&DataReady::Ready),
            opens,
            "{case}: {:?}",
            r.statuses
        );
        assert_eq!(calls.total(), usize::from(opens), "{case}");
        assert_eq!(dcalls.load(Ordering::SeqCst), 1, "{case}: never retried");
    }
}

/// §8a, HIGH-A. DENY: a pass whose discovery fails leaves the role not ready and calls no `open`. PRESERVE: the
/// failure never latches: the pass is run again after the retry interval, and the pool opens.
#[tokio::test(start_paused = true)]
async fn discovery_failed_keeps_the_role_not_ready_and_is_retried() {
    let (lc, calls, _) = Lc::new(&[(A, Act::Open)]);
    let (disc, dcalls) = Disc::new(1, pcie(&[A]));
    let mut opener = Opener::start(
        lc,
        disc,
        mounts(&[A]),
        vec![row(A, 1, AttachmentClass::DpuPcie)],
        OWN,
        Handle::current(),
    );
    let early = tokio::time::timeout(POOL_RETRY_INTERVAL / 2, opener.next_opened()).await;
    assert!(early.is_err(), "nothing opens before the retry");
    assert!(opener.is_waiting(), "the retry is armed");
    assert_eq!((dcalls.load(Ordering::SeqCst), calls.total()), (1, 0));
    let pools = opener.next_opened().await;
    assert_eq!(pools.len(), 1);
    assert_eq!((dcalls.load(Ordering::SeqCst), calls.total()), (2, 1));
    assert!(opener.is_done());

    // the same through the step-8 loop: not ready, then ready once the retry opens the pool
    let (lc, _, _) = Lc::new(&[(A, Act::Open)]);
    let (disc, _) = Disc::new(1, pcie(&[A]));
    let (mut o, _) = opening(lc, disc, &[A], vec![row(A, 1, AttachmentClass::DpuPcie)]);
    let r = run_until(&mut o, 1, POOL_RETRY_INTERVAL + Duration::from_secs(5)).await;
    assert_eq!(r.statuses, vec![not_open(), DataReady::Ready]);
}

/// §7 M1. DENY: a stop during an open pass that never completes is served at once (well inside the pass's bound),
/// nothing is hosted, and the pass is aborted (its `open` future is dropped).
#[tokio::test(start_paused = true)]
async fn a_stop_during_the_open_pass_is_served_at_once() {
    let (lc, calls, dropped) = Lc::new(&[(A, Act::Hang)]);
    let (disc, _) = Disc::new(0, pcie(&[A]));
    let (mut o, hosted) = opening(lc, disc, &[A], vec![row(A, 1, AttachmentClass::DpuPcie)]);
    let r = run_until(&mut o, 1, Duration::from_secs(1)).await;
    assert!(
        r.elapsed < POOL_OPEN_TIMEOUT,
        "stop served after {:?}",
        r.elapsed
    );
    assert_eq!(r.statuses, vec![not_open()]);
    assert!(r.hosted.is_none());
    assert_eq!((calls.total(), hosted.load(Ordering::SeqCst)), (1, 0));
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert!(dropped.load(Ordering::SeqCst), "the pass was aborted");
}

/// §7 M1. DENY: a pass past `POOL_OPEN_TIMEOUT` is aborted and the role stays `pools_not_open`; it is not retried in
/// this process (one discovery, one `open`, after three timeouts).
#[tokio::test(start_paused = true)]
async fn a_timed_out_open_is_not_ready() {
    let (lc, calls, dropped) = Lc::new(&[(A, Act::Hang)]);
    let (disc, dcalls) = Disc::new(0, pcie(&[A]));
    let (mut o, hosted) = opening(lc, disc, &[A], vec![row(A, 1, AttachmentClass::DpuPcie)]);
    let r = run_until(&mut o, 1, POOL_OPEN_TIMEOUT * 3).await;
    assert_eq!(r.statuses, vec![not_open()]);
    assert_eq!(hosted.load(Ordering::SeqCst), 0);
    assert_eq!(
        (dcalls.load(Ordering::SeqCst), calls.total()),
        (1, 1),
        "never retried"
    );
    assert!(dropped.load(Ordering::SeqCst), "aborted at the timeout");
    assert!(o.opener.is_done());
}

/// A build or configuration with no registration source opens nothing: the role reads `pools_not_open`.
#[tokio::test(start_paused = true)]
async fn no_registration_source_never_opens_a_pool() {
    let r = run_until(
        &mut None::<Opening<Lc, Disc, TestHost>>,
        2,
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(r.statuses, vec![not_open()]);
    assert!(r.hosted.is_none());
}

// ---- P7: the registration source ------------------------------------------------------------------------------

/// P7 DENY: the product catalog's pool rows without a catalog ([`CatalogPoolRows::NONE`]) refuse every configured mount with
/// `no-registration-source` (`DEP_CONFIG_INVALID`) before the host is read: no discovery, no `open`, nothing hosted,
/// the role stays `pools_not_open` and the refusal is not retried.
#[tokio::test(start_paused = true)]
async fn no_product_catalog_refuses_every_mount_before_the_host_is_read() {
    let (lc, calls, _) = Lc::new(&[(A, Act::Open), (B, Act::Open)]);
    let (disc, dcalls) = Disc::new(0, pcie(&[A, B]));
    let hosted = Arc::new(AtomicUsize::new(0));
    let mut o = Opening {
        opener: Opener::start(
            lc,
            disc,
            mounts(&[A, B]),
            CatalogPoolRows::NONE,
            OWN,
            Handle::current(),
        ),
        host: TestHost(Arc::clone(&hosted)),
    };
    let r = run_until(&mut o, 2, POOL_RETRY_INTERVAL * 3).await;
    assert_eq!(r.statuses, vec![not_open()]);
    assert!(r.hosted.is_none());
    assert_eq!(hosted.load(Ordering::SeqCst), 0);
    assert_eq!((calls.total(), dcalls.load(Ordering::SeqCst)), (0, 0));
    let log = o.opener.inputs.log();
    for m in [A, B] {
        assert_eq!(
            log.last.get(Path::new(m)).map(String::as_str),
            Some("no-registration-source"),
            "{m}"
        );
    }
}

/// P7 ALLOW: a configured pool with its registration row opens and registers through the product's [`Unhosted`] host
/// (no metadata before P5): `open` ran once with the row's registration, and the open pool is kept for the process.
#[tokio::test(start_paused = true)]
async fn a_configured_pool_registers_and_is_kept_unhosted() {
    let (lc, calls, _) = Lc::new(&[(A, Act::Open)]);
    let (disc, _) = Disc::new(0, pcie(&[A]));
    let mut o = Opening {
        opener: Opener::start(
            lc,
            disc,
            mounts(&[A]),
            vec![row(A, 1, AttachmentClass::DpuPcie)],
            OWN,
            Handle::current(),
        ),
        host: Unhosted,
    };
    let r = run_until(&mut o, 1, Duration::from_secs(1)).await;
    assert_eq!(calls.of(A), 1);
    assert_eq!(calls.0.lock().unwrap()[0].1.pool_id, [1; 16]);
    let kept = r.hosted.expect("hosted");
    assert_eq!(kept.downcast_ref::<Vec<TestPool>>().map(Vec::len), Some(1));
}

/// P7: the product build's opening over the configured mounts with no catalog: the role stays `pools_not_open`.
#[cfg(not(feature = "bed-config-source"))]
#[tokio::test(start_paused = true)]
async fn the_product_opening_opens_nothing_without_a_catalog() {
    let mut o = product_opening(
        &mounts(&[A]),
        Handle::current(),
        CatalogPoolRows::NONE,
        Some(OWN),
        None,
        crate::config::DEFAULT_LARGE_RECORD_LANES,
        Default::default(),
        Box::new(Unhosted),
    );
    let r = run_until(&mut o, 1, POOL_RETRY_INTERVAL * 2).await;
    assert_eq!(r.statuses, vec![not_open()]);
    assert!(r.hosted.is_none());
    assert_eq!(
        o.opener
            .inputs
            .log()
            .last
            .get(Path::new(A))
            .map(String::as_str),
        Some("no-registration-source")
    );
}

// ---- large-record lanes (`[metadata] large_record_lanes`) -----------------------------------------------------

/// A CP-014 lifecycle config for a test that only builds the lifecycle (nothing is opened).
fn lane_lcc() -> nv_stx_cp_014_xfs_store::lifecycle::XfsLifecycleConfig {
    nv_stx_cp_014_xfs_store::lifecycle::XfsLifecycleConfig {
        host: nv_stx_cp_014_xfs_store::discovery::HostRoots::card(),
        ids: Arc::new(KernelSegmentIds::new()),
        repr: Arc::new(nv_stx_cp_014_xfs_store::store::BaselineRepr),
        provider_digest: STUB_PROVIDER_DIGEST_UNTIL_E5,
        target_size_bytes: SEGMENT_TARGET_BYTES,
        first_segment_generation: STUB_FIRST_SEGMENT_GENERATION_UNTIL_S8,
    }
}

/// The opening's large-record lane line, through the subscriber `main` installs: ONE INFO line per opening whose
/// `large_record_lanes` field is the effective count (the default 4, and the bounds 1 and 8), never `[redacted]` (the
/// old bed line's field named `key` was), and the lifecycle it returns gives every store it opens that count.
#[test]
fn the_opening_logs_the_effective_large_record_lane_count_at_info() {
    use nv_stx_cp_014_xfs_store::lifecycle::XfsLifecycle;
    #[derive(Clone, Default)]
    struct Buf(Arc<std::sync::Mutex<Vec<u8>>>);
    impl crate::log::LineSink for Buf {
        fn write_line(&self, line: &[u8]) {
            if let Ok(mut b) = self.0.lock() {
                b.extend_from_slice(line);
            }
        }
    }
    // harness (the lb's R-FLAKE-1): a second dispatcher registered, so the scoped one is asked about each callsite
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    for n in [crate::config::DEFAULT_LARGE_RECORD_LANES, 1, 8] {
        let buf = Buf::default();
        let sub = crate::log::subscriber(buf.clone(), tracing_subscriber::EnvFilter::new("info"));
        let lc = tracing::subscriber::with_default(sub, || {
            tracing::callsite::rebuild_interest_cache();
            with_large_lanes(XfsLifecycle::new(lane_lcc()), n)
        });
        assert_eq!(lc.large_record_lanes(), n, "the lifecycle's count");
        let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .filter(|r: &serde_json::Value| !r["f"]["large_record_lanes"].is_null())
            .collect();
        assert_eq!(lines.len(), 1, "one line per opening: {text}");
        assert_eq!(lines[0]["sev"], "INFO", "{text}");
        assert_eq!(lines[0]["f"]["large_record_lanes"], n, "{text}");
        assert!(!text.contains(nv_stx_telemetry::log::REDACTED), "{text}");
    }
}

/// Wiring, product build: a storage config without `large_record_lanes` gives the product opening a CP-014 lifecycle
/// whose every store fans large records over 4 lanes (CP-014's lifecycle test shows the count reaches the store).
#[cfg(not(feature = "bed-config-source"))]
#[tokio::test(start_paused = true)]
async fn the_product_opening_takes_4_large_record_lanes_when_the_key_is_absent() {
    let cfg = crate::config::tests::valid_config("lrl-absent");
    assert_eq!(cfg.large_record_lanes, 4);
    let mut o = product_opening(
        &mounts(&[A]),
        Handle::current(),
        CatalogPoolRows::NONE,
        Some(OWN),
        cfg.small_record_lanes,
        cfg.large_record_lanes,
        Default::default(),
        Box::new(Unhosted),
    );
    assert_eq!(o.opener.inputs.lc.large_record_lanes(), 4);
    o.abort();
}

// ---- the GET engine's hosting ---------------------------------------------------------------------------------

fn get_opening(
    acts: &[(&str, Act)],
    ms: &[&str],
    host: GetHost<NoMeta>,
) -> Opening<Lc, Disc, GetHost<NoMeta>> {
    let (lc, _, _) = Lc::new(acts);
    let (disc, _) = Disc::new(0, pcie(ms));
    let rows: Vec<ConfiguredRow> = ms
        .iter()
        .zip(1u8..)
        .map(|(m, i)| row(m, i, AttachmentClass::DpuPcie))
        .collect();
    Opening {
        opener: Opener::start(lc, disc, mounts(ms), rows, OWN, Handle::current()),
        host,
    }
}

/// PRESERVE: one open pool hosts object-io's real `GetEngine` (on this runtime, as the read runtime) and the role
/// reaches `Ready` once its stages are live.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_opened_pool_with_the_get_engine_is_ready() {
    let mut o = get_opening(
        &[(A, Act::Open)],
        &[A],
        GetHost::new(NoMeta, Handle::current()),
    );
    let r = run_until(&mut o, 1, Duration::from_secs(2)).await;
    assert_eq!(r.statuses.first(), Some(&not_open()));
    assert_eq!(
        r.statuses.last(),
        Some(&DataReady::Ready),
        "{:?}",
        r.statuses
    );
    let keep = r.hosted.expect("hosted");
    // D9-4: the engine is shared with the exec server, so what is kept is its Arc
    assert!(
        keep.is::<(Arc<GetEngine<NoMeta>>, super::DataIoDrainLog<TestPool>)>(),
        "the engine (and the s627q C1 drain log) is what is kept"
    );
}

/// WP-D0-11 PR-1 (bed build): the hosted engine's read-path stage lines reach the mount's spool at once (the
/// exporter's first tick), one parseable `nv-stx.stage-meter.v1` line per read stage, and the exporter is kept with
/// the engine.
#[cfg(feature = "bed-config-source")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_opened_pool_writes_its_stage_lines_to_the_spool() {
    use crate::pools::spool::{STAGE_FILE, spool_dir};
    use nv_stx_object_io::pipeline::export::StageLineExporter;
    use nv_stx_telemetry::stage::{Stage, parse_line};
    let mount = std::env::temp_dir().join(format!("nvstx-pools-spool-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&mount);
    std::fs::create_dir_all(&mount).unwrap();
    // PR-2a: the sink's PUT-side meters go to the same spool; PR-4a: and its spans are attached to that mount
    struct PutSide(
        crate::exec::route_put::PutMeters,
        Arc<std::sync::Mutex<Option<std::path::PathBuf>>>,
    );
    impl crate::exec::serve::DataSink for PutSide {
        fn hosted(
            self: Arc<Self>,
            _: Arc<dyn std::any::Any + Send + Sync>,
            _: Arc<dyn std::any::Any + Send + Sync>,
        ) {
        }
        fn stage_sources(&self) -> Vec<nv_stx_object_io::pipeline::export::StageSource> {
            self.0.sources().to_vec()
        }
        fn attach_spans(&self, mount: &std::path::Path) {
            *self.1.lock().unwrap() = Some(mount.to_path_buf());
        }
    }
    let put = crate::exec::route_put::PutMeters::default();
    let spans_at = Arc::new(std::sync::Mutex::new(None));
    put.publish.record(4096, Duration::from_millis(1));
    let mut o = get_opening(
        &[(A, Act::Open)],
        &[A],
        GetHost::new(NoMeta, Handle::current())
            .with_spool(Some(mount.clone()))
            .with_sink(Some(Arc::new(PutSide(put, Arc::clone(&spans_at))))),
    );
    let r = run_until(&mut o, 1, Duration::from_secs(2)).await;
    assert_eq!(
        r.statuses.last(),
        Some(&DataReady::Ready),
        "{:?}",
        r.statuses
    );
    let keep = r.hosted.expect("hosted");
    assert!(keep.is::<(
        Arc<GetEngine<NoMeta>>,
        StageLineExporter,
        super::DataIoDrainLog<TestPool>
    )>());
    assert_eq!(spans_at.lock().unwrap().as_deref(), Some(mount.as_path()));
    let text = std::fs::read_to_string(spool_dir(&mount).join(STAGE_FILE)).unwrap();
    let stages: Vec<Stage> = text.lines().map(|l| parse_line(l).unwrap().stage).collect();
    for s in [
        Stage::Read,
        Stage::Verify,
        Stage::Decode,
        Stage::Emit,
        Stage::Stage,
        Stage::Publish,
    ] {
        assert!(stages.contains(&s), "{s:?} in {text}");
    }
    let publish = text
        .lines()
        .map(|l| parse_line(l).unwrap())
        .find(|l| l.stage == Stage::Publish)
        .unwrap();
    assert_eq!(publish.counters.bytes, 4096);
    drop(keep);
    let _ = std::fs::remove_dir_all(&mount);
}

/// S6.27 (lifts lane nv-stx's Q3 one-pool ruling under `drive_writers`). ALLOW: with `drive_writers` on and two pools
/// open the GET engine is hosted over both (one `DriveSet` drive each) and the role is ready.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_open_pools_host_the_engine_over_both() {
    let mut o = get_opening(
        &[(A, Act::Open), (B, Act::Open)],
        &[A, B],
        GetHost::new(NoMeta, Handle::current()).with_drive_writers(true),
    );
    let r = run_until(&mut o, 2, Duration::from_secs(1)).await;
    assert_eq!(
        r.statuses.last(),
        Some(&DataReady::Ready),
        "{:?}",
        r.statuses
    );
    let keep = r.hosted.expect("hosted");
    assert!(
        keep.is::<(Arc<GetEngine<NoMeta>>, super::DataIoDrainLog<TestPool>)>(),
        "the engine (and the s627q C1 drain log) is what is kept"
    );
}

/// S6.27 (XO, 12 November 2026; on by default since the i4i re-run). DENY: with `drive_writers = false`, two open
/// pools host no engine (lane nv-stx's Q3 one-pool rule, as before this change). PRESERVE: one pool with it off is hosted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drive_writers_off_keeps_the_one_pool_rule() {
    let mut h = GetHost::new(NoMeta, Handle::current());
    let r = h.host(vec![TestPool([0x81; 16]), TestPool([0x82; 16])]);
    assert!(
        r.sources.read.is_none(),
        "no engine health over two pools with drive_writers off"
    );
    assert!(
        !r.keep
            .is::<(Arc<GetEngine<NoMeta>>, super::DataIoDrainLog<TestPool>)>()
    );
    let mut h = GetHost::new(NoMeta, Handle::current());
    let r = h.host(vec![TestPool([0x81; 16])]);
    assert!(
        r.keep
            .is::<(Arc<GetEngine<NoMeta>>, super::DataIoDrainLog<TestPool>)>(),
        "one pool is hosted with drive_writers off"
    );
}

/// S6.27 DENY: two open pools with one pool ID are not driven (a locator could not tell them apart): no engine, and the
/// role reads `engine_stage_no_worker`. Also no engine over an empty set.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_pools_with_one_id_or_none_host_no_engine() {
    let mut h = GetHost::new(NoMeta, Handle::current()).with_drive_writers(true);
    let r = h.host(vec![TestPool([0x81; 16]), TestPool([0x81; 16])]);
    assert!(r.sources.read.is_none(), "no engine health");
    assert!(
        !r.keep
            .is::<(Arc<GetEngine<NoMeta>>, super::DataIoDrainLog<TestPool>)>()
    );
    let mut h = GetHost::new(NoMeta, Handle::current());
    let r = Host::<TestPool>::host(&mut h, Vec::new());
    assert!(r.sources.read.is_none());
    assert!(
        !r.keep
            .is::<(Arc<GetEngine<NoMeta>>, super::DataIoDrainLog<TestPool>)>()
    );
}

/// DENY: an open role whose GET lease pool cannot be allocated hosts no engine and reads `engine_stage_no_worker`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_role_whose_host_pool_fails_is_engine_stage_no_worker() {
    let zero = PoolConfig {
        slots: 0,
        ..GET_POOL
    };
    let mut o = get_opening(
        &[(A, Act::Open)],
        &[A],
        GetHost::with_slots(NoMeta, Handle::current(), zero),
    );
    let r = run_until(&mut o, 1, Duration::from_secs(1)).await;
    assert_eq!(r.statuses, vec![not_open(), no_worker()]);
    assert!(!r.hosted.expect("hosted").is::<GetEngine<NoMeta>>());
}

// ---- Q5: no stub value reaches disk ---------------------------------------------------------------------------

/// Q5's guard (lane nv-stx's condition, owned by nv-stx; XO ruling (a) on #697, D9 E3's first commit). While
/// `STUB_PROVIDER_DIGEST_UNTIL_E5` and `STUB_FIRST_SEGMENT_GENERATION_UNTIL_S8` stand, no write may reach an opened
/// pool. So, outside test files, storage's source names no `EncodedStore` write and no object-io write path, and the
/// opened store is moved once, into the GET engine, and never cloned. The harness first checks that each needle is
/// the API its defining crate declares (an independent source), so a rename cannot make the scan vacuous. Files are
/// read whole, comments included, and the needles are split with `concat!` so this file never matches itself. This is
/// the text arm: the primary oracle is `tests/q5_product_sources.rs`, which scans exactly the files rustc read for the
/// product binary (its dep-info), each whole, so no spelling of a pull-in and no skip rule can hide a compiled write.
///
/// Each needle is the bare identifier, so every call form matches: a method call, `EncodedStore::write_records(s, ..)`,
/// `<S as EncodedStore>::write_records(..)`, a renamed trait import (lane nv-stx's #715 MED-1 mutant B), and CP-014's
/// inherent `XfsStore::write_blocking`, which `OpenPool::store()` reaches. A file is skipped only when its parent
/// declares it test-only (`#[cfg(test)]` on the line above `mod <name>;`; a `tests.rs` must be), and product code may pull in no source
/// through `#[path]` (bare or inside `cfg_attr`) or `include!`, so nothing outside the scanned files can hide a write
/// (#715 LOW-1). Those two are matched with every whitespace character removed, across lines, since Rust allows
/// whitespace between their tokens, and product code defines no `macro_rules!`, which could assemble a `#[path]` from
/// metavariables that no needle sees. An identifier built by a macro (`paste`, `concat_idents!`) is out of reach:
/// storage has no `paste` in its graph, `concat_idents!` is unstable, and `macro_rules!` cannot form a new identifier,
/// so every call to a write method spells its name in the source. `include_str!` and `include_bytes!` pull in data,
/// never code.
#[test]
fn no_write_path_reaches_an_opened_pool() {
    fn rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                rs_files(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    // Comments removed (each replaced by one space, line breaks kept), with string and char literals copied whole, so a
    // comment between two tokens cannot split a needle (lane nv-stx's #715 MED-B (i)). A mis-lexed literal can only
    // remove text from this copy, and the needles are matched against the copy with comments left in as well.
    fn strip_comments(src: &str) -> String {
        let c: Vec<char> = src.chars().collect();
        let ident = |ch: char| ch.is_alphanumeric() || ch == '_';
        let mut out = String::with_capacity(src.len());
        let mut i = 0;
        while i < c.len() {
            let at = |k: usize| c.get(i + k).copied();
            if at(0) == Some('/') && at(1) == Some('/') {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
                out.push(' ');
            } else if at(0) == Some('/') && at(1) == Some('*') {
                // block comments nest in Rust
                let mut depth = 0usize;
                while i < c.len() {
                    if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                        depth += 1;
                        i += 2;
                    } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                        depth = depth.saturating_sub(1);
                        i += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        if c[i] == '\n' {
                            out.push('\n');
                        }
                        i += 1;
                    }
                }
                out.push(' ');
            } else if at(0) == Some('r')
                && matches!(at(1), Some('"' | '#'))
                && (i == 0 || !ident(c[i - 1]) || (c[i - 1] == 'b' && (i < 2 || !ident(c[i - 2]))))
            {
                // a raw string (`r"..."`, `r#"..."#`, `br"..."`), copied to its close; `r#ident` is plain text
                let mut j = i + 1;
                let mut hashes = 0;
                while c.get(j) == Some(&'#') {
                    hashes += 1;
                    j += 1;
                }
                if c.get(j) != Some(&'"') {
                    out.push(c[i]);
                    i += 1;
                    continue;
                }
                j += 1;
                while j < c.len() {
                    if c[j] == '"' && (1..=hashes).all(|h| c.get(j + h) == Some(&'#')) {
                        j += 1 + hashes;
                        break;
                    }
                    j += 1;
                }
                let end = j.min(c.len());
                out.extend(&c[i..end]);
                i = end;
            } else if at(0) == Some('"') {
                let mut j = i + 1;
                while j < c.len() && c[j] != '"' {
                    if c[j] == '\\' {
                        j += 1;
                    }
                    j += 1;
                }
                let end = (j + 1).min(c.len());
                out.extend(&c[i..end]);
                i = end;
            } else if at(0) == Some('\'') && (at(1) == Some('\\') || at(2) == Some('\'')) {
                // a char literal (`'x'`, `'\n'`, `'\''`, `'"'`); a lifetime (`'a`) is plain text
                let mut j = if at(1) == Some('\\') { i + 3 } else { i + 2 };
                while j < c.len() && c[j] != '\'' {
                    j += 1;
                }
                let end = (j + 1).min(c.len());
                out.extend(&c[i..end]);
                i = end;
            } else {
                out.push(c[i]);
                i += 1;
            }
        }
        out
    }
    // A product file's lines, whole: no cut and no comment filter (lane nv-stx's #715 round 3, MED-F and
    // /check-your-work's N3: a filter or a cut is a place to hide code). engines.rs's tests live out of line in
    // `engines/tests.rs`, so no product file holds a write path even in its tests.
    let code_lines = |src: &str| -> Vec<(usize, String)> {
        src.lines()
            .enumerate()
            .map(|(i, l)| (i + 1, l.to_string()))
            .collect()
    };
    let crate_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let ws = crate_dir.join("../..");
    // (needle, its defining file, the declaration that makes it the real API)
    let needles = [
        (
            concat!("write", "_records"),
            "crates/nv-stx-encoded-store/src/store.rs",
            concat!("fn write", "_records("),
        ),
        (
            // CP-014's synchronous write, one call from `OpenPool::store()` (the same write `write_records` runs)
            concat!("write", "_blocking"),
            "providers/cp-014-xfs-store/src/store.rs",
            concat!("pub fn write", "_blocking("),
        ),
        (
            concat!("start", "_write_path"),
            "crates/nv-stx-object-io/src/pipeline/write.rs",
            concat!("pub fn start", "_write_path"),
        ),
        (
            concat!("Put", "Session"),
            "crates/nv-stx-object-io/src/pipeline/put.rs",
            concat!("pub struct Put", "Session"),
        ),
        (
            concat!("spawn", "_batch_stage"),
            "crates/nv-stx-object-io/src/pipeline/durable.rs",
            concat!("pub fn spawn", "_batch_stage"),
        ),
        (
            // S6.27: a per-drive write job, the batch `DriveIo::write` runs on a drive's worker
            concat!("Write", "Job"),
            "crates/nv-stx-object-io/src/pipeline/drive_io.rs",
            concat!("pub struct Write", "Job"),
        ),
    ];
    for (_, file, decl) in needles {
        let src = std::fs::read_to_string(ws.join(file)).unwrap();
        assert!(src.contains(decl), "harness: {file} declares {decl}");
    }
    let mut files = Vec::new();
    rs_files(&crate_dir.join("src"), &mut files);
    let mut scanned = 0;
    let mut skipped = 0;
    for f in &files {
        // A module file is skipped only when its parent (`main.rs` for a file directly in `src/`, else `<dir>.rs`
        // beside its directory) declares it test-only: `#[cfg(test)]` on the line above every `mod <name>;`. A `tests.rs`
        // must be. Lane nv-stx's ruling on D9-3b makes a test-only module (`#[cfg(test)] mod put;`) a skipped file too.
        // This skip trusts the parent's text, which a string literal or an inline module can spoof (round 3, MED-E), so
        // it is advisory only: the authoritative arm, `tests/q5_product_sources.rs`, reads every file of the product
        // binary's dep-info whole with no skip, so a spoofed skip of a compiled file is still read there.
        let is_tests = f.file_name().is_some_and(|n| n == "tests.rs");
        let name = f
            .file_stem()
            .and_then(|s| s.to_str())
            .expect("harness: a file name");
        let dir = f.parent().expect("harness: a directory");
        let parent = if dir == crate_dir.join("src") {
            dir.join("main.rs")
        } else {
            dir.with_extension("rs")
        };
        let decl = format!("mod {name};");
        // the line above each `mod <name>;` declaration in `src` (empty for a declaration on the first line)
        let declared = |src: &str| -> Vec<String> {
            let lines: Vec<&str> = src.lines().map(str::trim).collect();
            lines
                .iter()
                .enumerate()
                .filter(|(_, l)| {
                    l.ends_with(&decl)
                        && (l.len() == decl.len() || l.ends_with(&format!(" {decl}")))
                })
                .map(|(i, _)| {
                    i.checked_sub(1)
                        .map_or(String::new(), |a| lines[a].to_string())
                })
                .collect()
        };
        let by_parent = std::fs::read_to_string(&parent)
            .map(|src| declared(&src))
            .unwrap_or_default();
        // D9-3b (plan §21.8 item 2): `exec/put_tests.rs` is a child of the test-only `exec/tests.rs`, declared there as
        // `#[path = "put_tests.rs"] mod put_tests;`. A file its parent never declares is test-only when its
        // directory's `tests.rs` (itself asserted test-only when it is visited) declares it, every time, with that
        // `#[path]` on the line above.
        let path_attr = format!("#[path = \"{name}.rs\"]");
        let by_tests_rs = if by_parent.is_empty() && !is_tests {
            std::fs::read_to_string(dir.join("tests.rs"))
                .map(|src| declared(&src))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let test_only = name != "main"
            && ((!by_parent.is_empty() && by_parent.iter().all(|a| a == "#[cfg(test)]"))
                || (!by_tests_rs.is_empty() && by_tests_rs.iter().all(|a| *a == path_attr)));
        assert!(
            !is_tests || test_only,
            "{}: tests.rs is not declared test-only by {}",
            f.display(),
            parent.display()
        );
        if test_only {
            skipped += 1;
            continue;
        }
        scanned += 1;
        let lines = code_lines(&std::fs::read_to_string(f).unwrap());
        // D9 pilot (MASTER_PLAN "INTEGRATE FIRST"): the PUT path is product code, and these files alone may name a
        // write path (the same list as `tests/q5_product_sources.rs`'s `PUT_PATH`). S6.27 R4: `drives.rs` is the PUT
        // path's per-drive submission (its workers run the PUT's `write_records` batches). S4.32 S2: `exec/peer_stage.rs`
        // is the C4 PEER target's write of a peer copy, after its `ReplicaWrite` token verified (q5's `PUT_PATH` too)
        let put_path = f.strip_prefix(crate_dir.join("src")).is_ok_and(|r| {
            [
                "exec/put.rs",
                "exec/route_put.rs",
                "drives.rs",
                "exec/peer_stage.rs",
            ]
            .iter()
            .any(|p| r == std::path::Path::new(p))
        });
        for (n, line) in lines.iter().filter(|_| !put_path) {
            for (needle, _, _) in needles {
                assert!(
                    !line.contains(needle),
                    "{}:{n}: a write path outside tests ({needle}): {line}",
                    f.display()
                );
            }
        }
        // no product source outside the scanned files: no `#[path]` module (also inside `cfg_attr`, where the
        // attribute is only `path = "..."`) and no `include!` of code. Rust allows whitespace and line breaks between
        // these tokens (`# [ path`, `include ! (`, a `path` / `=` / `"..."` split over lines), so the needles are
        // matched against the file's product code with every whitespace character removed, across lines (#715 W1-W5),
        // both with comments left in and with them removed (MED-B (i): `path /* c */ = ".."`)
        let product = lines
            .iter()
            .map(|(_, l)| l.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let stripped = strip_comments(&product);
        for text in [&product, &stripped] {
            // no `include` identifier at all, in either copy (round 3, MED-D: a mis-lexed literal can hide it from
            // one copy only): not `include!` in any spacing, and not a renamed import of it either (MED-B (ii):
            // `use std::include as q;`); storage's product code has no other use of the word
            assert!(
                !text
                    .split(|ch: char| !(ch.is_alphanumeric() || ch == '_'))
                    .any(|w| w == concat!("incl", "ude")),
                "{}: product code names the `include` macro, which pulls in a source the scan does not read",
                f.display()
            );
            let squashed: String = text.chars().filter(|c| !c.is_whitespace()).collect();
            for pull in [
                concat!("#[pa", "th"),
                concat!("pa", "th=\""),
                // the raw-string forms (`r"..."`, `r#"..."#`), never a bare `r`, which an ordinary `let path = root`
                // has
                concat!("pa", "th=r\""),
                concat!("pa", "th=r#"),
                concat!("incl", "ude!("),
                concat!("incl", "ude!{"),
                concat!("incl", "ude!["),
                // a `macro_rules!` can pass the attribute's name or value as a metavariable (`#[$a = $p]`, a `cfg_attr`
                // holding `path = $p`), which no needle above sees; storage's product code defines none
                // (/check-your-work N1, N2)
                concat!("macro", "_rules!"),
            ] {
                assert!(
                    !squashed.contains(pull),
                    "{}: product code pulls in a source the scan does not read ({pull}, whitespace removed)",
                    f.display()
                );
            }
        }
    }
    assert!(scanned >= 10, "harness: scanned {scanned} source files");
    assert!(skipped >= 5, "harness: checked {skipped} test files");
    // The compiler's own list of what the PRODUCT build read is the primary oracle, in the integration test
    // `tests/q5_product_sources.rs` (lane nv-stx's #715 round 3): this scan is the second line, for code a feature this
    // run did not build leaves out.
    // the opened store (D9-4 pilot, the slice that serves a PUT): wrapped once, then shared with exactly two holders,
    // the GET engine and the exec server's data sink (whose PUT arm writes it), and never cloned otherwise. The third
    // share is s627q C1's drain log: read-only, its drop reads each pool's data-I/O counters and nothing else
    // (`DataIoDrainLog`)
    let pools_rs = crate_dir.join("src/pools.rs");
    let pools = code_lines(&std::fs::read_to_string(&pools_rs).unwrap());
    let count = |needle: &str| pools.iter().filter(|(_, l)| l.contains(needle)).count();
    assert_eq!(
        count(concat!("let store = Arc::new(", "store);")),
        1,
        "harness: the store is wrapped once"
    );
    assert_eq!(
        count(concat!("GetEngine::start(meta, Arc::clone(&", "store)")),
        1,
        "harness: the store's hand-off to the GET engine"
    );
    assert_eq!(
        count(concat!("Arc::clone(&", "store) as _")),
        1,
        "harness: the store's hand-off to the exec server"
    );
    assert_eq!(
        count(concat!("DataIoDrainLog(Arc::clone(&", "store))")),
        1,
        "harness: the drain log's one read-only share"
    );
    for (n, line) in &pools {
        for needle in [
            concat!("store", ".clone()"),
            concat!("Arc::clone(&", "store"),
            concat!("Arc::new(", "store)"),
        ] {
            assert!(
                !line.contains(needle)
                    || line.contains(concat!("let store = Arc::new(", "store);"))
                    || line.contains(concat!("GetEngine::start(meta, Arc::clone(&", "store)"))
                    || line.contains(concat!("Arc::clone(&", "store) as _"))
                    || line.contains(concat!("DataIoDrainLog(Arc::clone(&", "store))")),
                "src/pools.rs:{n}: the opened store is cloned or shared again: {line}"
            );
        }
    }
}

/// q114 (operator decision, 12 November 2026: "48 on big hosts only"; panel wfa78699 M2): only a generic-host build on
/// a host of the lb's big size class (≥ 96 CPUs and ≥ 700 GiB, #2188) streams 48 concurrent GETs from a 288-slot
/// (1152 MiB) pool and accepts 56 sessions, for the lb's 48 exec sessions and its 4 META-only ones.
#[test]
fn allow_a_big_generic_host_streams_48_gets_from_1152_mib_and_holds_56_sessions() {
    let gib = 1024 * 1024;
    for (cpus, mem_kib) in [
        (96, BIG_HOST_MIN_MEM_KIB),
        (96, 755 * gib),
        (192, 1500 * gib),
    ] {
        assert!(host_is_big(cpus, mem_kib), "{cpus} CPUs, {mem_kib} KiB");
    }
    assert_eq!(get_streams(true, true), 48);
    assert_eq!(get_read_for(true).max_streams, 48);
    assert_eq!(get_pool_for(true).slots, 288);
    assert_eq!(
        u64::from(get_pool_for(true).slots) * get_pool_for(true).slot_bytes,
        1152 << 20
    );
    assert_eq!(crate::acceptor::max_sessions_for(true), 56);
}

/// q114, the other way: every smaller generic host (fewer than 96 CPUs or less than 700 GiB; an unreadable value counts
/// as 0) and the BlueField card keep 32 streams, 192 slots (768 MiB) and 40 sessions: a small host never pays the
/// 384 MiB larger pinned pool. This process's own start-time values are one of the two classes.
#[test]
fn deny_a_small_generic_host_or_the_card_never_gets_the_48_stream_pool() {
    let gib = 1024 * 1024;
    for (cpus, mem_kib) in [
        (95, 768 * gib),
        (96, BIG_HOST_MIN_MEM_KIB - 1),
        (64, 128 * gib),
        (0, 0),
    ] {
        assert!(!host_is_big(cpus, mem_kib), "{cpus} CPUs, {mem_kib} KiB");
    }
    assert_eq!(
        (
            get_streams(true, false),
            get_streams(false, true),
            get_streams(false, false)
        ),
        (32, 32, 32)
    );
    assert_eq!(GET_READ.max_streams, 32);
    let small = get_read_for(false);
    assert_eq!(
        (small.max_streams, small.read_workers, small.readahead),
        (32, GET_READ.read_workers, GET_READAHEAD)
    );
    assert_eq!(GET_POOL.slots, 192);
    assert_eq!(GET_POOL_BYTES, 768 << 20);
    assert_eq!(get_pool_for(false).slots, GET_POOL.slots);
    assert_eq!(crate::acceptor::max_sessions_for(false), 40);
    let big = big_generic_host();
    assert_eq!(get_read().max_streams, if big { 48 } else { 32 });
    assert_eq!(get_pool().slots, if big { 288 } else { 192 });
    assert_eq!(crate::acceptor::max_sessions(), if big { 56 } else { 40 });
    if !cfg!(feature = "generic") {
        assert!(!big, "a card build is never sized as a big generic host");
    }
}

// ---- C0 (q79 note 2 review M1): no reclaimer while a configured pool is not open --------------------------------

/// C0: counts the exec server's `hosted` calls: the only caller of `spawn_reclaimer` (`exec/serve.rs`), which it runs
/// after the start's crash replay has finished.
#[cfg(feature = "data-path")]
struct CountingSink(Arc<AtomicUsize>);

#[cfg(feature = "data-path")]
impl crate::exec::serve::DataSink for CountingSink {
    fn hosted(
        self: Arc<Self>,
        _: Arc<dyn std::any::Any + Send + Sync>,
        _: Arc<dyn std::any::Any + Send + Sync>,
    ) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// Records each drive's started writer threads from the store the host hands over (S6.27 `drive_threads`).
#[cfg(feature = "data-path")]
#[derive(Default)]
struct ThreadsSink(std::sync::Mutex<Option<Vec<usize>>>);

#[cfg(feature = "data-path")]
impl crate::exec::serve::DataSink for ThreadsSink {
    fn hosted(
        self: Arc<Self>,
        _: Arc<dyn std::any::Any + Send + Sync>,
        store: Arc<dyn std::any::Any + Send + Sync>,
    ) {
        let set = store
            .downcast::<crate::drives::DriveSet<TestPool>>()
            .expect("the host hands over its DriveSet");
        *self.0.lock().unwrap() = Some(set.threads_per_drive());
    }
}

/// S6.27 (XO, 22 November 2026): the `drive_threads` setting reaches the `DriveConfig` the host starts its drives
/// with. Absent (the host's default) every drive starts the generic profile's 4 writer threads; 8 and 16 start 8 and
/// 16 on each of the two pools.
#[cfg(feature = "data-path")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s627_drive_threads_sets_the_writer_threads_each_drive_starts() {
    for (threads, want) in [(None, 4usize), (Some(8), 8), (Some(16), 16)] {
        let sink = Arc::new(ThreadsSink::default());
        let mut host = GetHost::new(NoMeta, Handle::current()).with_drive_writers(true);
        if let Some(t) = threads {
            host = host.with_drive_threads(t);
        }
        let mut o = get_opening(
            &[(A, Act::Open), (B, Act::Open)],
            &[A, B],
            host.with_sink(Some(
                Arc::clone(&sink) as Arc<dyn crate::exec::serve::DataSink>
            )),
        );
        let r = run_until(&mut o, 2, Duration::from_secs(1)).await;
        assert_eq!(
            r.statuses.last(),
            Some(&DataReady::Ready),
            "{:?}",
            r.statuses
        );
        assert_eq!(
            sink.0.lock().unwrap().clone(),
            Some(vec![want, want]),
            "drive_threads {threads:?}"
        );
    }
}

/// C0 DENY (q79 design note 2, review M1; lane nv-stx's flip blocker on #2186). The feared loss: a node whose
/// carrier pool stays unopened past `RECLAIM_DELAY` while its reclaimer sweeps the other pools would take a v5
/// carrier's earlier records there as row-less orphans. It cannot happen. With one of two configured pools refused, the
/// open pass is `NotOpen` (all or none), so the exec server is never handed the store: its `hosted` (the reclaimer's
/// only spawn site, after the replay) runs zero times, past the product `RECLAIM_DELAY` on the paused clock, and the
/// refused pool is not retried in this process. The pool comes back only through a restart, whose start replays every
/// pool before its reclaimer starts.
#[cfg(feature = "data-path")]
#[tokio::test(start_paused = true)]
async fn c0_a_configured_pool_held_back_past_the_reclaim_delay_never_starts_the_reclaimer() {
    let (lc, calls, _) = Lc::new(&[(A, Act::Open), (B, Act::Refuse)]);
    let (disc, _) = Disc::new(0, pcie(&[A, B]));
    let hosted = Arc::new(AtomicUsize::new(0));
    let mut o = Opening {
        opener: Opener::start(
            lc,
            disc,
            mounts(&[A, B]),
            vec![
                row(A, 1, AttachmentClass::DpuPcie),
                row(B, 2, AttachmentClass::DpuPcie),
            ],
            OWN,
            Handle::current(),
        ),
        host: GetHost::new(NoMeta, Handle::current())
            .with_drive_writers(true)
            .with_sink(Some(Arc::new(CountingSink(Arc::clone(&hosted))))),
    };
    let past = crate::exec::reclaim::RECLAIM_DELAY + Duration::from_secs(60);
    let r = run_until(&mut o, 2, past).await;
    assert!(r.elapsed >= past, "harness: the run outlived the delay");
    assert_eq!(r.statuses, vec![not_open()]);
    assert_eq!(
        hosted.load(Ordering::SeqCst),
        0,
        "the exec server, and so its reclaimer, never started"
    );
    assert_eq!(
        (calls.of(A), calls.of(B)),
        (1, 1),
        "the refused pool is not retried in-process"
    );
}

/// C0 ALLOW: with both configured pools open the exec server is handed the store once, so the reclaimer (spawned there
/// after the replay) does start on a healthy node.
#[cfg(feature = "data-path")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c0_with_every_configured_pool_open_the_exec_server_and_its_reclaimer_start() {
    let hosted = Arc::new(AtomicUsize::new(0));
    let mut o = get_opening(
        &[(A, Act::Open), (B, Act::Open)],
        &[A, B],
        GetHost::new(NoMeta, Handle::current())
            .with_drive_writers(true)
            .with_sink(Some(Arc::new(CountingSink(Arc::clone(&hosted))))),
    );
    let r = run_until(&mut o, 2, Duration::from_secs(1)).await;
    assert_eq!(
        r.statuses.last(),
        Some(&DataReady::Ready),
        "{:?}",
        r.statuses
    );
    assert_eq!(hosted.load(Ordering::SeqCst), 1);
}

/// C0 DENY (review H1 on the first C0 head): a pool registered to this node (its row) whose mount is missing from the
/// configured mounts (`node.toml` `pools` drifted from the bed file or catalog) would never open while the pass read
/// all-open, so the replay would skip it and the reclaimer would sweep the other pools' row-less records of its
/// carriers. It keeps the role not open and the exec server unstarted, past `RECLAIM_DELAY`; the configured pool's
/// `open` still ran (the pass logs every refusal), the unconfigured one is never opened.
#[cfg(feature = "data-path")]
#[tokio::test(start_paused = true)]
async fn c0_a_registered_pool_missing_from_the_configured_mounts_never_starts_the_reclaimer() {
    let (lc, calls, _) = Lc::new(&[(A, Act::Open), (B, Act::Open)]);
    let (disc, _) = Disc::new(0, pcie(&[A, B]));
    let hosted = Arc::new(AtomicUsize::new(0));
    let mut o = Opening {
        opener: Opener::start(
            lc,
            disc,
            mounts(&[B]),
            vec![
                row(A, 1, AttachmentClass::DpuPcie),
                row(B, 2, AttachmentClass::DpuPcie),
            ],
            OWN,
            Handle::current(),
        ),
        host: GetHost::new(NoMeta, Handle::current())
            .with_drive_writers(true)
            .with_sink(Some(Arc::new(CountingSink(Arc::clone(&hosted))))),
    };
    let past = crate::exec::reclaim::RECLAIM_DELAY + Duration::from_secs(60);
    let r = run_until(&mut o, 1, past).await;
    assert_eq!(r.statuses, vec![not_open()]);
    assert_eq!(
        hosted.load(Ordering::SeqCst),
        0,
        "no exec server, no reclaimer"
    );
    assert_eq!((calls.of(A), calls.of(B)), (0, 1));
}

/// C0 ALLOW: another node's row whose mount this node does not configure (a multi-node bed file or catalog lists every
/// node's pools) is not this node's pool: with its own pool configured and open the role is ready and the exec server
/// (and its reclaimer) start.
#[cfg(feature = "data-path")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c0_another_nodes_unconfigured_row_still_lets_this_node_start() {
    let (lc, _, _) = Lc::new(&[(A, Act::Open)]);
    let (disc, _) = Disc::new(0, pcie(&[A]));
    let hosted = Arc::new(AtomicUsize::new(0));
    let mut other = row(C, 3, AttachmentClass::DpuPcie);
    other.node_id = [9; 16];
    let mut o = Opening {
        opener: Opener::start(
            lc,
            disc,
            mounts(&[A]),
            vec![row(A, 1, AttachmentClass::DpuPcie), other],
            OWN,
            Handle::current(),
        ),
        host: GetHost::new(NoMeta, Handle::current())
            .with_sink(Some(Arc::new(CountingSink(Arc::clone(&hosted))))),
    };
    let r = run_until(&mut o, 1, Duration::from_secs(1)).await;
    assert_eq!(
        r.statuses.last(),
        Some(&DataReady::Ready),
        "{:?}",
        r.statuses
    );
    assert_eq!(hosted.load(Ordering::SeqCst), 1);
}

// ---- q121 data_read_advice: the config readback --------------------------------------------------------------

/// q121 (XO order of 13 November 2026): the "storage data I/O mode" INFO line, the readback the A/B kits match, names
/// the advice the pools take: each word as configured, and the architecture default (`sequential` on aarch64, `none`
/// elsewhere) when the key is absent. The oracle is the logged text, not the value passed in.
#[cfg(feature = "provider-cp-014")]
#[test]
fn q121_the_data_io_info_line_names_the_read_advice() {
    use nv_stx_cp_014_xfs_store::data_io::{DataIo, ReadAdvice};

    /// The advice word the one INFO line logged for `io`.
    fn logged_advice(io: &DataIo) -> String {
        #[derive(Clone, Default)]
        struct Log(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Log {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let log = Log::default();
        let w = log.clone();
        let sub = tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        tracing::subscriber::with_default(sub, || log_data_io(io));
        let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        assert_eq!(text.matches("storage data I/O mode").count(), 1, "{text}");
        let at = text
            .find("read_advice=")
            .expect("the line names read_advice")
            + "read_advice=".len();
        text[at..]
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .trim_matches('"')
            .to_owned()
    }

    for (advice, word) in [
        (ReadAdvice::Sequential, "sequential"),
        (ReadAdvice::None, "none"),
    ] {
        let io = DataIo {
            read_advice: advice,
            ..DataIo::default()
        };
        assert_eq!(logged_advice(&io), word, "{advice:?}");
    }
    let want = if cfg!(target_arch = "aarch64") {
        "sequential"
    } else {
        "none"
    };
    assert_eq!(logged_advice(&DataIo::default()), want, "absent key");
}

/// s627q C1 (XO ruling of 20 Nov 2026): when the hosting's keep drops (the drain), the drive set's pools each log one
/// "storage data I/O counters at drain" line naming the pool and every direct-write counter it has. The oracle is the
/// logged text, read back field by field, not the values passed in.
#[cfg(feature = "provider-cp-014")]
#[test]
fn s627q_c1_each_pool_logs_its_direct_write_counters_once_at_drain() {
    #[derive(Clone, Default)]
    struct Log(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Log {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let set = crate::drives::DriveSet::new(
        vec![TestPool([0xa1; 16]), TestPool([0xb2; 16])],
        crate::drives::DriveConfig::GENERIC,
    )
    .expect("two pools, two IDs");
    let guard = super::DataIoDrainLog(Arc::new(set));
    let log = Log::default();
    let w = log.clone();
    let sub = tracing_subscriber::fmt()
        .with_writer(move || w.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    tracing::subscriber::with_default(sub, || drop(guard));
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert_eq!(
        text.matches("storage data I/O counters at drain").count(),
        2,
        "{text}"
    );
    for pool in [
        "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
        "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
    ] {
        let line = text
            .lines()
            .find(|l| l.contains(pool))
            .unwrap_or_else(|| panic!("no line for {pool}: {text}"));
        for field in [
            "direct_write_opens=2",
            "direct_writes=7",
            "direct_write_unaligned=3",
            "direct_write_refused=true",
            "direct_write_refusal_warns=1",
            "write_dontneed_batches=11",
            // S6.27 C1 instrument: the buffered reasons, bytes each way and the size buckets
            "buffered_below_min=13",
            "buffered_direct_off=17",
            "buffered_other=19",
            "direct_write_bytes=23",
            "buffered_write_bytes=29",
            "write_size_lt_4k=31",
            "write_size_lt_64k=37",
            "write_size_lt_256k=41",
            "write_size_lt_1m=43",
            "write_size_lt_4m=47",
            "write_size_lt_16m=53",
            "write_size_lt_64m=59",
            "write_size_ge_64m=61",
        ] {
            assert!(line.contains(field), "{field} missing: {line}");
        }
    }
}

/// q134 (S6.27 read depth): a pool drive whose `read_ahead_kb` is below the x86_64 product's 4096 is counted in the
/// gauge (0 on aarch64, which has no target); one at the target is not; a partition reads its parent disk's queue; a
/// drive whose queue cannot be read is not counted. The oracle is the `read_ahead_kb` file the test wrote under a
/// stand-in `/sys` for the mount's real device number.
#[cfg(feature = "provider-cp-014")]
#[test]
fn q134_a_pool_drive_below_the_read_ahead_target_is_counted_once() {
    use std::os::unix::fs::MetadataExt as _;
    let base = std::env::temp_dir().join(format!("nvstx-pools-ra-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let mount = base.join("mnt");
    std::fs::create_dir_all(&mount).unwrap();
    let dev = std::fs::metadata(&mount).unwrap().dev();
    let device = format!("{}:{}", rustix::fs::major(dev), rustix::fs::minor(dev));
    let mounts = [mount.clone()];
    let short = u64::from(READ_AHEAD_TARGET_KB.is_some());

    // the device's own queue
    let sys = base.join("sys-disk");
    let queue = sys.join("dev/block").join(&device).join("queue");
    std::fs::create_dir_all(&queue).unwrap();
    std::fs::write(queue.join("read_ahead_kb"), "128\n").unwrap();
    assert_eq!(read_ahead_kb(&sys, &mount), Some((device.clone(), 128)));
    assert_eq!(check_read_ahead(&sys, &mounts), short);
    std::fs::write(queue.join("read_ahead_kb"), "4096\n").unwrap();
    assert_eq!(check_read_ahead(&sys, &mounts), 0);

    // a partition: `dev/block/M:m` links to the partition, whose parent disk holds the queue
    let sys = base.join("sys-part");
    let disk = sys.join("devices/nvme1n1");
    std::fs::create_dir_all(disk.join("queue")).unwrap();
    std::fs::create_dir_all(disk.join("nvme1n1p1")).unwrap();
    std::fs::write(disk.join("queue/read_ahead_kb"), "128\n").unwrap();
    std::fs::create_dir_all(sys.join("dev/block")).unwrap();
    std::os::unix::fs::symlink(
        "../../devices/nvme1n1/nvme1n1p1",
        sys.join("dev/block").join(&device),
    )
    .unwrap();
    assert_eq!(read_ahead_kb(&sys, &mount), Some((device.clone(), 128)));
    assert_eq!(check_read_ahead(&sys, &mounts), short);

    // nothing readable: not counted
    let sys = base.join("sys-none");
    assert_eq!(read_ahead_kb(&sys, &mount), None);
    assert_eq!(check_read_ahead(&sys, &mounts), 0);
    let _ = std::fs::remove_dir_all(&base);
}

// ---- q192 G5 PR3 (part A): the Pool 0x08 records beside the catalog's rows ----------------------------------

mod q192_records {
    use std::collections::BTreeMap;

    use nv_stx_cp_019_tikv_metadata::lb_adapter::{PolicySnapshot, PolicyStateStore, ScanPairs};
    use nv_stx_metadata::records::pool::{PoolRow, encode_pool_record};
    use nv_stx_types::id::{NodeId, PoolId};

    use super::*;

    /// The record of `row(mount, pool, DpuPcie)` (the same identity the catalog row names), at POOL.desc `generation`.
    fn record(mount: &str, pool: u8, generation: u64) -> PoolRow {
        PoolRow {
            pool: PoolId::from_bytes([pool; 16]).unwrap(),
            node: NodeId::from_bytes(OWN).unwrap(),
            mount: PathBuf::from(mount),
            fs_uuid: [pool.wrapping_add(100); 16],
            attachment: AttachmentClass::DpuPcie,
            pool_generation: generation,
        }
    }

    /// The catalog's `rows` under cluster `[1; 16]` (the `row` helper's) with `records` read beside them.
    fn sources(
        rows: Vec<ConfiguredRow>,
        records: Result<Vec<PoolRow>, &'static str>,
    ) -> CatalogPoolRows {
        CatalogPoolRows {
            cluster: [1; 16],
            rows: Ok(rows),
        }
        .with_records(records, OWN)
    }

    fn open_with(
        ms: &[&str],
        src: CatalogPoolRows,
    ) -> (Opening<Lc, Disc, TestHost>, Calls, Arc<AtomicUsize>) {
        let (lc, calls, _) = Lc::new(&[(A, Act::Open), (B, Act::Open)]);
        let (disc, dcalls) = Disc::new(0, pcie(ms));
        let hosted = Arc::new(AtomicUsize::new(0));
        let o = Opening {
            opener: Opener::start(lc, disc, mounts(ms), src, OWN, Handle::current()),
            host: TestHost(Arc::clone(&hosted)),
        };
        (o, calls, dcalls)
    }

    /// ALLOW: a pool no catalog row names is registered by its Pool 0x08 record alone and opens; `open` gets the
    /// record's identity and its POOL.desc generation (which CP-014 checks against the descriptor).
    #[tokio::test(start_paused = true)]
    async fn q192_allow_a_record_only_registration_opens_the_pool() {
        let (mut o, calls, _) = open_with(&[A], sources(Vec::new(), Ok(vec![record(A, 1, 7)])));
        let r = run_until(&mut o, 1, Duration::from_secs(1)).await;
        assert_eq!(
            r.statuses.last(),
            Some(&DataReady::Ready),
            "{:?}",
            r.statuses
        );
        assert_eq!(calls.of(A), 1);
        let reg = calls.0.lock().unwrap()[0].1;
        assert_eq!(
            (reg.cluster_id, reg.node_id, reg.pool_id, reg.fs_uuid),
            ([1; 16], OWN, [1; 16], [101; 16])
        );
        assert_eq!(reg.pool_generation, Some(7));
    }

    /// ALLOW: a catalog row and a record that agree are one row, opened once, carrying the record's generation; a
    /// catalog row with no record still opens with no generation check (PRESERVE).
    #[tokio::test(start_paused = true)]
    async fn q192_allow_an_agreeing_row_and_record_open_once() {
        let src = sources(
            vec![
                row(A, 1, AttachmentClass::DpuPcie),
                row(B, 2, AttachmentClass::DpuPcie),
            ],
            Ok(vec![record(A, 1, 3)]),
        );
        let (mut o, calls, _) = open_with(&[A, B], src);
        let r = run_until(&mut o, 2, Duration::from_secs(1)).await;
        assert_eq!(
            r.statuses.last(),
            Some(&DataReady::Ready),
            "{:?}",
            r.statuses
        );
        assert_eq!((calls.of(A), calls.of(B)), (1, 1));
        let regs = calls.0.lock().unwrap().clone();
        let gen_of = |m: &str| {
            regs.iter()
                .find(|(p, _)| p == Path::new(m))
                .unwrap()
                .1
                .pool_generation
        };
        assert_eq!((gen_of(A), gen_of(B)), (Some(3), None));
    }

    /// DENY: a catalog row and a record of one pool, both naming this node, that disagree on any one identity field
    /// (mount, fs_uuid, attachment) refuse that pool, `registration-sources-disagree`, with no `open` call for it; the
    /// other pool still opens. (Part B, ruling (2): a record naming another node is no longer a disagreement but a
    /// foreign record, ignored: `q192b_deny_a_foreign_record_cannot_stop_this_node_opening_its_pool`.)
    #[tokio::test(start_paused = true)]
    async fn q192_deny_a_catalog_row_and_a_record_that_disagree_refuse_the_pool() {
        let differing = [
            (
                "mount",
                PoolRow {
                    mount: PathBuf::from("/pools/elsewhere"),
                    ..record(A, 1, 1)
                },
            ),
            (
                "fs_uuid",
                PoolRow {
                    fs_uuid: [0x77; 16],
                    ..record(A, 1, 1)
                },
            ),
            (
                "attachment",
                PoolRow {
                    attachment: AttachmentClass::HostExported,
                    ..record(A, 1, 1)
                },
            ),
        ];
        for (field, rec) in differing {
            let src = sources(
                vec![
                    row(A, 1, AttachmentClass::DpuPcie),
                    row(B, 2, AttachmentClass::DpuPcie),
                ],
                Ok(vec![rec]),
            );
            let (mut o, calls, _) = open_with(&[A, B], src);
            let r = run_until(&mut o, 2, Duration::from_secs(5)).await;
            assert_eq!(r.statuses, vec![not_open()], "{field}");
            assert_eq!(
                calls.of(A),
                0,
                "{field}: the disagreeing pool is never opened"
            );
            assert_eq!(calls.of(B), 1, "{field}: the other pool is still opened");
            assert_eq!(
                o.opener
                    .inputs
                    .log()
                    .last
                    .get(Path::new(A))
                    .map(String::as_str),
                Some("registration-sources-disagree"),
                "{field}"
            );
        }
    }

    /// DENY: a record naming another pool at a catalog row's mount is a disagreement too (two rows of one mount from
    /// two sources), never a silent pick.
    #[test]
    fn q192_deny_row_for_two_sources_at_one_mount_or_one_pool() {
        let catalog = vec![row(A, 1, AttachmentClass::DpuPcie)];
        let other_pool = ConfiguredRow::from_record([1; 16], &record(A, 5, 1));
        let rows = merge_registrations(catalog.clone(), vec![other_pool], OWN);
        assert_eq!(
            row_for(Path::new(A), &rows, OWN).err(),
            Some("registration-sources-disagree")
        );
        // the same pool at two mounts (catalog /pools/a, record /pools/b)
        let moved = ConfiguredRow::from_record([1; 16], &record(B, 1, 1));
        let rows = merge_registrations(catalog.clone(), vec![moved], OWN);
        for m in [A, B] {
            assert_eq!(
                row_for(Path::new(m), &rows, OWN).err(),
                Some("registration-sources-disagree"),
                "{m}"
            );
        }
        // PRESERVE: two catalog rows of one mount stay `duplicate-mount`
        let dup = vec![
            row(A, 1, AttachmentClass::DpuPcie),
            row(A, 2, AttachmentClass::DpuPcie),
        ];
        assert_eq!(
            row_for(Path::new(A), &dup, OWN).err(),
            Some("duplicate-mount")
        );
        // the agreeing pair is one Both row
        let same = ConfiguredRow::from_record([1; 16], &record(A, 1, 4));
        let rows = merge_registrations(catalog, vec![same], OWN);
        assert_eq!(rows.len(), 1);
        let r = row_for(Path::new(A), &rows, OWN).unwrap();
        assert_eq!((r.source, r.pool_generation), (RowSource::Both, Some(4)));
    }

    /// DENY: records that could not be read refuse every configured mount before the host is read (their code), never
    /// a catalog-only registration; without a catalog, records change nothing (every mount refused).
    #[tokio::test(start_paused = true)]
    async fn q192_deny_unreadable_records_refuse_every_mount() {
        let src = sources(
            vec![row(A, 1, AttachmentClass::DpuPcie)],
            Err("MD_QUORUM_UNAVAILABLE"),
        );
        assert_eq!(src.rows().err(), Some("MD_QUORUM_UNAVAILABLE"));
        let (mut o, calls, dcalls) = open_with(&[A], src);
        let r = run_until(&mut o, 1, POOL_RETRY_INTERVAL * 2).await;
        assert_eq!(r.statuses, vec![not_open()]);
        assert_eq!((calls.total(), dcalls.load(Ordering::SeqCst)), (0, 0));
        assert_eq!(
            CatalogPoolRows::NONE
                .with_records(Ok(vec![record(A, 1, 1)]), OWN)
                .rows()
                .err(),
            Some("DEP_CONFIG_INVALID")
        );
    }

    /// An in-memory store for the start's one read.
    struct Mem(BTreeMap<Vec<u8>, Vec<u8>>, bool);
    struct MemSnap(BTreeMap<Vec<u8>, Vec<u8>>);

    impl PolicySnapshot for MemSnap {
        async fn get(&mut self, key: Vec<u8>) -> Result<Option<Vec<u8>>, MdError> {
            Ok(self.0.get(&key).cloned())
        }
        async fn scan(
            &mut self,
            start: Vec<u8>,
            end: Vec<u8>,
            limit: u32,
        ) -> Result<ScanPairs, MdError> {
            Ok(self
                .0
                .range(start..end)
                .take(usize::try_from(limit).unwrap())
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect())
        }
    }

    impl PolicyStateStore for Mem {
        type Snapshot = MemSnap;
        async fn snapshot(&self) -> Result<MemSnap, MdError> {
            if self.1 {
                return Err(NvStxError::builder(nv_stx_errors::md::MD_QUORUM_UNAVAILABLE).build());
            }
            Ok(MemSnap(self.0.clone()))
        }
    }

    /// ALLOW: the start's read answers every node's records, checked, through CP-019's registration source. DENY: a
    /// store that fails, and a record that does not decode, answer their code (never an empty list).
    #[tokio::test]
    async fn q192_the_start_reads_the_pool_records_once_and_fails_closed() {
        let mut map = BTreeMap::new();
        for r in [
            record(A, 1, 1),
            PoolRow {
                node: NodeId::from_bytes([9; 16]).unwrap(),
                ..record(B, 2, 2)
            },
        ] {
            let (k, v) = encode_pool_record(&r).unwrap();
            map.insert(k, v);
        }
        let got = read_pool_records(&Mem(map.clone(), false)).await.unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], record(A, 1, 1));
        assert_eq!(
            read_pool_records(&Mem(map.clone(), true)).await.err(),
            Some("MD_QUORUM_UNAVAILABLE")
        );
        let k = map.keys().next().unwrap().clone();
        map.insert(k, b"garbage".to_vec());
        assert_eq!(
            read_pool_records(&Mem(map, false)).await.err(),
            Some("MD_VALUE_MALFORMED")
        );
    }

    // ---- q192 G5 PR3 part B: the per-node merge (nv-stx5's ruling (2)) and an adopted pool's open ------------------

    /// `f`'s result and every line it logged on this thread at WARN or above.
    fn warned<T>(f: impl FnOnce() -> T) -> (T, String) {
        #[derive(Clone, Default)]
        struct Log(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Log {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let log = Log::default();
        let w = log.clone();
        let sub = tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let out = tracing::subscriber::with_default(sub, f);
        let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        (out, text)
    }

    fn hex(b: u8) -> String {
        format!("{b:02x}").repeat(16)
    }

    /// DENY (the SECURITY fix): a Pool 0x08 record naming another node (B, `[9; 16]`) for a pool the catalog gives
    /// this node (A) cannot stop A opening it: the record is ignored, A opens from its catalog row (no generation
    /// check, the record's 5 never reaches `open`), and exactly one WARN names the pool and both node IDs and no other
    /// value. A foreign record of a pool A does not name is not A's registration (no WARN, no row). A record naming A
    /// whose pool the catalog gives another node is still refused (fail closed).
    #[tokio::test(start_paused = true)]
    async fn q192b_deny_a_foreign_record_cannot_stop_this_node_opening_its_pool() {
        let theirs = PoolRow {
            node: NodeId::from_bytes([9; 16]).unwrap(),
            ..record(A, 1, 5)
        };
        let (rows, text) = warned(|| {
            merge_registrations(
                vec![row(A, 1, AttachmentClass::DpuPcie)],
                vec![ConfiguredRow::from_record([1; 16], &theirs)],
                OWN,
            )
        });
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].source, rows[0].pool_generation),
            (RowSource::Catalog, None)
        );
        assert_eq!(text.lines().count(), 1, "{text}");
        for id in [hex(1), hex(9), hex(2)] {
            assert!(text.contains(&id), "{id} missing: {text}");
        }
        for value in ["/pools/a", &hex(101), "generation"] {
            assert!(!text.contains(value), "{value} logged: {text}");
        }
        let (mut o, calls, _) = open_with(
            &[A],
            sources(vec![row(A, 1, AttachmentClass::DpuPcie)], Ok(vec![theirs])),
        );
        let r = run_until(&mut o, 1, Duration::from_secs(1)).await;
        assert_eq!(
            r.statuses.last(),
            Some(&DataReady::Ready),
            "{:?}",
            r.statuses
        );
        assert_eq!(calls.of(A), 1);
        assert_eq!(calls.0.lock().unwrap()[0].1.pool_generation, None);
        // another node's own registration: not this node's, and no WARN
        let (rows, text) = warned(|| {
            merge_registrations(
                Vec::new(),
                vec![ConfiguredRow::from_record(
                    [1; 16],
                    &PoolRow {
                        node: NodeId::from_bytes([9; 16]).unwrap(),
                        ..record(B, 3, 1)
                    },
                )],
                OWN,
            )
        });
        assert!(rows.is_empty());
        assert!(text.is_empty(), "{text}");
        assert_eq!(
            row_for(Path::new(B), &rows, OWN).err(),
            Some("no-registration-row")
        );
        // a record of this node for a pool the catalog gives another node: two sources disagree, refused
        let catalog_theirs = ConfiguredRow {
            node_id: [9; 16],
            ..row(A, 1, AttachmentClass::DpuPcie)
        };
        let rows = merge_registrations(
            vec![catalog_theirs],
            vec![ConfiguredRow::from_record([1; 16], &record(A, 1, 1))],
            OWN,
        );
        assert_eq!(
            row_for(Path::new(A), &rows, OWN).err(),
            Some("registration-sources-disagree")
        );
    }

    /// ALLOW (end to end): storage A adopts a configured mount, which writes the pool's Pool 0x08 record as A's
    /// storage identity; a fresh storage start (the start's one read from that store, a catalog with no row for the
    /// pool, the open pass) registers the pool by its record alone and opens it with POOL.desc's identity and
    /// generation. The process that adopted does not: rows read before the adopt have no row for the mount
    /// (`no-registration-row`), so an adopted pool opens at the next storage start.
    #[cfg(all(feature = "provider-cp-019", feature = "data-path"))]
    #[test]
    fn q192b_allow_an_adopted_pool_opens_at_the_next_storage_start() {
        use nv_stx_cp_019_tikv_metadata::pool_record::PoolCaller;
        use nv_stx_encoded_store::pool::FabricTransport;
        use nv_stx_mgmt_api::scc::AdoptAnswer;

        use crate::scc_adopt::test_support::{MemPools, adopted};
        use crate::scc_adopt::{Adopt as _, Draw, HostAdopter, RecordRegistrar, Register};

        const POOL: [u8; 16] = [7; 16];
        const UUID: [u8; 16] = [0x77; 16];
        let dir = std::env::temp_dir().join(format!("nvstx-q192b-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = std::fs::canonicalize(&dir).unwrap();
        let m = dir.to_str().unwrap().to_owned();
        let store = Arc::new(MemPools::default());
        let paused = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .start_paused(true)
                .build()
                .unwrap()
        };
        // the running storage's start read the records before the adopt: nothing for the mount
        let before = paused()
            .block_on(read_pool_records(&*store))
            .map(|r| r.len());
        assert_eq!(before, Ok(0));
        let first_start = CatalogPoolRows {
            cluster: [1; 16],
            rows: Ok(Vec::new()),
        }
        .with_records(Ok(Vec::new()), OWN);
        assert_eq!(
            row_for(dir.as_path(), &first_start.rows().unwrap(), OWN).err(),
            Some("no-registration-row")
        );
        // the adopt: POOL.desc published (the run's answer), then the record written through the sealed port
        let writer = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_time()
            .build()
            .unwrap();
        let register: Arc<dyn Register> = Arc::new(RecordRegistrar::new(
            Arc::clone(&store),
            PoolCaller::for_test(
                nv_stx_types::ServiceRole::Storage,
                NodeId::from_bytes(OWN).unwrap(),
            ),
            writer.handle().clone(),
        ));
        let adopter = HostAdopter::with_run(
            std::slice::from_ref(&dir),
            [1; 16],
            OWN,
            Box::new(
                |_: &nv_stx_cp_014_xfs_store::adopt::ManagedAdoptRequest, _: &mut Draw<'_>| {
                    Ok(adopted([1; 16], OWN, POOL, UUID))
                },
            ),
        )
        .with_register(Some(register), Vec::new());
        assert_eq!(
            adopter.adopt(&m, UUID),
            AdoptAnswer::Adopted {
                pool_id: POOL,
                fs_uuid: UUID
            }
        );
        // the next start: read once, merged for this node, opened
        let rt = paused();
        rt.block_on(async {
            let records = read_pool_records(&*store).await;
            let src = CatalogPoolRows {
                cluster: [1; 16],
                rows: Ok(Vec::new()),
            }
            .with_records(records, OWN);
            let (lc, calls, _) = Lc::new(&[(m.as_str(), Act::Open)]);
            let (disc, _) = Disc::new(
                0,
                vec![super::record(
                    &m,
                    Attachment::HostExported {
                        transport: FabricTransport::Rdma,
                    },
                )],
            );
            let hosted = Arc::new(AtomicUsize::new(0));
            let mut o = Opening {
                opener: Opener::start(lc, disc, vec![dir.clone()], src, OWN, Handle::current()),
                host: TestHost(Arc::clone(&hosted)),
            };
            let r = run_until(&mut o, 1, Duration::from_secs(1)).await;
            assert_eq!(
                r.statuses.last(),
                Some(&DataReady::Ready),
                "{:?}",
                r.statuses
            );
            assert_eq!(calls.of(&m), 1);
            let reg = calls.0.lock().unwrap()[0].1;
            assert_eq!(
                (
                    reg.cluster_id,
                    reg.node_id,
                    reg.pool_id,
                    reg.fs_uuid,
                    reg.pool_generation
                ),
                ([1; 16], OWN, POOL, UUID, Some(1))
            );
        });
        let _ = std::fs::remove_dir_all(&dir);
    }
}
