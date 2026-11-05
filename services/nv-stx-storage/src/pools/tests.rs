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

/// An opened pool: never read here (engine health needs no read).
struct TestPool;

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
            Act::Open => Ok(TestPool),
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
    }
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

/// The sizes (§2 task 8): the slot is the PUT path's record size, derived; 12 slots of it; 4 read workers.
#[test]
fn the_get_sizes_are_derived_from_the_record_size() {
    assert_eq!(GET_SLOT_BYTES, 4 << 20);
    assert_eq!(GET_POOL.slot_bytes, EngineLimits::DEFAULT.record_size);
    assert_eq!(GET_POOL.slots, 12);
    assert_eq!(READ_WORKERS.get(), 4);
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

// ---- the GET engine's hosting ---------------------------------------------------------------------------------

fn get_opening(
    acts: &[(&str, Act)],
    ms: &[&str],
    host: GetHost<NoMeta>,
) -> Opening<Lc, Disc, GetHost<NoMeta>> {
    let (lc, _, _) = Lc::new(acts);
    let (disc, _) = Disc::new(0, pcie(ms));
    let rows = ms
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
    assert!(keep.is::<GetEngine<NoMeta>>(), "the engine is what is kept");
}

/// Lane nv-stx's Q3 ruling. DENY: with two pools open the GET engine is not hosted and the role reads
/// `engine_stage_no_worker`; the pools stay open (they are what is kept).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_open_pools_host_no_engine() {
    let mut o = get_opening(
        &[(A, Act::Open), (B, Act::Open)],
        &[A, B],
        GetHost::new(NoMeta, Handle::current()),
    );
    let r = run_until(&mut o, 2, Duration::from_secs(1)).await;
    assert_eq!(r.statuses, vec![not_open(), no_worker()]);
    let keep = r.hosted.expect("hosted");
    assert!(!keep.is::<GetEngine<NoMeta>>());
    assert_eq!(
        keep.downcast::<Vec<TestPool>>().expect("the pools").len(),
        2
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
/// the API its defining crate declares (an independent source), so a rename cannot make the scan vacuous. Comment
/// lines are skipped, and the needles are split with `concat!` so this file never matches itself.
///
/// Each needle is the bare identifier, so every call form matches: a method call, `EncodedStore::write_records(s, ..)`,
/// `<S as EncodedStore>::write_records(..)`, a renamed trait import (lane nv-stx's #715 MED-1 mutant B), and CP-014's
/// inherent `XfsStore::write_blocking`, which `OpenPool::store()` reaches. A skipped `tests.rs` must be declared
/// test-only by its parent (`#[cfg(test)]` on the line above `mod tests;`), and product code may pull in no source
/// through `#[path]` (bare or inside `cfg_attr`) or `include!`, so nothing outside the scanned files can hide a write
/// (#715 LOW-1). Those two are matched with every whitespace character removed, across lines, since Rust allows
/// whitespace between their tokens. An identifier built by a macro (`paste`, `concat_idents!`) is out of reach: storage
/// has no `paste` in its graph, `concat_idents!` is unstable, and `macro_rules!` cannot form a new identifier, so every
/// call to a write method spells its name in the source. `include_str!` and `include_bytes!` pull in data, never code.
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
    // A file's product lines: comment lines dropped. Only engines.rs, whose inline tests name a write path, is cut at its
    // top-level inline `#[cfg(test)] mod tests {`: it must hold exactly one such pair (a string literal holding those
    // lines cannot move the cut, lane nv-stx's #715 MED-C), and it must be the file's last item: after it, only its
    // own closing brace may sit at column 0, so the cut can never hide product code. Every other file is read whole.
    let code_lines = |f: &std::path::Path, src: &str| -> Vec<(usize, String)> {
        let lines: Vec<&str> = src.lines().collect();
        let pairs: Vec<usize> = lines
            .windows(2)
            .enumerate()
            .filter(|(_, w)| w[0] == "#[cfg(test)]" && w[1] == concat!("mod tests ", "{"))
            .map(|(i, _)| i)
            .collect();
        let cut = if f.file_name().is_some_and(|n| n == "engines.rs") {
            assert_eq!(
                pairs.len(),
                1,
                "{}: the inline test module's start must appear exactly once",
                f.display()
            );
            pairs[0]
        } else {
            lines.len()
        };
        for l in lines.iter().skip(cut + 2) {
            assert!(
                l.is_empty() || l.starts_with(' ') || *l == "}",
                "harness: an item after the inline test module: {l}"
            );
        }
        lines
            .iter()
            .take(cut)
            .enumerate()
            .filter(|(_, l)| !l.trim_start().starts_with("//"))
            .map(|(i, l)| (i + 1, (*l).to_string()))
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
        if f.file_name().is_some_and(|n| n == "tests.rs") {
            // skipped only when its parent (`<dir>.rs` beside the directory) declares it test-only
            let parent = f
                .parent()
                .map(|d| d.with_extension("rs"))
                .expect("harness: tests.rs has a directory");
            let src = std::fs::read_to_string(&parent).unwrap_or_else(|e| {
                panic!(
                    "harness: {} declares {}: {e}",
                    parent.display(),
                    f.display()
                )
            });
            let lines: Vec<&str> = src.lines().map(str::trim).collect();
            let declared: Vec<usize> = lines
                .iter()
                .enumerate()
                .filter(|(_, l)| l.ends_with(concat!("mod tests", ";")))
                .map(|(i, _)| i)
                .collect();
            assert!(
                !declared.is_empty()
                    && declared
                        .iter()
                        .all(|&i| i > 0 && lines[i - 1] == "#[cfg(test)]"),
                "{}: tests.rs is not declared test-only by {}",
                f.display(),
                parent.display()
            );
            skipped += 1;
            continue;
        }
        scanned += 1;
        let lines = code_lines(f, &std::fs::read_to_string(f).unwrap());
        for (n, line) in &lines {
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
        // no `include` identifier at all: not `include!` in any spacing, and not a renamed import of it either
        // (MED-B (ii): `use std::include as q;`); storage's product code has no other use of the word
        assert!(
            !stripped
                .split(|ch: char| !(ch.is_alphanumeric() || ch == '_'))
                .any(|w| w == concat!("incl", "ude")),
            "{}: product code names the `include` macro, which pulls in a source the scan does not read",
            f.display()
        );
        for text in [&product, &stripped] {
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
    // The compiler's own list, an independent oracle (lane nv-stx's #715 MED-B): rustc's dep-info for this test binary
    // names every source file it read, through any `#[path]`, `include!` or renamed macro, however it is spelled. Each
    // must be a file this scan read, the manifest `main.rs`'s tests read with `include_str!`, or a file under the crate's
    // `tests/` directory: the support module `meta_host/tests.rs` names with `#[path]` and the vectors test files read
    // with `include_str!`. Only test code reaches `tests/`, since product code may name neither `include` nor `#[path]`
    // (the text checks above, which also cover code a `cfg` leaves out of the test build).
    let canon = |p: &std::path::Path| {
        std::fs::canonicalize(p).unwrap_or_else(|e| panic!("harness: {}: {e}", p.display()))
    };
    let mut known: Vec<std::path::PathBuf> = files.iter().map(|p| canon(p)).collect();
    known.push(canon(&crate_dir.join("Cargo.toml")));
    let test_dir = canon(&crate_dir.join("tests"));
    let exe = std::env::current_exe().expect("harness: the test binary's path");
    let dep_file = exe.with_extension("d");
    let dep_info = std::fs::read_to_string(&dep_file)
        .unwrap_or_else(|e| panic!("harness: dep-info {}: {e}", dep_file.display()));
    let rule = dep_info
        .lines()
        .find(|l| !l.starts_with('#') && l.contains(": "))
        .expect("harness: a dep-info rule");
    let (_, deps) = rule.split_once(": ").expect("harness: a dep-info rule");
    let read: Vec<std::path::PathBuf> = deps
        .replace("\\ ", "\u{0}")
        .split_whitespace()
        .map(|d| {
            let p = std::path::PathBuf::from(d.replace('\u{0}', " "));
            canon(&if p.is_relative() { ws.join(p) } else { p })
        })
        .collect();
    let this_file = canon(&crate_dir.join("src/pools/tests.rs"));
    assert!(
        read.len() >= 10 && read.contains(&this_file),
        "harness: dep-info {} names {} files, this file among them: {}",
        dep_file.display(),
        read.len(),
        read.contains(&this_file)
    );
    for p in &read {
        assert!(
            known.contains(p) || p.starts_with(&test_dir),
            "the compiler read {}, a source this scan does not read",
            p.display()
        );
    }
    // the opened store: moved once, into the GET engine, and never cloned
    let pools_rs = crate_dir.join("src/pools.rs");
    let pools = code_lines(&pools_rs, &std::fs::read_to_string(&pools_rs).unwrap());
    let moved = pools
        .iter()
        .filter(|(_, l)| l.contains(concat!("GetEngine::start(meta, Arc::new(", "store)")))
        .count();
    assert_eq!(
        moved, 1,
        "harness: the store's one hand-off to the GET engine"
    );
    for (n, line) in &pools {
        for needle in [
            concat!("store", ".clone()"),
            concat!("Arc::clone(&", "store"),
            concat!("Arc::new(", "store)"),
        ] {
            assert!(
                !line.contains(needle)
                    || line.contains(concat!("GetEngine::start(meta, Arc::new(", "store)")),
                "src/pools.rs:{n}: the opened store is cloned or shared again: {line}"
            );
        }
    }
}
