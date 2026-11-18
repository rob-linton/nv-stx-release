//! WP-D3-20 task 1, the lb producer's unit tests: the boot-seq file (CT-TEL-57 file half), the counting rule
//! (CT-BIL-25 unit part), B1 (inspected, never acknowledged), B2 (no producer outside a dev trust domain), B3 (a full
//! reserve never refuses) and the B6 log line (CT-TEL-05: no bucket, principal or series value).
#![allow(clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::{Arc, Mutex};

use nv_stx_billing::evidence::{Body, decode};
use nv_stx_billing::producer::{CounterLimits, pack_epoch};
use nv_stx_types::id::ProducerId;

use super::*;

/// A unique scratch directory for this test process.
fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nvstx-lb-metering-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("scratch");
    d
}

fn assignment() -> MeteringConfig {
    MeteringConfig {
        producer_id: ProducerId::from_bytes([0x3C; 16]).expect("producer id"),
        producer_index: 2,
    }
}

const NS: [u8; 16] = [0x22; 16];
const NS_B: [u8; 16] = [0x23; 16];
const PRINCIPAL: [u8; 16] = [0x51; 16];

fn facts(ns: [u8; 16], bucket: u16) -> MeterFacts {
    let [hi, lo] = bucket.to_be_bytes();
    let mut b = [0x6Bu8; 16];
    b[0] = hi;
    b[1] = lo;
    MeterFacts {
        namespace: Some(NamespaceId::from_bytes(ns).expect("ns")),
        principal: Some(PrincipalId::from_bytes(PRINCIPAL).expect("principal")),
        bucket: Some(BucketId::from_bytes(b).expect("bucket")),
    }
}

/// CT-TEL-57 (file half, SEAM-18 §3.18): a fresh directory starts at 1 with `reset_seen`; each start writes n + 1
/// durably (no `reset_seen`); a removed, garbage or wrapped file restarts at 1 with `reset_seen`; a leftover temporary
/// file never becomes the counter; a symlinked directory is refused.
#[test]
fn ct_tel_57_the_boot_seq_file_is_read_incremented_and_replaced() {
    let d = scratch("boot");
    let dir = d.join("producers").join(ACCOUNT);
    assert_eq!(
        next_boot(&dir).expect("first"),
        (1, true),
        "no file: a reset"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join(BOOT_SEQ_FILE)).expect("file"),
        "1\n"
    );
    assert_eq!(next_boot(&dir).expect("second"), (2, false));
    assert_eq!(next_boot(&dir).expect("third"), (3, false));
    // a crash between write and rename left a temporary file: it never becomes the counter
    std::fs::write(dir.join(BOOT_SEQ_TMP), "999\n").expect("tmp");
    assert_eq!(next_boot(&dir).expect("after a leftover"), (4, false));
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(dir.join(BOOT_SEQ_FILE))
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "the counter is private to the lb");
    }
    std::fs::remove_file(dir.join(BOOT_SEQ_FILE)).expect("rm");
    assert_eq!(next_boot(&dir).expect("removed"), (1, true));
    std::fs::write(dir.join(BOOT_SEQ_FILE), "garbage").expect("garbage");
    assert_eq!(next_boot(&dir).expect("garbage"), (1, true));
    std::fs::write(dir.join(BOOT_SEQ_FILE), format!("{}\n", u32::MAX)).expect("max");
    assert_eq!(next_boot(&dir).expect("wrap"), (1, true));
    // DENY: a symlinked producer directory
    let link = d.join("link");
    std::os::unix::fs::symlink(&dir, &link).expect("symlink");
    assert!(next_boot(&link).is_err());
}

/// CT-TEL-57: two starts of the producer on one directory are two epochs: boot_seq + 1, the packed epoch above the
/// first, and seq 1 again; the second start's checkpoint never repeats the first's (epoch, seq).
#[test]
fn ct_tel_57_a_restart_takes_the_next_epoch() {
    let d = scratch("restart");
    let m1 = LbMetering::open(assignment(), &d, None).expect("start 1");
    m1.count(
        &facts(NS, 1),
        Some(S3OperationId::GetObject),
        Stage::Served,
        200,
    );
    let s1 = m1.cut(false, true);
    let e1 = m1.set().producer().epoch;
    drop(m1);
    let m2 = LbMetering::open(assignment(), &d, None).expect("start 2");
    m2.count(
        &facts(NS, 1),
        Some(S3OperationId::GetObject),
        Stage::Served,
        200,
    );
    let s2 = m2.cut(false, true);
    let e2 = m2.set().producer().epoch;
    assert_eq!(e2.boot_seq, e1.boot_seq + 1);
    assert!(pack_epoch(e2) > pack_epoch(e1));
    assert_eq!((s1[0].seq, s2[0].seq), (1, 1), "seq restarts at 1");
    let read = |s: &SealedCheckpoint| match decode(&s.parts[0]).expect("decodes").body {
        Some(Body::Counter(c)) => (c.boot_epoch, c.seq, c.producer_kind, c.producer_index),
        other => panic!("{other:?}"),
    };
    let (a, b) = (read(&s1[0]), read(&s2[0]));
    assert_ne!((a.0, a.1), (b.0, b.1), "(epoch, seq) never reused");
    assert_eq!((a.2, a.3), (1, 2), "LbRelay, the assigned index");
}

/// CT-BIL-25 (unit part, SEAM-25 §3.7): 2xx, 3xx (304 included) and an authenticated 4xx other than 403 and 429 count;
/// 5xx (503 `SlowDown` included), 403, 429 and every refusal before SigV4 verified do not.
#[test]
fn ct_bil_25_the_counting_rule() {
    for (stage, status) in [
        (Stage::Served, 200),
        (Stage::Served, 204),
        (Stage::Served, 206),
        (Stage::Served, 304),
        (Stage::Authz, 404),
        (Stage::Relay, 404),
        (Stage::List, 400),
        (Stage::Relay, 412),
    ] {
        assert!(counts(stage, status), "{stage:?} {status} counts");
    }
    for (stage, status) in [
        (Stage::Served, 500),
        (Stage::Relay, 503),
        (Stage::Authorized, 503),
        (Stage::Authz, 403),
        (Stage::Relay, 429),
        (Stage::Authn, 403),
        (Stage::Authn, 400),
        (Stage::Time, 403),
        (Stage::Parse, 400),
        (Stage::Endpoint, 421),
        (Stage::OpGate, 501),
    ] {
        assert!(!counts(stage, status), "{stage:?} {status} does not count");
    }
}

/// B2 (SEAM-25 INV-BIL-30): the bed's stand-in assignment is refused outside a dev trust domain, so no producer is
/// built there; PRESERVE on a dev domain.
#[test]
fn b2_the_assignment_is_admitted_on_a_dev_trust_domain_only() {
    assert_eq!(admit(assignment(), "dev-bed"), Ok(assignment()));
    assert!(matches!(
        admit(assignment(), "prod-x"),
        Err(LbConfigError::Field {
            key: "metering",
            ..
        })
    ));
    // the bed's counter directory is under the runtime directory, never SEAM-19's product path
    assert_eq!(
        bed_state_dir(Path::new("/r/run")),
        PathBuf::from("/r/run/producers/nvstx-lb")
    );
}

/// B1 (SEAM-25 INV-BIL-31): the producer releases every sealed checkpoint through `discard_unappended` and never calls
/// `acknowledge`, since nothing is appended: nothing stays pending, and this module's source names no `acknowledge`
/// call.
#[test]
fn b1_sealed_checkpoints_are_inspected_and_never_acknowledged() {
    let d = scratch("b1");
    let m = LbMetering::open(assignment(), &d, None).expect("start");
    for n in 0..20u16 {
        m.count(
            &facts(NS, n),
            Some(S3OperationId::PutObject),
            Stage::Served,
            200,
        );
        let sealed = m.cut(false, true);
        assert_eq!(sealed.len(), 1);
        let ns = NamespaceId::from_bytes(NS).expect("ns");
        assert!(m.set().unappended(ns).is_empty(), "released unappended");
        assert_eq!(
            m.set().state(ns),
            nv_stx_billing::producer::ProducerMeteringState::Normal
        );
    }
    let src = include_str!("../metering.rs");
    assert!(
        !src.contains(&format!(".{}(", "acknowledge")),
        "the disabled producer never acknowledges"
    );
}

/// B3 (§3.22.1 row 2, §3.22.4): namespace NS at its 8,192 series; the next new series forces one seal and is then
/// logged and dropped from the count, never refused (`count` has no refusal), while namespace NS_B still counts.
#[test]
fn b3_a_full_reserve_while_disabled_forces_a_seal_and_never_refuses() {
    let d = scratch("b3");
    let log = Arc::new(Capture::default());
    let (sealed_b, lines) = tracing::subscriber::with_default(Arc::clone(&log), || {
        tracing::callsite::rebuild_interest_cache();
        let m = LbMetering::open(assignment(), &d, None).expect("start");
        let per_ns = u16::try_from(CounterLimits::DEFAULT.per_namespace).expect("u16");
        for b in 0..per_ns {
            m.count(
                &facts(NS, b),
                Some(S3OperationId::GetObject),
                Stage::Served,
                200,
            );
        }
        let before = log.lines().len();
        // the 8,193rd series: a forced seal, then the warning
        m.count(
            &facts(NS, per_ns),
            Some(S3OperationId::GetObject),
            Stage::Served,
            200,
        );
        let after: Vec<String> = log.lines()[before..].to_vec();
        // NS_B still adds a new series
        m.count(
            &facts(NS_B, 1),
            Some(S3OperationId::GetObject),
            Stage::Served,
            200,
        );
        let sealed = m.cut(false, true);
        (sealed, after)
    });
    let forced: Vec<_> = lines
        .iter()
        .filter(|l| l.contains("checkpoint sealed"))
        .collect();
    assert_eq!(forced.len(), 1, "one forced seal: {lines:#?}");
    assert!(forced[0].contains("series=8192"), "{}", forced[0]);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("BIL_METER_RESERVE_FULL") && l.contains("not counted")),
        "the refused add is logged: {lines:#?}"
    );
    let ns_b = NamespaceId::from_bytes(NS_B).expect("ns");
    assert!(
        sealed_b
            .iter()
            .any(|s| s.namespace == ns_b && s.series == 1),
        "namespace B kept counting"
    );
}

/// B6 (SEAM-18 §3.4, INV-TEL-09/10; CT-TEL-05): one INFO line per sealed checkpoint at namespace scope with the kind,
/// index, boot_seq, reset_seen, seq, parts, series count and byte length. DENY: no bucket or principal ID in any
/// spelling (canonical text, hex, debug) and no series count value of a meter.
#[test]
fn b6_the_seal_line_carries_counts_and_never_a_bucket_principal_or_series_value() {
    let d = scratch("b6");
    let log = Arc::new(Capture::default());
    let f = facts(NS, 7);
    tracing::subscriber::with_default(Arc::clone(&log), || {
        tracing::callsite::rebuild_interest_cache();
        let m = LbMetering::open(assignment(), &d, None).expect("start");
        for _ in 0..777 {
            m.count(&f, Some(S3OperationId::GetObject), Stage::Served, 200);
        }
        m.cut(false, true);
    });
    let lines = log.lines();
    let seal: Vec<_> = lines
        .iter()
        .filter(|l| l.contains("checkpoint sealed"))
        .collect();
    // the period's seal, then the drop's drain: `final` for the namespace seen, with no new series
    assert_eq!(seal.len(), 2, "harness: two seal lines: {lines:#?}");
    assert!(
        seal[1].contains("is_final=true")
            && seal[1].contains("seq=2")
            && seal[1].contains("series=0"),
        "{}",
        seal[1]
    );
    let line = seal[0];
    assert!(line.contains("is_final=false"), "{line}");
    for want in [
        "level=INFO",
        "scope=\"namespace\"",
        "producer_kind=\"LbRelay\"",
        "producer_index=2",
        "boot_seq=1",
        "reset_seen=true",
        "seq=1",
        "parts=1",
        "series=1",
        "bytes=",
    ] {
        assert!(line.contains(want), "PRESERVE {want}: {line}");
    }
    assert!(
        line.contains(&NamespaceId::from_bytes(NS).expect("ns").to_text()),
        "namespace scope names its namespace: {line}"
    );
    let bucket = f.bucket.expect("bucket");
    let principal = f.principal.expect("principal");
    for (what, needle) in [
        ("bucket text", bucket.to_text()),
        ("bucket hex", hex(bucket.as_bytes())),
        ("bucket debug", format!("{bucket:?}")),
        ("principal text", principal.to_text()),
        ("principal hex", hex(principal.as_bytes())),
        ("principal debug", format!("{principal:?}")),
    ] {
        for l in &lines {
            assert!(!l.contains(&needle), "DENY {what} in a line: {l}");
        }
    }
    assert!(
        !line.contains("777"),
        "DENY: the series' count value never reaches the line: {line}"
    );
    for key in ["bucket", "principal", "delta", "cumulative", "meter"] {
        assert!(
            !line.contains(&format!("{key}=")),
            "DENY a {key} field: {line}"
        );
    }
}

/// The (namespace, final, delta sum) of each sealed checkpoint, read back through `evidence::decode`.
fn summary(sealed: &[SealedCheckpoint]) -> Vec<(NamespaceId, bool, u64)> {
    sealed
        .iter()
        .map(|s| {
            let delta = s
                .parts
                .iter()
                .map(|b| match decode(b).expect("decodes").body {
                    Some(Body::Counter(c)) => {
                        assert_eq!(
                            c.r#final, s.r#final,
                            "the part carries the checkpoint's final"
                        );
                        c.series.iter().map(|x| x.delta).sum::<u64>()
                    }
                    other => panic!("{other:?}"),
                })
                .sum();
            (s.namespace, s.r#final, delta)
        })
        .collect()
}

/// SEAM-25 INV-BIL-04 (WP-D3-20 task 1 review HIGH) through `serve::close`, the orderly end `main` runs after the
/// accept loop is dropped, on the service's own runtime (`build_runtime`, two workers). Two connection tasks are live
/// at the stop: one is answering a request (a poll in progress, which no abort interrupts; it is counted at its
/// terminal response 300 ms into the stop), the other an idle keep-alive connection waiting for its next request.
/// PRESERVE: the answered request's count is in namespace NS's `final` checkpoint, and `close` is not held by the idle
/// connection (it is aborted). DENY: before the fix the seal ran while the tasks still ran, and the count reached no
/// checkpoint.
#[test]
fn inv_bil_04_final_is_sealed_only_after_every_connection_task_has_finished() {
    let d = scratch("close");
    let m = Arc::new(LbMetering::open(assignment(), &d, None).expect("start"));
    let rt = nv_stx_runtime::service::build_runtime(
        &nv_stx_runtime::service::RuntimeSpec::new("lb-close-test")
            .with_worker_threads(core::num::NonZeroUsize::new(2).expect("2")),
    )
    .expect("runtime");
    let (sealed, took) = rt.block_on(async {
        let mut tasks = tokio::task::JoinSet::new();
        let (answering, started) = tokio::sync::oneshot::channel::<()>();
        let mm = Arc::clone(&m);
        tasks.spawn(async move {
            let _ = answering.send(());
            // the answer is being computed when the stop comes: no await point before its count
            std::thread::sleep(Duration::from_millis(300));
            mm.count(
                &facts(NS, 1),
                Some(S3OperationId::GetObject),
                Stage::Served,
                200,
            );
        });
        // an idle keep-alive connection: it never ends by itself
        tasks.spawn(std::future::pending::<()>());
        started
            .await
            .expect("harness: the request is being answered");
        let t = Instant::now();
        let sealed = crate::serve::close(&mut tasks, Some(&m)).await;
        assert!(tasks.is_empty(), "every connection task was joined");
        (sealed, t.elapsed())
    });
    let ns = NamespaceId::from_bytes(NS).expect("ns");
    assert_eq!(
        summary(&sealed),
        vec![(ns, true, 1)],
        "PRESERVE: the request answered during the stop is in NS's final checkpoint"
    );
    assert!(
        took < Duration::from_secs(5),
        "PRESERVE: an idle connection does not hold the stop: {took:?}"
    );
    assert!(
        rt.block_on(crate::serve::close(
            &mut tokio::task::JoinSet::new(),
            Some(&m)
        ))
        .is_empty(),
        "final is sealed once"
    );
}

/// SEAM-25 INV-BIL-04 (the backstop): an add after the `final` seal reaches no checkpoint, so it is refused with a
/// WARN line carrying the dropped count, at node scope, with no bucket, principal or series value; nothing more is
/// sealed. PRESERVE: the same request before the seal is in the final checkpoint.
#[test]
fn inv_bil_04_an_add_after_the_final_seal_is_logged_never_lost_silently() {
    let d = scratch("late");
    let log = Arc::new(Capture::default());
    let f = facts(NS, 9);
    let (fin, after) = tracing::subscriber::with_default(Arc::clone(&log), || {
        tracing::callsite::rebuild_interest_cache();
        let m = LbMetering::open(assignment(), &d, None).expect("start");
        m.count(&f, Some(S3OperationId::GetObject), Stage::Served, 200);
        let fin = m.drain();
        let before = log.lines().len();
        m.count(&f, Some(S3OperationId::GetObject), Stage::Served, 200);
        m.count(&f, Some(S3OperationId::GetObject), Stage::Served, 200);
        assert!(m.cut(false, true).is_empty(), "nothing sealed after final");
        (fin, log.lines()[before..].to_vec())
    });
    let ns = NamespaceId::from_bytes(NS).expect("ns");
    assert_eq!(
        summary(&fin),
        vec![(ns, true, 1)],
        "PRESERVE: counted before the seal"
    );
    let warns: Vec<_> = after
        .iter()
        .filter(|l| l.contains("level=WARN") && l.contains("after the final checkpoint"))
        .collect();
    assert_eq!(warns.len(), 2, "DENY: each late add is logged: {after:#?}");
    for (i, w) in warns.iter().enumerate() {
        assert!(
            w.contains("scope=\"node\"")
                && w.contains("dropped=1;")
                && w.contains(&format!("dropped_total={};", i + 1)),
            "{w}"
        );
    }
    let bucket = f.bucket.expect("bucket");
    let principal = f.principal.expect("principal");
    for l in &after {
        for needle in [
            bucket.to_text(),
            hex(bucket.as_bytes()),
            principal.to_text(),
            hex(principal.as_bytes()),
            ns.to_text(),
        ] {
            assert!(!l.contains(&needle), "DENY an id in a late-add line: {l}");
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A test-only subscriber recording every event's level and fields on the thread it is the default of.
#[derive(Default)]
struct Capture(Mutex<Vec<String>>);

impl Capture {
    fn lines(&self) -> Vec<String> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

struct Fields(String);

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn core::fmt::Debug) {
        self.0.push_str(&format!("{}={v:?};", f.name()));
    }
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::TRACE)
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        let mut f = Fields(format!("level={};", e.metadata().level()));
        e.record(&mut f);
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(f.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

// ---- S4.20 slice 1: the appender (`metering.append`) ----------------------------------------------------------------

use super::append::{AppendError, AppendFuture, MeterSink};
use nv_stx_metadata::lb_adapter::{AppendMeterCheckpoint, AppendMeterCheckpointResult};

/// A scripted sink: answers in order (an empty script fails as a lost session), and records every request it got.
#[derive(Default)]
struct Sink {
    answers: Mutex<std::collections::VecDeque<Result<AppendMeterCheckpointResult, AppendError>>>,
    seen: Mutex<Vec<AppendMeterCheckpoint>>,
}

impl Sink {
    fn new(answers: Vec<Result<AppendMeterCheckpointResult, AppendError>>) -> Arc<Sink> {
        Arc::new(Sink {
            answers: Mutex::new(answers.into()),
            seen: Mutex::default(),
        })
    }

    fn seen(&self) -> Vec<AppendMeterCheckpoint> {
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl MeterSink for Sink {
    fn append<'a>(&'a self, req: &'a AppendMeterCheckpoint) -> AppendFuture<'a> {
        Box::pin(async move {
            self.seen
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(req.clone());
            self.answers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pop_front()
                .unwrap_or(Err(AppendError::Failed {
                    class: "lost",
                    code: None,
                }))
        })
    }
}

fn runtime(name: &'static str) -> tokio::runtime::Runtime {
    nv_stx_runtime::service::build_runtime(
        &nv_stx_runtime::service::RuntimeSpec::new(name)
            .with_worker_threads(core::num::NonZeroUsize::new(2).expect("2")),
    )
    .expect("runtime")
}

const COMMITTED: Result<AppendMeterCheckpointResult, AppendError> =
    Ok(AppendMeterCheckpointResult::Committed { commit_order: 5 });
const DUPLICATE: Result<AppendMeterCheckpointResult, AppendError> =
    Ok(AppendMeterCheckpointResult::Duplicate { commit_order: 5 });

/// One counted request in `ns`, then one periodic cut.
fn count_and_cut(m: &LbMetering, ns: [u8; 16]) -> Vec<SealedCheckpoint> {
    m.count(
        &facts(ns, 1),
        Some(S3OperationId::GetObject),
        Stage::Served,
        200,
    );
    m.cut(false, true)
}

/// S4.20 (SEAM-25 INV-BIL-31, §3.9 rule 1): with the appender, a sealed checkpoint stays pending until its append
/// returns `Committed`, or `Duplicate` (a resend whose first answer was lost), and only then is acknowledged. The
/// request carries the sealed bytes unchanged and the producer's own id, kind 1, index and packed epoch.
#[test]
fn s420_append_acknowledges_on_committed_and_on_duplicate() {
    let d = scratch("ack");
    let rt = runtime("lb-append-ack");
    let m = Arc::new(LbMetering::open(assignment(), &d, None).expect("start"));
    let sink = Sink::new(vec![COMMITTED, DUPLICATE]);
    assert!(m.attach_manual(sink.clone(), rt.handle().clone()));
    let ns = NamespaceId::from_bytes(NS).expect("ns");
    let first = count_and_cut(&m, NS);
    assert_eq!(m.set().unappended(ns).len(), 1, "pending until appended");
    let f = rt.block_on(m.flush());
    assert_eq!((f.committed, f.duplicate, f.kept), (1, 0, 0));
    assert!(
        m.set().unappended(ns).is_empty(),
        "acknowledged on Committed"
    );
    let second = count_and_cut(&m, NS);
    let f = rt.block_on(m.flush());
    assert_eq!((f.committed, f.duplicate, f.kept), (0, 1, 0));
    assert!(
        m.set().unappended(ns).is_empty(),
        "acknowledged on Duplicate"
    );
    let seen = sink.seen();
    assert_eq!(seen.len(), 2);
    let p = m.set().producer();
    for (req, sealed) in seen.iter().zip([&first[0], &second[0]]) {
        assert_eq!(req.namespace, ns);
        assert_eq!(req.producer_id, p.id);
        assert_eq!(
            (req.producer_kind, req.producer_index),
            (1, assignment().producer_index)
        );
        assert_eq!(req.boot_epoch, pack_epoch(p.epoch));
        assert_eq!(req.seq, sealed.seq);
        assert_eq!(req.parts, sealed.parts, "the sealed bytes, unchanged");
    }
    assert_eq!((seen[0].seq, seen[1].seq), (1, 2));
}

/// S4.20 (SEAM-25 INV-BIL-31): a transport failure or a 503-class answer keeps the checkpoint byte for byte, and the
/// namespace stops there (its later checkpoint is not sent before it); the next flush resends the identical bytes, in
/// order, and both are acknowledged once committed.
#[test]
fn s420_append_keeps_the_checkpoint_on_a_transport_or_503_failure() {
    let d = scratch("kept");
    let rt = runtime("lb-append-kept");
    let m = Arc::new(LbMetering::open(assignment(), &d, None).expect("start"));
    let sink = Sink::new(vec![
        Err(AppendError::Failed {
            class: "lost",
            code: None,
        }),
        Err(AppendError::Failed {
            class: "peer",
            code: Some(nv_stx_errors::err::ERR_DEPENDENCY_UNAVAILABLE),
        }),
        COMMITTED,
        COMMITTED,
    ]);
    assert!(m.attach_manual(sink.clone(), rt.handle().clone()));
    let ns = NamespaceId::from_bytes(NS).expect("ns");
    let one = count_and_cut(&m, NS);
    let two = count_and_cut(&m, NS);
    let f = rt.block_on(m.flush());
    assert_eq!((f.committed, f.kept), (0, 1), "transport lost: kept");
    let f = rt.block_on(m.flush());
    assert_eq!((f.committed, f.kept), (0, 1), "503: kept");
    let pending: Vec<_> = m.set().unappended(ns);
    assert_eq!(pending.len(), 2, "both kept");
    assert_eq!(pending[0].parts, one[0].parts, "byte for byte");
    assert_eq!(pending[1].parts, two[0].parts, "byte for byte");
    let f = rt.block_on(m.flush());
    assert_eq!((f.committed, f.kept), (2, 0));
    assert!(m.set().unappended(ns).is_empty());
    let seqs: Vec<u64> = sink.seen().iter().map(|r| r.seq).collect();
    assert_eq!(
        seqs,
        vec![1, 1, 1, 2],
        "the namespace stops at its oldest; seq 2 never goes before seq 1"
    );
    let resent = sink.seen();
    assert_eq!(
        resent[0].parts, resent[2].parts,
        "a resend is the same bytes"
    );
}

/// S4.20 (ruling Q7, SEAM-25 INV-BIL-30): `BIL_EVIDENCE_REJECTED` never succeeds on resend, so the checkpoint is
/// discarded with an ERROR line (namespace, seq, code) and the next one goes out. DENY: a request over one frame
/// (OD-RPC-19 (a)) is kept unsent with an ERROR line and stops its namespace, never split; another namespace still
/// appends.
#[test]
fn s420_append_discards_on_evidence_rejected_and_keeps_over_frame() {
    let d = scratch("rejected");
    let rt = runtime("lb-append-rejected");
    let log = Arc::new(Capture::default());
    let m = Arc::new(LbMetering::open(assignment(), &d, None).expect("start"));
    let sink = Sink::new(vec![
        Err(AppendError::Rejected(
            nv_stx_errors::bil::BIL_EVIDENCE_REJECTED,
        )),
        COMMITTED,
        Err(AppendError::OverFrame),
        COMMITTED,
    ]);
    assert!(m.attach_manual(sink.clone(), rt.handle().clone()));
    let (ns, ns_b) = (
        NamespaceId::from_bytes(NS).expect("ns"),
        NamespaceId::from_bytes(NS_B).expect("ns"),
    );
    count_and_cut(&m, NS);
    count_and_cut(&m, NS);
    let f = tracing::subscriber::with_default(Arc::clone(&log), || {
        tracing::callsite::rebuild_interest_cache();
        rt.block_on(m.flush())
    });
    assert_eq!((f.rejected, f.committed, f.kept), (1, 1, 0));
    assert!(
        m.set().unappended(ns).is_empty(),
        "seq 1 discarded, seq 2 acknowledged"
    );
    let lines = log.lines();
    let rejected: Vec<_> = lines
        .iter()
        .filter(|l| l.contains("rejected as evidence"))
        .collect();
    assert_eq!(rejected.len(), 1, "{lines:#?}");
    for want in [
        "level=ERROR",
        "seq=1",
        "BIL_EVIDENCE_REJECTED",
        &ns.to_text(),
    ] {
        assert!(rejected[0].contains(want), "{want}: {}", rejected[0]);
    }
    // over one frame: kept, ERROR, the namespace stops; NS_B still appends
    count_and_cut(&m, NS);
    count_and_cut(&m, NS_B);
    let log = Arc::new(Capture::default());
    let f = tracing::subscriber::with_default(Arc::clone(&log), || {
        tracing::callsite::rebuild_interest_cache();
        rt.block_on(m.flush())
    });
    assert_eq!((f.committed, f.kept), (1, 1));
    assert_eq!(m.set().unappended(ns).len(), 1, "kept unsent, never split");
    assert!(m.set().unappended(ns_b).is_empty());
    assert!(
        log.lines()
            .iter()
            .any(|l| l.contains("level=ERROR") && l.contains("exceeds one frame")),
        "{:#?}",
        log.lines()
    );
}

/// S4.20 (`metering.append = false`, the default): B1 exactly as before: no appender, every sealed checkpoint is
/// released unappended at its cut, the state stays `Normal`, a flush sends nothing, and the seal line says
/// `inspected-not-appended`.
#[test]
fn s420_append_off_is_b1() {
    let d = scratch("off");
    let rt = runtime("lb-append-off");
    let log = Arc::new(Capture::default());
    let m = Arc::new(LbMetering::open(assignment(), &d, None).expect("start"));
    let ns = NamespaceId::from_bytes(NS).expect("ns");
    tracing::subscriber::with_default(Arc::clone(&log), || {
        tracing::callsite::rebuild_interest_cache();
        assert_eq!(count_and_cut(&m, NS).len(), 1);
    });
    assert!(!m.appends());
    assert!(m.set().unappended(ns).is_empty(), "released unappended");
    assert_eq!(
        m.set().state(ns),
        nv_stx_billing::producer::ProducerMeteringState::Normal
    );
    assert_eq!(
        rt.block_on(m.flush()),
        super::append::Flushed::default(),
        "nothing to send"
    );
    assert!(
        log.lines()
            .iter()
            .any(|l| l.contains("checkpoint sealed") && l.contains("inspected-not-appended")),
        "{:#?}",
        log.lines()
    );
}

/// S4.20 (SEAM-25 §3.9 rule 3): the orderly end seals `final` after every connection task, then flushes it within
/// its bound, so the `final` checkpoint is appended and acknowledged. And a cut kicks a flush by itself (the period
/// task's path): the sink sees the checkpoint without the test calling `flush`.
#[test]
fn s420_the_drain_flush_sends_the_final_checkpoint_and_a_cut_kicks_a_flush() {
    let d = scratch("drain");
    let rt = runtime("lb-append-drain");
    let m = Arc::new(LbMetering::open(assignment(), &d, None).expect("start"));
    let sink = Sink::new(vec![COMMITTED, COMMITTED]);
    assert!(m.attach(sink.clone(), rt.handle().clone()));
    let ns = NamespaceId::from_bytes(NS).expect("ns");
    count_and_cut(&m, NS);
    let t = Instant::now();
    while sink.seen().is_empty() || !m.set().unappended(ns).is_empty() {
        assert!(
            t.elapsed() < Duration::from_secs(10),
            "the kicked flush appended the checkpoint"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let fin = rt.block_on(crate::serve::close(
        &mut tokio::task::JoinSet::new(),
        Some(&m),
    ));
    assert_eq!(fin.len(), 1);
    assert!(fin[0].r#final);
    let seen = sink.seen();
    assert_eq!(seen.len(), 2, "the period checkpoint, then the final one");
    assert_eq!(seen[1].seq, fin[0].seq);
    assert_eq!(seen[1].parts, fin[0].parts);
    let Some(Body::Counter(c)) = decode(&seen[1].parts[0]).expect("decodes").body else {
        panic!("not a counter checkpoint");
    };
    assert!(c.r#final, "the final checkpoint went out");
    assert!(m.set().unappended(ns).is_empty(), "final acknowledged");
}
