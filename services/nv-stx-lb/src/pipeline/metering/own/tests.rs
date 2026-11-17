//! S4.21 5b-2b: the asker and the slot, in every build (the product's included), against a scripted producer source
//! (the C2 `OwnMeterProducer` answers) and a scripted checkpoint sink (the C2 `AppendMeterCheckpoint` answers). The
//! real-session halves (method 15 on the wire, the product wiring over a storage double) are in `meta/tests.rs` and
//! `pipeline/tests.rs` (bed harness).
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests"
)]

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Mutex;

use nv_stx_errors::{bil, md};
use nv_stx_metadata::lb_adapter::{AppendMeterCheckpoint, AppendMeterCheckpointResult};
use nv_stx_s3::op::S3OperationId;
use nv_stx_types::id::{NamespaceId, PrincipalId, ProducerId};
use tokio::time::Instant;

use super::super::append::{AppendError, AppendFuture, MeterSink};
use super::super::{LbMetering, MeterFacts};
use super::*;
use crate::pipeline::Stage;

/// Fast pacing for the tests: 10 ms doubling to 40 ms, watched every 5 ms, a lasting refusal 3 in a row over 30 ms.
const FAST: Timing = Timing {
    first: Duration::from_millis(10),
    max: Duration::from_millis(40),
    watch: Duration::from_millis(5),
    refusals: 3,
    refusal_span: Duration::from_millis(30),
};

fn answer(id: u8, index: u16) -> OwnMeterProducerAnswer {
    OwnMeterProducerAnswer {
        producer_id: ProducerId::from_bytes([id; 16]).unwrap(),
        producer_index: index,
        assignment_generation: core::num::NonZeroU64::new(1).unwrap(),
    }
}

/// The scripted `OwnMeterProducer`: each ask takes the next answer; with none left, `then` (`None`: never answers).
struct Source {
    script: Mutex<VecDeque<Result<OwnMeterProducerAnswer, AskError>>>,
    then: Option<Result<OwnMeterProducerAnswer, AskError>>,
    asked: Mutex<Vec<Instant>>,
}

impl Source {
    fn new(
        script: Vec<Result<OwnMeterProducerAnswer, AskError>>,
        then: Option<Result<OwnMeterProducerAnswer, AskError>>,
    ) -> Arc<Source> {
        Arc::new(Source {
            script: Mutex::new(script.into()),
            then,
            asked: Mutex::new(Vec::new()),
        })
    }

    fn asked(&self) -> Vec<Instant> {
        self.asked.lock().unwrap().clone()
    }
}

impl ProducerSource for Source {
    fn ask(&self) -> AskFuture<'_> {
        self.asked.lock().unwrap().push(Instant::now());
        let next = self.script.lock().unwrap().pop_front().or(self.then);
        Box::pin(async move {
            match next {
                Some(r) => r,
                None => std::future::pending().await,
            }
        })
    }
}

/// The scripted `AppendMeterCheckpoint`: every request recorded as (producer, index); a refused producer is answered
/// `BIL_EVIDENCE_REJECTED`, any other `Committed`.
#[derive(Default)]
struct Sink {
    seen: Mutex<Vec<(ProducerId, u16)>>,
    refused: Mutex<Vec<ProducerId>>,
}

impl MeterSink for Sink {
    fn append<'a>(&'a self, req: &'a AppendMeterCheckpoint) -> AppendFuture<'a> {
        let mut seen = self.seen.lock().unwrap();
        seen.push((req.producer_id, req.producer_index));
        let order = u64::try_from(seen.len()).unwrap();
        let refused = self.refused.lock().unwrap().contains(&req.producer_id);
        Box::pin(async move {
            if refused {
                Err(AppendError::Rejected(bil::BIL_EVIDENCE_REJECTED))
            } else {
                Ok(AppendMeterCheckpointResult::Committed {
                    commit_order: order,
                })
            }
        })
    }
}

fn state_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nvstx-lb-own-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// The producer of an answer as the product's [`start`] builds it, with the appender driven by the test (no period
/// task: the test cuts and flushes itself).
fn maker(dir: PathBuf, sink: Arc<Sink>) -> Make {
    let on = tokio::runtime::Handle::current();
    Box::new(move |a: &OwnMeterProducerAnswer| {
        let m = Arc::new(LbMetering::open_assigned(
            a.producer_id,
            a.producer_index,
            &dir,
            None,
        )?);
        let sink: Arc<dyn MeterSink> = Arc::clone(&sink) as Arc<dyn MeterSink>;
        assert!(m.attach_manual(sink, on.clone()));
        Ok(m)
    })
}

/// [`maker`] with `metering.append` off (the S4.20 gate's default): no appender.
fn maker_no_append(dir: PathBuf) -> Make {
    Box::new(move |a: &OwnMeterProducerAnswer| {
        Ok(Arc::new(LbMetering::open_assigned(
            a.producer_id,
            a.producer_index,
            &dir,
            None,
        )?))
    })
}

/// One counted request (an authenticated 200 GetObject) of namespace 0x21.
fn count_one(m: &LbMetering) {
    m.count(
        &MeterFacts {
            namespace: Some(NamespaceId::from_bytes([0x21; 16]).unwrap()),
            principal: Some(PrincipalId::from_bytes([0x31; 16]).unwrap()),
            bucket: None,
        },
        Some(S3OperationId::GetObject),
        Stage::Served,
        200,
    );
}

/// Counts one request, cuts and flushes `m`: what the sink answered.
async fn one_checkpoint(m: &LbMetering) -> super::super::append::Flushed {
    count_one(m);
    assert_eq!(m.cut(false, true).len(), 1, "harness: one checkpoint");
    m.flush().await
}

/// Waits (bounded, 5 s) until `cond` holds.
async fn until(what: &str, mut cond: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(5);
    while !cond() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

fn gaps(t: &[Instant]) -> Vec<Duration> {
    t.windows(2).map(|w| w[1] - w[0]).collect()
}

#[test]
fn the_product_backoff_is_one_second_doubling_to_thirty() {
    let mut b = Backoff::new(Timing::PRODUCT);
    let got: Vec<u64> = (0..8).map(|_| b.next().as_secs()).collect();
    assert_eq!(got, [1, 2, 4, 8, 16, 30, 30, 30]);
    b.reset();
    assert_eq!(b.next(), Duration::from_secs(1));
    assert_eq!(Timing::PRODUCT.refusals, 3);
    assert_eq!(Timing::PRODUCT.refusal_span, Duration::from_secs(10));
}

/// DENY (fail closed): storage never answers, or keeps answering `BIL_EVIDENCE_REJECTED` (the lb is not assigned yet)
/// or a transient failure: no producer is installed, so nothing is counted, and the slot answers at once (no request
/// waits on it). The asks back off from 10 ms, doubling, to the 40 ms cap.
#[test]
fn no_answer_means_no_metering_and_nothing_waits() {
    crate::session::harness::rt().block_on(async {
        // never answered at all
        let silent = Source::new(Vec::new(), None);
        let slot = MeterSlot::default();
        let sink = Arc::new(Sink::default());
        let task = tokio::spawn(run(
            Arc::clone(&silent) as Arc<dyn ProducerSource>,
            slot.clone(),
            maker(state_dir("silent"), Arc::clone(&sink)),
            FAST,
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(slot.get().is_none(), "no producer before an answer");
        assert_eq!(silent.asked().len(), 1, "the one ask is still pending");
        task.abort();

        // refused, then a transient failure, forever
        let refusing = Source::new(
            vec![Err(AskError::NotAssigned)],
            Some(Err(AskError::Failed {
                class: "lost",
                code: None,
            })),
        );
        let slot = MeterSlot::default();
        let task = tokio::spawn(run(
            Arc::clone(&refusing) as Arc<dyn ProducerSource>,
            slot.clone(),
            maker(state_dir("refusing"), Arc::clone(&sink)),
            FAST,
        ));
        until("five asks", || refusing.asked().len() >= 5).await;
        assert!(slot.get().is_none(), "still no producer");
        assert!(sink.seen.lock().unwrap().is_empty(), "nothing appended");
        let g = gaps(&refusing.asked());
        for (i, want) in [10u64, 20, 40, 40].into_iter().enumerate() {
            assert!(
                g[i] >= Duration::from_millis(want),
                "ask {} after {:?}, want at least {want} ms",
                i + 1,
                g[i]
            );
        }
        task.abort();
    });
}

/// ALLOW: method 15 refused `BIL_EVIDENCE_REJECTED` twice and failed once, then answered: from the answer on the
/// producer is installed with the answered `producer_id` and `producer_index` (kind `LbRelay`), and its checkpoints
/// go out with them.
#[test]
fn refused_then_answered_starts_metering_with_the_answered_producer() {
    crate::session::harness::rt().block_on(async {
        let a = answer(0x5E, 3);
        let source = Source::new(
            vec![
                Err(AskError::NotAssigned),
                Err(AskError::NotAssigned),
                Err(AskError::Failed {
                    class: "peer",
                    // CP-019's answer while two first asks still race on the record
                    code: Some(md::MD_CONFLICT),
                }),
                Ok(a),
            ],
            None,
        );
        let slot = MeterSlot::default();
        let sink = Arc::new(Sink::default());
        let task = tokio::spawn(run(
            Arc::clone(&source) as Arc<dyn ProducerSource>,
            slot.clone(),
            maker(state_dir("answered"), Arc::clone(&sink)),
            FAST,
        ));
        until("the producer", || slot.get().is_some()).await;
        assert_eq!(source.asked().len(), 4);
        let m = slot.get().unwrap();
        assert_eq!(m.producer_id(), a.producer_id);
        assert!(m.appends(), "the product producer appends");
        let f = one_checkpoint(&m).await;
        assert_eq!((f.committed, f.rejected, f.kept), (1, 0, 0));
        assert_eq!(*sink.seen.lock().unwrap(), vec![(a.producer_id, 3)]);
        task.abort();
    });
}

/// Pilot review MED (q134): a storage that does not serve method 15 (bit 14 not negotiated on its session, or
/// `ERR_FEATURE_DISABLED`) is that session's answer only, since the asks rotate over the META sessions (a rolling
/// upgrade). DENY: while every ask reaches such a storage, no producer is installed, nothing is counted, and the asker
/// keeps asking at the backoff cap (it never ends while the slot is open). ALLOW: first ask unavailable, a later ask
/// answered: metering starts with the answered producer.
#[test]
fn a_storage_without_method_14_is_one_sessions_answer_and_metering_starts_later() {
    crate::session::harness::rt().block_on(async {
        // every ask unavailable: no producer, still asking, at the cap
        let none = Source::new(
            Vec::new(),
            Some(Err(AskError::Unavailable("not negotiated"))),
        );
        let slot = MeterSlot::default();
        let task = tokio::spawn(run(
            Arc::clone(&none) as Arc<dyn ProducerSource>,
            slot.clone(),
            maker(state_dir("unavail-all"), Arc::new(Sink::default())),
            FAST,
        ));
        until("three asks", || none.asked().len() >= 3).await;
        assert!(
            !task.is_finished(),
            "the asker never gives up while the slot is open"
        );
        assert!(slot.get().is_none(), "no producer");
        for g in gaps(&none.asked()) {
            assert!(g >= FAST.max, "asked again at the cap, after {g:?}");
        }
        // the slot closes (the orderly end): the asker ends at its next ask
        let _ = slot.close();
        until("the asker's end", || task.is_finished()).await;

        // unavailable on the first session, answered on a later one
        let a = answer(0x5E, 2);
        let source = Source::new(
            vec![
                Err(AskError::Unavailable("not negotiated")),
                Err(AskError::Unavailable(
                    "storage answered ERR_FEATURE_DISABLED",
                )),
                Ok(a),
            ],
            None,
        );
        let slot = MeterSlot::default();
        let sink = Arc::new(Sink::default());
        let task = tokio::spawn(run(
            Arc::clone(&source) as Arc<dyn ProducerSource>,
            slot.clone(),
            maker(state_dir("unavail-then"), Arc::clone(&sink)),
            FAST,
        ));
        until("the producer", || slot.get().is_some()).await;
        assert_eq!(source.asked().len(), 3);
        let m = slot.get().unwrap();
        assert_eq!(m.producer_id(), a.producer_id);
        let f = one_checkpoint(&m).await;
        assert_eq!(f.committed, 1);
        assert_eq!(*sink.seen.lock().unwrap(), vec![(a.producer_id, 2)]);
        task.abort();
    });
}

/// The 5b-2a review's MED: the installed producer's appends are refused `BIL_EVIDENCE_REJECTED` three times over more
/// than the refusal span (its id was superseded by a racing storage node): the asker asks again, gets another id and
/// installs it, and the next checkpoint goes out with the new id.
#[test]
fn lasting_append_refusals_reask_and_switch_to_the_new_producer() {
    crate::session::harness::rt().block_on(async {
        let (old, new) = (answer(0x61, 0), answer(0x62, 0));
        let source = Source::new(vec![Ok(old)], Some(Ok(new)));
        let slot = MeterSlot::default();
        let sink = Arc::new(Sink::default());
        sink.refused.lock().unwrap().push(old.producer_id);
        let task = tokio::spawn(run(
            Arc::clone(&source) as Arc<dyn ProducerSource>,
            slot.clone(),
            maker(state_dir("switch"), Arc::clone(&sink)),
            FAST,
        ));
        until("the first producer", || slot.get().is_some()).await;
        let first = slot.get().unwrap();
        assert_eq!(first.producer_id(), old.producer_id);
        for _ in 0..3 {
            let f = one_checkpoint(&first).await;
            assert_eq!(f.rejected, 1, "refused as evidence");
            tokio::time::sleep(Duration::from_millis(16)).await;
        }
        assert!(first.refused_long(FAST.refusals, FAST.refusal_span));
        until("the new producer", || {
            slot.get()
                .is_some_and(|m| m.producer_id() == new.producer_id)
        })
        .await;
        assert_eq!(source.asked().len(), 2, "asked once more");
        drop(first);
        let second = slot.get().unwrap();
        let f = one_checkpoint(&second).await;
        assert_eq!((f.committed, f.rejected), (1, 0));
        let seen = sink.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 4);
        assert!(seen[..3].iter().all(|s| *s == (old.producer_id, 0)));
        assert_eq!(seen[3], (new.producer_id, 0), "the appends switched");
        task.abort();
    });
}

/// The re-ask answers the same id: the running producer is kept (the same instance, its appends retried each cut),
/// and the next re-ask waits for the backoff.
#[test]
fn a_reask_answering_the_same_producer_keeps_it() {
    crate::session::harness::rt().block_on(async {
        let a = answer(0x63, 1);
        let source = Source::new(vec![Ok(a), Ok(a)], None);
        let slot = MeterSlot::default();
        let sink = Arc::new(Sink::default());
        sink.refused.lock().unwrap().push(a.producer_id);
        let task = tokio::spawn(run(
            Arc::clone(&source) as Arc<dyn ProducerSource>,
            slot.clone(),
            maker(state_dir("same"), Arc::clone(&sink)),
            FAST,
        ));
        until("the producer", || slot.get().is_some()).await;
        let first = slot.get().unwrap();
        for _ in 0..3 {
            one_checkpoint(&first).await;
            tokio::time::sleep(Duration::from_millis(16)).await;
        }
        until("the re-ask", || source.asked().len() >= 2).await;
        // the backoff after the same answer, then the watch, then the third ask (which never answers)
        until("the third ask", || source.asked().len() >= 3).await;
        let t = source.asked();
        assert!(
            t[2] - t[1] >= FAST.first,
            "the next re-ask waits for the backoff"
        );
        assert!(
            Arc::ptr_eq(&first, &slot.get().unwrap()),
            "the same producer is kept"
        );
        task.abort();
    });
}

/// A run of refusals inside the span, or one broken by an accepted append, is not a lasting refusal.
#[test]
fn refusals_inside_the_span_or_broken_by_a_commit_do_not_reask() {
    crate::session::harness::rt().block_on(async {
        let sink = Arc::new(Sink::default());
        let a = answer(0x64, 0);
        sink.refused.lock().unwrap().push(a.producer_id);
        let m = maker(state_dir("span"), Arc::clone(&sink))(&a).unwrap();
        assert!(!m.refused_long(3, Duration::ZERO), "none yet");
        for _ in 0..3 {
            one_checkpoint(&m).await;
        }
        assert!(m.refused_long(3, Duration::ZERO));
        assert!(!m.refused_long(4, Duration::ZERO), "only three");
        assert!(
            !m.refused_long(3, Timing::PRODUCT.refusal_span),
            "three within the product's 10 s span"
        );
        sink.refused.lock().unwrap().clear();
        one_checkpoint(&m).await;
        assert!(!m.refused_long(1, Duration::ZERO), "a commit ends the run");
    });
}

/// The slot: a closed slot takes no producer (the orderly end), and `close` hands back the current one.
#[test]
fn a_closed_slot_takes_no_producer() {
    crate::session::harness::rt().block_on(async {
        let sink = Arc::new(Sink::default());
        let make = maker(state_dir("slot"), sink);
        let slot = MeterSlot::default();
        assert!(slot.get().is_none());
        let m = make(&answer(0x65, 0)).unwrap();
        assert!(slot.install(Arc::clone(&m)).unwrap().is_none());
        let closed = slot.close().unwrap();
        assert!(Arc::ptr_eq(&closed, &m));
        assert!(slot.is_closed());
        let other = make(&answer(0x66, 0)).unwrap();
        assert!(slot.install(other).is_err(), "refused after close");
        assert!(Arc::ptr_eq(&slot.get().unwrap(), &m));
    });
}

/// The S4.20 gate (XO, 17 November 2026; `metering.append` off, the default): the answered producer is installed and
/// counts, its checkpoints are sealed and discarded (owner ruling B1), and with nothing appended there is nothing to
/// refuse: the asker ends after the install and never asks again.
#[test]
fn with_append_off_the_producer_counts_and_the_asker_ends() {
    crate::session::harness::rt().block_on(async {
        let a = answer(0x67, 5);
        let source = Source::new(
            vec![Err(AskError::NotAssigned), Ok(a)],
            Some(Ok(answer(0x68, 0))),
        );
        let slot = MeterSlot::default();
        let task = tokio::spawn(run(
            Arc::clone(&source) as Arc<dyn ProducerSource>,
            slot.clone(),
            maker_no_append(state_dir("off")),
            FAST,
        ));
        until("the asker's end", || task.is_finished()).await;
        let m = slot.get().expect("installed");
        assert_eq!(m.producer_id(), a.producer_id);
        assert!(!m.appends());
        count_one(&m);
        let sealed = m.cut(false, true);
        assert_eq!(sealed.len(), 1, "counted");
        assert!(
            m.set()
                .unappended(NamespaceId::from_bytes([0x21; 16]).unwrap())
                .is_empty(),
            "discarded unappended (B1)"
        );
        assert_eq!(m.flush().await, super::super::append::Flushed::default());
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(source.asked().len(), 2, "never asked again");
    });
}
