#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use crate::pipeline::health::NotReadyReason;
use crate::pipeline::stage::{DEFAULT_RESPAWN, NO_RESPAWN};
use std::time::Duration;

/// A planned window: which stream, its index, how long its read takes (paused clock), and whether its verify fails.
#[derive(Clone, Copy, Debug)]
struct TW {
    stream: u64,
    i: u64,
    delay_ms: u64,
    bad: bool,
}

type Log = Arc<Mutex<Vec<String>>>;

/// The pin: records when it is dropped. The pin numbered [`BOOM_PIN`] panics after recording (its log lock is released
/// first, so the panic poisons nothing).
struct Pin(Log, u64);
impl Drop for Pin {
    fn drop(&mut self) {
        self.0.lock().unwrap().push(format!("pin{}", self.1));
        if self.1 == BOOM_PIN {
            panic!("the pin's release panicked (test)");
        }
    }
}

/// A pin whose release panics. The emitter drops a pin when its stream ended with nothing in flight, so this kills the
/// emitter task (`deny_the_emitter_dying_ends_every_stream_even_with_a_full_channel`).
const BOOM_PIN: u64 = 999;

/// The failure the test paths end a lost stream with (`start_read_path`'s `lost`).
const LOST: &str = "LOST";

/// The stage whose function panics in a [`boom_path`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Boom {
    Read,
    Verify,
    Decode,
}

/// A good window of `stream`, number `i`, whose read takes `delay_ms`.
fn tw(stream: u64, i: u64, delay_ms: u64) -> TW {
    TW {
        stream,
        i,
        delay_ms,
        bad: false,
    }
}

fn cfg(max_streams: usize, readahead: usize) -> ReadConfig {
    ReadConfig {
        read_workers: 4,
        verify_workers: 3,
        decode_workers: 2,
        depth: 8,
        max_streams,
        readahead,
        // the #642 tests run on stages whose dead workers stay dead (the at-cap path); respawn has its own tests
        respawn: NO_RESPAWN,
    }
}

fn hundred(_: &TW) -> u64 {
    100
}

fn hundred_u(_: &u64) -> u64 {
    100
}

type Path = ReadPath<Pin, TW, u64, &'static str>;

fn path(c: ReadConfig, log: &Log) -> Path {
    boom_path(c, log, None)
}

/// A path whose `boom` stage function panics on window (stream, i), after the window's read delay.
fn boom_path(c: ReadConfig, log: &Log, boom: Option<(Boom, u64, u64)>) -> Path {
    let (l1, l2) = (log.clone(), log.clone());
    let hits = move |at: Boom, w: &TW| boom == Some((at, w.stream, w.i));
    start_read_path(
        c,
        hundred,
        hundred,
        hundred_u,
        move |w: TW| {
            let l = l1.clone();
            async move {
                l.lock().unwrap().push(format!("read{}.{}", w.stream, w.i));
                tokio::time::sleep(Duration::from_millis(w.delay_ms)).await;
                if hits(Boom::Read, &w) {
                    panic!("the read stage function panicked (test)");
                }
                Ok::<TW, &'static str>(w)
            }
        },
        move |w: TW| async move {
            if hits(Boom::Verify, &w) {
                panic!("the verify stage function panicked (test)");
            }
            if w.bad { Err("CRC") } else { Ok(w) }
        },
        move |w: TW| {
            let l = l2.clone();
            async move {
                if hits(Boom::Decode, &w) {
                    panic!("the decode stage function panicked (test)");
                }
                l.lock()
                    .unwrap()
                    .push(format!("decoded{}.{}", w.stream, w.i));
                Ok(w.stream * 1000 + w.i)
            }
        },
        || LOST,
    )
}

fn pos(log: &Log, e: &str) -> Option<usize> {
    log.lock().unwrap().iter().position(|x| x == e)
}

async fn collect(s: &mut ReadStream<Pin, TW, u64, &'static str>) -> Vec<Result<u64, &'static str>> {
    let mut v = Vec::new();
    while let Some(x) = s.recv().await {
        v.push(x);
    }
    v
}

/// (a) PRESERVE: two concurrent streams whose windows finish out of order each receive their own windows, in submission
/// order, with the right values.
#[tokio::test(start_paused = true)]
async fn two_streams_receive_their_windows_in_order() {
    let log: Log = Arc::default();
    let p = path(cfg(4, 4), &log);
    let mut a = p.open(Pin(log.clone(), 1)).unwrap();
    let mut b = p.open(Pin(log.clone(), 2)).unwrap();
    let ta = tokio::spawn(async move {
        let mut out = Vec::new();
        for i in 0..12u64 {
            // later windows of a group finish first: completion order differs from submission order
            let delay_ms = (11 - i % 4) * 3;
            a.submit(
                TW {
                    stream: 1,
                    i,
                    delay_ms,
                    bad: false,
                },
                i == 11,
            )
            .await
            .unwrap();
            if i % 4 == 3 {
                while out.len() < usize::try_from(i + 1).unwrap() {
                    out.push(a.recv().await.unwrap());
                }
            }
        }
        assert!(a.recv().await.is_none(), "nothing after the last window");
        out
    });
    let tb = tokio::spawn(async move {
        let mut out = Vec::new();
        for i in 0..6u64 {
            b.submit(
                TW {
                    stream: 2,
                    i,
                    delay_ms: (6 - i) * 2,
                    bad: false,
                },
                i == 5,
            )
            .await
            .unwrap();
            // readahead 4: take a window back before the fifth submit, or that submit waits forever for a credit
            if i >= 3 {
                out.push(b.recv().await.unwrap());
            }
        }
        out.extend(collect(&mut b).await);
        out
    });
    // bounded: if the emitter stopped (a window filed out of order trips the ring's assertion), the streams would wait
    // forever; under the paused clock the timeout fires once every task is idle, so that is a red test, not a hang
    let joined = tokio::time::timeout(Duration::from_secs(60), async {
        (ta.await.unwrap(), tb.await.unwrap())
    })
    .await;
    let (ra, rb) = joined.expect("both streams completed (the emitter kept running)");
    assert_eq!(ra, (0..12).map(|i| Ok(1000 + i)).collect::<Vec<_>>());
    assert_eq!(rb, (0..6).map(|i| Ok(2000 + i)).collect::<Vec<_>>());
}

/// (b) DENY, INV-IO-12 and R7: a window whose verify fails is never emitted, the stream ends with the failure, and no
/// later window is emitted (no splice). PRESERVE: the other stream completes intact.
#[tokio::test(start_paused = true)]
async fn a_failed_verify_ends_its_stream_and_spares_the_other() {
    let log: Log = Arc::default();
    let p = path(cfg(4, 8), &log);
    let mut a = p.open(Pin(log.clone(), 1)).unwrap();
    let mut b = p.open(Pin(log.clone(), 2)).unwrap();
    for i in 0..8u64 {
        a.submit(
            TW {
                stream: 1,
                i,
                delay_ms: 1,
                bad: i == 3,
            },
            i == 7,
        )
        .await
        .unwrap();
        b.submit(
            TW {
                stream: 2,
                i,
                delay_ms: 1,
                bad: false,
            },
            i == 7,
        )
        .await
        .unwrap();
    }
    let ra = collect(&mut a).await;
    assert_eq!(ra, vec![Ok(1000), Ok(1001), Ok(1002), Err("CRC")]);
    assert_eq!(
        collect(&mut b).await,
        (0..8).map(|i| Ok(2000 + i)).collect::<Vec<_>>()
    );
}

/// (c) The pin is dropped only after every submitted window has drained, also when the stream failed while later
/// windows were still in the stages.
#[tokio::test(start_paused = true)]
async fn the_pin_outlives_every_window_in_flight() {
    let log: Log = Arc::default();
    let p = path(cfg(2, 8), &log);
    let mut a = p.open(Pin(log.clone(), 1)).unwrap();
    for i in 0..6u64 {
        // window 0 fails at once; windows 1..6 are still being read for a long time
        let delay_ms = if i == 0 { 0 } else { 500 };
        a.submit(
            TW {
                stream: 1,
                i,
                delay_ms,
                bad: i == 0,
            },
            i == 5,
        )
        .await
        .unwrap();
    }
    assert_eq!(a.recv().await, Some(Err("CRC")));
    assert_eq!(a.recv().await, None);
    // four read workers, five 500 ms windows: the last finishes at about 1 s; wait well past it
    tokio::time::sleep(Duration::from_millis(3000)).await;
    let pin_at = pos(&log, "pin1").expect("the pin was released after the drain");
    // windows 1..4 were taken by the four workers before the failure; a window taken after it is never read
    // (`deny_a_dead_streams_queued_window_is_never_read`), so every window that was read drained before the pin went
    assert_read_windows_drained_before_pin(&log, 1, &[0], pin_at);
    for i in 1..5u64 {
        assert!(
            pos(&log, &format!("read1.{i}")).is_some(),
            "window {i} was read"
        );
    }
    drop(a);
}

/// Every window of `stream` that was read (except the `failed` ones, which never reach decode) was decoded before the
/// pin was released at `pin_at`, and no read started after it.
fn assert_read_windows_drained_before_pin(log: &Log, stream: u64, failed: &[u64], pin_at: usize) {
    let prefix = format!("read{stream}.");
    let read: Vec<(usize, u64)> = log
        .lock()
        .unwrap()
        .iter()
        .enumerate()
        .filter_map(|(at, e)| Some((at, e.strip_prefix(&prefix)?.parse().ok()?)))
        .collect();
    for (at, i) in read {
        assert!(
            at < pin_at,
            "window {i} was read after the pin was released"
        );
        if failed.contains(&i) {
            continue;
        }
        let d = pos(log, &format!("decoded{stream}.{i}")).expect("every window read drained");
        assert!(
            d < pin_at,
            "window {i} was still in flight when the pin was released"
        );
    }
}

/// (d) Backpressure: `readahead` bounds what a stream has outstanding (the next submit waits until the consumer takes
/// one), and `open` is refused when every slot is in use and succeeds once one frees.
#[tokio::test(start_paused = true)]
async fn readahead_and_slots_bound_the_path() {
    let log: Log = Arc::default();
    let p = path(cfg(1, 2), &log);
    let mut a = p.open(Pin(log.clone(), 1)).unwrap();
    assert_eq!(
        p.open(Pin(log.clone(), 9)).unwrap_err(),
        ReadRefused::Backpressure
    );
    a.submit(
        TW {
            stream: 1,
            i: 0,
            delay_ms: 1,
            bad: false,
        },
        false,
    )
    .await
    .unwrap();
    a.submit(
        TW {
            stream: 1,
            i: 1,
            delay_ms: 1,
            bad: false,
        },
        false,
    )
    .await
    .unwrap();
    // a third submit waits for a credit until the consumer takes a window
    let third = tokio::time::timeout(
        Duration::from_millis(100),
        a.submit(
            TW {
                stream: 1,
                i: 2,
                delay_ms: 1,
                bad: false,
            },
            true,
        ),
    )
    .await;
    assert!(
        third.is_err(),
        "the third window was accepted with two outstanding"
    );
    assert_eq!(a.recv().await, Some(Ok(1000)));
    a.submit(
        TW {
            stream: 1,
            i: 2,
            delay_ms: 1,
            bad: false,
        },
        true,
    )
    .await
    .unwrap();
    assert_eq!(collect(&mut a).await, vec![Ok(1001), Ok(1002)]);
    drop(a);
    assert!(
        p.open(Pin(log.clone(), 2)).is_ok(),
        "the freed slot is reused"
    );
}

/// (e) Cancellation: dropping a stream mid-way discards its windows, and its pin is released once they drained; the slot
/// then serves a new stream.
#[tokio::test(start_paused = true)]
async fn a_dropped_stream_is_cancelled_and_drains() {
    let log: Log = Arc::default();
    let p = path(cfg(1, 4), &log);
    let mut a = p.open(Pin(log.clone(), 1)).unwrap();
    for i in 0..4u64 {
        a.submit(
            TW {
                stream: 1,
                i,
                delay_ms: 200,
                bad: false,
            },
            i == 3,
        )
        .await
        .unwrap();
    }
    // let the four read workers take the four windows, so all of them are being read when the handle drops (a window
    // the read stage takes only after the drop is never read: `deny_a_dead_streams_queued_window_is_never_read`)
    tokio::time::sleep(Duration::from_millis(1)).await;
    drop(a);
    assert!(
        pos(&log, "pin1").is_none(),
        "the pin went while windows were in flight"
    );
    assert_eq!(
        p.open(Pin(log.clone(), 2)).unwrap_err(),
        ReadRefused::Backpressure
    );
    tokio::time::sleep(Duration::from_millis(400)).await;
    let pin_at = pos(&log, "pin1").expect("released after the drain");
    for i in 0..4u64 {
        assert!(
            pos(&log, &format!("read1.{i}")).is_some(),
            "window {i} was read"
        );
    }
    assert_read_windows_drained_before_pin(&log, 1, &[], pin_at);
    assert!(p.open(Pin(log.clone(), 2)).is_ok());
}

/// DENY: a window still queued for the read stage when its stream has already ended (an earlier window failed) or its
/// handle was dropped is never read (in a GET, never granted a pool slot nor read from the store): it only passes on so
/// the emitter redeems it. Two read workers are held by stream 1's 100 ms reads, so stream 2's second window and stream
/// 3's only window reach the read stage after stream 2's failure was received and stream 3's handle dropped.
/// PRESERVE: stream 1 reads both its windows, stream 3's pin is released, and its slot opens again.
#[tokio::test(start_paused = true)]
async fn deny_a_dead_streams_queued_window_is_never_read() {
    let log: Log = Arc::default();
    let c = ReadConfig {
        read_workers: 2,
        verify_workers: 1,
        decode_workers: 1,
        depth: 8,
        max_streams: 3,
        readahead: 2,
        respawn: NO_RESPAWN,
    };
    let p = path(c, &log);
    let mut one = p.open(Pin(log.clone(), 1)).unwrap();
    let mut two = p.open(Pin(log.clone(), 2)).unwrap();
    let mut three = p.open(Pin(log.clone(), 3)).unwrap();
    // queue order 1.0, 2.0, 1.1, 2.1, 3.0: one worker holds 1.0, the other fails 2.0 at once and then holds 1.1
    one.submit(tw(1, 0, 100), false).await.unwrap();
    let bad = TW {
        bad: true,
        ..tw(2, 0, 0)
    };
    two.submit(bad, false).await.unwrap();
    one.submit(tw(1, 1, 100), true).await.unwrap();
    two.submit(tw(2, 1, 0), true).await.unwrap();
    three.submit(tw(3, 0, 0), true).await.unwrap();
    drop(three);
    assert_eq!(collect(&mut two).await, vec![Err("CRC")]);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(collect(&mut one).await, vec![Ok(1000), Ok(1001)]);
    let reads: Vec<String> = log
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.starts_with("read"))
        .cloned()
        .collect();
    assert_eq!(reads, ["read1.0", "read2.0", "read1.1"], "{reads:?}");
    assert!(pos(&log, "pin3").is_some(), "the dropped stream drained");
    assert!(p.open(Pin(log.clone(), 4)).is_ok());
}

/// (g) Meters: verify counts verified bytes only (a failed verify adds no bytes); emit counts the emitted windows.
#[tokio::test(start_paused = true)]
async fn verify_and_emit_meters_count_good_bytes_only() {
    let log: Log = Arc::default();
    let p = path(cfg(1, 8), &log);
    let mut a = p.open(Pin(log.clone(), 1)).unwrap();
    for i in 0..4u64 {
        a.submit(
            TW {
                stream: 1,
                i,
                delay_ms: 1,
                bad: i == 3,
            },
            i == 3,
        )
        .await
        .unwrap();
    }
    assert_eq!(collect(&mut a).await.len(), 4);
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(p.meters.read.snapshot().bytes, 400);
    assert_eq!(
        p.meters.verify.snapshot().bytes,
        300,
        "the failed window is not verified bytes"
    );
    assert_eq!(p.meters.emit.snapshot().bytes, 300);
}

/// (h) DENY, isolation: a slot reused after a stream that left windows unreceived never delivers them to the next stream.
/// PRESERVE: the next stream receives exactly its own windows.
#[tokio::test(start_paused = true)]
async fn a_reused_slot_never_delivers_the_previous_streams_windows() {
    let log: Log = Arc::default();
    let p = path(cfg(1, 4), &log);
    let mut a = p.open(Pin(log.clone(), 1)).unwrap();
    for i in 0..3u64 {
        a.submit(
            TW {
                stream: 1,
                i,
                delay_ms: 1,
                bad: false,
            },
            false,
        )
        .await
        .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    // stream 1's windows are emitted into the slot's channel and never received
    drop(a);
    let mut b = p.open(Pin(log.clone(), 2)).unwrap();
    for i in 0..2u64 {
        b.submit(
            TW {
                stream: 2,
                i,
                delay_ms: 1,
                bad: false,
            },
            i == 1,
        )
        .await
        .unwrap();
    }
    assert_eq!(collect(&mut b).await, vec![Ok(2000), Ok(2001)]);
}

/// The generation filter on its own: an item of another generation placed in a live stream's channel is discarded.
#[tokio::test(start_paused = true)]
async fn recv_discards_another_generations_item() {
    let log: Log = Arc::default();
    let p = path(cfg(1, 4), &log);
    let mut b = p.open(Pin(log.clone(), 2)).unwrap();
    let stale_tx = p.shared.lock().slots[0].tx.clone();
    stale_tx
        .try_send(Out {
            generation: b.generation.wrapping_sub(1),
            v: Ok(1_999),
            end: false,
        })
        .unwrap();
    b.submit(
        TW {
            stream: 2,
            i: 0,
            delay_ms: 1,
            bad: false,
        },
        true,
    )
    .await
    .unwrap();
    assert_eq!(collect(&mut b).await, vec![Ok(2000)]);
}

/// `open` drains a reused slot: nothing a previous stream left is in the new stream's channel.
#[tokio::test(start_paused = true)]
async fn open_drains_what_a_previous_stream_left() {
    let log: Log = Arc::default();
    let p = path(cfg(1, 4), &log);
    let mut a = p.open(Pin(log.clone(), 1)).unwrap();
    a.submit(
        TW {
            stream: 1,
            i: 0,
            delay_ms: 1,
            bad: false,
        },
        false,
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    drop(a);
    let b = p.open(Pin(log.clone(), 2)).unwrap();
    assert_eq!(b.rx.as_ref().unwrap().len(), 0);
}

/// (i) DENY: a submit after the last window and after a failure is refused; a submit waiting for a credit when the
/// stream fails is woken and refused.
#[tokio::test(start_paused = true)]
async fn submits_after_last_or_failure_are_refused() {
    let log: Log = Arc::default();
    let p = path(cfg(2, 1), &log);
    let mut a = p.open(Pin(log.clone(), 1)).unwrap();
    a.submit(
        TW {
            stream: 1,
            i: 0,
            delay_ms: 1,
            bad: false,
        },
        true,
    )
    .await
    .unwrap();
    assert_eq!(
        a.submit(
            TW {
                stream: 1,
                i: 1,
                delay_ms: 1,
                bad: false
            },
            false
        )
        .await,
        Err(ReadRefused::AfterLast)
    );
    let mut b = p.open(Pin(log.clone(), 2)).unwrap();
    b.submit(
        TW {
            stream: 2,
            i: 0,
            delay_ms: 5,
            bad: true,
        },
        false,
    )
    .await
    .unwrap();
    // readahead 1: this submit waits for the credit window 0 holds, until window 0's failure wakes it
    let woken = tokio::time::timeout(
        Duration::from_secs(5),
        b.submit(
            TW {
                stream: 2,
                i: 1,
                delay_ms: 1,
                bad: false,
            },
            true,
        ),
    )
    .await
    .expect("the waiting submit was woken");
    assert_eq!(woken, Err(ReadRefused::Ended));
    assert_eq!(collect(&mut b).await, vec![Err("CRC")]);
}

/// Cancellation safety: a `submit` cancelled while it waits for pipeline capacity leaves neither a counted window that
/// is never sent (which would keep the pin forever) nor a seq hole (which would stall the stream). PRESERVE: the stream
/// continues in order after the cancelled submit, and its pin is released once it is dropped.
#[tokio::test(start_paused = true)]
async fn a_cancelled_submit_leaves_no_hole_and_no_stuck_pin() {
    let log: Log = Arc::default();
    let c = ReadConfig {
        read_workers: 1,
        verify_workers: 1,
        decode_workers: 1,
        depth: 1,
        max_streams: 1,
        readahead: 16,
        respawn: NO_RESPAWN,
    };
    let p = path(c, &log);
    let mut a = p.open(Pin(log.clone(), 1)).unwrap();
    let w = |i, delay_ms| TW {
        stream: 1,
        i,
        delay_ms,
        bad: false,
    };
    // fill the one-worker, depth-1 pipeline so the next submit has to wait for room
    for i in 0..4u64 {
        a.submit(w(i, 1000), false).await.unwrap();
    }
    let blocked = tokio::time::timeout(Duration::from_millis(10), a.submit(w(99, 0), false)).await;
    assert!(
        blocked.is_err(),
        "the submit should have been waiting for room, then cancelled"
    );
    a.submit(w(4, 0), true).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(60), collect(&mut a))
        .await
        .expect("the stream completed: no seq hole from the cancelled submit");
    assert_eq!(got, (0..5).map(|i| Ok(1000 + i)).collect::<Vec<_>>());
    drop(a);
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(
        pos(&log, "pin1").is_some(),
        "the pin was released: no counted-but-unsent window"
    );
    assert!(
        pos(&log, "read1.99").is_none(),
        "the cancelled window was never read"
    );
}

/// PRESERVE (nv-stx's #642 review point): a `submit` cancelled while it holds its credit and waits for pipeline room
/// returns that credit. At readahead 1, A's only credit is taken by a submit that then waits for room (B's and C's slow
/// windows fill the one read worker and the depth-1 input) and is cancelled. A's next submit still gets a credit, and
/// its window arrives. Before the fix the credit was forgotten before the wait, so A could never submit again.
#[tokio::test(start_paused = true)]
async fn preserve_a_cancelled_submit_returns_its_credit() {
    let log: Log = Arc::default();
    let c = ReadConfig {
        read_workers: 1,
        verify_workers: 1,
        decode_workers: 1,
        depth: 1,
        max_streams: 4,
        readahead: 1,
        respawn: NO_RESPAWN,
    };
    let p = path(c, &log);
    let mut a = p.open(Pin(log.clone(), 1)).unwrap();
    let mut b = p.open(Pin(log.clone(), 2)).unwrap();
    let mut cc = p.open(Pin(log.clone(), 3)).unwrap();
    // B's window occupies the read worker, C's fills the depth-1 input
    b.submit(tw(2, 0, 1000), true).await.unwrap();
    cc.submit(tw(3, 0, 1000), true).await.unwrap();
    let blocked =
        tokio::time::timeout(Duration::from_millis(10), a.submit(tw(1, 0, 1), true)).await;
    assert!(
        blocked.is_err(),
        "A's submit should have taken its credit and waited for room, then been cancelled"
    );
    let served = tokio::time::timeout(Duration::from_secs(5), async {
        let (gb, gc) = (b.recv().await, cc.recv().await);
        a.submit(tw(1, 0, 1), true)
            .await
            .expect("A's next submit was accepted");
        (gb, gc, a.recv().await)
    })
    .await
    .expect("A's credit was lost to the cancelled submit: its next submit waited forever");
    assert_eq!(served, (Some(Ok(2000)), Some(Ok(3000)), Some(Ok(1000))));
}

// ---- a stage function or the emitter panicking (the X5-c read-stage panic hang; SEAM-05 INV-IO-39: worker death is
// not completion). A hang shows as a `timeout` on the paused clock, never as a wait.

/// One worker per stage.
fn single(max_streams: usize, readahead: usize) -> ReadConfig {
    ReadConfig {
        read_workers: 1,
        verify_workers: 1,
        decode_workers: 1,
        depth: 8,
        max_streams,
        readahead,
        respawn: NO_RESPAWN,
    }
}

/// DENY: with one worker per stage, a read worker that panics on stream A's window loses that window and B's windows
/// queued behind it. Both streams end with the path's lost failure within the bound, never a hang. Both pins are
/// released while the handles are still live, A's next submit is refused, and a stream opened afterwards is refused
/// `Closed` (the read stage has no worker left).
#[tokio::test(start_paused = true)]
async fn deny_a_read_worker_panic_ends_every_open_stream_with_an_error() {
    let log: Log = Arc::default();
    let p = boom_path(single(4, 2), &log, Some((Boom::Read, 1, 0)));
    let mut a = p.open(Pin(log.clone(), 1)).unwrap();
    let mut b = p.open(Pin(log.clone(), 2)).unwrap();
    a.submit(tw(1, 0, 5), false).await.unwrap();
    b.submit(tw(2, 0, 1), false).await.unwrap();
    b.submit(tw(2, 1, 1), true).await.unwrap();
    let ended = tokio::time::timeout(Duration::from_secs(5), async {
        (collect(&mut a).await, collect(&mut b).await)
    })
    .await
    .expect("a stream waited for a window a dead worker held (the hang)");
    assert_eq!(ended, (vec![Err(LOST)], vec![Err(LOST)]));
    assert!(
        pos(&log, "pin1").is_some() && pos(&log, "pin2").is_some(),
        "both pins released with the handles still live: {:?}",
        log.lock().unwrap()
    );
    assert!(
        pos(&log, "decoded2.0").is_none(),
        "B's windows were never served"
    );
    let refused = tokio::time::timeout(Duration::from_secs(5), a.submit(tw(1, 1, 1), true))
        .await
        .expect("the submit after the loss returned");
    assert!(
        matches!(refused, Err(ReadRefused::Ended | ReadRefused::Closed)),
        "{refused:?}"
    );
    let mut c = p.open(Pin(log.clone(), 3)).unwrap();
    let later = tokio::time::timeout(Duration::from_secs(5), c.submit(tw(3, 0, 1), true))
        .await
        .expect("a submit to a path with no read worker returned");
    assert_eq!(later, Err(ReadRefused::Closed));
}

/// PRESERVE (containment, SEAM-01 §3.12 `Policy::Service`): a panic in one stage function ends only the stream whose
/// window it held, in each of the three stages. A receives the window before the lost one, then the lost failure, and
/// its pin is released. B, sharing the path, receives all six windows in order, and a stream opened after the panic
/// reads on the remaining workers.
#[tokio::test(start_paused = true)]
async fn preserve_a_stage_panic_ends_only_the_stream_it_hit() {
    for at in [Boom::Read, Boom::Verify, Boom::Decode] {
        let (capture, _logs) = crate::pipeline::capture::Capture::install();
        let log: Log = Arc::default();
        let p = boom_path(cfg(4, 4), &log, Some((at, 1, 1)));
        let mut a = p.open(Pin(log.clone(), 1)).unwrap();
        let mut b = p.open(Pin(log.clone(), 2)).unwrap();
        let tb = tokio::spawn(async move {
            let mut out = Vec::new();
            for i in 0..6u64 {
                b.submit(tw(2, i, 3), i == 5).await.unwrap();
                // readahead 4: take a window back before the fifth submit
                if i >= 3 {
                    out.push(b.recv().await.unwrap());
                }
            }
            out.extend(collect(&mut b).await);
            out
        });
        let got_a = tokio::time::timeout(Duration::from_secs(5), async {
            a.submit(tw(1, 0, 1), false).await.unwrap();
            // window 0 is received before window 1 (the one that panics) is submitted
            let first = a.recv().await;
            a.submit(tw(1, 1, 1), false).await.unwrap();
            (first, collect(&mut a).await)
        })
        .await
        .unwrap_or_else(|_| {
            panic!("{at:?}: A waited for the window a dead worker held (the hang)")
        });
        assert_eq!(got_a, (Some(Ok(1000)), vec![Err(LOST)]), "{at:?}");
        assert!(pos(&log, "pin1").is_some(), "{at:?}: A's pin released");
        let got_b = tokio::time::timeout(Duration::from_secs(5), tb)
            .await
            .unwrap_or_else(|_| panic!("{at:?}: B hung"))
            .unwrap();
        assert_eq!(
            got_b,
            (0..6).map(|i| Ok(2000 + i)).collect::<Vec<_>>(),
            "{at:?}: the untouched stream completes in order"
        );
        let mut c = p.open(Pin(log.clone(), 3)).unwrap();
        let got_c = tokio::time::timeout(Duration::from_secs(5), async {
            c.submit(tw(3, 0, 1), false).await.unwrap();
            c.submit(tw(3, 1, 1), true).await.unwrap();
            collect(&mut c).await
        })
        .await
        .unwrap_or_else(|_| panic!("{at:?}: a stream after the panic hung"));
        assert_eq!(got_c, vec![Ok(3000), Ok(3001)], "{at:?}");

        // never silent (the XO's check on #647): the panic is counted on its stage, the lost stream on the board, and
        // the loss is logged with the stage that held the window and the window itself (A's window 1)
        let stage = match at {
            Boom::Read => Stage::Read,
            Boom::Verify => Stage::Verify,
            Boom::Decode => Stage::Decode,
        };
        let board = p.board();
        for s in [Stage::Read, Stage::Verify, Stage::Decode, Stage::Emit] {
            assert_eq!(
                board.panics(s),
                u64::from(s == stage),
                "{at:?}: panics on {s:?}"
            );
        }
        assert_eq!(board.lost(), 1, "{at:?}: one stream ended by the loss");
        let held = format!("{stage:?}");
        let logged = capture.matching(&[
            ("err.code", "ERR_PANIC_CONTAINED"),
            ("err.retry", "no"),
            ("err.effect", "none"),
            ("stage", &held),
            ("seq", "1"),
        ]);
        assert_eq!(
            logged.len(),
            1,
            "{at:?}: the lost window is logged: {logged:?}"
        );
        assert!(
            logged[0].contains_key("slot") && logged[0].contains_key("slot_generation"),
            "{at:?}: with its stream: {logged:?}"
        );
        let supervisor = capture.matching(&[
            ("err.code", "ERR_PANIC_CONTAINED"),
            ("stage", &format!("{:?}", Some(stage))),
        ]);
        assert_eq!(
            supervisor.len(),
            1,
            "{at:?}: the supervisor logs the panic with its stage"
        );
    }
}

/// DENY: the emitter itself dying (here a pin's release panics, which runs on the emitter) ends every open stream
/// within the bound, even one whose channel already holds `readahead` emitted, unreceived windows. That stream receives
/// them, its next submit is refused, and the lost failure follows. Run at readahead 1, 2 and 16, so the terminal item
/// fits a full channel at any readahead. PRESERVE: the stream whose pin panicked had already received its last window.
#[tokio::test(start_paused = true)]
async fn deny_the_emitter_dying_ends_every_stream_even_with_a_full_channel() {
    for readahead in [1usize, 2, 16] {
        let (capture, _logs) = crate::pipeline::capture::Capture::install();
        let log: Log = Arc::default();
        let p = path(cfg(2, readahead), &log);
        let mut a = p.open(Pin(log.clone(), 1)).unwrap();
        let n = readahead as u64;
        for i in 0..n {
            a.submit(tw(1, i, 1), false).await.unwrap();
        }
        // every window of A is emitted and none received: A's channel holds `readahead` items
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut b = p.open(Pin(log.clone(), BOOM_PIN)).unwrap();
        b.submit(tw(2, 0, 1), true).await.unwrap();
        // B's last window is emitted, then the emitter drops B's pin, whose release panics
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            pos(&log, &format!("pin{BOOM_PIN}")).is_some(),
            "readahead {readahead}: the emitter released B's pin"
        );
        let got = tokio::time::timeout(Duration::from_secs(5), async {
            let mut items = Vec::new();
            for _ in 0..n {
                items.push(a.recv().await);
            }
            let refused = a.submit(tw(1, n, 1), true).await;
            (items, refused, a.recv().await, a.recv().await)
        })
        .await
        .unwrap_or_else(|_| {
            panic!("readahead {readahead}: A waited for a window the dead emitter can never send")
        });
        assert_eq!(
            got.0,
            (0..n).map(|i| Some(Ok(1000 + i))).collect::<Vec<_>>(),
            "readahead {readahead}"
        );
        assert!(
            matches!(got.1, Err(ReadRefused::Ended | ReadRefused::Closed)),
            "readahead {readahead}: {:?}",
            got.1
        );
        assert_eq!(
            (got.2, got.3),
            (Some(Err(LOST)), None),
            "readahead {readahead}"
        );
        assert_eq!(
            collect(&mut b).await,
            vec![Ok(2000)],
            "readahead {readahead}"
        );
        assert!(
            pos(&log, "pin1").is_some(),
            "readahead {readahead}: A's pin released"
        );

        // never silent (the XO's check on #647): the emitter's panic is counted, A (the one stream it ended) is
        // counted and logged with the emitter's stage and its slot, and the summary names how many streams ended
        let board = p.board();
        assert_eq!(board.panics(Stage::Emit), 1, "readahead {readahead}");
        assert_eq!(board.lost(), 1, "readahead {readahead}: only A was ended");
        let contained = ("err.code", "ERR_PANIC_CONTAINED");
        let per_stream = capture.matching(&[contained, ("stage", "Emit"), ("err.effect", "none")]);
        assert_eq!(
            per_stream.iter().filter(|e| e.contains_key("slot")).count(),
            1,
            "readahead {readahead}: A's end is logged with its slot: {per_stream:?}"
        );
        assert_eq!(
            capture
                .matching(&[contained, ("stage", "Emit"), ("streams_ended", "1")])
                .len(),
            1,
            "readahead {readahead}: the summary"
        );
        assert_eq!(
            capture
                .matching(&[contained, ("stage", "Some(Emit)")])
                .len(),
            1,
            "readahead {readahead}: the supervisor logs the panic; captured: {:?}",
            capture.matching(&[])
        );
    }
}

/// PRESERVE (nv-stx's review point): a loss never adds anything to a stream that had already ended. A's first window
/// fails verify and ends A, and its slower second window is then lost to a read panic: A receives the verify failure
/// and nothing after it, and its pin is released once the lost window is gone. B is cancelled by its client with a
/// window in flight that is then lost: its slot is reused by C, which receives only its own windows.
#[tokio::test(start_paused = true)]
async fn preserve_a_loss_after_the_stream_ended_adds_nothing() {
    let log: Log = Arc::default();
    let p = boom_path(single(1, 2), &log, Some((Boom::Read, 1, 1)));
    let mut a = p.open(Pin(log.clone(), 1)).unwrap();
    a.submit(
        TW {
            stream: 1,
            i: 0,
            delay_ms: 1,
            bad: true,
        },
        false,
    )
    .await
    .unwrap();
    a.submit(tw(1, 1, 30), false).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), async {
        let first = a.recv().await;
        // the lost window is dropped at 31 ms
        tokio::time::sleep(Duration::from_millis(50)).await;
        (first, a.recv().await)
    })
    .await
    .expect("A ended");
    assert_eq!(
        got,
        (Some(Err("CRC")), None),
        "nothing after the verify failure"
    );
    assert!(
        pos(&log, "pin1").is_some(),
        "A's pin released once the lost window was gone"
    );
    drop(a);

    let log2: Log = Arc::default();
    let p2 = boom_path(cfg(1, 2), &log2, Some((Boom::Read, 2, 0)));
    let mut b = p2.open(Pin(log2.clone(), 2)).unwrap();
    b.submit(tw(2, 0, 10), false).await.unwrap();
    drop(b);
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        pos(&log2, "pin2").is_some(),
        "B's pin released once its lost window was gone"
    );
    let mut c = p2.open(Pin(log2.clone(), 3)).unwrap();
    let got_c = tokio::time::timeout(Duration::from_secs(5), async {
        c.submit(tw(3, 0, 1), true).await.unwrap();
        collect(&mut c).await
    })
    .await
    .expect("C on B's reused slot completed");
    assert_eq!(got_c, vec![Ok(3000)]);
}

// ---- dead workers replaced and reported (the X5-c follow-up: XO ruling (1) on #642's M2)

/// `c` with dead workers replaced as in service.
fn respawning(c: ReadConfig) -> ReadConfig {
    ReadConfig {
        respawn: DEFAULT_RESPAWN,
        ..c
    }
}

/// Waits (bounded, paused clock) until the path's health reads `want`, and returns when it did.
async fn health_reaches(
    h: &mut watch::Receiver<Health>,
    want: Health,
    what: &str,
) -> tokio::time::Instant {
    let reached = tokio::time::timeout(Duration::from_secs(5), h.wait_for(|x| *x == want))
        .await
        .map(|r| r.is_ok());
    assert_eq!(
        reached,
        Ok(true),
        "{what}: health never read {want:?} within the bound"
    );
    tokio::time::Instant::now()
}

/// The respawn sibling of `deny_a_read_worker_panic_ends_every_open_stream_with_an_error` (same setup, one worker per
/// stage). DENY: A, whose window the read worker held when it panicked, still ends with the lost failure within the
/// bound, and its pin is released. PRESERVE (the behaviour respawn changes): B's windows, queued behind A's, are read
/// by the replacement worker and arrive in order, and a stream opened afterwards reads.
#[tokio::test(start_paused = true)]
async fn preserve_a_read_worker_panic_with_respawn_loses_only_the_window_it_held() {
    let log: Log = Arc::default();
    let p = boom_path(respawning(single(4, 2)), &log, Some((Boom::Read, 1, 0)));
    let mut a = p.open(Pin(log.clone(), 1)).unwrap();
    let mut b = p.open(Pin(log.clone(), 2)).unwrap();
    a.submit(tw(1, 0, 5), false).await.unwrap();
    b.submit(tw(2, 0, 1), false).await.unwrap();
    b.submit(tw(2, 1, 1), true).await.unwrap();
    let ended = tokio::time::timeout(Duration::from_secs(5), async {
        (collect(&mut a).await, collect(&mut b).await)
    })
    .await
    .expect("a stream waited for a window a dead worker held (the hang)");
    assert_eq!(ended, (vec![Err(LOST)], vec![Ok(2000), Ok(2001)]));
    assert!(pos(&log, "pin1").is_some(), "A's pin released");
    let mut c = p.open(Pin(log.clone(), 3)).unwrap();
    let got_c = tokio::time::timeout(Duration::from_secs(5), async {
        c.submit(tw(3, 0, 1), true).await.unwrap();
        collect(&mut c).await
    })
    .await
    .expect("a stream after the panic read on the replacement worker");
    assert_eq!(got_c, vec![Ok(3000)]);
}

/// XO ruling (1) on the read engine, for a stage worker and for the emitter. DENY: once the stage's only worker has
/// died, the path's health reads `NotReady { stage, NoLiveWorker }` within the bound. PRESERVE: after the backoff (no
/// earlier than `initial`) a replacement starts, health reads `Ready` again, and a new stream reads its windows. The
/// emitter is killed by a pin whose release panics (the pin is dropped on the emitter); the stream opened after it is
/// served by the replacement emitter.
#[tokio::test(start_paused = true)]
async fn preserve_the_read_engine_recovers_after_a_stage_panic() {
    let log: Log = Arc::default();
    let p = boom_path(respawning(single(4, 2)), &log, Some((Boom::Read, 1, 0)));
    let mut h = p.health();
    assert_eq!(
        *h.borrow(),
        Health::Ready,
        "every stage starts with a worker"
    );
    let mut a = p.open(Pin(log.clone(), 1)).unwrap();
    a.submit(tw(1, 0, 1), true).await.unwrap();
    let down = health_reaches(
        &mut h,
        Health::NotReady {
            stage: Stage::Read,
            reason: NotReadyReason::NoLiveWorker,
        },
        "read worker",
    )
    .await;
    let up = health_reaches(&mut h, Health::Ready, "read worker").await;
    assert!(
        up - down >= DEFAULT_RESPAWN.initial,
        "replaced after {:?}, before the backoff",
        up - down
    );
    assert_eq!(collect(&mut a).await, vec![Err(LOST)]);
    let mut c = p.open(Pin(log.clone(), 3)).unwrap();
    let got_c = tokio::time::timeout(Duration::from_secs(5), async {
        c.submit(tw(3, 0, 1), true).await.unwrap();
        collect(&mut c).await
    })
    .await
    .expect("a stream read on the replaced read worker");
    assert_eq!(got_c, vec![Ok(3000)]);

    // the emitter
    let log: Log = Arc::default();
    let p = path(respawning(cfg(2, 2)), &log);
    let mut h = p.health();
    let mut b = p.open(Pin(log.clone(), BOOM_PIN)).unwrap();
    b.submit(tw(2, 0, 1), true).await.unwrap();
    assert_eq!(collect(&mut b).await, vec![Ok(2000)]);
    let down = health_reaches(
        &mut h,
        Health::NotReady {
            stage: Stage::Emit,
            reason: NotReadyReason::NoLiveWorker,
        },
        "emitter",
    )
    .await;
    let up = health_reaches(&mut h, Health::Ready, "emitter").await;
    assert!(up - down >= DEFAULT_RESPAWN.initial);
    let mut d = p.open(Pin(log.clone(), 4)).unwrap();
    let got_d = tokio::time::timeout(Duration::from_secs(5), async {
        d.submit(tw(4, 0, 1), false).await.unwrap();
        d.submit(tw(4, 1, 1), true).await.unwrap();
        collect(&mut d).await
    })
    .await
    .expect("a stream opened after the emitter died was served by its replacement");
    assert_eq!(got_d, vec![Ok(4000), Ok(4001)]);
}
