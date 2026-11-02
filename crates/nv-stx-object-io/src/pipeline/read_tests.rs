#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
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

/// The pin: records when it is dropped.
struct Pin(Log, u64);
impl Drop for Pin {
    fn drop(&mut self) {
        self.0.lock().unwrap().push(format!("pin{}", self.1));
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
    let (l1, l2) = (log.clone(), log.clone());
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
                Ok::<TW, &'static str>(w)
            }
        },
        |w: TW| async move { if w.bad { Err("CRC") } else { Ok(w) } },
        move |w: TW| {
            let l = l2.clone();
            async move {
                l.lock()
                    .unwrap()
                    .push(format!("decoded{}.{}", w.stream, w.i));
                Ok(w.stream * 1000 + w.i)
            }
        },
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
    for i in 1..6u64 {
        let d = pos(&log, &format!("decoded1.{i}")).expect("every window drained");
        assert!(
            d < pin_at,
            "window {i} was still in flight when the pin was released"
        );
    }
    drop(a);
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
    assert!(pos(&log, "decoded1.3").unwrap() < pin_at);
    assert!(p.open(Pin(log.clone(), 2)).is_ok());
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
