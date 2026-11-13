//! D503 (S5.6 3a, lane nv-stx3): supervision of the lb's storage sessions after READY.
//!
//! The diagnosis (`s56-d503`, 13 November 2026, unix and tcp alike): with one storage node down, the lb marked only the
//! first session it saw end and then retried that one session in a single blocking loop, so the down node's other
//! sessions stayed unmarked for up to the 10 s attempt budget and kept drawing GETs and META calls (503 for keys whose
//! holder was up). Here:
//! - when any session of a node ends, every running session of that node is passed over at once (suspect), and the
//!   ended one is passed over and the last choice;
//! - each ended session is re-established in its own retry loop, polled side by side, so one blocked attempt never
//!   stalls the marking or the recovery of another;
//! - when a session of a node forms again, that node's running sessions are live again.
//!
//! q81 is unchanged: retries never end and the lb never exits for a storage that stays away; past `degraded_after` the
//! lb reports itself degraded, and serving again once every lost session is back. A stop ends supervision.

use std::future::Future;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::session::{Held, SessionError};

/// The re-establish timing (`main`'s q81 constants).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Timing {
    /// The first wait between attempts; each later wait doubles, up to `retry_max`.
    pub(crate) retry: Duration,
    /// The longest wait between attempts.
    pub(crate) retry_max: Duration,
    /// One attempt is cut here.
    pub(crate) attempt_budget: Duration,
    /// A session down this long makes the lb degraded.
    pub(crate) degraded_after: Duration,
}

/// Where the supervisor marks a session's places (the exec pool's and the META client's).
pub(crate) trait Places {
    /// Session `i`'s task ended: its places are passed over until it is replaced, and are the last choice.
    fn ended(&self, i: usize);
    /// Session `i` still runs but another session of its node ended: its places are passed over while another node has
    /// a live one.
    fn suspect(&self, i: usize);
    /// Session `i` still runs and its node formed a session again: its places are live again.
    fn live(&self, i: usize);
}

/// What woke the supervisor.
enum Woke<R> {
    /// Session `.0`'s task ended.
    Ended(usize, Held),
    /// The re-establish loop at index `.0` of the forming list (session `.1`) finished: `None` on a stop.
    Formed(usize, usize, Option<R>),
    /// The degraded check.
    Tick,
}

/// One re-establish loop in flight: its session, when the session was lost, and the loop (`None`: a stop).
type Forming<'a, R> = (
    usize,
    tokio::time::Instant,
    Pin<Box<dyn Future<Output = Option<R>> + 'a>>,
);

/// Supervises `tasks` (session `i`'s task, on storage target `targets[i]`) until a stop: an ended session is
/// re-established with `attempt(i)` (one attempt, cut at the budget, retried with backoff) and put back with
/// `install(i, ready)`, which fills its places and returns its new task. `degraded(true)` once a session has been down
/// for `degraded_after`, `degraded(false)` once none is down. Returns `Held::Stopped` on a stop (a session task that
/// stopped, or a stop during a re-establish), or the loss that ended a session after the stop was signalled.
#[allow(
    clippy::too_many_arguments,
    reason = "the sessions, their nodes, the places, the two session operations, the degraded report, the stop and the \
              timing are each one input"
)]
pub(crate) async fn supervise<R, F>(
    mut tasks: Vec<JoinHandle<Held>>,
    targets: &[usize],
    places: &impl Places,
    attempt: impl Fn(usize) -> F,
    mut install: impl FnMut(usize, R) -> JoinHandle<Held>,
    mut degraded: impl FnMut(bool),
    stop: &watch::Receiver<bool>,
    timing: Timing,
) -> Held
where
    F: Future<Output = Result<R, SessionError>>,
{
    // a task that ended is never polled again until its replacement is installed
    let mut ended = vec![false; tasks.len()];
    // the re-establish loops in flight: (session, when it was lost, the loop), each polled on its own
    let mut forming: Vec<Forming<'_, R>> = Vec::new();
    let mut degraded_on = false;
    let mut tick = tokio::time::interval(timing.retry);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let woke = tokio::select! {
            w = std::future::poll_fn(|cx| {
                for (i, t) in tasks.iter_mut().enumerate() {
                    if ended.get(i).copied().unwrap_or(true) {
                        continue;
                    }
                    if let Poll::Ready(j) = Pin::new(t).poll(cx) {
                        return Poll::Ready(Woke::Ended(
                            i,
                            j.unwrap_or_else(|e| {
                                // a session task that panicked is a lost session
                                tracing::error!(error = %e, "a storage session task ended abnormally");
                                Held::Lost(SessionError::Closed)
                            }),
                        ));
                    }
                }
                for (k, (i, _, f)) in forming.iter_mut().enumerate() {
                    if let Poll::Ready(r) = f.as_mut().poll(cx) {
                        return Poll::Ready(Woke::Formed(k, *i, r));
                    }
                }
                Poll::Pending
            }) => w,
            _ = tick.tick() => Woke::Tick,
        };
        match woke {
            Woke::Ended(_, Held::Stopped) => return Held::Stopped,
            Woke::Ended(_, Held::Lost(e)) if *stop.borrow() => return Held::Lost(e),
            Woke::Ended(i, Held::Lost(e)) => {
                e.log("ready");
                if let Some(x) = ended.get_mut(i) {
                    *x = true;
                }
                places.ended(i);
                // D503: the node's other sessions may be dead too and not know it yet: passed over at once, not after
                // this session's re-establish attempt (up to `attempt_budget`)
                let node = targets.get(i).copied();
                let mut suspect = 0usize;
                for (j, t) in targets.iter().enumerate() {
                    if j != i && Some(*t) == node && !ended.get(j).copied().unwrap_or(true) {
                        places.suspect(j);
                        suspect = suspect.saturating_add(1);
                    }
                }
                // q81 (#1666 MED-2): any other session that has ended meanwhile is passed over at once too
                crate::sweep_finished(&tasks, |j| places.ended(j));
                tracing::warn!(
                    session = i,
                    target.index = node.unwrap_or(usize::MAX),
                    suspect,
                    reason = "session ended",
                    "storage session lost after READY: lb.s3 keeps serving, every session of its node is passed over \
                     while another node has a live one, and the session is re-established on its own"
                );
                forming.push((
                    i,
                    tokio::time::Instant::now(),
                    Box::pin(reestablish(i, &attempt, stop.clone(), timing)),
                ));
            }
            Woke::Formed(k, i, r) => {
                let (_, lost_at, _) = forming.swap_remove(k);
                let Some(r) = r else {
                    return Held::Stopped;
                };
                let task = install(i, r);
                if let Some(slot) = tasks.get_mut(i) {
                    *slot = task;
                }
                if let Some(x) = ended.get_mut(i) {
                    *x = false;
                }
                // its node answered a full handshake: the node's running sessions are live again
                let node = targets.get(i).copied();
                for (j, t) in targets.iter().enumerate() {
                    if j != i && Some(*t) == node && !ended.get(j).copied().unwrap_or(true) {
                        places.live(j);
                    }
                }
                tracing::info!(
                    session = i,
                    target.index = node.unwrap_or(usize::MAX),
                    down_ms = u64::try_from(lost_at.elapsed().as_millis()).unwrap_or(u64::MAX),
                    "storage session re-established"
                );
                if degraded_on && forming.is_empty() {
                    degraded_on = false;
                    tracing::info!(
                        session = i,
                        "lb no longer degraded: storage session re-established"
                    );
                    degraded(false);
                }
            }
            Woke::Tick => {
                if !degraded_on
                    && let Some((i, _, _)) = forming
                        .iter()
                        .find(|(_, at, _)| at.elapsed() >= timing.degraded_after)
                {
                    degraded_on = true;
                    tracing::error!(
                        session = *i,
                        after_s = timing.degraded_after.as_secs(),
                        "storage session not re-established: lb degraded, lb.s3 stays open and answers 503 \
                         (Retry-After) while the session is retried"
                    );
                    degraded(true);
                }
            }
        }
    }
}

/// Session `i` re-established: attempts cut at the budget, with backoff between them, until one forms (`Some`) or a stop
/// arrives (`None`). Never given up (q81).
async fn reestablish<R, F>(
    i: usize,
    attempt: &impl Fn(usize) -> F,
    mut stop: watch::Receiver<bool>,
    timing: Timing,
) -> Option<R>
where
    F: Future<Output = Result<R, SessionError>>,
{
    let mut wait = timing.retry;
    loop {
        tokio::select! {
            r = tokio::time::timeout(timing.attempt_budget, attempt(i)) => match r {
                Ok(Ok(r)) => return Some(r),
                Ok(Err(e)) => e.log("re-establish"),
                Err(_) => tracing::warn!(
                    session = i,
                    budget_s = timing.attempt_budget.as_secs(),
                    "a storage session re-establish attempt timed out"
                ),
            },
            _ = stop.wait_for(|s| *s) => return None,
        }
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            _ = stop.wait_for(|s| *s) => return None,
        }
        wait = wait.saturating_mul(2).min(timing.retry_max);
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, reason = "test harness")]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Each session's mark: `L` live, `S` suspect, `E` ended.
    struct Marks(Mutex<Vec<char>>);

    impl Places for Marks {
        fn ended(&self, i: usize) {
            self.0.lock().unwrap()[i] = 'E';
        }
        fn suspect(&self, i: usize) {
            self.0.lock().unwrap()[i] = 'S';
        }
        fn live(&self, i: usize) {
            let mut m = self.0.lock().unwrap();
            if m[i] == 'S' {
                m[i] = 'L';
            }
        }
    }

    fn marks(m: &Marks) -> String {
        m.0.lock().unwrap().iter().collect()
    }

    /// Polls `cond` every millisecond for up to 2 s of real time; whether it held.
    async fn soon(cond: impl Fn() -> bool) -> bool {
        for _ in 0..2000 {
            if cond() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        cond()
    }

    /// D503 (the diagnosis's (i) and (iii)). Two nodes, sessions 0-1 on node 0 and 2-3 on node 1, the attempt budget the
    /// product's 10 s:
    /// - when session 2 ends, session 3 (node 1, still running) is passed over at once, long before any 10 s attempt
    ///   ends, and node 0's sessions stay live;
    /// - session 2's re-establish blocks for the whole budget (a node that accepts and never answers), yet session 3,
    ///   ending next, re-forms on its own meanwhile, and its node's running sessions are live again;
    /// - a stop ends supervision with `Stopped`.
    #[test]
    fn a_node_s_sessions_are_passed_over_at_once_and_re_established_independently() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let (kill_tx, _) = tokio::sync::broadcast::channel::<usize>(8);
            let session = |i: usize| {
                let mut kill = kill_tx.subscribe();
                tokio::spawn(async move {
                    loop {
                        match kill.recv().await {
                            Ok(k) if k == i => return Held::Lost(SessionError::Closed),
                            Ok(_) => {}
                            Err(_) => return Held::Stopped,
                        }
                    }
                })
            };
            let tasks: Vec<_> = (0..4).map(session).collect();
            let targets = [0, 0, 1, 1];
            let m = Marks(Mutex::new(vec!['L'; 4]));
            let (stop_tx, stop_rx) = watch::channel(false);
            let attempts = AtomicUsize::new(0);
            let installed = Mutex::new(Vec::new());
            let started = tokio::time::Instant::now();
            let sup = supervise(
                tasks,
                &targets,
                &m,
                |i| {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    async move {
                        if i == 2 {
                            // blocks past the budget, as connect_until against a node that never answers
                            std::future::pending::<()>().await;
                        }
                        Ok::<usize, SessionError>(i)
                    }
                },
                |i, r| {
                    assert_eq!(i, r);
                    installed.lock().unwrap().push(i);
                    tokio::spawn(std::future::pending::<Held>())
                },
                |_| {},
                &stop_rx,
                Timing {
                    retry: Duration::from_millis(10),
                    retry_max: Duration::from_millis(80),
                    attempt_budget: Duration::from_secs(10),
                    degraded_after: Duration::from_secs(30),
                },
            );
            let check = async {
                kill_tx.send(2).unwrap();
                assert!(
                    soon(|| marks(&m) == "LLES").await,
                    "session 3 suspect at once: {}",
                    marks(&m)
                );
                let at = started.elapsed();
                assert!(at < Duration::from_secs(2), "marked after {at:?}, not 10 s");
                // session 3 ends too: it re-forms while session 2's first attempt is still blocked
                kill_tx.send(3).unwrap();
                assert!(
                    soon(|| installed.lock().unwrap().as_slice() == [3]).await,
                    "session 3 re-formed on its own: {:?}",
                    installed.lock().unwrap()
                );
                assert_eq!(
                    marks(&m),
                    "LLEE",
                    "the installer, not the supervisor, clears 3"
                );
                assert!(started.elapsed() < Duration::from_secs(5));
                assert_eq!(attempts.load(Ordering::SeqCst), 2, "one attempt each");
                let _ = stop_tx.send(true);
            };
            let (held, ()) = tokio::join!(sup, check);
            assert_eq!(held, Held::Stopped);
        });
    }

    /// D503: a session of a node that forms again makes that node's running, suspect sessions live again; a session of
    /// that node whose task ended stays passed over until its own replacement is installed.
    #[test]
    fn a_re_formed_session_makes_its_node_s_running_sessions_live_again() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let (end0, end0_rx) = tokio::sync::oneshot::channel::<()>();
            let (stop_tx, stop_rx) = watch::channel(false);
            // a running session ends `Stopped` on the stop, as the product's do (their GOAWAY)
            let running = |mut rx: watch::Receiver<bool>| {
                tokio::spawn(async move {
                    let _ = rx.wait_for(|s| *s).await;
                    Held::Stopped
                })
            };
            let tasks = vec![
                tokio::spawn(async move {
                    let _ = end0_rx.await;
                    Held::Lost(SessionError::Closed)
                }),
                running(stop_rx.clone()),
                running(stop_rx.clone()),
            ];
            let targets = [0, 0, 0];
            let m = Marks(Mutex::new(vec!['L'; 3]));
            let gate = tokio::sync::Notify::new();
            let sup = supervise(
                tasks,
                &targets,
                &m,
                |i| {
                    let gate = &gate;
                    async move {
                        gate.notified().await;
                        Ok::<usize, SessionError>(i)
                    }
                },
                |i, _| {
                    m.0.lock().unwrap()[i] = 'L';
                    running(stop_rx.clone())
                },
                |_| {},
                &stop_rx,
                Timing {
                    retry: Duration::from_millis(10),
                    retry_max: Duration::from_millis(80),
                    attempt_budget: Duration::from_secs(10),
                    degraded_after: Duration::from_secs(30),
                },
            );
            let check = async {
                end0.send(()).unwrap();
                assert!(soon(|| marks(&m) == "ESS").await, "{}", marks(&m));
                gate.notify_one();
                assert!(soon(|| marks(&m) == "LLL").await, "{}", marks(&m));
                let _ = stop_tx.send(true);
            };
            let (held, ()) = tokio::join!(sup, check);
            assert_eq!(held, Held::Stopped);
        });
    }
}
