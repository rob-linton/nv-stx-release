//! S6.23 C1: the writer lease on a fake clock, over an in-memory row that applies the same acquire and renewal
//! decisions as CP-019 (`nv_stx_metadata::records::member_lease::{acquire_step, renew_step}`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use nv_stx_errors::NvStxError;
use nv_stx_metadata::records::member_lease::{LeaseStep, MemberLease, acquire_step, renew_step};
use nv_stx_types::id::NodeId;

use super::node_window::WindowClock;
use super::writer_lease::{
    ACK_MARGIN, DEFAULT_RENEW_MS, DEFAULT_TTL_MS, LeaseCas, LeasePort, Renewal, WriterLease,
};

/// A clock that moves only when told (or slept on).
#[derive(Default)]
struct Clock(Mutex<Duration>);

impl Clock {
    fn set(&self, d: Duration) {
        *self.0.lock().unwrap() = d;
    }
    fn ms(&self, ms: u64) {
        self.set(Duration::from_millis(ms));
    }
}

impl WindowClock for Clock {
    fn now(&self) -> Duration {
        *self.0.lock().unwrap()
    }
    fn sleep(&self, d: Duration) {
        *self.0.lock().unwrap() += d;
    }
}

/// What the next port call does instead of the row's decision.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Next {
    Apply,
    /// Fails (the store unavailable), writing nothing.
    Fail,
    /// Applies the decision, then moves the clock this far before answering (a commit that comes back late).
    Late(Duration),
}

/// One node's MemberLease row in memory, under CP-019's decisions.
struct Row {
    row: Mutex<Option<(MemberLease, u64)>>,
    next: Mutex<Next>,
    clock: Arc<Clock>,
    calls: Mutex<u32>,
}

impl Row {
    fn new(clock: &Arc<Clock>) -> Arc<Self> {
        Arc::new(Self {
            row: Mutex::new(None),
            next: Mutex::new(Next::Apply),
            clock: Arc::clone(clock),
            calls: Mutex::new(0),
        })
    }

    fn apply(
        &self,
        decide: impl FnOnce(Option<(&MemberLease, u64)>) -> LeaseStep,
    ) -> Result<LeaseCas, NvStxError> {
        // counted under the row's lock, so a test that saw the count reads the row after this call's write
        let mut row = self.row.lock().unwrap();
        *self.calls.lock().unwrap() += 1;
        let next = std::mem::replace(&mut *self.next.lock().unwrap(), Next::Apply);
        if next == Next::Fail {
            return Err(NvStxError::builder(nv_stx_errors::md::MD_QUORUM_UNAVAILABLE).build());
        }
        let answer = match decide(row.as_ref().map(|(r, rev)| (r, *rev))) {
            LeaseStep::Write {
                row: new,
                revision,
                took_over,
            } => {
                let generation = new.generation;
                *row = Some((new, revision));
                LeaseCas::Written {
                    generation,
                    revision,
                    took_over,
                }
            }
            LeaseStep::Conflict => LeaseCas::Conflict,
            LeaseStep::Fenced => LeaseCas::Fenced,
        };
        if let Next::Late(d) = next {
            self.clock.sleep(d);
        }
        Ok(answer)
    }

    fn fence(&self) {
        let mut row = self.row.lock().unwrap();
        let (r, rev) = row.as_mut().unwrap();
        r.fenced_at_generation = r.generation;
        *rev += 1;
    }
}

impl LeasePort for Row {
    fn acquire(
        &self,
        node: NodeId,
        instance: [u8; 16],
        ttl_ms: u32,
        renew_ms: u32,
    ) -> Result<LeaseCas, NvStxError> {
        self.apply(|s| acquire_step(s, node.as_bytes(), &instance, ttl_ms, renew_ms).unwrap())
    }
    fn renew(
        &self,
        _node: NodeId,
        instance: [u8; 16],
        generation: u64,
        expected: Option<u64>,
    ) -> Result<LeaseCas, NvStxError> {
        self.apply(|s| renew_step(s, &instance, generation, expected).unwrap())
    }
}

const A: [u8; 16] = [0xA1; 16];
const B: [u8; 16] = [0xB2; 16];

fn node() -> NodeId {
    NodeId::from_bytes([0x4E; 16]).unwrap()
}

fn lease(clock: &Arc<Clock>, required: bool, instance: [u8; 16]) -> WriterLease {
    WriterLease::with_clock(
        required,
        node(),
        instance,
        DEFAULT_TTL_MS,
        DEFAULT_RENEW_MS,
        Arc::clone(clock) as Arc<dyn WindowClock>,
    )
}

/// S6.22 §5.5: a lease renewed at t0 is held up to TTL - margin: at 18.9 s, not at 19.0 s (the 1 s ack margin), and
/// never before its first write commits.
#[test]
fn c1_a_lease_renewed_at_t0_is_held_until_ttl_minus_the_margin() {
    let clock = Arc::new(Clock::default());
    let row = Row::new(&clock);
    let l = lease(&clock, true, A);
    // DENY: required and never written: not held (the start's PUTs take two-sync until the first write commits)
    assert!(!l.held_for_ack());
    clock.ms(1_000);
    assert_eq!(l.renew_once(&*row), Renewal::Renewed);
    // ALLOW: held up to 18.9 s after the send
    clock.ms(1_000 + 18_900);
    assert!(l.held_for_ack());
    // DENY: from 19.0 s (19 + 1 margin = the 20 s TTL)
    clock.ms(1_000 + 19_000);
    assert!(!l.held_for_ack());
    assert_eq!(ACK_MARGIN, Duration::from_secs(1));
    // ALLOW: a renewal at 15 s carries it again to 15 + 19 s
    clock.ms(15_000);
    assert_eq!(l.renew_once(&*row), Renewal::Renewed);
    clock.ms(15_000 + 18_999);
    assert!(l.held_for_ack());
    clock.ms(15_000 + 19_000);
    assert!(!l.held_for_ack());
}

/// A failed renewal never extends the lease: the lease still ends 19 s after the last renewal that committed. A later
/// renewal that commits extends it again (a failure is not a loss).
#[test]
fn c1_a_failed_renewal_never_extends() {
    let clock = Arc::new(Clock::default());
    let row = Row::new(&clock);
    let l = lease(&clock, true, A);
    assert_eq!(l.renew_once(&*row), Renewal::Renewed);
    clock.ms(5_000);
    *row.next.lock().unwrap() = Next::Fail;
    assert_eq!(l.renew_once(&*row), Renewal::Failed);
    clock.ms(10_000);
    *row.next.lock().unwrap() = Next::Fail;
    assert_eq!(l.renew_once(&*row), Renewal::Failed);
    // DENY: the lease runs from the last COMMITTED renewal (t = 0)
    clock.ms(19_000);
    assert!(!l.held_for_ack());
    // ALLOW: the next committed renewal (by generation: its expected revision was forgotten) holds it again
    assert_eq!(l.renew_once(&*row), Renewal::Renewed);
    assert!(l.held_for_ack());
    clock.ms(19_000 + 18_999);
    assert!(l.held_for_ack());
}

/// A renewal sent at t1 whose commit comes back 3 s later counts from t1, never from its return: held to t1 + 18.9 s,
/// not at t1 + 19 s.
#[test]
fn c1_a_renewal_committed_late_counts_from_its_send() {
    let clock = Arc::new(Clock::default());
    let row = Row::new(&clock);
    let l = lease(&clock, true, A);
    clock.ms(2_000);
    *row.next.lock().unwrap() = Next::Late(Duration::from_secs(3));
    assert_eq!(l.renew_once(&*row), Renewal::Renewed);
    assert_eq!(
        clock.now(),
        Duration::from_millis(5_000),
        "harness: it came back late"
    );
    clock.ms(2_000 + 18_900);
    assert!(l.held_for_ack());
    clock.ms(2_000 + 19_000);
    assert!(
        !l.held_for_ack(),
        "the lease ran from the commit's return, not from the send"
    );
}

/// Lane nv-stx3's condition 1: an old-generation holder after a re-acquire is not held. A (generation 1) holds; B, the
/// restarted process, acquires generation 2 over A's row. A's next renewal is a conflict: A is lost for good (a later
/// answer cannot revive it) and never held again. B, which took the row over, does not ack until one TTL after its
/// acquire on this node's clock (A's lease may run until then), and holds after that.
#[test]
fn c1_an_old_generation_after_a_reacquire_is_never_held_again() {
    let clock = Arc::new(Clock::default());
    let row = Row::new(&clock);
    let a = lease(&clock, true, A);
    let b = lease(&clock, true, B);
    assert_eq!(a.renew_once(&*row), Renewal::Renewed);
    assert!(a.held_for_ack());
    clock.ms(1_000);
    assert_eq!(b.renew_once(&*row), Renewal::Renewed);
    assert_eq!(row.row.lock().unwrap().as_ref().unwrap().0.generation, 2);
    // DENY: B took A's row over: no ack before A's lease surely ran out (one TTL from B's acquire)
    assert_eq!(b.not_before(), Duration::from_millis(1_000 + 20_000));
    assert!(!b.held_for_ack());
    // DENY: A's renewal now conflicts; A is lost and nothing was written
    clock.ms(5_000);
    let before = row.row.lock().unwrap().clone();
    assert_eq!(a.renew_once(&*row), Renewal::Lost);
    assert!(!a.held_for_ack());
    assert_eq!(*row.row.lock().unwrap(), before, "a refused renewal wrote");
    // DENY: lost never recovers: no further port call, never held, however the clock moves
    let calls = *row.calls.lock().unwrap();
    assert_eq!(a.renew_once(&*row), Renewal::Lost);
    assert_eq!(
        *row.calls.lock().unwrap(),
        calls,
        "a lost lease called the port"
    );
    clock.ms(6_000);
    assert!(!a.held_for_ack());
    // ALLOW: B renews; once its takeover wait has passed it holds
    for t in [6_000, 11_000, 16_000, 21_000] {
        clock.ms(t);
        assert_eq!(b.renew_once(&*row), Renewal::Renewed);
    }
    clock.ms(21_000);
    assert!(b.held_for_ack());
    assert!(!a.held_for_ack());
}

/// A fenced row stops the holder for good (slice C2 writes the fence; here the row is fenced by hand).
#[test]
fn c1_a_fenced_row_loses_the_lease_for_good() {
    let clock = Arc::new(Clock::default());
    let row = Row::new(&clock);
    let l = lease(&clock, true, A);
    assert_eq!(l.renew_once(&*row), Renewal::Renewed);
    row.fence();
    clock.ms(1_000);
    // fenced at its own generation; the revision moved, so the renewal by revision is the conflict, and by generation
    // alone (an unknown last outcome) the fence: both lose the lease
    assert_eq!(l.renew_once(&*row), Renewal::Lost);
    assert!(!l.held_for_ack());
    let clock = Arc::new(Clock::default());
    let row = Row::new(&clock);
    let l = lease(&clock, true, A);
    assert_eq!(l.renew_once(&*row), Renewal::Renewed);
    *row.next.lock().unwrap() = Next::Fail;
    assert_eq!(l.renew_once(&*row), Renewal::Failed);
    row.fence();
    assert_eq!(l.renew_once(&*row), Renewal::Fenced);
    assert!(!l.held_for_ack());
    assert_eq!(l.renew_once(&*row), Renewal::Lost);
}

/// §5.4 "One node": a lease that is not required (one storage node) is always held, written or not, at any time.
#[test]
fn c1_one_storage_node_is_always_held() {
    let clock = Arc::new(Clock::default());
    let l = lease(&clock, false, A);
    assert!(!l.required());
    for t in [0, 19_000, 3_600_000] {
        clock.ms(t);
        assert!(l.held_for_ack());
    }
}

/// The renewing thread renews every renewal interval and stops once the lease is lost (a re-acquire by another
/// process), on the fake clock (each sleep moves it).
#[test]
fn c1_the_renewal_thread_renews_each_interval_and_stops_when_lost() {
    let clock = Arc::new(Clock::default());
    let row = Row::new(&clock);
    let l = Arc::new(lease(&clock, true, A));
    assert_eq!(l.renew_interval(), Duration::from_millis(5_000));
    let calls = || *row.calls.lock().unwrap();
    super::writer_lease::spawn_renewals(
        Arc::clone(&l),
        Arc::clone(&row) as Arc<dyn LeasePort>,
        None,
    )
    .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    // ALLOW: it acquires, then renews at its interval (each sleep moves the fake clock 5 s). Wait on the row itself:
    // the port counts a call before it writes the row, so `calls()` can run one write ahead of `renew_seq`
    // (aarch64 main, 16 Nov 2026: "renewed 1 times" after 3 calls)
    let renew_seq = || {
        row.row
            .lock()
            .unwrap()
            .as_ref()
            .map_or(0, |(r, _)| r.renew_seq)
    };
    while renew_seq() < 2 {
        assert!(
            std::time::Instant::now() < deadline,
            "renewed {} times in 10 s",
            renew_seq()
        );
        std::thread::yield_now();
    }
    // another process takes the row over: the thread's next renewal conflicts, and it stops
    let b = lease(&clock, true, B);
    assert_eq!(b.renew_once(&*row), Renewal::Renewed);
    let mut last = calls();
    loop {
        std::thread::sleep(Duration::from_millis(100));
        let now = calls();
        if now == last {
            break;
        }
        last = now;
        assert!(
            std::time::Instant::now() < deadline,
            "the thread never stopped"
        );
    }
    assert!(!l.held_for_ack());
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(calls(), last, "a lost lease's thread still calls the port");
}
