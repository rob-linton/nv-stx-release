#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use nv_stx_cp_019_tikv_metadata::time_state::{FrontierCas, TimeStateRead};
use nv_stx_metadata::records::time_state::{encode_time_record, time_frontier_key};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

const NODE: [u8; 16] = [0x5A; 16];
/// 2026-11-11T00:00:00Z in Unix ns: the time the fake sources agree on at boottime 0.
const T0_NS: i64 = 1_794_355_200_000_000_000;

/// A boottime the test moves by hand.
#[derive(Clone, Default)]
struct Clock(Arc<AtomicU64>);
impl MonotonicClock for Clock {
    fn boottime_ns(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// An in-memory store holding a policy and a frontier record; every CAS is checked against the stored bytes as CP-019
/// checks it (exact bytes), and recorded.
struct Store {
    /// The stored policy (a test moves it to model an operator's `PATCH S/time-policy`).
    policy: Mutex<Option<TimePolicy>>,
    frontier: Mutex<Option<(TimeFrontier, u64)>>,
    cas: Mutex<Vec<(Option<Vec<u8>>, TimeFrontier)>>,
    lose_next: Mutex<bool>,
    /// Every read fails while set (an unreachable metadata store).
    fail_read: Mutex<bool>,
}

fn bytes(f: &(TimeFrontier, u64)) -> Vec<u8> {
    encode_time_record(&time_frontier_key().unwrap(), &f.0, f.1).unwrap()
}

impl TimeStore for &Store {
    fn read(&self) -> Result<TimeStateRead, String> {
        if *self.fail_read.lock().unwrap() {
            return Err("MD_UNAVAILABLE".into());
        }
        let f = self.frontier.lock().unwrap().clone();
        Ok(TimeStateRead {
            read_ts: 1,
            policy: self.policy.lock().unwrap().clone().map(|p| (p, 1)),
            frontier_raw: f.as_ref().map(bytes),
            frontier: f,
        })
    }
    fn cas(&self, expected: Option<&[u8]>, new: &TimeFrontier) -> Result<FrontierCas, String> {
        self.cas
            .lock()
            .unwrap()
            .push((expected.map(<[u8]>::to_vec), new.clone()));
        let mut f = self.frontier.lock().unwrap();
        if std::mem::take(&mut *self.lose_next.lock().unwrap())
            || f.as_ref().map(bytes).as_deref() != expected
        {
            return Ok(FrontierCas::Conflict {
                current: f.as_ref().map(|x| x.0.clone()),
            });
        }
        let rev = f.as_ref().map_or(1, |x| x.1 + 1);
        *f = Some((new.clone(), rev));
        Ok(FrontierCas::Applied)
    }
}

/// Sources answering an interval of ±1 ms around the agreed time at the boottime they are sampled; `dead` sources
/// fail.
struct Fake {
    dead: Vec<&'static str>,
}
impl Probe for Fake {
    fn sample(
        &mut self,
        src: &TimePolicySource,
        _: u32,
        clock: &dyn MonotonicClock,
    ) -> Result<Sample, String> {
        if self.dead.contains(&src.id.as_str()) {
            return Err("unreachable".into());
        }
        let b = clock.boottime_ns();
        let mid = T0_NS + i64::try_from(b).unwrap();
        Ok(Sample {
            boottime_ns: b,
            lower_unix_ns: mid - 1_000_000,
            upper_unix_ns: mid + 1_000_000,
        })
    }
    fn reset(&mut self) {}
}

fn policy() -> TimePolicy {
    let src = |id: &str| TimePolicySource {
        id: id.to_owned(),
        kind: TimeSourceKind::Nts as i32,
        endpoint_ref: format!("{id}.example:4460"),
        trust_anchor_ref: "file:/etc/ssl/certs/ca-certificates.crt".to_owned(),
    };
    TimePolicy::with_defaults(vec![src("a"), src("b")])
}

fn store(policy: Option<TimePolicy>) -> Store {
    Store {
        policy: Mutex::new(policy),
        frontier: Mutex::new(None),
        cas: Mutex::new(Vec::new()),
        lose_next: Mutex::new(false),
        fail_read: Mutex::new(false),
    }
}

fn sampler<'a>(
    s: &'a Store,
    dead: Vec<&'static str>,
    clock: &Clock,
) -> (Sampler<&'a Store, Fake>, Arc<TimeStatus>) {
    let status = Arc::new(TimeStatus::new(String::new()));
    let node = NodeId::from_bytes(NODE).unwrap();
    (
        Sampler::new(
            s,
            Fake { dead },
            Box::new(clock.clone()),
            node,
            false,
            Arc::clone(&status),
        ),
        status,
    )
}

/// No TimePolicy: the evaluator reports `time_policy=none`, nothing is sampled or written.
#[test]
fn no_policy_samples_and_writes_nothing() {
    let s = store(None);
    let clock = Clock::default();
    let (mut t, status) = sampler(&s, vec![], &clock);
    assert_eq!(t.tick(), IDLE_TICK);
    assert!(
        status.text().contains("time_policy=none"),
        "{}",
        status.text()
    );
    assert!(s.cas.lock().unwrap().is_empty());
}

/// ALLOW: two agreeing NTS sources qualify; the first frontier is written from an absent key (expected `None`) at
/// generation 1, certified by this node, at the qualified lower bound; the next write waits a sample interval and then
/// CASes from the stored bytes at generation 2.
#[test]
fn two_agreeing_sources_qualify_and_write_the_frontier() {
    let s = store(Some(policy()));
    let clock = Clock::default();
    clock.0.store(1_000_000_000, Ordering::SeqCst);
    let (mut t, status) = sampler(&s, vec![], &clock);
    assert_eq!(t.tick(), Duration::from_millis(32_000));
    assert!(
        status
            .text()
            .starts_with("time=qualified policy_gen=1 sampled=2/2"),
        "{}",
        status.text()
    );
    {
        let cas = s.cas.lock().unwrap();
        assert_eq!(cas.len(), 1);
        let (expected, f) = &cas[0];
        assert_eq!(expected, &None);
        assert_eq!(
            (f.generation, f.certified_by.as_slice(), f.test_clock),
            (1, &NODE[..], false)
        );
        assert!(f.hwm_lower_ms <= (T0_NS + 1_000_000_000) / 1_000_000);
    }
    assert!(status.text().ends_with(&format!(
        "frontier_ms={}",
        s.cas.lock().unwrap()[0].1.hwm_lower_ms
    )));
    // within the interval: no second write
    clock.0.store(2_000_000_000, Ordering::SeqCst);
    t.tick();
    assert_eq!(s.cas.lock().unwrap().len(), 1);
    // after it: a CAS from the stored bytes, generation 2
    clock.0.store(34_000_000_000, Ordering::SeqCst);
    t.tick();
    let cas = s.cas.lock().unwrap();
    assert_eq!(cas.len(), 2);
    let first = (cas[0].1.clone(), 1);
    assert_eq!(cas[1].0.as_deref(), Some(bytes(&first).as_slice()));
    assert_eq!(cas[1].1.generation, 2);
    assert!(cas[1].1.hwm_lower_ms > cas[0].1.hwm_lower_ms);
}

/// A probe that counts every dial; it never answers.
struct Counting(Arc<AtomicU64>);
impl Probe for Counting {
    fn sample(
        &mut self,
        _: &TimePolicySource,
        _: u32,
        _: &dyn MonotonicClock,
    ) -> Result<Sample, String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err("counted".into())
    }
    fn reset(&mut self) {}
}

/// XO ruling TT-A1 (the product start runs this sampler): with no TimePolicy row the sampler starts and ticks as
/// usual, makes no NTS attempt at all (zero dials over several ticks), and the handle the request path reads stays
/// unqualified, so `internal.auz.session_resolve` answers 503 `AUZ_TIME_UNTRUSTED`.
#[test]
fn tt_a1_no_time_policy_dials_nothing_and_the_handle_stays_unqualified() {
    let s = store(None);
    let clock = Clock::default();
    let dials = Arc::new(AtomicU64::new(0));
    let status = Arc::new(TimeStatus::new(String::new()));
    let mut t = Sampler::new(
        &s,
        Counting(Arc::clone(&dials)),
        Box::new(clock.clone()),
        NodeId::from_bytes(NODE).unwrap(),
        false,
        Arc::clone(&status),
    );
    let time = t.time();
    for _ in 0..3 {
        assert_eq!(t.tick(), IDLE_TICK);
        clock.0.fetch_add(30_000_000_000, Ordering::SeqCst);
    }
    assert_eq!(dials.load(Ordering::SeqCst), 0, "no NTS attempt");
    assert!(time.now().is_err());
    assert!(
        status.text().contains("time_policy=none"),
        "{}",
        status.text()
    );
    // PRESERVE on the same counter: with a policy the same probe is dialled for each source
    let s = store(Some(policy()));
    let mut t = Sampler::new(
        &s,
        Counting(Arc::clone(&dials)),
        Box::new(clock.clone()),
        NodeId::from_bytes(NODE).unwrap(),
        false,
        status,
    );
    t.tick();
    assert_eq!(dials.load(Ordering::SeqCst), 2);
}

/// XO ruling TT-A1: the request path's handle reads the evaluator the sampler feeds: unqualified before the first
/// tick, then the qualified interval at the handle's own boottime, `Qualified` (no test clock).
#[test]
fn tt_a1_the_handle_reads_what_the_sampler_qualified() {
    let s = store(Some(policy()));
    let clock = Clock::default();
    clock.0.store(1_000_000_000, Ordering::SeqCst);
    let (mut t, _) = sampler(&s, vec![], &clock);
    let time = t.time();
    assert!(time.now().is_err(), "nothing sampled yet");
    t.tick();
    let (q, quality) = time.now().unwrap();
    assert_eq!(quality, TimeQuality::Qualified);
    let mid_ms = (T0_NS + 1_000_000_000) / 1_000_000;
    assert!(
        q.lower().as_millis() <= mid_ms && mid_ms <= q.upper().as_millis(),
        "{q:?}"
    );
}

/// DENY: one reachable source of two never qualifies a production node (min_agreeing 2) and writes no frontier.
#[test]
fn one_source_of_two_does_not_qualify() {
    let s = store(Some(policy()));
    let clock = Clock::default();
    clock.0.store(1_000_000_000, Ordering::SeqCst);
    let (mut t, status) = sampler(&s, vec!["b"], &clock);
    t.tick();
    assert!(
        status
            .text()
            .starts_with("time=qualifying policy_gen=1 sampled=1/2"),
        "{}",
        status.text()
    );
    assert!(s.cas.lock().unwrap().is_empty());
}

/// A lost CAS is not recorded as written: the node holds no frontier and tries again at the next tick, from the bytes
/// it then reads.
#[test]
fn a_lost_cas_is_retried_from_a_fresh_read() {
    let s = store(Some(policy()));
    *s.lose_next.lock().unwrap() = true;
    let clock = Clock::default();
    clock.0.store(1_000_000_000, Ordering::SeqCst);
    let (mut t, status) = sampler(&s, vec![], &clock);
    t.tick();
    assert!(
        status.text().ends_with("frontier_ms=none"),
        "{}",
        status.text()
    );
    clock.0.store(2_000_000_000, Ordering::SeqCst);
    t.tick();
    let cas = s.cas.lock().unwrap();
    assert_eq!(cas.len(), 2, "retried at the next tick");
    assert!(s.frontier.lock().unwrap().is_some());
}

/// T2b-3 review M1: a frontier another node writes after this sampler started reaches the rollback check. The node
/// qualifies and writes its own frontier. Another node then stores one 60 s ahead of the sources (its own certifier,
/// a later generation). At the next tick the node is `Blocked(Rollback)`, holds the stored frontier, and offers no
/// write behind it, so it is not refused every tick.
#[test]
fn a_frontier_another_node_wrote_after_start_blocks_a_rollback() {
    let s = store(Some(policy()));
    let clock = Clock::default();
    clock.0.store(1_000_000_000, Ordering::SeqCst);
    let (mut t, status) = sampler(&s, vec![], &clock);
    t.tick();
    assert!(
        status.text().starts_with("time=qualified"),
        "{}",
        status.text()
    );
    let ahead_ms = (T0_NS + 1_000_000_000) / 1_000_000 + 60_000;
    *s.frontier.lock().unwrap() = Some((
        TimeFrontier {
            hwm_lower_ms: ahead_ms,
            certified_by: vec![0x77; 16],
            generation: 2,
            test_clock: false,
        },
        2,
    ));
    clock.0.store(40_000_000_000, Ordering::SeqCst);
    t.tick();
    assert!(
        status.text().starts_with("time=blocked:Rollback"),
        "{}",
        status.text()
    );
    assert!(
        status.text().ends_with(&format!("frontier_ms={ahead_ms}")),
        "{}",
        status.text()
    );
    assert_eq!(
        s.cas.lock().unwrap().len(),
        1,
        "only the node's own first write"
    );
}

/// The real probe refuses a trust anchor that is not `file:<absolute path>` before any connection (fail closed).
#[test]
fn the_probe_refuses_an_unresolvable_anchor_before_dialing() {
    let mut p = NtsProbe::default();
    for anchor in ["bundle:nts-roots-v1", "file:relative.pem", ""] {
        assert!(p.config(anchor).is_err(), "{anchor}");
    }
    let src = TimePolicySource {
        id: "x".into(),
        kind: TimeSourceKind::Nts as i32,
        endpoint_ref: "no-port".into(),
        trust_anchor_ref: "file:/nonexistent.pem".into(),
    };
    assert!(p.sample(&src, 100, &Clock::default()).is_err());
}

// The development test clock: the sampler reads its script for an admitted source only.

/// 2026-11-11T00:00:00Z in Unix ms: the script reads the same time the fake NTS sources agree on.
const T0_MS: i64 = T0_NS / 1_000_000;

fn tc_source() -> TimePolicySource {
    TimePolicySource {
        id: "tc".to_owned(),
        kind: TimeSourceKind::DevelopmentTestClock as i32,
        endpoint_ref: String::new(),
        trust_anchor_ref: String::new(),
    }
}

/// A policy whose only source is the test clock, with `min_agreeing_sources` 1 (single-node development).
fn tc_policy() -> TimePolicy {
    let mut p = TimePolicy::with_defaults(vec![tc_source()]);
    p.min_agreeing_sources = 1;
    p
}

fn dev_sampler<'a>(
    s: &'a Store,
    clock: &Clock,
    development: bool,
    script: Option<Script>,
) -> (Sampler<&'a Store, Fake>, Arc<TimeStatus>) {
    let status = Arc::new(TimeStatus::new(String::new()));
    let mut t = Sampler::new(
        s,
        Fake { dead: vec![] },
        Box::new(clock.clone()),
        NodeId::from_bytes(NODE).unwrap(),
        development,
        Arc::clone(&status),
    );
    t.set_test_clock(script);
    (t, status)
}

/// DENY (SEAM-06 OD-LK-08): with no active development epoch the test-clock source is not admitted, so the script is
/// never read (it is not in the sampled count). A test-clock-only policy stays unqualified and writes no frontier.
/// Beside two NTS sources, time qualifies from NTS alone as `Qualified`, never `TestClock`, and the frontier written
/// carries `test_clock: false`.
#[test]
fn deny_no_development_epoch_never_samples_the_test_clock() {
    let script = || Some(Script::new(T0_MS, 5, vec![]).unwrap());
    let clock = Clock::default();
    clock.0.store(1_000_000_000, Ordering::SeqCst);
    let s = store(Some(tc_policy()));
    let (mut t, status) = dev_sampler(&s, &clock, false, script());
    let time = t.time();
    t.tick();
    assert_eq!(
        status.text(),
        "time=unqualified policy_gen=1 sampled=0/0 test_clock=false frontier_ms=none"
    );
    assert!(time.now().is_err());
    assert!(s.cas.lock().unwrap().is_empty());

    let mut mixed = policy();
    mixed.sources.push(tc_source());
    let s = store(Some(mixed));
    let (mut t, status) = dev_sampler(&s, &clock, false, script());
    let time = t.time();
    t.tick();
    assert!(
        status
            .text()
            .starts_with("time=qualified policy_gen=1 sampled=2/2 test_clock=false"),
        "{}",
        status.text()
    );
    assert_eq!(time.now().unwrap().1, TimeQuality::Qualified);
    let cas = s.cas.lock().unwrap();
    assert_eq!(cas.len(), 1);
    assert!(!cas[0].1.test_clock, "an NTS frontier is not tagged");
}

/// ALLOW (SEAM-06 OD-LK-08): in an active development epoch with a script, the admitted test-clock source is read and
/// qualifies (single-node development, `min_agreeing_sources` 1): the request path's reading is `TestClock`, the status
/// says `test_clock=true`, and the frontier written carries `test_clock: true` at the scripted time. Without a script
/// the admitted source is not sampled, so nothing qualifies (fail closed).
#[test]
fn allow_an_active_epoch_and_a_script_yield_test_clock_and_a_tagged_frontier() {
    let clock = Clock::default();
    clock.0.store(1_000_000_000, Ordering::SeqCst);
    let s = store(Some(tc_policy()));
    let script = Script::new(T0_MS, 5, vec![]).unwrap();
    let (mut t, status) = dev_sampler(&s, &clock, true, Some(script));
    let time = t.time();
    t.tick();
    assert!(
        status
            .text()
            .starts_with("time=qualified policy_gen=1 sampled=1/1 test_clock=true"),
        "{}",
        status.text()
    );
    let (q, quality) = time.now().unwrap();
    assert_eq!(quality, TimeQuality::TestClock);
    let mid_ms = T0_MS + 1_000;
    assert_eq!(
        (q.lower().as_millis(), q.upper().as_millis()),
        (mid_ms - 5, mid_ms + 5)
    );
    {
        let cas = s.cas.lock().unwrap();
        assert_eq!(cas.len(), 1);
        let f = &cas[0].1;
        assert_eq!(
            (
                f.generation,
                f.certified_by.as_slice(),
                f.test_clock,
                f.hwm_lower_ms
            ),
            (1, &NODE[..], true, mid_ms - 5)
        );
    }

    // no script: the admitted source is not sampled, time does not qualify, nothing is written
    let s = store(Some(tc_policy()));
    let (mut t, status) = dev_sampler(&s, &clock, true, None);
    let time = t.time();
    t.tick();
    assert_eq!(
        status.text(),
        "time=qualifying policy_gen=1 sampled=0/1 test_clock=true frontier_ms=none"
    );
    assert!(time.now().is_err());
    assert!(s.cas.lock().unwrap().is_empty());
}

/// DENY: a scripted forward jump reaches the real §3.15.4 step 5 through the sampler: the node qualifies, then the jump
/// (120 s, past the 60 s `max_forward_step_ms`) blocks it with `ForwardJump`, and no frontier is written at the jump.
#[test]
fn deny_a_scripted_forward_jump_blocks_the_sampler() {
    let clock = Clock::default();
    clock.0.store(1_000_000_000, Ordering::SeqCst);
    let s = store(Some(tc_policy()));
    let jump = nv_stx_locks::time::test_clock::Step {
        at_boottime_ns: 20_000_000_000,
        delta_ms: 120_000,
    };
    let script = Script::new(T0_MS, 5, vec![jump]).unwrap();
    let (mut t, status) = dev_sampler(&s, &clock, true, Some(script));
    let time = t.time();
    t.tick();
    assert!(
        status.text().starts_with("time=qualified"),
        "{}",
        status.text()
    );
    clock.0.store(34_000_000_000, Ordering::SeqCst);
    t.tick();
    assert!(
        status
            .text()
            .starts_with("time=blocked:ForwardJump policy_gen=1 sampled=1/1 test_clock=true"),
        "{}",
        status.text()
    );
    assert!(time.now().is_err());
    assert_eq!(
        s.cas.lock().unwrap().len(),
        1,
        "only the write before the jump"
    );
}

// Test-clock slice (c): the script the agent sets over `system.time.test_clock_script` is the one the sampler reads.

/// The storage side of the op over one time handle, as `ProductHandler` serves it.
struct OpHost(TimeHandle);

impl crate::scc_metadata::test_clock_script::ScriptHost for OpHost {
    fn slot(&self) -> &ScriptSlot {
        self.0.script_slot()
    }
    fn boottime_ns(&self) -> u64 {
        self.0.boottime_ns()
    }
    fn node(&self) -> NodeId {
        NodeId::from_bytes(NODE).unwrap()
    }
}

/// One agent dispatch of the op with `body`.
fn op(h: &OpHost, body: &str) -> serde_json::Value {
    use crate::scc_metadata::test_clock_script::{OP_TEST_CLOCK_SCRIPT, answer};
    let rq = nv_stx_mgmt_api::dispatch::DispatchRequest {
        request_id: vec![0x3c; 16],
        operation: OP_TEST_CLOCK_SCRIPT.into(),
        body: body.as_bytes().to_vec(),
        deadline_unix_ms: nv_stx_mgmt_api::dispatch::DEADLINE_NO_WALL_CLOCK,
        ..Default::default()
    };
    let r = answer(h, &nv_stx_mgmt_api::scc::Origin::Host, &[0x3c; 16], &rq);
    let mut v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    v["status"] = r.status.into();
    v
}

/// ALLOW, end to end on storage (nv-stx3's condition (iv)(a), nv-stx's conditions): in an active development epoch the
/// agent's set (through the op, not a test setter) makes the admitted test-clock source read the script, so the request
/// path's time is `TestClock` at the scripted instant; when the epoch ends the evaluator is rebuilt without the test
/// clock (no reading is `TestClock`, time is not qualified) and the op's get answers no script. A set refused for
/// another epoch left the sampler as it was.
#[test]
fn tclk_c_allow_the_ops_script_is_test_clock_until_the_epoch_ends() {
    let clock = Clock::default();
    clock.0.store(1_000_000_000, Ordering::SeqCst);
    let s = store(Some(tc_policy()));
    let state = Arc::new(Mutex::new(Some(crate::node_mode::NodeState {
        mode: nv_stx_config::devmode::NodeMode::Development,
        epoch: DevelopmentEpoch::new(2).unwrap(),
    })));
    let read = Arc::clone(&state);
    let slot = Arc::new(ScriptSlot::new(Arc::new(move || *read.lock().unwrap())));
    let time = TimeHandle::new(Evaluator::new(None, true), Arc::new(clock.clone()), slot);
    let status = Arc::new(TimeStatus::new(String::new()));
    let mut t = Sampler::with_time(
        &s,
        Fake { dead: vec![] },
        time.clone(),
        NodeId::from_bytes(NODE).unwrap(),
        true,
        Arc::clone(&status),
    );
    let h = OpHost(time.clone());
    let script = format!(r#"{{"offset_ms":{T0_MS},"uncertainty_ms":5,"steps":[]}}"#);
    // DENY first: another epoch is refused, and the admitted source has nothing to read
    let refused = op(
        &h,
        &format!(r#"{{"verb":"set","development_epoch":"3","script":{script}}}"#),
    );
    assert_eq!(refused["detail_code"], "MGT_DEV_MODE_REQUIRED");
    t.tick();
    assert_eq!(
        status.text(),
        "time=qualifying policy_gen=1 sampled=0/1 test_clock=true frontier_ms=none"
    );
    assert!(time.now().is_err());
    let set = op(
        &h,
        &format!(r#"{{"verb":"set","development_epoch":"2","script":{script}}}"#),
    );
    assert_eq!(set["status"], 200, "{set}");
    t.tick();
    assert!(
        status
            .text()
            .starts_with("time=qualified policy_gen=1 sampled=1/1 test_clock=true"),
        "{}",
        status.text()
    );
    let (q, quality) = time.now().unwrap();
    assert_eq!(quality, TimeQuality::TestClock);
    let mid_ms = T0_MS + 1_000;
    assert_eq!(
        (q.lower().as_millis(), q.upper().as_millis()),
        (mid_ms - 5, mid_ms + 5)
    );
    // the epoch ends: storage's own mode leaves development
    *state.lock().unwrap() = Some(crate::node_mode::PILOT_NODE);
    clock.0.store(2_000_000_000, Ordering::SeqCst);
    t.tick();
    assert!(
        status
            .text()
            .starts_with("time=unqualified policy_gen=1 sampled=0/0 test_clock=false"),
        "{}",
        status.text()
    );
    assert!(time.now().is_err());
    let got = op(&h, r#"{"verb":"get"}"#);
    assert_eq!(
        (got["status"].clone(), got["script"].clone()),
        (200.into(), serde_json::Value::Null)
    );
}

/// DENY (review M1): the epoch ends on a tick whose store read fails. The tick returns early on the failed read, yet
/// the evaluator admitted under the ended epoch is already gone, so the request path's time is never `TestClock` (it
/// is not qualified at all) although the last test-clock reading is well inside its evidence age.
#[test]
fn tclk_c_deny_an_ended_epoch_with_an_unreadable_store_is_never_test_clock() {
    let clock = Clock::default();
    clock.0.store(1_000_000_000, Ordering::SeqCst);
    let s = store(Some(tc_policy()));
    let state = Arc::new(Mutex::new(Some(crate::node_mode::NodeState {
        mode: nv_stx_config::devmode::NodeMode::Development,
        epoch: DevelopmentEpoch::new(2).unwrap(),
    })));
    let read = Arc::clone(&state);
    let slot = Arc::new(ScriptSlot::new(Arc::new(move || *read.lock().unwrap())));
    let time = TimeHandle::new(Evaluator::new(None, true), Arc::new(clock.clone()), slot);
    let status = Arc::new(TimeStatus::new(String::new()));
    let mut t = Sampler::with_time(
        &s,
        Fake { dead: vec![] },
        time.clone(),
        NodeId::from_bytes(NODE).unwrap(),
        true,
        Arc::clone(&status),
    );
    let h = OpHost(time.clone());
    let script = format!(r#"{{"offset_ms":{T0_MS},"uncertainty_ms":5,"steps":[]}}"#);
    let set = op(
        &h,
        &format!(r#"{{"verb":"set","development_epoch":"2","script":{script}}}"#),
    );
    assert_eq!(set["status"], 200, "{set}");
    t.tick();
    assert_eq!(time.now().unwrap().1, TimeQuality::TestClock);
    // the epoch ends and, on that same tick, the metadata store is unreachable
    *state.lock().unwrap() = Some(crate::node_mode::PILOT_NODE);
    *s.fail_read.lock().unwrap() = true;
    clock.0.store(2_000_000_000, Ordering::SeqCst);
    t.tick();
    assert!(
        status
            .text()
            .starts_with("time=unqualified time_policy=unreadable("),
        "{}",
        status.text()
    );
    let now = time.now();
    assert!(!matches!(now, Ok((_, TimeQuality::TestClock))), "{now:?}");
    assert!(now.is_err(), "{now:?}");
}

/// SEAM-06 §3.15.3 (`Qualified --> Qualifying: time policy generation changed`; §3.15.5: any change sets every node to
/// `Qualifying`). ALLOW: two agreeing sources qualify at generation 1. Then an operator's change stores generation 2
/// naming one of those sources and one unreachable one: at the next tick the evaluator is rebuilt for generation 2 and
/// is `Qualifying`, not `Qualified`, and the request path's handle refuses time, although source `a`, sampled under
/// generation 1, still answers (no old sample carries over). PRESERVE: a generation-2 policy whose sources answer
/// re-qualifies from fresh samples on the following tick.
#[test]
fn ttp_a_policy_generation_change_requalifies_from_fresh_samples() {
    let s = store(Some(policy()));
    let clock = Clock::default();
    clock.0.store(1_000_000_000, Ordering::SeqCst);
    let (mut t, status) = sampler(&s, vec!["c"], &clock);
    let time = t.time();
    t.tick();
    assert!(
        status.text().starts_with("time=qualified policy_gen=1"),
        "{}",
        status.text()
    );
    assert!(time.now().is_ok());
    // the operator's change: generation 2, sources a and c (c unreachable)
    let mut g2 = policy();
    g2.generation = 2;
    g2.sources[1].id = "c".into();
    g2.sources[1].endpoint_ref = "c.example:4460".into();
    *s.policy.lock().unwrap() = Some(g2);
    clock.0.store(2_000_000_000, Ordering::SeqCst);
    t.tick();
    assert!(
        status
            .text()
            .starts_with("time=qualifying policy_gen=2 sampled=1/2"),
        "{}",
        status.text()
    );
    assert!(
        time.now().is_err(),
        "not Qualified until fresh samples agree"
    );
    // PRESERVE: generation 3 back on two answering sources re-qualifies from fresh samples
    let mut g3 = policy();
    g3.generation = 3;
    *s.policy.lock().unwrap() = Some(g3);
    clock.0.store(3_000_000_000, Ordering::SeqCst);
    t.tick();
    assert!(
        status.text().starts_with("time=qualified policy_gen=3"),
        "{}",
        status.text()
    );
    assert!(time.now().is_ok());
}

/// S6.29 P5 (q150, Rob 18 Nov: move the bed-only writer-lock acquire into the shipped build), through the product's own
/// trusted time: the exec host's writer-lock gates read this sampler's handle (`ExecHost::with_trusted_time`) at each
/// op, on a product stamp (the synced kernel clock, never trusted on its own).
/// ALLOW: with the time policy's two NTS sources agreeing (`Qualified`) and the switch on (replay finished), an acquire
/// passes both gates, and its events' advisory time is the reading's lower bound.
/// DENY: with the switch off, the acquire is refused METHOD_UNSUPPORTED `ERR_UNSUPPORTED`, today's code; with no
/// qualified reading yet (before the first tick), or one source of two, or no handle at all, every op is refused FAILED
/// `ERR_FEATURE_UNQUALIFIED` as before, the switch on or off (SEAM-06 INV-LK-31, INV-LK-32).
#[test]
fn s629_p5_a_product_writer_lock_acquire_needs_qualified_time_and_the_switch() {
    use crate::exec::serve::{
        writer_lock_event_ns, writer_lock_switch, writer_lock_time_gate, writer_lock_trusted,
    };
    use nv_stx_errors::err;
    use nv_stx_rpc::proto::exec as px;
    use nv_stx_rpc::status::RpcStatus;
    let product = crate::stamp::StampClock::Synced {
        read: crate::stamp::tests::synced,
    };
    let acquire = px::WRITER_LOCK_OP_ACQUIRE;
    let gates = |time: Option<&TimeHandle>, on: bool| {
        writer_lock_time_gate(writer_lock_trusted(&product, time))
            .or_else(|| writer_lock_switch(acquire, on, true))
    };
    let unqualified = |r: Option<nv_stx_rpc::proto::ResponseEnvelope>| {
        let r = r.expect("refused");
        r.status == RpcStatus::Failed.to_wire()
            && r.error.map(|e| e.code) == Some(err::ERR_FEATURE_UNQUALIFIED.get())
    };
    // DENY: no handle (a host given none) is the old product: refused unqualified, the switch on or off
    for on in [false, true] {
        assert!(unqualified(gates(None, on)), "no handle, switch {on}");
    }
    assert_eq!(writer_lock_event_ns(None), 1);
    let s = store(Some(policy()));
    let clock = Clock::default();
    clock.0.store(1_000_000_000, Ordering::SeqCst);
    let (mut t, _) = sampler(&s, vec![], &clock);
    let time = t.time();
    // DENY: nothing sampled yet, so nothing qualified
    for on in [false, true] {
        assert!(
            unqualified(gates(Some(&time), on)),
            "unsampled, switch {on}"
        );
    }
    t.tick();
    assert_eq!(time.now().unwrap().1, TimeQuality::Qualified);
    // ALLOW: qualified time and the switch on: both gates pass
    assert!(
        gates(Some(&time), true).is_none(),
        "qualified time + switch on"
    );
    let ns = writer_lock_event_ns(Some(&time));
    assert_eq!(ns, time.now().unwrap().0.lower().as_millis() * 1_000_000);
    assert!(
        ns > T0_NS - 60_000_000_000,
        "{ns} is the reading, not the minimum"
    );
    // DENY: the switch off is refused with today's code, trusted time or not
    let off = gates(Some(&time), false).expect("refused while off");
    assert_eq!(off.status, RpcStatus::MethodUnsupported.to_wire());
    assert_eq!(off.error.map(|e| e.code), Some(err::ERR_UNSUPPORTED.get()));
    // DENY: one reachable source of two never qualifies, so the gate stays shut with the switch on
    let s1 = store(Some(policy()));
    let (mut t1, _) = sampler(&s1, vec!["b"], &clock);
    let time1 = t1.time();
    t1.tick();
    assert!(time1.now().is_err());
    assert!(unqualified(gates(Some(&time1), true)), "one source of two");
}
