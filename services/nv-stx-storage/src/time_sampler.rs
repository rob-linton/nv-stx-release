//! SEAM-06 §3.15.4 TrustedTime T2b-3: storage's time sampler, a thread beside the MVCC GC threads
//! (`exec::serve::spawn_gc`).
//!
//! Each tick does five steps:
//! 1. It reads TimePolicy and TimeFrontier at one timestamp (CP-019 `read_time_state`, nv-stx's SEAM-03 ruling (b)).
//! 2. It samples each `nts` source of the policy. The NTS-KE runs over TLS 1.3 through nv-stx-net
//!    `tls::nts_ke`, then one authenticated NTPv4 query goes over UDP. Each sample is taken at `CLOCK_BOOTTIME`.
//!    Each `development_test_clock` source the evaluator admitted (only in an active development-mode epoch) is read
//!    from the sampler's test-clock script (`nv_stx_locks::time::test_clock`) at the same boottime; an unadmitted one is
//!    never read.
//! 3. It feeds the samples to `Evaluator::qualifying`, which is rebuilt whenever the policy generation changes.
//! 4. It qualifies at the current boottime.
//! 5. When the qualifier says a frontier write is due, it CASes TimeFrontier from the bytes it read
//!    (`cas_time_frontier`). The certifier is this authority's writer node, set once from the verified identity. The
//!    frontier carries `test_clock: true` while the test clock is an admitted source (§3.15.6).
//!
//! The result goes to [`TimeStatus`], which the STATUS line reads, and a log line marks each change. The evaluator is
//! shared through a [`TimeHandle`]: since XO ruling TT-A1 the request path reads it for `internal.auz.session_resolve`
//! (`scc_session`), whose answer carries storage's qualified time to the agent. The product start runs the same sampler
//! ([`spawn_product`]); with no TimePolicy row it samples nothing (no NTS dial) and time stays unqualified. The host
//! clock is never read.
//!
//! Trust anchors: a source's `trust_anchor_ref` is resolved only in the `file:<absolute path>` form, a PEM bundle
//! read into an explicit `RootCertStore` (INV-WS-53: no OS store). Any other reference leaves that source unsampled,
//! which fails closed. A bundle registry (`bundle:<name>`) is a SEAM-19 follow-up.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use nv_stx_net::tls::nts_ke;

pub(crate) use crate::time_status::TimeStatus;

use nv_stx_locks::time::nts::{self, KeResponse, Request, Sample, SivKey};
use nv_stx_locks::time::qualify::{SourceSample, TimePolicyParams};
#[cfg(test)]
use nv_stx_locks::time::test_clock::Script;
use nv_stx_locks::time::{
    Evaluator, MonotonicClock, QualifiedNow, SourceKind, TimeQuality, TimeSource, TimeState,
    TimeUnavailable, UnixMillis,
};
use nv_stx_metadata::records::time_state::{
    TimeFrontier, TimePolicy, TimePolicySource, TimeSourceKind,
};
use nv_stx_types::generation::{DevelopmentEpoch, TimePolicyGeneration};
use nv_stx_types::id::NodeId;

pub(crate) use script_slot::{NodeStateSource, ScriptSlot};

// test-clock slice (c): the development test-clock script slot
pub(crate) mod script_slot;

/// How long one KE connect, read or write, or one NTP reply, may take.
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// The next tick when the policy cannot be read or none exists.
const IDLE_TICK: Duration = Duration::from_secs(30);
/// The largest NTP reply read.
const MAX_REPLY: usize = 2048;

/// `CLOCK_BOOTTIME`, the clock every sample and every evaluation reads (SEAM-06 `MonotonicClock`).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct BoottimeClock;

impl MonotonicClock for BoottimeClock {
    fn boottime_ns(&self) -> u64 {
        let t = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
        let s = u64::try_from(t.tv_sec).unwrap_or(0);
        let ns = u64::try_from(t.tv_nsec).unwrap_or(0);
        s.saturating_mul(1_000_000_000).saturating_add(ns)
    }
}

/// The two CP-019 calls the sampler makes (a fake in the tests).
pub(crate) trait TimeStore {
    /// `read_time_state`.
    fn read(&self) -> Result<nv_stx_cp_019_tikv_metadata::time_state::TimeStateRead, String>;
    /// `cas_time_frontier`.
    fn cas(
        &self,
        expected: Option<&[u8]>,
        new: &TimeFrontier,
    ) -> Result<nv_stx_cp_019_tikv_metadata::time_state::FrontierCas, String>;
}

/// One source's sampling (a fake in the tests).
pub(crate) trait Probe {
    /// One sample of `src`, taken on `clock`.
    fn sample(
        &mut self,
        src: &TimePolicySource,
        drift_ppm: u32,
        clock: &dyn MonotonicClock,
    ) -> Result<Sample, String>;
    /// Forgets every session (a new policy generation).
    fn reset(&mut self);
}

/// The node's one time evaluator, shared by the sampler thread (which feeds it) and the request path (which reads it:
/// `internal.auz.session_resolve`, XO ruling TT-A1), with the boottime clock both read and the development test-clock
/// script slot (test-clock slice (c): the agent's `system.time.test_clock_script` installs into it, the sampler reads
/// it).
#[derive(Clone)]
pub(crate) struct TimeHandle {
    evaluator: Arc<Mutex<Evaluator>>,
    clock: Arc<dyn MonotonicClock>,
    script: Arc<ScriptSlot>,
}

impl TimeHandle {
    /// A handle over `evaluator`, read on `clock`, with the script slot `script`.
    pub(crate) fn new(
        evaluator: Evaluator,
        clock: Arc<dyn MonotonicClock>,
        script: Arc<ScriptSlot>,
    ) -> Self {
        Self {
            evaluator: Arc::new(Mutex::new(evaluator)),
            clock,
            script,
        }
    }

    /// The development test-clock script slot.
    pub(crate) fn script_slot(&self) -> &ScriptSlot {
        &self.script
    }

    /// `CLOCK_BOOTTIME` now, on the handle's clock.
    pub(crate) fn boottime_ns(&self) -> u64 {
        self.clock.boottime_ns()
    }

    fn lock(&self) -> MutexGuard<'_, Evaluator> {
        self.evaluator
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// `TrustedTime::now()` at this instant's boottime, with the quality of the reading (`TestClock` while the
    /// development test clock is an admitted source).
    ///
    /// # Errors
    /// [`TimeUnavailable`] in every state but `Qualified`.
    pub(crate) fn now(&self) -> Result<(QualifiedNow, TimeQuality), TimeUnavailable> {
        let at = self.clock.boottime_ns();
        let mut e = self.lock();
        let q = e.now_at(at)?;
        Ok((q, e.quality()))
    }
}

/// The sampler's state between ticks.
pub(crate) struct Sampler<S, P> {
    store: S,
    probe: P,
    node: NodeId,
    development: bool,
    /// The active development epoch the evaluator was built for (test-clock slice (c): read from the script slot's
    /// node-state source each tick; a change rebuilds the evaluator).
    active_epoch: Option<DevelopmentEpoch>,
    generation: Option<u64>,
    /// The evaluator, its clock and the development test-clock script slot (the admitted `development_test_clock`
    /// sources read it), shared with the request path; never locked across a probe or a store call.
    time: TimeHandle,
    status: Arc<TimeStatus>,
}

impl<S: TimeStore, P: Probe> Sampler<S, P> {
    /// A sampler that certifies frontiers as `node` and reports into `status`, on its own evaluator and `clock`.
    #[cfg(test)]
    pub(crate) fn new(
        store: S,
        probe: P,
        clock: Box<dyn MonotonicClock>,
        node: NodeId,
        development: bool,
        status: Arc<TimeStatus>,
    ) -> Self {
        // a fixed node state: Development at the first epoch, or the pilot's production node
        let state = if development {
            crate::node_mode::NodeState {
                mode: nv_stx_config::devmode::NodeMode::Development,
                epoch: DevelopmentEpoch::FIRST,
            }
        } else {
            crate::node_mode::PILOT_NODE
        };
        let slot = Arc::new(ScriptSlot::new(Arc::new(move || Some(state))));
        let time = TimeHandle::new(Evaluator::new(None, development), Arc::from(clock), slot);
        Self::with_time(store, probe, time, node, development, status)
    }

    /// A sampler that feeds `time`'s evaluator (on its clock), certifies frontiers as `node` and reports into
    /// `status`.
    pub(crate) fn with_time(
        store: S,
        probe: P,
        time: TimeHandle,
        node: NodeId,
        development: bool,
        status: Arc<TimeStatus>,
    ) -> Self {
        let active_epoch = time.script.active_epoch();
        Self {
            store,
            probe,
            node,
            development,
            active_epoch,
            generation: None,
            time,
            status,
        }
    }

    /// Supplies (or, with `None`, removes) the development test-clock script with no checks, under the active epoch:
    /// a test's wrapper over the slot (the product installs through [`ScriptSlot::install`]). It is read only for a
    /// `development_test_clock` source the evaluator admitted, and only in that epoch.
    #[cfg(test)]
    pub(crate) fn set_test_clock(&mut self, script: Option<Script>) {
        self.time.script.put_raw(script);
    }

    /// The handle the request path reads.
    #[cfg(test)]
    pub(crate) fn time(&self) -> TimeHandle {
        self.time.clone()
    }

    /// One tick (module documentation); returns how long to wait before the next.
    pub(crate) fn tick(&mut self) -> Duration {
        // SEAM-06 INV-LK-47: (test-clock slice (c)) the evaluator follows this node's development epoch as read now: when
        // the epoch ends (or changes, or the mode is unreadable) it is rebuilt, so a test clock admitted in epoch N is
        // never admitted, and never TestClock, outside it
        let active = self.time.script.active_epoch();
        if active != self.active_epoch {
            tracing::info!(
                from = self.active_epoch.map(DevelopmentEpoch::get),
                to = active.map(DevelopmentEpoch::get),
                "storage: the development epoch changed; the time evaluator is rebuilt"
            );
            self.active_epoch = active;
            self.development = active.is_some();
            self.generation = None;
            // the old evaluator goes now, before the store read below can fail and return early: a reading admitted
            // under the ended epoch is never served until the next good tick rebuilds it (review M1)
            *self.time.lock() = Evaluator::new(None, self.development);
        }
        let state = match self.store.read() {
            Ok(s) => s,
            Err(code) => {
                tracing::warn!(err.code = %code, "storage: the time state is unreadable; time stays unqualified");
                self.status
                    .set(format!("time=unqualified time_policy=unreadable({code})"));
                return IDLE_TICK;
            }
        };
        let Some((policy, _)) = state.policy else {
            self.generation = None;
            let text = {
                let mut e = self.time.lock();
                *e = Evaluator::new(None, self.development);
                e.status_text()
            };
            self.status.set(text);
            return IDLE_TICK;
        };
        let params = params(&policy);
        if self.generation != Some(policy.generation) {
            let hwm = state
                .frontier
                .as_ref()
                .map(|(f, _)| UnixMillis::from_millis(f.hwm_lower_ms));
            *self.time.lock() =
                Evaluator::qualifying(&sources(&policy), params, self.development, self.node, hwm);
            self.probe.reset();
            self.generation = Some(policy.generation);
        }
        // T2b-3 review M1: the stored frontier, whichever node wrote it, holds the rollback check of this tick
        if let Some((f, _)) = &state.frontier
            && let Some(q) = self.time.lock().qualifier_mut()
        {
            q.observe_frontier(UnixMillis::from_millis(f.hwm_lower_ms));
        }
        let mut sampled = 0usize;
        let nts: Vec<&TimePolicySource> = policy
            .sources
            .iter()
            .filter(|s| s.kind == TimeSourceKind::Nts as i32)
            .collect();
        for src in &nts {
            match self
                .probe
                .sample(src, policy.drift_bound_ppm, self.time.clock.as_ref())
            {
                Ok(s) => {
                    let observed = self.time.lock().observe(&src.id, SourceSample::from(s));
                    if observed {
                        sampled = sampled.saturating_add(1);
                    }
                }
                // the source id and the refusal only: never cookie, key or reply bytes
                Err(why) => {
                    tracing::warn!(time.source = %src.id, %why, "storage: time source not sampled")
                }
            }
        }
        // SEAM-06 OD-LK-08: only a test-clock source the evaluator admitted (an active development-mode epoch) is read;
        // outside one the evaluator admitted none, so the script is never read and no reading is TestClock
        let scripted: Vec<String> = self
            .time
            .lock()
            .admitted()
            .iter()
            .filter(|s| s.kind == SourceKind::DevelopmentTestClock)
            .map(|s| s.id.clone())
            .collect();
        // the slot answers a script only in its own active epoch
        let script = if scripted.is_empty() {
            None
        } else {
            self.time.script.script()
        };
        for id in &scripted {
            let reading = script
                .as_ref()
                .and_then(|script| script.sample(self.time.clock.as_ref()));
            match reading {
                Some(s) => {
                    if self.time.lock().observe(id, s) {
                        sampled = sampled.saturating_add(1);
                    }
                }
                None => tracing::warn!(
                    time.source = %id,
                    script = script.is_some(),
                    "storage: development test clock not sampled (no script, or its reading is out of range)"
                ),
            }
        }
        let now = self.time.clock.boottime_ns();
        let (qualified, test_clock) = {
            let mut e = self.time.lock();
            (e.now_at(now), e.test_clock())
        };
        let frontier = self.frontier_step(&state.frontier, state.frontier_raw.as_deref(), now);
        self.status.set(status_line(
            &qualified,
            policy.generation,
            sampled,
            nts.len().saturating_add(scripted.len()),
            test_clock,
            frontier,
        ));
        Duration::from_millis(u64::from(policy.sample_interval_ms))
    }

    /// §3.15.4 step 9: the frontier CAS when the qualifier says one is due; returns the frontier this node holds.
    fn frontier_step(
        &mut self,
        stored: &Option<(TimeFrontier, u64)>,
        stored_raw: Option<&[u8]>,
        now: u64,
    ) -> Option<i64> {
        // the evaluator is never locked across the store's CAS: the request path reads it meanwhile
        let (due, test_clock) = {
            let mut e = self.time.lock();
            let test_clock = e.test_clock();
            (e.qualifier_mut()?.frontier_due(now), test_clock)
        };
        if let Some(hwm) = due {
            let generation = stored
                .as_ref()
                .map_or(Some(1), |(f, _)| f.generation.checked_add(1));
            if let Some(generation) = generation {
                let new = TimeFrontier {
                    hwm_lower_ms: hwm.as_millis(),
                    certified_by: self.node.as_bytes().to_vec(),
                    generation,
                    // SEAM-06 OD-LK-08: a frontier qualified with the test clock admitted is tagged (§3.15.6), so
                    // production re-entry discards it and a production node never holds it as its rollback floor
                    test_clock,
                };
                use nv_stx_cp_019_tikv_metadata::time_state::FrontierCas;
                match self.store.cas(stored_raw, &new) {
                    Ok(FrontierCas::Applied) => {
                        if let Some(q) = self.time.lock().qualifier_mut() {
                            q.frontier_written(hwm, now);
                        }
                    }
                    // another node wrote first: the next tick reads its bytes and decides again
                    Ok(FrontierCas::Conflict { .. }) => {
                        tracing::info!(
                            "storage: time frontier CAS lost to another writer; re-read next tick"
                        );
                    }
                    Ok(FrontierCas::Refused(r)) => {
                        tracing::warn!(refusal = ?r, "storage: time frontier write refused");
                    }
                    Err(code) => {
                        tracing::warn!(err.code = %code, "storage: time frontier write failed")
                    }
                }
            }
        }
        self.time
            .lock()
            .qualifier_mut()
            .and_then(|q| q.frontier())
            .map(UnixMillis::as_millis)
    }
}

/// The evaluator's sources: the policy's `nts` and test-clock entries, by id.
fn sources(p: &TimePolicy) -> Vec<TimeSource> {
    p.sources
        .iter()
        .filter_map(|s| {
            let kind = if s.kind == TimeSourceKind::Nts as i32 {
                SourceKind::Nts
            } else if s.kind == TimeSourceKind::DevelopmentTestClock as i32 {
                SourceKind::DevelopmentTestClock
            } else {
                return None;
            };
            Some(TimeSource {
                id: s.id.clone(),
                kind,
            })
        })
        .collect()
}

/// The qualifier's numbers from the stored policy (its decode checked every bound).
fn params(p: &TimePolicy) -> TimePolicyParams {
    TimePolicyParams {
        generation: TimePolicyGeneration::new(p.generation).unwrap_or(TimePolicyGeneration::FIRST),
        min_agreeing_sources: u8::try_from(p.min_agreeing_sources).unwrap_or(u8::MAX),
        max_uncertainty_ms: p.max_uncertainty_ms,
        drift_bound_ppm: p.drift_bound_ppm,
        sample_interval_ms: p.sample_interval_ms,
        evidence_max_age_ms: p.evidence_max_age_ms,
        max_forward_step_ms: p.max_forward_step_ms,
        rollback_tolerance_ms: p.rollback_tolerance_ms,
    }
}

/// The STATUS form: `time=<state> policy_gen=<n> sampled=<ok>/<read> test_clock=<bool> frontier_ms=<ms|none>`, where
/// `<read>` counts the `nts` sources and the admitted test-clock sources, and `test_clock` says whether the test clock
/// is an admitted source (§3.15.6: every status record says so).
fn status_line(
    q: &Result<QualifiedNow, TimeUnavailable>,
    generation: u64,
    sampled: usize,
    of: usize,
    test_clock: bool,
    frontier: Option<i64>,
) -> String {
    let state = match q {
        Ok(_) => "qualified".to_owned(),
        Err(TimeUnavailable { state }) => match state {
            TimeState::Unqualified => "unqualified".to_owned(),
            TimeState::Qualifying => "qualifying".to_owned(),
            TimeState::Degraded => "degraded".to_owned(),
            TimeState::Blocked(r) => format!("blocked:{r:?}"),
        },
    };
    let frontier = frontier.map_or_else(|| "none".to_owned(), |f| f.to_string());
    format!(
        "time={state} policy_gen={generation} sampled={sampled}/{of} test_clock={test_clock} frontier_ms={frontier}"
    )
}

/// One source's NTS session: the exported keys, the cookies left and the NTP server.
struct Session {
    c2s: SivKey,
    s2c: SivKey,
    cookies: Vec<Vec<u8>>,
    ntp: std::net::SocketAddr,
}

/// The real probe: NTS-KE through nv-stx-net, one NTPv4 query over UDP.
#[derive(Default)]
pub(crate) struct NtsProbe {
    sessions: HashMap<String, Session>,
    configs: HashMap<String, nts_ke::NtsKeConfig>,
}

impl NtsProbe {
    /// The TLS client for `anchor` (`file:<absolute path>` only), cached per reference.
    fn config(&mut self, anchor: &str) -> Result<nts_ke::NtsKeConfig, String> {
        if let Some(c) = self.configs.get(anchor) {
            return Ok(Arc::clone(c));
        }
        let path = anchor
            .strip_prefix("file:")
            .filter(|p| p.starts_with('/'))
            .ok_or("trust_anchor_ref is not file:<absolute path>")?;
        let pem = std::fs::read(path).map_err(|e| format!("trust anchor: {}", e.kind()))?;
        let cfg = nts_ke::client_config_from_pem(&pem).map_err(|e| e.as_str().to_owned())?;
        self.configs.insert(anchor.to_owned(), Arc::clone(&cfg));
        Ok(cfg)
    }

    /// One NTS-KE with `src` (`endpoint_ref` = `host:port`).
    fn key_exchange(&mut self, src: &TimePolicySource) -> Result<Session, String> {
        use std::net::{TcpStream, ToSocketAddrs};
        let (host, port) = src
            .endpoint_ref
            .rsplit_once(':')
            .and_then(|(h, p)| Some((h, p.parse::<u16>().ok()?)))
            .ok_or("endpoint_ref is not host:port")?;
        let config = self.config(&src.trust_anchor_ref)?;
        let addr = (host, port)
            .to_socket_addrs()
            .map_err(|e| format!("resolve: {}", e.kind()))?
            .next()
            .ok_or("resolve: no address")?;
        let tcp = TcpStream::connect_timeout(&addr, IO_TIMEOUT)
            .map_err(|e| format!("connect: {}", e.kind()))?;
        tcp.set_read_timeout(Some(IO_TIMEOUT))
            .map_err(|e| e.kind().to_string())?;
        tcp.set_write_timeout(Some(IO_TIMEOUT))
            .map_err(|e| e.kind().to_string())?;
        let name = nts_ke::server_name(host).map_err(|e| e.as_str().to_owned())?;
        let session = nts_ke::exchange(
            config,
            name,
            tcp,
            &nts::ke::request(),
            nts::ke::end_of_message_len,
            &nts::C2S_CONTEXT,
            &nts::S2C_CONTEXT,
        )
        .map_err(|e| format!("nts-ke: {e:?}"))?;
        let KeResponse {
            cookies,
            ntp_server,
            ntp_port,
        } = nts::ke::parse_response(&session.response)
            .map_err(|e| format!("nts-ke response: {e:?}"))?;
        let ntp_host = ntp_server.unwrap_or_else(|| host.to_owned());
        let ntp = (ntp_host.as_str(), ntp_port.unwrap_or(nts::NTP_PORT))
            .to_socket_addrs()
            .map_err(|e| format!("resolve ntp: {}", e.kind()))?
            .next()
            .ok_or("resolve ntp: no address")?;
        Ok(Session {
            c2s: SivKey::new(*session.c2s),
            s2c: SivKey::new(*session.s2c),
            cookies,
            ntp,
        })
    }
}

impl Probe for NtsProbe {
    fn sample(
        &mut self,
        src: &TimePolicySource,
        drift_ppm: u32,
        clock: &dyn MonotonicClock,
    ) -> Result<Sample, String> {
        if self
            .sessions
            .get(&src.id)
            .is_none_or(|s| s.cookies.is_empty())
        {
            let s = self.key_exchange(src)?;
            self.sessions.insert(src.id.clone(), s);
        }
        let s = self.sessions.get_mut(&src.id).ok_or("no session")?;
        let cookie = s.cookies.pop().ok_or("no cookie")?;
        let result = (|| {
            let bind: std::net::SocketAddr = if s.ntp.is_ipv4() {
                (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
            } else {
                (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
            };
            let udp = std::net::UdpSocket::bind(bind).map_err(|e| format!("udp: {}", e.kind()))?;
            udp.set_read_timeout(Some(IO_TIMEOUT))
                .map_err(|e| e.kind().to_string())?;
            udp.connect(s.ntp)
                .map_err(|e| format!("udp: {}", e.kind()))?;
            let req = Request::new(&s.c2s, cookie).map_err(|e| format!("ntp request: {e:?}"))?;
            let t1 = clock.boottime_ns();
            udp.send(&req.bytes)
                .map_err(|e| format!("ntp send: {}", e.kind()))?;
            let mut buf = [0u8; MAX_REPLY];
            let n = udp
                .recv(&mut buf)
                .map_err(|e| format!("ntp recv: {}", e.kind()))?;
            let t4 = clock.boottime_ns();
            let reply = req
                .verify(&s.s2c, buf.get(..n).ok_or("ntp reply length")?)
                .map_err(|e| format!("ntp reply: {e:?}"))?;
            let sample = reply
                .sample(t1, t4, drift_ppm)
                .map_err(|e| format!("ntp sample: {e:?}"))?;
            s.cookies.extend(reply.cookies);
            Ok(sample)
        })();
        if result.is_err() {
            // a failed query never reuses the session: the next tick starts with a fresh NTS-KE
            self.sessions.remove(&src.id);
        }
        result
    }

    fn reset(&mut self) {
        self.sessions.clear();
        self.configs.clear();
    }
}

/// The CP-019 broker as the sampler's store, called from the sampler thread on the storage runtime.
pub(crate) struct Broker {
    pub(crate) meta: crate::meta_serve::SharedAuthority,
    pub(crate) rt: tokio::runtime::Handle,
}

impl TimeStore for Broker {
    fn read(&self) -> Result<nv_stx_cp_019_tikv_metadata::time_state::TimeStateRead, String> {
        self.rt
            .block_on(self.meta.authority().read_time_state())
            .map_err(|e| e.code().to_string())
    }

    fn cas(
        &self,
        expected: Option<&[u8]>,
        new: &TimeFrontier,
    ) -> Result<nv_stx_cp_019_tikv_metadata::time_state::FrontierCas, String> {
        self.rt
            .block_on(self.meta.authority().cas_time_frontier(expected, new))
            .map_err(|e| e.code().to_string())
    }
}

/// Starts the sampler thread for the life of the process (the bed start) and returns its time handle (S4.7: a derived
/// output's folder decision reads it).
#[cfg(feature = "bed-config-source")]
pub(crate) fn spawn(
    meta: crate::meta_serve::SharedAuthority,
    rt: tokio::runtime::Handle,
    node: NodeId,
    development: bool,
    status: Arc<TimeStatus>,
) -> TimeHandle {
    start(meta, rt, node, development, status)
}

/// The product start's sampler (XO ruling TT-A1): the bed's, over the product's metadata store, certifying frontiers as
/// this storage instance's node, in the pilot node mode; returns the handle `internal.auz.session_resolve` reads.
pub(crate) fn spawn_product(
    meta: &crate::meta_serve::SharedAuthority,
    local: &nv_stx_kernel::authority::LocalService,
    status: &Arc<TimeStatus>,
) -> TimeHandle {
    start(
        meta.clone(),
        tokio::runtime::Handle::current(),
        local.issuer.node,
        crate::node_mode::at_start().development_epoch_active(),
        Arc::clone(status),
    )
}

/// Starts the sampler thread for the life of the process and returns its time handle: unqualified until the sampler
/// qualifies, and for good when the thread does not start (fail closed).
fn start(
    meta: crate::meta_serve::SharedAuthority,
    rt: tokio::runtime::Handle,
    node: NodeId,
    development: bool,
    status: Arc<TimeStatus>,
) -> TimeHandle {
    // test-clock slice (c): storage's own node state, read at each use (the pilot constant until slice (d))
    let node_state: NodeStateSource = Arc::new(|| Some(crate::node_mode::at_start()));
    let time = TimeHandle::new(
        Evaluator::new(None, development),
        Arc::new(BoottimeClock),
        Arc::new(ScriptSlot::new(node_state)),
    );
    let fed = time.clone();
    let spawned = std::thread::Builder::new()
        .name("nvstx-time".into())
        .spawn(move || {
            let mut sampler = Sampler::with_time(
                Broker { meta, rt },
                NtsProbe::default(),
                fed,
                node,
                development,
                status,
            );
            loop {
                let wait = sampler.tick();
                std::thread::sleep(wait);
            }
        });
    if spawned.is_err() {
        tracing::error!("storage: the time sampler thread did not start; time stays unqualified");
    }
    time
}

#[cfg(test)]
mod tests;
