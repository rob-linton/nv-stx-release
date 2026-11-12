//! SEAM-06 §3.15.4 TrustedTime T2b-3: storage's time sampler, a thread beside the MVCC GC threads
//! (`exec::serve::spawn_gc`).
//!
//! Each tick does five steps:
//! 1. It reads TimePolicy and TimeFrontier at one timestamp (CP-019 `read_time_state`, nv-stx's SEAM-03 ruling (b)).
//! 2. It samples each `nts` source of the policy. The NTS-KE runs over TLS 1.3 through nv-stx-net
//!    `tls::nts_ke`, then one authenticated NTPv4 query goes over UDP. Each sample is taken at `CLOCK_BOOTTIME`.
//! 3. It feeds the samples to `Evaluator::qualifying`, which is rebuilt whenever the policy generation changes.
//! 4. It qualifies at the current boottime.
//! 5. When the qualifier says a frontier write is due, it CASes TimeFrontier from the bytes it read
//!    (`cas_time_frontier`). The certifier is this authority's writer node, set once from the verified identity.
//!
//! The result goes to [`TimeStatus`], which the STATUS line reads, and a log line marks each change. Nothing on the
//! request path reads it yet: no time-dependent feature exists on the raw path. The host clock is never read.
//!
//! Trust anchors: a source's `trust_anchor_ref` is resolved only in the `file:<absolute path>` form, a PEM bundle
//! read into an explicit `RootCertStore` (INV-WS-53: no OS store). Any other reference leaves that source unsampled,
//! which fails closed. A bundle registry (`bundle:<name>`) is a SEAM-19 follow-up.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use nv_stx_net::tls::nts_ke;

pub(crate) use crate::time_status::TimeStatus;

use nv_stx_locks::time::nts::{self, KeResponse, Request, Sample, SivKey};
use nv_stx_locks::time::qualify::{SourceSample, TimePolicyParams};
use nv_stx_locks::time::{
    Evaluator, MonotonicClock, QualifiedNow, SourceKind, TimeSource, TimeState, TimeUnavailable,
    UnixMillis,
};
use nv_stx_metadata::records::time_state::{
    TimeFrontier, TimePolicy, TimePolicySource, TimeSourceKind,
};
use nv_stx_types::generation::TimePolicyGeneration;
use nv_stx_types::id::NodeId;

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

/// The sampler's state between ticks.
pub(crate) struct Sampler<S, P> {
    store: S,
    probe: P,
    clock: Box<dyn MonotonicClock>,
    node: NodeId,
    development: bool,
    generation: Option<u64>,
    evaluator: Evaluator,
    status: Arc<TimeStatus>,
}

impl<S: TimeStore, P: Probe> Sampler<S, P> {
    /// A sampler that certifies frontiers as `node` and reports into `status`.
    pub(crate) fn new(
        store: S,
        probe: P,
        clock: Box<dyn MonotonicClock>,
        node: NodeId,
        development: bool,
        status: Arc<TimeStatus>,
    ) -> Self {
        Self {
            store,
            probe,
            clock,
            node,
            development,
            generation: None,
            evaluator: Evaluator::new(None, development),
            status,
        }
    }

    /// One tick (module documentation); returns how long to wait before the next.
    pub(crate) fn tick(&mut self) -> Duration {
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
            self.evaluator = Evaluator::new(None, self.development);
            self.status.set(self.evaluator.status_text());
            return IDLE_TICK;
        };
        let params = params(&policy);
        if self.generation != Some(policy.generation) {
            let hwm = state
                .frontier
                .as_ref()
                .map(|(f, _)| UnixMillis::from_millis(f.hwm_lower_ms));
            self.evaluator =
                Evaluator::qualifying(&sources(&policy), params, self.development, self.node, hwm);
            self.probe.reset();
            self.generation = Some(policy.generation);
        }
        // T2b-3 review M1: the stored frontier, whichever node wrote it, holds the rollback check of this tick
        if let (Some((f, _)), Some(q)) = (&state.frontier, self.evaluator.qualifier_mut()) {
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
                .sample(src, policy.drift_bound_ppm, self.clock.as_ref())
            {
                Ok(s) => {
                    if self.evaluator.observe(&src.id, SourceSample::from(s)) {
                        sampled = sampled.saturating_add(1);
                    }
                }
                // the source id and the refusal only: never cookie, key or reply bytes
                Err(why) => {
                    tracing::warn!(time.source = %src.id, %why, "storage: time source not sampled")
                }
            }
        }
        let now = self.clock.boottime_ns();
        let qualified = self.evaluator.now_at(now);
        let frontier = self.frontier_step(&state.frontier, state.frontier_raw.as_deref(), now);
        self.status.set(status_line(
            &qualified,
            policy.generation,
            sampled,
            nts.len(),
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
        let q = self.evaluator.qualifier_mut()?;
        if let Some(hwm) = q.frontier_due(now) {
            let generation = stored
                .as_ref()
                .map_or(Some(1), |(f, _)| f.generation.checked_add(1));
            if let Some(generation) = generation {
                let new = TimeFrontier {
                    hwm_lower_ms: hwm.as_millis(),
                    certified_by: self.node.as_bytes().to_vec(),
                    generation,
                    test_clock: false,
                };
                use nv_stx_cp_019_tikv_metadata::time_state::FrontierCas;
                match self.store.cas(stored_raw, &new) {
                    Ok(FrontierCas::Applied) => q.frontier_written(hwm, now),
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
        q.frontier().map(UnixMillis::as_millis)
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

/// The STATUS form: `time=<state> policy_gen=<n> sampled=<ok>/<nts> frontier_ms=<ms|none>`.
fn status_line(
    q: &Result<QualifiedNow, TimeUnavailable>,
    generation: u64,
    sampled: usize,
    of: usize,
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
    format!("time={state} policy_gen={generation} sampled={sampled}/{of} frontier_ms={frontier}")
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
#[cfg(feature = "bed-config-source")]
pub(crate) struct Broker {
    pub(crate) meta: crate::meta_serve::SharedAuthority,
    pub(crate) rt: tokio::runtime::Handle,
}

#[cfg(feature = "bed-config-source")]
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

/// Starts the sampler thread for the life of the process.
#[cfg(feature = "bed-config-source")]
pub(crate) fn spawn(
    meta: crate::meta_serve::SharedAuthority,
    rt: tokio::runtime::Handle,
    node: NodeId,
    development: bool,
    status: Arc<TimeStatus>,
) {
    let spawned = std::thread::Builder::new()
        .name("nvstx-time".into())
        .spawn(move || {
            let mut sampler = Sampler::new(
                Broker { meta, rt },
                NtsProbe::default(),
                Box::new(BoottimeClock),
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
}

#[cfg(test)]
mod tests;
