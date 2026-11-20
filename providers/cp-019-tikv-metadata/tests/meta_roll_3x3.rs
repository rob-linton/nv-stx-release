//! OQ-D0-17 (B) slice 3, the ALLOW evidence (design note §3): the rolling upgrade of one TiKV store and one PD member
//! on a real 3 PD + 3 TiKV cluster (`max-replicas` 3) of the pinned x86_64 v8.5.8, over run-scoped meta-plane mTLS.
//! Real-store evidence, never a mock (INV-MD-46); level generic-host (an x86_64 builder, not a card, not the bed: the
//! card and the bed are 1+1 and refuse every roll by design).
//!
//! `meta_roll_on_pinned_3pd_3tikv` is `#[ignore]` (it downloads the pinned PD/TiKV and starts six processes): run it with
//! `cargo test -p nv-stx-cp-019-tikv-metadata --all-features --test meta_roll_3x3 -- --ignored --nocapture`.
//! - **What drives the roll.** The member-roll state machine nv-stx-agent runs (`nv_stx_topology::meta_roll::run`),
//!   over ports wired to CP-019 itself: PD's view from CP-019's meta-health reader and every drain, resume and state
//!   read from CP-019's roll call (`MetaHealthReader::roll`), each answer crossing the broker codec. The helper is a
//!   stand-in that really restarts the member's process (SIGTERM, then the same binary and configuration again), and
//!   the journal is an in-memory list of the boundary records. All six members listen on 127.0.0.1, so the local member
//!   is marked by its exact address (the agent marks it by IP; on one host every member would match).
//! - **Steps.** Roll TiKV store A (ALLOW), then PD's current leader (ALLOW: its drain transfers the leadership first).
//!   Then crash mid-roll: after the drain (before the boundary) of store B, and after the restart of store C; each
//!   resume (from the journalled phase alone, PD re-read) finishes `Activated` with the scheduler removed. Then a roll
//!   whose restart leaves the member down: it fails cleanly (`NotReady`), the scheduler is still removed, and the
//!   cluster keeps serving. Then (pilot review HIGH-2) two rolls of two different members, a store and a PD member,
//!   started together: CP-019's cluster roll lease (its TiKV record, the product's `TikvRollLease`) lets at most one
//!   restart; the other ends `QuorumUnsafe` with its scheduler removed. Then PD's leader is rolled once more, so the
//!   last roll before the scenarios always restarts a PD member. A write+read round trip (the `bed-meta-probe` shape, a
//!   key outside nv-stx's key format) runs every 250 ms on its own client through all of it and must never fail. Last,
//!   the SEAM-03 conformance scenarios of `tikv_authority.rs` run against the same cluster through every PD endpoint,
//!   right after that PD member's restart.
//! - **Diagnosis lines.** Target `oqd017b` on stderr (`OQD017B <UTC ms> <level> ...`): each readiness read after a
//!   restart with the state machine's verdict, each resume, and from the last PD restart until the scenarios end PD's
//!   leader, health and a TSO round trip every 100 ms, plus every PD API answer the scenarios' probe got.
//! - **Harness gate.** As `tikv_authority.rs`: pinned artifacts checked before anything runs, claimed ports, the
//!   memory floor; a cluster that never becomes whole (3 healthy PD members, 3 Up stores, no region missing a peer) is
//!   NO DATA, never a pass.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::print_stderr
)]

#[allow(dead_code)]
#[path = "../examples/tikv-pd-fit/config.rs"]
mod config;
#[allow(dead_code)]
#[path = "../examples/tikv-pd-fit/health.rs"]
mod health;
#[allow(dead_code)]
#[path = "../examples/tikv-pd-fit/pki.rs"]
mod pki;
#[allow(dead_code)]
#[path = "../examples/tikv-pd-fit/probe.rs"]
mod probe;
#[allow(dead_code)]
#[path = "../examples/tikv-pd-fit/scenarios.rs"]
mod scenarios;
#[allow(dead_code)]
#[path = "../examples/tikv-pd-fit/verify.rs"]
mod verify;

mod real_tikv;
use real_tikv::{
    EPHEMERAL_RANGE, MIN_MEM_AVAILABLE, REAL_BAND, RunDir, claim_dir, claim_ports, fetch_pinned,
    log_tail, mem_floor, no_data, raise_nofile, read_ephemeral, wait_until,
};

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use nv_stx_cp_019_tikv_metadata::client::{MetaCaBundle, MetaLink, MetaTls};
use nv_stx_cp_019_tikv_metadata::meta_health::{MetaHealthReader, READ_BUDGET};
use nv_stx_cp_019_tikv_metadata::meta_roll_lease::{RollLease, TikvRollLease};
use nv_stx_metadata::broker::{
    self, BrokerAnswer, MetaHealth, MetaRollRequest, RollAction, RollMember,
};
use nv_stx_topology::meta_quorum::{
    MemberHealth, MetaQuorumView, MetaRollTarget, StoreHealth, Verdict, meta_roll_verdict,
};
use nv_stx_topology::meta_roll::{
    Activation, MemberState, RollCall, RollEnd, RollFailure, RollLimits, RollPhase, RollPorts, run,
};

/// The diagnosis lines of this test (target `oqd017b`): a plain stderr subscriber, each line stamped with the UTC time in
/// milliseconds. Libraries install no subscriber (SEAM-18 §3.3); this one lives in the test binary alone and lets only
/// its own target through, and CP-019's warnings about an `MD_CONFLICT` (the conflicting key's record family and its
/// primary's, never key bytes), tagged `cp019`: an S27 `MD_CONFLICT` was seen once and not since.
mod trace_out {
    use std::fmt::Write as _;
    use tracing::field::{Field, Visit};
    use tracing::{Event, Metadata, Subscriber, span};

    pub(crate) struct Stderr;

    /// CP-019's module that maps a TiKV key error to `MD_CONFLICT` and logs it.
    const CP019: &str = "nv_stx_cp_019_tikv_metadata::authority";

    struct Line(String);

    impl Visit for Line {
        fn record_debug(&mut self, f: &Field, v: &dyn std::fmt::Debug) {
            let _ = if f.name() == "message" {
                write!(self.0, " {v:?}")
            } else {
                write!(self.0, " {}={v:?}", f.name())
            };
        }
    }

    /// `HH:MM:SS.mmmZ` of the wall clock (UTC), for the diagnosis lines only (to line them up with PD's and TiKV's own
    /// logs); never a decision.
    pub(crate) fn utc_ms() -> String {
        #[allow(clippy::disallowed_methods)]
        let now = std::time::SystemTime::now();
        let d = now
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let s = d.as_secs() % 86_400;
        format!(
            "{:02}:{:02}:{:02}.{:03}Z",
            s / 3600,
            (s / 60) % 60,
            s % 60,
            d.subsec_millis()
        )
    }

    impl Subscriber for Stderr {
        fn enabled(&self, m: &Metadata<'_>) -> bool {
            m.target() == "oqd017b" || (m.target() == CP019 && *m.level() == tracing::Level::WARN)
        }
        fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(1)
        }
        fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
        fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
        fn event(&self, e: &Event<'_>) {
            let mut l = Line(String::new());
            e.record(&mut l);
            if e.metadata().target() == CP019 {
                if l.0.contains("MD_CONFLICT") {
                    eprintln!("OQD017B {} {} cp019{}", utc_ms(), e.metadata().level(), l.0);
                }
                return;
            }
            eprintln!("OQD017B {} {}{}", utc_ms(), e.metadata().level(), l.0);
        }
        fn enter(&self, _: &span::Id) {}
        fn exit(&self, _: &span::Id) {}
    }
}

/// From the last PD member's restart until the scenarios finish, every 100 ms: each PD member's leader answer and
/// `/health`, and a TSO round trip on a client of the scenarios' kind (CP-019's `client_config`) until `tso_off` is set
/// (the scenarios start); PD's TSO counter on each member every 10th poll. Diagnosis only: it asserts nothing.
fn post_roll_monitor(
    pds: Vec<String>,
    tls: MetaTls,
    http: Arc<rustls::ClientConfig>,
    stop: Arc<AtomicBool>,
    tso_off: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let cfg = nv_stx_cp_019_tikv_metadata::client::client_config(&tls, Duration::from_secs(10));
        let client = rt.block_on(tikv_client::TransactionClient::new_with_config(
            pds.clone(),
            cfg,
        ));
        if let Err(e) = &client {
            tracing::warn!(target: "oqd017b", error = %e, "monitor: TSO client did not connect");
        }
        let mut n = 0u64;
        while !stop.load(Ordering::SeqCst) {
            let t = Instant::now();
            let mut members = Vec::new();
            for e in &pds {
                let Ok(a) = e.parse() else { continue };
                let leader = probe::tls_http_get_why(a, "/pd/api/v1/leader", Arc::clone(&http))
                    .map(|b| {
                        serde_json::from_str::<serde_json::Value>(&b)
                            .ok()
                            .and_then(|v| v["name"].as_str().map(str::to_owned))
                            .unwrap_or(b)
                    })
                    .unwrap_or_else(|w| format!("ERR {w}"));
                let health = match probe::tls_http_get_why(a, "/health", Arc::clone(&http)) {
                    Ok(_) => "200".to_owned(),
                    Err(w) => format!("ERR {w}"),
                };
                let tso = if n.is_multiple_of(10) {
                    pd_tso_count(a, &http)
                } else {
                    String::new()
                };
                members.push(format!("{e}: leader={leader} health={health} {tso}"));
            }
            let tso = match &client {
                // the scenarios count PD's timestamp requests around each publication: a monitor request in that
                // window is counted as theirs (run 6: S19's [2, 3, 2] for 1, one monitor round trip in each window)
                Ok(_) if tso_off.load(Ordering::SeqCst) => "off (scenarios running)".to_owned(),
                Ok(c) => {
                    let t1 = Instant::now();
                    // the timer is made inside the runtime (a timeout built outside it panics)
                    match rt.block_on(async {
                        tokio::time::timeout(Duration::from_secs(2), c.current_timestamp()).await
                    }) {
                        Ok(Ok(ts)) => format!(
                            "ok physical={} in {} ms",
                            ts.physical,
                            t1.elapsed().as_millis()
                        ),
                        Ok(Err(e)) => format!("ERR {e} in {} ms", t1.elapsed().as_millis()),
                        Err(_) => "ERR no answer in 2 s".to_owned(),
                    }
                }
                Err(_) => "no client".to_owned(),
            };
            tracing::info!(target: "oqd017b", poll = n, tso = %tso, members = ?members, "monitor");
            n += 1;
            if let Some(rest) = Duration::from_millis(100).checked_sub(t.elapsed()) {
                std::thread::sleep(rest);
            }
        }
    })
}

/// PD's `pd_server_handle_tso_duration_seconds_count` on one member (the sum of its series), or why not.
fn pd_tso_count(a: std::net::SocketAddr, http: &Arc<rustls::ClientConfig>) -> String {
    match probe::tls_http_get_why(a, "/metrics", Arc::clone(http)) {
        Ok(text) => format!("tso_count={}", tso_sum(&text)),
        Err(w) => format!("tso_count=ERR {w}"),
    }
}

/// The sum of the `pd_server_handle_tso_duration_seconds_count` series in one member's `/metrics` text.
fn tso_sum(text: &str) -> f64 {
    text.lines()
        .filter_map(|l| l.strip_prefix("pd_server_handle_tso_duration_seconds_count"))
        .filter_map(|r| {
            r.rsplit_once(' ')
                .and_then(|(_, v)| v.trim().parse::<f64>().ok())
        })
        .sum()
}

/// The members of each kind.
const N: usize = 3;
const SCENARIO_LIMIT: Duration = Duration::from_secs(300);
/// How long a scenario's PD POST waits for PD's answer.
const POST_WAIT: Duration = Duration::from_secs(60);
/// The roll's bounds here: a read every 500 ms, 60 s for a drain, 120 s for readiness.
const LIMITS: RollLimits = RollLimits {
    poll_ms: 500,
    drain_polls: 120,
    ready_polls: 240,
    resume_attempts: 5,
};

/// One member process: its binary, configuration and log, and the running child.
struct Member {
    name: &'static str,
    exe: PathBuf,
    cfg: PathBuf,
    log: PathBuf,
    child: Option<Child>,
    /// Its advertised address: a PD member's client URL, a store's `host:port`.
    addr: String,
}

impl Member {
    fn spawn(&mut self) {
        let c = Command::new(&self.exe)
            .arg("--config")
            .arg(&self.cfg)
            .arg("--log-file")
            .arg(&self.log)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| no_data(format!("spawn {}: {e}", self.name)));
        self.child = Some(c);
    }

    /// SIGTERM, 30 s, then kill; true when it exited.
    fn stop(&mut self) -> bool {
        let Some(mut c) = self.child.take() else {
            return true;
        };
        let _ = Command::new("kill")
            .arg("-TERM")
            .arg(c.id().to_string())
            .status();
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(30) && matches!(c.try_wait(), Ok(None)) {
            std::thread::sleep(Duration::from_millis(200));
        }
        if matches!(c.try_wait(), Ok(None)) {
            let _ = c.kill();
        }
        c.wait().is_ok()
    }
}

/// The 3+3 cluster. Fields drop in order: members stop first, then the TLS files, the port claims, the run directory.
struct Cluster {
    pds: Vec<Member>,
    tikvs: Vec<Member>,
    tls_dir: Option<pki::TlsDir>,
    _claims: Vec<real_tikv::PortClaim>,
    run: RunDir,
    pd_endpoints: Vec<String>,
    tls: MetaTls,
    clients: probe::Clients,
    artifacts: Vec<serde_json::Value>,
    /// Every roll call's (call, restarted yet, start mark) seen through the ports, for a failed assertion's message.
    marks: Vec<String>,
    /// CP-019's cluster roll lease over its own TiKV client (the product's `TikvRollLease`), once the cluster is whole.
    lease: Option<Arc<dyn RollLease>>,
    /// The runtime the lease's client runs on.
    lease_rt: Option<tokio::runtime::Runtime>,
}

impl Drop for Cluster {
    fn drop(&mut self) {
        for m in self.tikvs.iter_mut().chain(self.pds.iter_mut()) {
            let _ = m.stop();
        }
        drop(self.tls_dir.take());
    }
}

impl Cluster {
    fn pd_raw(&self) -> PdRaw {
        PdRaw {
            endpoints: self.pd_endpoints.clone(),
            http: Arc::clone(&self.clients.health),
            stale: Arc::default(),
        }
    }

    fn reader(&self) -> MetaHealthReader {
        let r = MetaHealthReader::new(self.pd_endpoints.clone(), MetaLink::Mtls(self.tls.clone()));
        match &self.lease {
            Some(l) => r.with_lease(Arc::clone(l)),
            None => r,
        }
    }

    /// The first PD endpoint that answers `path` with a 200.
    /// Each endpoint's refusal is logged (target `oqd017b`) with its status line and body, and for `/metrics` the
    /// endpoint that answered with its TSO counter.
    fn pd_get(&self, path: &str) -> Option<String> {
        self.pd_endpoints.iter().find_map(|e| {
            match probe::tls_http_get_why(e.parse().ok()?, path, Arc::clone(&self.clients.health)) {
                Ok(b) => {
                    if path == "/metrics" {
                        let sum: f64 = b
                            .lines()
                            .filter_map(|l| {
                                l.strip_prefix("pd_server_handle_tso_duration_seconds_count")
                            })
                            .filter_map(|r| {
                                r.rsplit_once(' ')
                                    .and_then(|(_, v)| v.trim().parse::<f64>().ok())
                            })
                            .sum();
                        tracing::info!(target: "oqd017b", endpoint = %e, tso_count = sum, "scenario probe: PD /metrics answered");
                    }
                    Some(b)
                }
                Err(why) => {
                    tracing::warn!(target: "oqd017b", endpoint = %e, path, why = %why, "scenario probe: PD GET got no 200");
                    None
                }
            }
        })
    }

    /// Every PD member's own 200 answer to `path` (two tries each), or the first member that gave none. For `/metrics`
    /// one line (target `oqd017b`) with each member's TSO counter.
    fn pd_get_all(&self, path: &str) -> Result<Vec<String>, String> {
        let mut bodies = Vec::new();
        let mut counts = Vec::new();
        for e in &self.pd_endpoints {
            let a = e.parse().map_err(|x| format!("{e}: {x}"))?;
            let mut last = String::new();
            let mut got = None;
            for _ in 0..2 {
                match probe::tls_http_get_why(a, path, Arc::clone(&self.clients.health)) {
                    Ok(b) => {
                        got = Some(b);
                        break;
                    }
                    Err(why) => last = why,
                }
            }
            let Some(b) = got else {
                tracing::warn!(target: "oqd017b", endpoint = %e, path, why = %last, "scenario probe: a PD member gave no 200 (every member asked)");
                return Err(format!("PD GET {path} on {e}: no 200 answer: {last}"));
            };
            if path == "/metrics" {
                counts.push(format!("{e}={}", tso_sum(&b)));
            }
            bodies.push(b);
        }
        if path == "/metrics" {
            tracing::info!(target: "oqd017b", per_member = ?counts, "scenario probe: PD /metrics TSO count on every member");
        }
        Ok(bodies)
    }

    /// The endpoint of PD's current leader, as the first member that answers `/pd/api/v1/leader` names it.
    fn pd_leader_endpoint(&self) -> Option<String> {
        self.pd_endpoints.iter().find_map(|e| {
            let b = probe::tls_http_get_why(
                e.parse().ok()?,
                "/pd/api/v1/leader",
                Arc::clone(&self.clients.health),
            )
            .ok()?;
            let v: serde_json::Value = serde_json::from_str(&b).ok()?;
            let urls = v["client_urls"].as_array()?;
            self.pd_endpoints
                .iter()
                .find(|c| {
                    urls.iter()
                        .any(|u| u.as_str().is_some_and(|u| u.ends_with(c.as_str())))
                })
                .cloned()
        })
    }

    /// A POST to PD's current leader (to each member in turn when no member names a leader), waiting up to
    /// [`POST_WAIT`] for its answer: PD answers a region split only when the split is done, which after a PD leader
    /// change took 13 s (run 4) and 26.6 s (run 6, PD's operator log), past the probe's 4 s read timeout.
    fn pd_post(&self, path: &str, body: &str) -> Option<String> {
        let leader = self.pd_leader_endpoint();
        tracing::info!(target: "oqd017b", path, leader = ?leader, "scenario probe: PD POST to the current leader");
        let order: Vec<String> = match leader {
            Some(l) => vec![l],
            None => self.pd_endpoints.clone(),
        };
        order.iter().find_map(|e| {
            match probe::tls_http_post_wait_why(
                e.parse().ok()?,
                path,
                body,
                Arc::clone(&self.clients.health),
                POST_WAIT,
            ) {
                Ok(b) => {
                    tracing::info!(target: "oqd017b", endpoint = %e, path, answer = %b, "scenario probe: PD POST answered");
                    Some(b)
                }
                Err(why) => {
                    tracing::warn!(target: "oqd017b", endpoint = %e, path, why = %why, "scenario probe: PD POST got no 200");
                    None
                }
            }
        })
    }
}

/// CP-019's view now, whole: 3 healthy PD members, 3 Up stores, `max-replicas` 3, no region down or missing a peer;
/// and in PD's own store list every store has heartbeated since it last started ([`PdRaw::heartbeat_since_start`]).
fn whole(reader: &MetaHealthReader, pd: &PdRaw) -> Result<MetaHealth, String> {
    let v = reader
        .read(Instant::now() + READ_BUDGET)
        .map_err(|e| format!("no view: {}", e.code()))?;
    let ok = v.members.len() == N
        && v.members.iter().all(|m| m.healthy)
        && v.stores.len() == N
        && v.stores.iter().all(|s| s.up)
        && v.max_replicas == 3
        && v.down_peer_regions == 0
        && v.miss_peer_regions == 0;
    if !ok {
        return Err(format!("not whole: {v:?}"));
    }
    pd.heartbeat_since_start()?;
    Ok(v)
}

/// Downloads the pins and starts the cluster; NO DATA on any harness failure.
fn start(base: &Path) -> Cluster {
    let platform = verify::host_platform()
        .filter(|p| **p == verify::LINUX_AMD64)
        .unwrap_or_else(|| no_data("the x86_64 pins only: not an x86_64 host"));
    nv_stx_cp_019_tikv_metadata::client::install_crypto_provider()
        .unwrap_or_else(|e| no_data(format!("crypto provider: {e:?}")));
    let meminfo = std::fs::read_to_string("/proc/meminfo")
        .unwrap_or_else(|e| no_data(format!("/proc/meminfo: {e}")));
    mem_floor(&meminfo, MIN_MEM_AVAILABLE).unwrap_or_else(|e| no_data(e));
    let mut tagb = [0u8; 4];
    aws_lc_rs::rand::fill(&mut tagb).unwrap_or_else(|_| no_data("random source"));
    let tag = format!(
        "meta-roll-{}-{}",
        std::process::id(),
        verify::sha256_hex(&tagb).get(..8).unwrap_or("x")
    );
    let run = RunDir::create(base, &tag);
    let (dl, bin, cfgd) = (run.0.join("dl"), run.0.join("bin"), run.0.join("cfg"));
    for d in [&dl, &bin, &cfgd] {
        std::fs::create_dir_all(d).unwrap_or_else(|e| no_data(format!("{}: {e}", d.display())));
    }
    let artifacts = fetch_pinned(platform, &dl, &bin);
    let ephemeral = read_ephemeral(Path::new(EPHEMERAL_RANGE)).unwrap_or_else(|e| no_data(e));
    let claim_d = claim_dir(Path::new("/tmp")).unwrap_or_else(|e| no_data(e));
    // per member: PD client, PD peer, TiKV
    let claims = claim_ports(3 * N, REAL_BAND, ephemeral, &claim_d).unwrap_or_else(|e| no_data(e));
    let port = |i: usize, k: usize| claims[3 * i + k].port;
    let pki = pki::RunPki::generate(&tag).unwrap_or_else(|e| no_data(e));
    let tls_dir = pki::TlsDir::create(&run.0.join("tls")).unwrap_or_else(|e| no_data(e));
    let files = tls_dir.write(&pki).unwrap_or_else(|e| no_data(e));
    let (client_cert, client_key) = tls_dir
        .write_client(&pki.client_meta)
        .unwrap_or_else(|e| no_data(e));
    let initial: Vec<String> = (0..N)
        .map(|i| format!("pd-m{i}=https://127.0.0.1:{}", port(i, 1)))
        .collect();
    let endpoints: Vec<String> = (0..N)
        .map(|i| format!("127.0.0.1:{}", port(i, 0)))
        .collect();
    let quoted: Vec<String> = endpoints.iter().map(|e| format!("\"{e}\"")).collect();
    let mut pds = Vec::new();
    let mut tikvs = Vec::new();
    let mut nofile_need = 0;
    for i in 0..N {
        let data = run.0.join(format!("data-{i}"));
        let mut c = config::FitConfig::starting(data.to_str().unwrap());
        c.pd_client_port = port(i, 0);
        c.pd_peer_port = port(i, 1);
        c.tikv_port = port(i, 2);
        // three stores on one builder: small memory and reserves
        c.memory_usage_limit = "1536MiB".into();
        c.block_cache = "256MiB".into();
        c.raft_engine_memory_limit = "128MiB".into();
        c.reserve_space = "512MiB".into();
        c.reserve_raft_space = "256MiB".into();
        c.tls = Some(files.clone());
        c.cert_allowed_cn = pki::meta_cns(&tag);
        c.tikv_status = false;
        nofile_need = c.open_files_needed();
        let pd_text = c
            .render_pd()
            .replace("name = \"pd-m0\"", &format!("name = \"pd-m{i}\""))
            .lines()
            .map(|l| {
                if l.starts_with("initial-cluster = ") {
                    format!("initial-cluster = \"{}\"", initial.join(","))
                } else if l == "max-replicas = 1" {
                    "max-replicas = 3".to_owned()
                } else {
                    l.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let tikv_text = c
            .render_tikv()
            .lines()
            .map(|l| {
                if l.starts_with("endpoints = ") {
                    format!("endpoints = [{}]", quoted.join(", "))
                } else {
                    l.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let loopback = [&pd_text, &tikv_text].iter().all(|t| {
            t.lines()
                .filter(|l| {
                    l.contains("://") || l.starts_with("addr") || l.starts_with("endpoints")
                })
                .all(|l| !l.contains(':') || l.contains("127.0.0.1"))
        });
        assert!(
            loopback && pd_text.contains("max-replicas = 3"),
            "REFUSED: a rendered listener is not on 127.0.0.1; nothing was run"
        );
        for d in [c.pd_dir(), c.tikv_dir()] {
            std::fs::create_dir_all(&d).unwrap_or_else(|e| no_data(e));
        }
        let (pc, tc) = (
            cfgd.join(format!("pd-{i}.toml")),
            cfgd.join(format!("tikv-{i}.toml")),
        );
        std::fs::write(&pc, pd_text).unwrap_or_else(|e| no_data(e));
        std::fs::write(&tc, tikv_text).unwrap_or_else(|e| no_data(e));
        pds.push(Member {
            name: "pd-server",
            exe: bin.join("pd-server"),
            cfg: pc,
            log: run.0.join(format!("pd-{i}.log")),
            child: None,
            addr: format!("https://127.0.0.1:{}", port(i, 0)),
        });
        tikvs.push(Member {
            name: "tikv-server",
            exe: bin.join("tikv-server"),
            cfg: tc,
            log: run.0.join(format!("tikv-{i}.log")),
            child: None,
            addr: format!("127.0.0.1:{}", port(i, 2)),
        });
    }
    raise_nofile(nofile_need).unwrap_or_else(|e| no_data(e));
    let tls = MetaTls {
        ca: MetaCaBundle::from_meta_plane_pem(PathBuf::from(&files.ca)),
        cert: PathBuf::from(client_cert),
        key: PathBuf::from(client_key),
    };
    let clients = probe::Clients::new(&pki).unwrap_or_else(|e| no_data(e));
    let mut cl = Cluster {
        pds,
        tikvs,
        tls_dir: Some(tls_dir),
        _claims: claims,
        run,
        pd_endpoints: endpoints,
        tls,
        clients,
        artifacts,
        marks: Vec::new(),
        lease: None,
        lease_rt: None,
    };
    for m in &mut cl.pds {
        m.spawn();
    }
    let healthy_pds = || {
        cl.pd_get("/pd/api/v1/health")
            .and_then(|b| serde_json::from_str::<serde_json::Value>(&b).ok())
            .and_then(|v| {
                v.as_array()
                    .map(|a| a.len() == N && a.iter().all(|m| m["health"] == true))
            })
            .unwrap_or(false)
    };
    if wait_until(Duration::from_secs(90), healthy_pds).is_none() {
        no_data(format!(
            "3 PD members not healthy in 90 s: {:?}",
            log_tail(&cl.pds[0].log, 5)
        ));
    }
    let mem = std::fs::read_to_string("/proc/meminfo")
        .map_err(|e| format!("/proc/meminfo: {e}"))
        .and_then(|m| mem_floor(&m, MIN_MEM_AVAILABLE));
    if let Err(e) = mem {
        no_data(e);
    }
    for m in &mut cl.tikvs {
        m.spawn();
    }
    let reader = cl.reader();
    let pd = cl.pd_raw();
    if wait_until(Duration::from_secs(180), || whole(&reader, &pd).is_ok()).is_none() {
        no_data(format!(
            "the 3+3 cluster is not whole in 180 s: {:?}; {:?}",
            whole(&reader, &pd).err(),
            log_tail(&cl.tikvs[0].log, 5)
        ));
    }
    // the roll lease the broker's roll call holds (pilot review HIGH-2): CP-019's own TiKV client over the run's mTLS
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| no_data(format!("lease runtime: {e}")));
    let cfg = nv_stx_cp_019_tikv_metadata::client::client_config(&cl.tls, Duration::from_secs(10));
    let client = rt
        .block_on(tikv_client::TransactionClient::new_with_config(
            cl.pd_endpoints.clone(),
            cfg,
        ))
        .unwrap_or_else(|e| no_data(format!("lease client: {e}")));
    cl.lease = Some(Arc::new(TikvRollLease::new(client, rt.handle().clone())));
    cl.lease_rt = Some(rt);
    cl
}

/// The write+read round trip (the `bed-meta-probe` shape) on its own client and runtime, every 250 ms until stopped:
/// (attempts, failures with their reasons).
fn round_trips(
    pds: Vec<String>,
    tls: MetaTls,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<(u32, Vec<String>)> {
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let cfg =
                nv_stx_cp_019_tikv_metadata::client::client_config(&tls, Duration::from_secs(10));
            let client = match tikv_client::TransactionClient::new_with_config(pds, cfg).await {
                Ok(c) => c,
                Err(e) => return (0, vec![format!("connect: {e}")]),
            };
            let (mut n, mut failed) = (0u32, Vec::new());
            while !stop.load(Ordering::SeqCst) {
                n += 1;
                // outside nv-stx's key format (0xFE, never key_format 0x01), deleted by the probe itself
                let key = [&[0xFE_u8, b'r', b'o', b'l', b'l'][..], &n.to_be_bytes()].concat();
                let value = n.to_le_bytes().to_vec();
                let once = async {
                    let mut w = client
                        .begin_optimistic()
                        .await
                        .map_err(|e| format!("begin: {e}"))?;
                    w.put(key.clone(), value.clone())
                        .await
                        .map_err(|e| format!("put: {e}"))?;
                    w.commit().await.map_err(|e| format!("commit: {e}"))?;
                    let mut r = client
                        .begin_optimistic()
                        .await
                        .map_err(|e| format!("begin: {e}"))?;
                    let got = r.get(key.clone()).await.map_err(|e| format!("get: {e}"))?;
                    if got.as_deref() != Some(value.as_slice()) {
                        let _ = r.rollback().await;
                        return Err("the committed write did not read back".to_owned());
                    }
                    r.delete(key.clone())
                        .await
                        .map_err(|e| format!("delete: {e}"))?;
                    r.commit()
                        .await
                        .map_err(|e| format!("delete commit: {e}"))?;
                    Ok::<(), String>(())
                };
                match tokio::time::timeout(Duration::from_secs(15), once).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => failed.push(format!("#{n}: {e}")),
                    Err(_) => failed.push(format!("#{n}: no answer in 15 s")),
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            (n, failed)
        })
    })
}

/// Where the stand-in "crashes" (panics), once: the agent dies there and resumes from its journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Crash {
    BeforeBoundary,
    AfterRestart,
}

/// The roll's ports over CP-019 and the cluster (module docs): the member's process alone, so two rolls of two members
/// can run at once.
struct Ports<'a> {
    process: &'a mut Member,
    reader: MetaHealthReader,
    marks: &'a mut Vec<String>,
    target: MetaRollTarget,
    member: RollMember,
    /// The roll's lease holder (its operation ID in the agent).
    holder: [u8; 16],
    journal: &'a mut Vec<&'static str>,
    crash: Option<Crash>,
    /// The restart leaves the member down (the failure case).
    restart_leaves_down: bool,
    restarted: bool,
    restarts: u32,
    calls: Vec<RollCall>,
    /// PD's own HTTP API, for the gate-refusal lines.
    pd: PdRaw,
    /// The other rolls the last `Hold` answer counted (the gate adds them to the view it judges).
    held_other_rolls: u64,
}

impl Ports<'_> {
    fn addr(&self) -> String {
        self.process.addr.clone()
    }

    /// One line (target `oqd017b`) at a gate refusal: the view the gate judged per store (id, address, local, Up as
    /// CP-019 read PD) and per PD member, PD's own `/pd/api/v1/stores` per store (state, last heartbeat, start), and
    /// the harness's own "whole" check read now. Diagnosis only (run 3 step 6 refused both rolls, the TiKV gate saying
    /// "1 other TiKV store(s) not Up" right after step 5's settle found the cluster whole).
    fn log_refusal(&self, why: &str, h: Option<&MetaHealth>) {
        let me = self.addr();
        let (stores, members): (Vec<String>, Vec<String>) = match h {
            Some(h) => (
                h.stores
                    .iter()
                    .map(|s| {
                        format!(
                            "id={} addr={} local={} up={}",
                            s.id,
                            s.address,
                            self.target == MetaRollTarget::Tikv && s.address == me,
                            s.up
                        )
                    })
                    .collect(),
                h.members
                    .iter()
                    .map(|m| {
                        format!(
                            "{:?} local={} healthy={}",
                            m.client_urls,
                            self.target == MetaRollTarget::Pd && m.client_urls.contains(&me),
                            m.healthy
                        )
                    })
                    .collect(),
            ),
            None => (vec!["no view".into()], Vec::new()),
        };
        let whole_now = match whole(&self.reader, &self.pd) {
            Ok(_) => "whole".to_owned(),
            Err(e) => e,
        };
        tracing::warn!(target: "oqd017b", member = ?self.member, why, stores = ?stores, members = ?members,
            down_peer = h.map(|h| h.down_peer_regions), miss_peer = h.map(|h| h.miss_peer_regions),
            other_rolls = self.held_other_rolls, pd_stores = ?self.pd.stores(), harness_whole = %whole_now,
            "gate refusal: the gate's per-store view");
    }
}

/// PD's HTTP endpoints and the harness's client for them, cloned into each roll's ports (the gate-refusal lines).
#[derive(Clone)]
struct PdRaw {
    endpoints: Vec<String>,
    http: Arc<rustls::ClientConfig>,
    /// (store address, PD start before the harness started it again by hand) ([`PdRaw::expect_restart`]).
    stale: Arc<std::sync::Mutex<Vec<(String, String)>>>,
}

impl PdRaw {
    /// Every store in PD's own `/pd/api/v1/stores` heartbeated since it last started (`last_heartbeat_ts` at or after
    /// `start_ts`, both UTC, compared to the second: `start_ts` has no finer part). PD keeps a stopped store `Up` until
    /// its heartbeat is 20 s old, so a store started again within that time shows `Up` before its first heartbeat (run
    /// 5: whole at 08:57:25.449 with store 4 started 08:57:25Z, last heartbeat 08:57:07.53, `Disconnected` 3 s later).
    fn heartbeat_since_start(&self) -> Result<(), String> {
        let mut why = Vec::new();
        for e in &self.endpoints {
            let Ok(a) = e.parse() else { continue };
            let b = match probe::tls_http_get_why(a, "/pd/api/v1/stores", Arc::clone(&self.http)) {
                Ok(b) => b,
                Err(w) => {
                    why.push(format!("{e}: {w}"));
                    continue;
                }
            };
            let v: serde_json::Value =
                serde_json::from_str(&b).map_err(|x| format!("PD stores: not JSON: {x}"))?;
            let stores = v["stores"]
                .as_array()
                .ok_or_else(|| format!("PD stores: no list: {b}"))?;
            for s in stores {
                let (id, hb, start) = (
                    &s["store"]["id"],
                    s["status"]["last_heartbeat_ts"]
                        .as_str()
                        .unwrap_or_default(),
                    s["status"]["start_ts"].as_str().unwrap_or_default(),
                );
                let second = |t: &str| {
                    t.ends_with('Z')
                        .then(|| t.get(..19))
                        .flatten()
                        .map(str::to_owned)
                };
                match (second(hb), second(start)) {
                    (Some(h), Some(st)) if h >= st => {}
                    _ => {
                        return Err(format!(
                            "store {id}: no heartbeat since its start (last_heartbeat {hb:?}, start {start:?})"
                        ));
                    }
                }
                // a store the harness started again by hand: PD has not seen the new process while it shows the
                // start it had before (run 7: whole 260 ms after the spawn, PD still showing the old start)
                let addr = s["store"]["address"].as_str().unwrap_or_default();
                let stale = self
                    .stale
                    .lock()
                    .map_err(|_| "stale starts: poisoned".to_owned())?
                    .iter()
                    .any(|(a, st)| a == addr && st == start);
                if stale {
                    return Err(format!(
                        "store {id}: PD still shows the start from before the harness's restart ({start:?})"
                    ));
                }
            }
            return Ok(());
        }
        Err(format!("PD stores: no member answered: {why:?}"))
    }

    /// PD's `start_ts` for the store at `addr` now, or `None` when no member answers or lists it.
    fn start_of(&self, addr: &str) -> Option<String> {
        self.endpoints.iter().find_map(|e| {
            let b = probe::tls_http_get_why(
                e.parse().ok()?,
                "/pd/api/v1/stores",
                Arc::clone(&self.http),
            )
            .ok()?;
            let v: serde_json::Value = serde_json::from_str(&b).ok()?;
            v["stores"]
                .as_array()?
                .iter()
                .find(|s| s["store"]["address"].as_str() == Some(addr))
                .and_then(|s| s["status"]["start_ts"].as_str().map(str::to_owned))
        })
    }

    /// Before the harness starts the store at `addr` again by hand: its PD start now, which the harness's "whole"
    /// refuses until PD shows another.
    fn expect_restart(&self, addr: &str) {
        let start = self.start_of(addr);
        tracing::info!(target: "oqd017b", addr, start = ?start, "harness restart: PD's start before it");
        if let (Some(st), Ok(mut v)) = (start, self.stale.lock()) {
            v.push((addr.to_owned(), st));
        }
    }

    /// PD's own `/pd/api/v1/stores`, one entry per store (id, address, state, last heartbeat, start), from the first
    /// member that answers; why not, when none does.
    fn stores(&self) -> Vec<String> {
        let mut why = Vec::new();
        for e in &self.endpoints {
            let Ok(a) = e.parse() else { continue };
            match probe::tls_http_get_why(a, "/pd/api/v1/stores", Arc::clone(&self.http)) {
                Ok(b) => {
                    let v: serde_json::Value = match serde_json::from_str(&b) {
                        Ok(v) => v,
                        Err(x) => return vec![format!("{e}: not JSON: {x}")],
                    };
                    return v["stores"]
                        .as_array()
                        .map(|ss| {
                            ss.iter()
                                .map(|s| {
                                    format!(
                                        "id={} addr={} state={} last_heartbeat={} start={} uptime={}",
                                        s["store"]["id"],
                                        s["store"]["address"],
                                        s["store"]["state_name"],
                                        s["status"]["last_heartbeat_ts"],
                                        s["status"]["start_ts"],
                                        s["status"]["uptime"]
                                    )
                                })
                                .collect()
                        })
                        .unwrap_or_else(|| vec![format!("{e}: no stores: {b}")]);
                }
                Err(w) => why.push(format!("{e}: {w}")),
            }
        }
        why
    }
}

/// A fresh lease holder for each roll (never all zero).
fn next_holder() -> [u8; 16] {
    static N: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(1);
    [N.fetch_add(1, Ordering::SeqCst); 16]
}

impl RollPorts for Ports<'_> {
    fn view(&mut self) -> Result<MetaQuorumView, String> {
        // the first read after the restart is the readiness check's: the agent dies before it
        if self.restarted && self.crash == Some(Crash::AfterRestart) {
            self.crash = None;
            panic!("crash after the restart, before readiness");
        }
        let h = match self.reader.read(Instant::now() + READ_BUDGET) {
            Ok(h) => h,
            Err(e) => {
                let code = e.code().name().unwrap_or("?").to_owned();
                if !self.restarted {
                    self.log_refusal(&format!("no view of PD: {code}"), None);
                }
                return Err(code);
            }
        };
        // the view crosses the broker codec, as the agent reads it
        let h = match broker::decode_health_answer(
            &broker::encode_answer(&BrokerAnswer::Health(h)).unwrap(),
        ) {
            Ok(BrokerAnswer::Health(h)) => h,
            other => return Err(format!("{other:?}")),
        };
        let me = self.addr();
        let view = MetaQuorumView {
            members: h
                .members
                .iter()
                .map(|m| MemberHealth {
                    local: self.target == MetaRollTarget::Pd && m.client_urls.contains(&me),
                    healthy: m.healthy,
                })
                .collect(),
            stores: h
                .stores
                .iter()
                .map(|s| StoreHealth {
                    local: self.target == MetaRollTarget::Tikv && s.address == me,
                    up: s.up,
                })
                .collect(),
            max_replicas: h.max_replicas,
            down_peer_regions: h.down_peer_regions,
            miss_peer_regions: h.miss_peer_regions,
            other_rolls: 0,
        };
        if !self.restarted {
            // the gate's read (before the restart): the verdict the gate reaches on it, with the Hold answer's count
            let judged = MetaQuorumView {
                other_rolls: self.held_other_rolls,
                ..view.clone()
            };
            match meta_roll_verdict(self.target, &judged) {
                Verdict::Safe => {}
                Verdict::Unsafe(why) | Verdict::Unknown(why) => self.log_refusal(&why, Some(&h)),
            }
        }
        if self.restarted {
            // the readiness read after the restart: what PD's health showed and the state machine's verdict on it
            let members: Vec<String> = h
                .members
                .iter()
                .map(|m| format!("{:?} healthy={}", m.client_urls, m.healthy))
                .collect();
            let stores: Vec<String> = h
                .stores
                .iter()
                .map(|s| format!("{} up={}", s.address, s.up))
                .collect();
            // PD's own store list beside it (start and last heartbeat): whether the roll's readiness comes before the
            // restarted store's first heartbeat (the XO's question (a), 20 November 2026)
            tracing::info!(target: "oqd017b", member = ?self.member, target_kind = ?self.target, members = ?members, stores = ?stores,
                down_peer = h.down_peer_regions, miss_peer = h.miss_peer_regions,
                verdict = ?nv_stx_topology::meta_roll::ready(self.target, &view), pd_stores = ?self.pd.stores(), "roll: readiness read");
        }
        Ok(view)
    }

    fn call(&mut self, call: RollCall) -> Result<MemberState, String> {
        self.calls.push(call);
        let action = match call {
            RollCall::Read => RollAction::Read,
            RollCall::Drain => RollAction::Drain,
            RollCall::Resume => RollAction::Resume,
            RollCall::Hold => RollAction::Hold,
        };
        let req = MetaRollRequest {
            trace: None,
            action,
            member: self.member.clone(),
            holder: self.holder,
        };
        // the request and the answer cross the broker codec, as on the socket
        let req = match broker::decode_call(&broker::encode_meta_roll_request(&req).unwrap()) {
            Ok(broker::BrokerCall::MetaRoll(r)) => r,
            other => return Err(format!("{other:?}")),
        };
        if call == RollCall::Resume {
            tracing::info!(target: "oqd017b", member = ?self.member, restarted = self.restarted, "roll: resume start (after readiness, or after a failure: the end says which)");
        }
        let s = self
            .reader
            .roll(&req, Instant::now() + READ_BUDGET)
            .map_err(|e| e.code().name().unwrap_or("?").to_owned());
        if call == RollCall::Resume || (call == RollCall::Read && self.restarted) {
            tracing::info!(target: "oqd017b", member = ?self.member, call = ?call,
                answer = ?s.as_ref().map(|s| (s.evicting, s.store_started.clone(), s.pd_leader.clone())),
                "roll: call end (evicting, start mark, PD leader)");
        }
        let s = s?;
        let s = match broker::decode_roll_answer(
            &broker::encode_answer(&BrokerAnswer::Roll(s)).unwrap(),
        ) {
            Ok(BrokerAnswer::Roll(s)) => s,
            other => return Err(format!("{other:?}")),
        };
        let mark = format!(
            "{call:?} restarted={} mark={} lease_held={} other_rolls={}",
            self.restarted, s.store_started, s.lease_held, s.other_rolls
        );
        self.marks.push(mark);
        if call == RollCall::Hold {
            self.held_other_rolls = s.other_rolls;
            if !s.lease_held {
                // the gate refuses on the lease alone, before it reads a view: read one for the line
                let h = self.reader.read(Instant::now() + READ_BUDGET).ok();
                self.log_refusal(
                    &format!(
                        "the roll lease is not held by this roll ({} other roll(s) in progress)",
                        s.other_rolls
                    ),
                    h.as_ref(),
                );
            }
        }
        Ok(MemberState {
            evicting: s.evicting,
            leaders: s.leader_count,
            pd_leader: matches!(&self.member, RollMember::Pd(n) if *n == s.pd_leader),
            start_mark: s.store_started,
            lease_held: s.lease_held,
            other_rolls: s.other_rolls,
        })
    }

    fn journal_boundary(&mut self) -> Result<(), String> {
        if self.crash == Some(Crash::BeforeBoundary) {
            self.crash = None;
            panic!("crash after the drain, before the boundary");
        }
        self.journal.push("activating");
        Ok(())
    }

    fn activate(&mut self) -> Activation {
        // the stand-in helper's ActivateGeneration: the release is the pinned binary already in place
        self.journal.push("active");
        Activation::Executed
    }

    fn restart(&mut self) -> Result<(), String> {
        let m = &mut *self.process;
        tracing::info!(target: "oqd017b", member = m.name, addr = %m.addr, "roll: restart: stopping");
        if !m.stop() {
            return Err(format!("{} did not stop", m.name));
        }
        if !self.restart_leaves_down {
            m.spawn();
        }
        tracing::info!(target: "oqd017b", member = m.name, spawned = !self.restart_leaves_down, "roll: restart: stopped and spawned");
        self.restarted = true;
        self.restarts += 1;
        Ok(())
    }

    fn wait(&mut self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

/// The phase the in-memory journal says (as the agent's `phase_of` reads the role's records).
fn phase(journal: &[&str]) -> RollPhase {
    match journal.last() {
        None => RollPhase::Planned,
        Some(&"activating") => RollPhase::Activating,
        Some(&"active") => RollPhase::Active,
        Some(_) => RollPhase::ActivationFailed,
    }
}

/// What one roll came to: its end, the crashes it was resumed from, every roll call and how many restarts it ran.
type Rolled = (RollEnd, u32, Vec<RollCall>, u32);

/// One roll of the member `process` (named `member` in PD) as `holder`, resumed after each crash from the journal alone.
#[allow(clippy::too_many_arguments)]
fn roll_member(
    process: &mut Member,
    reader: MetaHealthReader,
    marks: &mut Vec<String>,
    target: MetaRollTarget,
    member: RollMember,
    holder: [u8; 16],
    crash: Option<Crash>,
    leave_down: bool,
    limits: &RollLimits,
    pd: &PdRaw,
) -> Rolled {
    let mut journal = Vec::new();
    let (mut crashes, mut calls, mut crash, mut restarts) = (0, Vec::new(), crash, 0);
    loop {
        let mut p = Ports {
            process: &mut *process,
            reader: reader.clone(),
            marks: &mut *marks,
            target,
            member: member.clone(),
            holder,
            journal: &mut journal,
            crash,
            restart_leaves_down: leave_down,
            restarted: false,
            restarts: 0,
            calls: Vec::new(),
            pd: pd.clone(),
            held_other_rolls: 0,
        };
        let start = phase(p.journal);
        let out = catch_unwind(AssertUnwindSafe(|| run(start, target, &mut p, limits)));
        calls.extend(p.calls.iter().copied());
        crash = p.crash;
        restarts += p.restarts;
        match out {
            Ok(end) => return (end, crashes, calls, restarts),
            Err(_) => crashes += 1,
        }
        assert!(crashes < 3, "the roll keeps crashing");
    }
}

/// The PD name of `target` member `index`.
fn member_of(cl: &Cluster, target: MetaRollTarget, index: usize) -> RollMember {
    match target {
        MetaRollTarget::Tikv => RollMember::Store(store_id(cl, index)),
        MetaRollTarget::Pd => RollMember::Pd(format!("pd-m{index}")),
    }
}

/// One roll of `target` member `index`, resumed after each crash from the journal alone: (end, crashes, calls).
fn roll(
    cl: &mut Cluster,
    target: MetaRollTarget,
    index: usize,
    crash: Option<Crash>,
    leave_down: bool,
    limits: &RollLimits,
) -> (RollEnd, u32, Vec<RollCall>) {
    let reader = cl.reader();
    let member = member_of(cl, target, index);
    let pd = cl.pd_raw();
    let process = match target {
        MetaRollTarget::Tikv => &mut cl.tikvs[index],
        MetaRollTarget::Pd => &mut cl.pds[index],
    };
    let (end, crashes, calls, _) = roll_member(
        process,
        reader,
        &mut cl.marks,
        target,
        member,
        next_holder(),
        crash,
        leave_down,
        limits,
        &pd,
    );
    (end, crashes, calls)
}

/// The store's (evicting, leader count) and PD's leader, read through CP-019.
fn state_of(cl: &Cluster, member: RollMember) -> (bool, u64, String) {
    let s = cl
        .reader()
        .roll(
            &MetaRollRequest {
                trace: None,
                action: RollAction::Read,
                member,
                // a read touches no lease
                holder: [0xEE; 16],
            },
            Instant::now() + READ_BUDGET,
        )
        .unwrap();
    (s.evicting, s.leader_count, s.pd_leader)
}

fn store_id(cl: &Cluster, index: usize) -> u64 {
    let h = cl.reader().read(Instant::now() + READ_BUDGET).unwrap();
    h.stores
        .iter()
        .find(|s| s.address == cl.tikvs[index].addr)
        .unwrap()
        .id
}

#[test]
#[ignore = "real TiKV/PD: downloads the pinned x86_64 v8.5.8 and starts 3 PD + 3 TiKV; run with --ignored"]
fn meta_roll_on_pinned_3pd_3tikv() {
    let _ = tracing::subscriber::set_global_default(trace_out::Stderr);
    let mut cl = start(Path::new(env!("CARGO_TARGET_TMPDIR")));
    let t0 = Instant::now();
    let stop = Arc::new(AtomicBool::new(false));
    let probe = round_trips(cl.pd_endpoints.clone(), cl.tls.clone(), Arc::clone(&stop));
    let mut steps = serde_json::Map::new();
    let reader = cl.reader();
    let pd = cl.pd_raw();
    let settle = |what: &str| {
        let t = Instant::now();
        // each new reason the cluster is not whole yet, once (the time it took a restarted store to heartbeat)
        let mut last = String::new();
        let mut not_whole = || match whole(&reader, &pd) {
            Ok(_) => true,
            Err(e) => {
                if e != last {
                    tracing::info!(target: "oqd017b", after = what, waited = ?t.elapsed(), why = %e, "settle: not whole yet");
                    last = e;
                }
                false
            }
        };
        if wait_until(Duration::from_secs(180), &mut not_whole).is_none() {
            panic!(
                "PRODUCT FAILURE: the cluster is not whole after {what}: {:?}",
                whole(&reader, &pd).err()
            );
        }
        tracing::info!(target: "oqd017b", after = what, waited = ?t.elapsed(), pd_stores = ?pd.stores(),
            "settle: the harness found the cluster whole");
    };

    // 1. ALLOW: roll TiKV store 0
    let (end, crashes, calls) = roll(&mut cl, MetaRollTarget::Tikv, 0, None, false, &LIMITS);
    assert_eq!(
        (end.clone(), crashes),
        (RollEnd::Activated, 0),
        "store 0: {end:?}"
    );
    // the lease is held first, then the drain
    assert_eq!(calls.first(), Some(&RollCall::Hold));
    assert_eq!(
        calls.iter().find(|c| **c != RollCall::Hold),
        Some(&RollCall::Drain)
    );
    assert!(
        !state_of(&cl, RollMember::Store(store_id(&cl, 0))).0,
        "the scheduler is removed"
    );
    settle("store 0's roll");
    steps.insert(
        "tikv_0".into(),
        serde_json::json!({"end": format!("{end:?}"), "calls": calls.len()}),
    );

    // 2. ALLOW: roll PD's current leader (the drain transfers the leadership first)
    let (_, _, leader) = state_of(&cl, RollMember::Pd("pd-m0".into()));
    let li: usize = leader.trim_start_matches("pd-m").parse().unwrap();
    let (end, _, _) = roll(&mut cl, MetaRollTarget::Pd, li, None, false, &LIMITS);
    assert_eq!(end, RollEnd::Activated, "PD leader {leader}");
    let (_, _, after) = state_of(&cl, RollMember::Pd(leader.clone()));
    settle("the PD leader's roll");
    steps.insert(
        "pd_leader".into(),
        serde_json::json!({"rolled": leader, "leader_after_drain": after, "end": format!("{end:?}")}),
    );
    assert_ne!(after, leader, "the leadership moved off the rolled member");

    // 3. crash after the drain of store 1: the scheduler is in place at the crash, the resume finishes
    let (end, crashes, calls) = roll(
        &mut cl,
        MetaRollTarget::Tikv,
        1,
        Some(Crash::BeforeBoundary),
        false,
        &LIMITS,
    );
    assert_eq!(
        (end.clone(), crashes),
        (RollEnd::Activated, 1),
        "store 1: {end:?}"
    );
    assert_eq!(
        calls.iter().filter(|c| **c == RollCall::Drain).count(),
        2,
        "{calls:?}"
    );
    assert!(!state_of(&cl, RollMember::Store(store_id(&cl, 1))).0);
    settle("store 1's crashed roll");
    steps.insert(
        "tikv_1_crash_after_drain".into(),
        serde_json::json!({"end": format!("{end:?}"), "crashes": crashes}),
    );

    // 4. crash after the restart of store 2: resumed from `active`, re-gated, restarted again, resumed
    let (end, crashes, _) = roll(
        &mut cl,
        MetaRollTarget::Tikv,
        2,
        Some(Crash::AfterRestart),
        false,
        &LIMITS,
    );
    assert_eq!(
        (end.clone(), crashes),
        (RollEnd::Activated, 1),
        "store 2: {end:?}; calls seen: {:?}",
        cl.marks
    );
    assert!(!state_of(&cl, RollMember::Store(store_id(&cl, 2))).0);
    settle("store 2's crashed roll");
    steps.insert(
        "tikv_2_crash_after_restart".into(),
        serde_json::json!({"end": format!("{end:?}"), "crashes": crashes}),
    );

    // 5. a restart that leaves store 0 down fails cleanly: NotReady, the scheduler removed, the cluster serving
    let short = RollLimits {
        ready_polls: 20,
        ..LIMITS
    };
    let (end, _, _) = roll(&mut cl, MetaRollTarget::Tikv, 0, None, true, &short);
    let failed = matches!(
        &end,
        RollEnd::Failed {
            failure: RollFailure::NotReady,
            ..
        }
    );
    let sid = store_id(&cl, 0);
    let evicting = state_of(&cl, RollMember::Store(sid)).0;
    // the restart actor: the roll stopped the store and left it down; the harness starts it again by hand
    tracing::info!(target: "oqd017b", end = ?end, store = sid, pd_stores = ?cl.pd_raw().stores(),
        "step 5: the roll ended; the harness starts store 0 again by hand");
    pd.expect_restart(&cl.tikvs[0].addr);
    cl.tikvs[0].spawn();
    settle("store 0's failed roll and its manual restart");
    steps.insert(
        "tikv_0_left_down".into(),
        serde_json::json!({"end": format!("{end:?}"), "scheduler_removed": !evicting}),
    );
    assert!(failed, "{end:?}");
    assert!(!evicting, "the scheduler is removed after a failure");

    // 6. pilot review HIGH-2: two rolls on two different members (store 1 and a PD member) started together. At most one
    // restarts; the other ends Failed QuorumUnsafe with its own scheduler removed, and the cluster keeps serving
    let reader2 = cl.reader();
    let pd_i = (li + 1) % N;
    let (kv_member, pd_member) = (
        member_of(&cl, MetaRollTarget::Tikv, 1),
        member_of(&cl, MetaRollTarget::Pd, pd_i),
    );
    let pd_raw = cl.pd_raw();
    tracing::info!(target: "oqd017b", harness_whole = ?whole(&reader2, &pd_raw).map(|_| "whole"), pd_stores = ?pd_raw.stores(),
        "step 6: two rolls start");
    let pd_raw = &pd_raw;
    let barrier = std::sync::Barrier::new(2);
    let (kv_proc, pd_proc) = (&mut cl.tikvs[1], &mut cl.pds[pd_i]);
    let (mut kv_marks, mut pd_marks) = (Vec::new(), Vec::new());
    let (kv, pd) = std::thread::scope(|s| {
        let (b, r) = (&barrier, reader2.clone());
        let (m, marks) = (kv_member.clone(), &mut kv_marks);
        let a = s.spawn(move || {
            b.wait();
            let holder = next_holder();
            roll_member(
                kv_proc,
                r,
                marks,
                MetaRollTarget::Tikv,
                m,
                holder,
                None,
                false,
                &LIMITS,
                pd_raw,
            )
        });
        let (b, r) = (&barrier, reader2.clone());
        let (m, marks) = (pd_member.clone(), &mut pd_marks);
        let c = s.spawn(move || {
            b.wait();
            let holder = next_holder();
            roll_member(
                pd_proc,
                r,
                marks,
                MetaRollTarget::Pd,
                m,
                holder,
                None,
                false,
                &LIMITS,
                pd_raw,
            )
        });
        (a.join().unwrap(), c.join().unwrap())
    });
    tracing::info!(target: "oqd017b", tikv_restarts = kv.3, pd_restarts = pd.3, pd_member = pd_i, "step 6: two rolls ended");
    let kv_evicting = state_of(&cl, kv_member).0;
    settle("two rolls started together");
    let refused = |r: &Rolled| {
        matches!(
            &r.0,
            RollEnd::Failed {
                failure: RollFailure::QuorumUnsafe,
                ..
            }
        )
    };
    let together = serde_json::json!({
        "tikv_1": {"end": format!("{:?}", kv.0), "restarts": kv.3},
        "pd": {"member": format!("pd-m{pd_i}"), "end": format!("{:?}", pd.0), "restarts": pd.3},
        "restarts": kv.3 + pd.3, "scheduler_removed": !kv_evicting,
    });
    steps.insert("two_rolls_together".into(), together.clone());
    assert!(
        kv.3 + pd.3 <= 1,
        "PRODUCT FAILURE: two rolls both restarted: {together}; {kv_marks:?} {pd_marks:?}"
    );
    let activated = [&kv, &pd]
        .iter()
        .filter(|r| r.0 == RollEnd::Activated)
        .count();
    let unsafe_ends = [&kv, &pd].iter().filter(|r| refused(r)).count();
    assert_eq!(
        (activated, unsafe_ends),
        (1, 1),
        "one roll finishes, the other is refused QuorumUnsafe: {together}; {kv_marks:?} {pd_marks:?}"
    );
    for r in [&kv, &pd] {
        assert_eq!(
            r.3,
            u32::from(r.0 == RollEnd::Activated),
            "only the finishing roll restarts: {together}"
        );
    }
    assert!(!kv_evicting, "the store's scheduler is removed: {together}");

    // 7. the last roll before the scenarios restarts a PD member, every run: PD's current leader (its drain transfers the
    // leadership first). Step 6 restarts either member, so the scenarios (step 9) start right after a PD member's restart
    // by this step, not by chance. From here until the scenarios end, the monitor logs PD's leader, health and a TSO
    // round trip every 100 ms (diagnosis: two runs with step 6 last failed s17/s18/s19/s27 only)
    let monitor_stop = Arc::new(AtomicBool::new(false));
    let monitor_tso_off = Arc::new(AtomicBool::new(false));
    let monitor = post_roll_monitor(
        cl.pd_endpoints.clone(),
        cl.tls.clone(),
        Arc::clone(&cl.clients.health),
        Arc::clone(&monitor_stop),
        Arc::clone(&monitor_tso_off),
    );
    let (_, _, leader) = state_of(&cl, RollMember::Pd("pd-m0".into()));
    let li: usize = leader.trim_start_matches("pd-m").parse().unwrap();
    tracing::info!(target: "oqd017b", rolled = %leader, "step 7: rolling PD's leader, the last roll before the scenarios");
    let (end, _, calls) = roll(&mut cl, MetaRollTarget::Pd, li, None, false, &LIMITS);
    tracing::info!(target: "oqd017b", rolled = %leader, end = ?end, "step 7: roll ended");
    assert_eq!(end, RollEnd::Activated, "PD leader {leader}: {calls:?}");
    settle("the last PD member's roll");
    tracing::info!(target: "oqd017b", "step 7: the cluster is whole again");
    steps.insert(
        "pd_last".into(),
        serde_json::json!({"rolled": leader, "end": format!("{end:?}")}),
    );

    // 8. the round trip passed throughout
    stop.store(true, Ordering::SeqCst);
    let (trips, trip_failures) = probe.join().unwrap();

    // 9. the SEAM-03 conformance scenarios against the same cluster, through every PD endpoint. The monitor's own TSO
    // round trips end first (one in flight ends within its 2 s timeout), so PD's TSO count is the scenarios' alone
    monitor_tso_off.store(true, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(2500));
    // diagnosis: PD's timestamp requests in 2 s with no harness client asking (run 9 counted some between publications)
    let tso_total = || {
        cl.pd_get_all("/metrics")
            .map(|bs| bs.iter().map(|b| tso_sum(b)).sum::<f64>())
    };
    let a = tso_total();
    std::thread::sleep(Duration::from_secs(2));
    let b = tso_total();
    tracing::info!(target: "oqd017b", before = ?a, after = ?b, "step 9: PD's TSO count over 2 s before the scenarios (no harness client)");
    tracing::info!(target: "oqd017b", "step 9: scenarios start");
    let pd_get = |p: &str| {
        cl.pd_get(p)
            .ok_or_else(|| format!("PD GET {p}: no 200 answer"))
    };
    let pd_post = |p: &str, b: &str| {
        cl.pd_post(p, b)
            .ok_or_else(|| format!("PD POST {p}: no 200 answer"))
    };
    let pd_get_all = |p: &str| cl.pd_get_all(p);
    let server = scenarios::ServerProbe {
        pd_get: &pd_get,
        pd_get_all: &pd_get_all,
        pd_post: &pd_post,
    };
    let results = scenarios::connect_and_run_endpoints(
        &cl.pd_endpoints,
        &cl.tls,
        SCENARIO_LIMIT,
        Some(&server),
    );
    tracing::info!(target: "oqd017b", "step 9: scenarios end");
    monitor_stop.store(true, Ordering::SeqCst);
    monitor.join().unwrap();
    for (n, r) in &results {
        if let Err(e) = r {
            tracing::warn!(target: "oqd017b", scenario = n, error = %e, "scenario result: fail");
        }
    }
    // the servers' own account of the split S18 asks for: each member's last lines about a split or an operator
    for m in cl.pds.iter().chain(cl.tikvs.iter()) {
        let text = std::fs::read_to_string(&m.log).unwrap_or_default();
        let hits: Vec<&str> = text
            .lines()
            .filter(|l| {
                let l = l.to_ascii_lowercase();
                l.contains("split") || l.contains("operator") || l.contains("heartbeat stream")
            })
            .collect();
        for l in hits.iter().skip(hits.len().saturating_sub(12)) {
            tracing::info!(target: "oqd017b", member = m.name, addr = %m.addr, line = %l.get(..l.len().min(400)).unwrap_or_default(), "server log");
        }
    }
    let healthy = whole(&cl.reader(), &cl.pd_raw()).is_ok();
    let (v, reason) = scenarios::verdict(&results, healthy);
    let cases: serde_json::Map<String, serde_json::Value> = results
        .iter()
        .map(|(n, r)| {
            (
                (*n).to_owned(),
                serde_json::Value::String(
                    r.as_ref()
                        .map_or_else(|e| format!("fail: {e}"), |()| "pass".into()),
                ),
            )
        })
        .collect();
    let evidence = serde_json::json!({
        "tool": "tests/meta_roll_3x3.rs", "host": "generic-host (x86_64 builder; not a card, not the bed)",
        "cluster": "3 PD + 3 TiKV, max-replicas 3, run-scoped meta-plane mTLS",
        "artifacts": cl.artifacts, "steps": steps,
        "round_trips": trips, "round_trip_failures": trip_failures,
        "scenarios": cases, "scenarios_verdict": v, "scenarios_reason": reason,
        "elapsed_s": t0.elapsed().as_secs_f64(),
    });
    println!("META-ROLL-3X3-EVIDENCE {evidence}");
    assert!(trips > 0, "no round trip ran");
    assert!(
        trip_failures.is_empty(),
        "PRODUCT FAILURE: round trips failed: {trip_failures:?}"
    );
    match v {
        "pass" => {}
        "no-data" => no_data(reason),
        _ => panic!("PRODUCT FAILURE: SEAM-03 scenarios after the rolls: {reason}"),
    }
    for m in cl.tikvs.iter_mut().chain(cl.pds.iter_mut()) {
        assert!(m.stop(), "{} did not stop", m.name);
    }
    assert!(cl.run.remove(), "the run directory was not removed");
}
