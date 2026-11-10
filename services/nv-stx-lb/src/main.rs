//! `nv-stx-lb`: nv-stx-lb service binary (skeleton); first-party edges per SEAM-01 §3.6.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! Bodies arrive with the work packages that own this crate.
#![forbid(unsafe_code)]

// D36 D7: the SEAM-07 §3.6.4 SigningKeyProvider; the S3 front end (WP-D0-16 P5-3d-2, `pipeline`) wires it into CP-021
#[cfg_attr(
    not(all(feature = "provider-cp-021", feature = "bed-file-identity")),
    allow(
        dead_code,
        reason = "only the S3 front end (CP-021 and bed builds) constructs it; unit-tested here"
    )
)]
mod signing;

// WP-D0-16 P5-3a: the lb's SEAM-19 §3.10 effective configuration (`nv-stx.lb-config.v1`)
mod config;

// WP-D0-16 P5-3c-1: the bed admission files, checked at load (SEAM-13 §3.15a; their decoder bed builds only,
// INV-ID-56); P3a of the product data path: the product identity (`identity.store`) in every build
#[cfg_attr(
    not(feature = "bed-file-identity"),
    allow(dead_code, reason = "a product start runs no session until P8")
)]
mod admission;
// WP-D0-11 PR-3: the bed's nvstx.log.v1 log and the spool's bounded file
#[cfg(feature = "bed-file-identity")]
mod bed_log;
// WP-D0-11 PR-4b: one span per answered S3 request to the same spool
#[cfg(feature = "bed-file-identity")]
mod bed_spans;

// WP-D0-16 P5-3c-2: the nvrpc/1 client session to storage (SEAM-08 §3.6); bed builds only (XO D-R3). P3a: it runs on
// `admission::Identity`, bed or product; a product build links none of its dependencies until P8 (OD-LK-25)
#[cfg(feature = "bed-file-identity")]
mod session;

// WP-D0-16 P5-3d-1: the C2 META client on the storage session (SEAM-08 §3.20, §3.28; SEAM-03 §3.16); bed builds only,
// like the session it runs on
#[cfg(feature = "bed-file-identity")]
#[cfg_attr(
    not(feature = "provider-cp-021"),
    allow(
        dead_code,
        reason = "only the S3 front end (CP-021 builds) calls it; unit-tested here"
    )
)]
mod meta;

// WP-D0-16 P5-3d-0: the `lb.s3` listener and its not-ready 503 (SEAM-12 §3.4, §3.6, §3.7; SEAM-07 §3.22, §3.23); bed
// builds only, like the session
#[cfg(feature = "bed-file-identity")]
mod serve;

// WP-D0-16 P5-3d-2: the S3 front end up to "authenticated and authorized" (SEAM-07 §3.2-§3.6; SEAM-14 §3.11.1): CP-021
// and bed builds only (the session, META and the listener are bed-only; without CP-021 the listener keeps the 503)
#[cfg(all(feature = "provider-cp-021", feature = "bed-file-identity"))]
mod pipeline;

/// SEAM-19 L553 exit codes. A clean stop (bed builds only: a production build never reaches one, XO D-R3).
#[cfg(feature = "bed-file-identity")]
const EXIT_OK: u8 = 0;
/// Usage error (no `--config`, an extra argument): never restarted.
const EXIT_USAGE: u8 = 64;
/// Internal error (plan §0: any start failure that is not a configuration, usage or session failure).
#[cfg(feature = "bed-file-identity")]
const EXIT_SOFTWARE: u8 = session::EXIT_SOFTWARE;
/// Configuration invalid: never restarted (`RestartPreventExitStatus=64 69 78`).
const EXIT_CONFIG: u8 = 78;
/// The first wait between attempts to re-establish a storage session lost after READY; each later wait doubles, up to
/// [`SESSION_RETRY_MAX`].
#[cfg(all(feature = "bed-file-identity", feature = "provider-cp-021"))]
const SESSION_RETRY: std::time::Duration = std::time::Duration::from_secs(1);
/// The longest wait between re-establish attempts (q81: a storage that comes back is served again within this).
#[cfg(all(feature = "bed-file-identity", feature = "provider-cp-021"))]
const SESSION_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(8);
/// One re-establish attempt is cut here, so a storage that accepts and never answers cannot stall the retries.
#[cfg(all(feature = "bed-file-identity", feature = "provider-cp-021"))]
const SESSION_ATTEMPT_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);
/// How long a storage session lost after READY may stay down before the lb reports itself degraded (`STATUS=`, one
/// ERROR). q81 (XO, 9 November 2026) replaced #830 review MED-1's exit 75 at this point: a restart left clients with
/// refused connections for the outage, where a running lb answers each request a clean 503 with Retry-After and is
/// served again, with no restart, as soon as the session forms.
#[cfg(all(feature = "bed-file-identity", feature = "provider-cp-021"))]
const SESSION_DEGRADED_AFTER: std::time::Duration = std::time::Duration::from_secs(30);
/// The storage sessions that carry META only, beside an exec pool of more than one session. Storage answers META on a
/// session's own thread, so on a session shared with exec work a lookup waited behind that work (b1, c32 1 MiB PUT:
/// `ReadPolicyState` 26 ms p50 / 109 ms p90 at the lb against a 5.7 ms serve, authorization 92 / 180 ms; with these,
/// 6.3 / 8.6 ms and 13 / 16 ms). Four keep the 32-session pool and these under storage's 40 sessions, with room left
/// for a re-established one.
#[cfg(all(feature = "bed-file-identity", feature = "provider-cp-021"))]
const META_SESSIONS: u32 = 4;
// SEAM-08 INV-RPC-16: storage holds at most 40 sessions (nv-stx-storage `acceptor::MAX_SESSIONS`); the full pool and
// these leave one free for a re-established session whose lost one has not yet released its slot
#[cfg(all(feature = "bed-file-identity", feature = "provider-cp-021"))]
const _: () = assert!(config::MAX_EXEC_SESSIONS + META_SESSIONS < 40);

/// How many META-only sessions the lb holds beside `exec` exec sessions: none beside a single session, which then
/// carries META too.
#[cfg(all(feature = "bed-file-identity", feature = "provider-cp-021"))]
fn meta_sessions(exec: u32) -> u32 {
    if exec > 1 { META_SESSIONS } else { 0 }
}

/// Where re-established session `i` goes: its place in the exec pool (the first `n_exec` sessions), and its place in
/// the META client (the sessions after them when `meta_only`, else the same place as in the pool).
#[cfg(all(feature = "bed-file-identity", feature = "provider-cp-021"))]
fn places(i: usize, n_exec: usize, meta_only: bool) -> (Option<usize>, Option<usize>) {
    if meta_only {
        ((i < n_exec).then_some(i), i.checked_sub(n_exec))
    } else {
        (Some(i), Some(i))
    }
}

/// q81 (#1666 review MED-2, raised to HIGH by the XO): `lose` is called with the index of every session task that has
/// ended, so its places are marked lost at once. While the supervise loop retries one lost session, no other dead
/// session keeps drawing traffic (the pool picks the least-loaded place, and a dead one's relays fail at once, so it
/// would stay the least loaded). A task still running is left alone; an ended one is still re-established when the
/// loop reaches it, and marking a place twice is harmless.
#[cfg(all(feature = "bed-file-identity", feature = "provider-cp-021"))]
fn sweep_finished<T>(tasks: &[tokio::task::JoinHandle<T>], mut lose: impl FnMut(usize)) {
    for (j, t) in tasks.iter().enumerate() {
        if t.is_finished() {
            lose(j);
        }
    }
}

// The exit status is returned from `main`, so destructors run (no `std::process::exit`, which the workspace denies:
// services exit through nv-stx-runtime, which has no exit API yet).
fn main() -> std::process::ExitCode {
    #[cfg(feature = "bed-file-identity")]
    install_bed_log();
    std::process::ExitCode::from(run(std::env::args_os().skip(1)))
}

/// The bed's log, bed builds only (WP-D0-11 PR-3, replacing the stderr fmt subscriber of the XO ruling of 6 November
/// 2026): one `nvstx.log.v1` JSON line per event (SEAM-18 §3.4), env filter `RUST_LOG`, else `info`. Lines go to
/// stderr until the admitted stage spool is attached ([`bed_log::LogSink`]). A product build installs no subscriber and
/// links none (tests/bed_log.rs), so its events are still written nowhere until SEAM-18's `nv-stx-runtime` sink exists.
#[cfg(feature = "bed-file-identity")]
fn install_bed_log() {
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    // Installed once, first thing; a failed install leaves the events unwritten, as in a product build
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(bed_log::LogLayer::new(&bed_log::LOG))
        .try_init();
}

/// What the start may vary: the product uses [`Start::default`]; tests shorten the session's start budget.
#[derive(Clone, Copy, Default)]
struct Start {
    #[cfg(feature = "bed-file-identity")]
    session: session::StartParams,
    /// The `lb.s3` bounds (SEAM-07 §3.3's values by default).
    #[cfg(feature = "bed-file-identity")]
    serve: serve::Limits,
    /// (P5-3d-2, tests only) The trust domain the bed clock is admitted for, in place of the admission-signers file's:
    /// the signers decoder refuses every non-dev domain first (SEAM-13 INV-ID-56), so the bed clock's own refusal is
    /// reached through the start path only this way.
    #[cfg(all(test, feature = "provider-cp-021", feature = "bed-file-identity"))]
    trust_domain: Option<&'static str>,
}

/// The lb's start, from its arguments (SEAM-19 §3.2: `nv-stx-lb --config <path>`, nothing else).
fn run(args: impl IntoIterator<Item = std::ffi::OsString>) -> u8 {
    run_with(args, &Start::default())
}

/// [`run`] with `start`.
///
/// The configuration is validated (exit 64 or 78), then the storage session starts ([`start_client`]), then the
/// `lb.s3` listener and sd_notify `READY=1` (P5-3d-0). A refusal is a `tracing::error!` event naming the rule (SEAM-18
/// owns the subscriber; until it is installed the event is not written anywhere, and the exit status alone carries
/// the outcome). The configuration holds paths and addresses only, never a secret (SEAM-08 INV-RPC-19).
fn run_with(args: impl IntoIterator<Item = std::ffi::OsString>, start: &Start) -> u8 {
    let mut args = args.into_iter();
    let path = match (args.next(), args.next(), args.next()) {
        (Some(flag), Some(path), None) if flag == "--config" => std::path::PathBuf::from(path),
        _ => {
            tracing::error!(rule = "usage", "nv-stx-lb takes exactly `--config <path>`");
            return EXIT_USAGE;
        }
    };
    let cfg = match config::load(&path) {
        Ok(cfg) => cfg,
        Err(e) => return config_refused(&e),
    };
    tracing::info!(
        generation = cfg.generation,
        frontend = ?cfg.frontend.addresses,
        interface = cfg.frontend.interface.as_str(),
        lb_s3_port = ?cfg.lb_s3.port,
        storage_rpc = %cfg.storage_rpc_socket().display(),
        storage_payload = %cfg.storage_payload_socket().display(),
        "configuration valid"
    );
    start_client(&cfg, start)
}

fn config_refused(e: &config::LbConfigError) -> u8 {
    // SEAM-19 INV-DEP-30: exit 78 is never restarted and never looks ready
    tracing::error!(rule = e.rule(), error = %e, "configuration refused");
    EXIT_CONFIG
}

/// A production build refuses to start the storage client (XO D-R3; plan §5 M8): it has no service identity to dial
/// with until the SEAM-19 `nvstx-storage` account rule and a production identity source exist. Exit 78, the
/// configuration refusal it is: never 75 (systemd would restart it in a loop) and never 0 before `READY=1`.
#[cfg(not(feature = "bed-file-identity"))]
fn start_client(_cfg: &config::LbConfig, _start: &Start) -> u8 {
    // SEAM-19 INV-DEP-30: a missing capability never loops: 78 is in RestartPreventExitStatus, fail closed
    // SEAM-06 OD-LK-25: a production build has no qualified-time producer either; the bed clock is never its fallback
    tracing::error!(
        rule = "DEP_CONFIG_INVALID",
        od = "OD-LK-25",
        "a production build has no service identity to dial storage with (XO D-R3) and no qualified-time producer \
         (OD-LK-25: the bed clock is bed-only); the storage client is not started"
    );
    EXIT_CONFIG
}

/// The bed build (plan §0 and P5-3d-0 "Order and exits"): every load-time input first (the admission files, the
/// session's inputs, the `lb.s3` inputs and `NOTIFY_SOCKET`; a refusal is 78, before any HELLO or bind), then on the
/// service runtime: the storage session (75 for no session, 70 for a local failure), the `lb.s3` bind (78 or 70), and
/// only then `READY=1`. After READY: a stop signal is `STOPPING=1`, GOAWAY on the session, the listener closed, exit 0;
/// with CP-021 a lost session is re-established in its place with no exit (q81), and in the zero-plugin build a lost
/// session is exit 75.
#[cfg(feature = "bed-file-identity")]
fn start_client(cfg: &config::LbConfig, start: &Start) -> u8 {
    let id = match loaded(cfg, start.session.uids) {
        Ok(id) => id,
        Err(e) => return config_refused(&e),
    };
    #[cfg(feature = "provider-cp-021")]
    let front = match front_end_inputs(cfg, &id, start) {
        Ok(f) => f,
        Err(e) => return config_refused(&e),
    };
    let inputs = match session::Inputs::load(cfg) {
        Ok(i) => i,
        Err(e) => return config_refused(&e),
    };
    let listener = match serve::Inputs::load(cfg, id.admission_ref.service.node) {
        Ok(l) => l,
        Err(serve::LoadError::Config(e)) => return config_refused(&e),
        Err(serve::LoadError::Internal(what)) => {
            tracing::error!(what, "the lb.s3 TLS configuration cannot be built");
            return EXIT_SOFTWARE;
        }
    };
    let notifier = match nv_stx_runtime::notify::Notifier::from_env() {
        Ok(n) => n,
        Err(e) => {
            // SEAM-19 INV-DEP-30: a supervision setting the lb cannot use never loops
            tracing::error!(rule = "NOTIFY_SOCKET", error = %e, "the notification socket is unusable");
            return EXIT_CONFIG;
        }
    };
    let rt = match nv_stx_runtime::service::build_runtime(
        &nv_stx_runtime::service::RuntimeSpec::new("nv-stx-lb"),
    ) {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!(error = %e, "the service runtime cannot be built");
            return EXIT_SOFTWARE;
        }
    };
    rt.block_on(async {
        // plan §4 L2: installed before the session's start budget, so a stop during it is a clean exit
        let mut signals = match nv_stx_runtime::service::ShutdownSignals::install() {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(error = %e, "the stop signals cannot be installed");
                return EXIT_SOFTWARE;
            }
        };
        let waiting = || {
            if let Err(e) = notifier.status("lb.s3 waiting for its address (NET_BIND_ADDRESS_ABSENT)") {
                tracing::warn!(error = %e, "STATUS= cannot be sent");
            }
        };
        // D9-4c PILOT: the exec path's further sessions, each its own HELLO and keys, all before READY
        #[cfg(feature = "provider-cp-021")]
        let mut more = Vec::new();
        // the META-only sessions (`META_SESSIONS`), also before READY
        #[cfg(feature = "provider-cp-021")]
        let mut meta_only = Vec::new();
        let ready = loop {
            let established = tokio::select! {
                r = session::establish(&id, &inputs, &start.session) => r,
                () = stopped(&mut signals) => {
                    notify_stopping(&notifier);
                    tracing::info!("stop signal before the storage session formed");
                    return EXIT_OK;
                }
            };
            // §0 (b): no READY without a Ready storage session
            let ready = match established {
                Ok(r) => r,
                Err(e) => {
                    e.log("start");
                    return e.exit_code();
                }
            };
            let n = ready.negotiated();
            tracing::info!(
                features = ?n.features,
                major = n.major,
                max_frame_body = n.limits.max_frame_body,
                cap_key_id = ready.cap_key_id(),
                permit_key_generation = ?ready.permit_key_generation(),
                "storage session ready (HELLO, HELLO_ACK, HELLO_FINISH)"
            );
            #[cfg(feature = "provider-cp-021")]
            for _ in 1..cfg.exec_sessions {
                match session::establish(&id, &inputs, &start.session).await {
                    Ok(r) => more.push(r),
                    Err(e) => {
                        e.log("start (exec pool)");
                        return e.exit_code();
                    }
                }
            }
            #[cfg(feature = "provider-cp-021")]
            for _ in 0..meta_sessions(cfg.exec_sessions) {
                match session::establish_as(&id, &inputs, &start.session, session::SessionKind::Meta)
                    .await
                {
                    Ok(r) => meta_only.push(r),
                    Err(e) => {
                        e.log("start (META sessions)");
                        return e.exit_code();
                    }
                }
            }
            if serve::address_present(listener.addr).is_ok() {
                break ready;
            }
            // WP-D0-04 task 5: lb.s3's address is absent. Waited for (READY withheld, STATUS= says why, a try every
            // 30 s), never exited on or bound elsewhere. The sessions are closed first, since nothing drives them
            // until READY and they would idle out, and formed afresh once the address is there
            drop(ready);
            #[cfg(feature = "provider-cp-021")]
            more.clear();
            #[cfg(feature = "provider-cp-021")]
            meta_only.clear();
            match serve::bind_when_present(
                listener.addr,
                serve::address_present,
                waiting,
                serve::BIND_POLL,
                stopped(&mut signals),
            )
            .await
            {
                Ok(Some(())) => {}
                Ok(None) => {
                    notify_stopping(&notifier);
                    tracing::info!("stop signal while lb.s3 waited for its address");
                    return EXIT_OK;
                }
                Err(e) => {
                    e.log(listener.addr);
                    return e.exit_code();
                }
            }
        };
        // §0 (c): no READY without lb.s3 bound; the session is dropped (closed) with a refusal
        let bound = match serve::bind(listener.addr) {
            Ok(b) => b,
            Err(e) => {
                e.log(listener.addr);
                return e.exit_code();
            }
        };
        tracing::info!(
            listener = serve::LB_S3_NAME,
            addr = %listener.addr,
            interface = listener.interface.as_str(),
            tls_policy = "tls.s3",
            sni_names = listener.names,
            "lb.s3 bound and accepting TLS (not-ready 503 until P5-3d)"
        );
        // SEAM-19 INV-DEP-30: READY=1 only after (a) the admission files, (b) the Ready session and (c) lb.s3; a READY
        // that cannot be sent is never assumed sent
        match notifier.ready() {
            Ok(sent) => tracing::info!(?sent, "READY=1"),
            Err(e) => {
                tracing::error!(error = %e, "READY=1 cannot be sent");
                return EXIT_SOFTWARE;
            }
        }
        // The accept loop never ends by itself: when the session ends (a stop or a loss), the select drops it, which
        // closes lb.s3 and every connection
        let stop = async {
            stopped(&mut signals).await;
            // plan §0: STOPPING=1 first, then GOAWAY (the session task's stop path), then the listener
            notify_stopping(&notifier);
        };
        // P5-3d-2: with CP-021, the session's stream client goes to the S3 front end; without it, the listener keeps
        // the not-ready 503 and the session is only held
        #[cfg(feature = "provider-cp-021")]
        let held = {
            // pilot goal 1: each session's EXEC part (cap key, permit key, storage facts) goes to the relay; D9-4c: one
            // stop reaches every session, META is spread over all of them, and a session lost after READY is
            // re-established in its place (below)
            let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
            let stop_one = |mut rx: tokio::sync::watch::Receiver<bool>| async move {
                let _ = rx.wait_for(|s| *s).await;
            };
            let (client, exec, task) = session::serve_exec(ready, stop_one(stop_rx.clone()));
            let mut members = vec![pipeline::exec::ExecClient::new(client.clone(), exec)];
            let mut metas = vec![client];
            // each session's task on the runtime's workers (b1 GET c32: polled inline here, all 32 shared this one
            // thread at 97% CPU and GET throughput stayed flat from c4 to c32)
            let mut tasks = vec![tokio::spawn(task)];
            for r in more {
                let (c, e, t) = session::serve_exec(r, stop_one(stop_rx.clone()));
                members.push(pipeline::exec::ExecClient::new(c.clone(), e));
                metas.push(c);
                tasks.push(tokio::spawn(t));
            }
            let Some(pool) = pipeline::exec::ExecPool::new(members) else {
                return EXIT_SOFTWARE;
            };
            tracing::info!(sessions = pool.len(), "exec pool serving");
            // META calls are spread over the META-only sessions in turn (over every session when there are none):
            // storage answers them one at a time per session
            let n_exec = pool.len();
            let shared = meta_only.is_empty();
            if !shared {
                metas = Vec::with_capacity(meta_only.len());
                for r in meta_only {
                    // a META-only session's exec keys are never used
                    let (c, _exec, t) = session::serve_exec(r, stop_one(stop_rx.clone()));
                    metas.push(c);
                    tasks.push(tokio::spawn(t));
                }
            }
            tracing::info!(sessions = metas.len(), shared, "META sessions serving");
            let Some(meta_client) = meta::MetaClient::over(metas) else {
                return EXIT_SOFTWARE;
            };
            // the pipeline's pool and META client share their places with these clones, so a lost session is replaced
            // in place while lb.s3 keeps serving
            let (pool_places, meta_places) = (pool.clone(), meta_client.clone());
            let front = std::sync::Arc::new(front.into_pipeline(meta_client, pool));
            // WP-D3-20 task 1: held here so the orderly end below seals `final` (SEAM-25 §3.9 rule 3)
            let metering = front.metering.clone();
            // the connection tasks outlive the accept loop, so the orderly end can join them before the seal
            let mut connections = tokio::task::JoinSet::new();
            let serving = serve::run(
                bound,
                listener.acceptor.clone(),
                start.serve,
                Some(front),
                &mut connections,
            );
            let (me, ins, params) = (&id, &inputs, &start.session);
            let mut stop_watch = stop_rx.clone();
            // XO order, 6 November 2026 (S1.13: a 20 s TiKV stall timed a session out and the lb exited, so S3 stayed
            // down): a session lost after READY no longer ends the lb. It is logged and re-established in its place;
            // its place is passed over meanwhile and the other sessions keep serving. q81 (XO, 9 November 2026: during
            // an outage clients get a clean S3 503 with Retry-After, never a refused connection): the retries never
            // end and the lb never exits for a storage that stays away. They back off from SESSION_RETRY to
            // SESSION_RETRY_MAX; past SESSION_DEGRADED_AFTER the lb reports itself degraded (`STATUS=`, one ERROR) and
            // lb.s3 stays open, answering 503, until the session forms again. A stop still ends the lb (exit 0).
            let note = &notifier;
            let supervise = async move {
                let mut degraded = false;
                // marks session `j`'s places lost (its exec place, its META place, or both when shared)
                let mark = |j: usize| {
                    let (x, m) = places(j, n_exec, !shared);
                    if let Some(x) = x {
                        pool_places.mark_lost(x);
                    }
                    if let Some(m) = m {
                        meta_places.mark_lost(m);
                    }
                };
                loop {
                    let (i, held) = std::future::poll_fn(|cx| {
                        for (i, t) in tasks.iter_mut().enumerate() {
                            if let std::task::Poll::Ready(j) = std::pin::Pin::new(t).poll(cx) {
                                return std::task::Poll::Ready((
                                    i,
                                    j.unwrap_or_else(|e| {
                                        // a session task that panicked is a lost session
                                        tracing::error!(error = %e, "a storage session task ended abnormally");
                                        session::Held::Lost(session::SessionError::Closed)
                                    }),
                                ));
                            }
                        }
                        std::task::Poll::Pending
                    })
                    .await;
                    let lost = match held {
                        session::Held::Stopped => break session::Held::Stopped,
                        session::Held::Lost(e) if *stop_watch.borrow() => {
                            break session::Held::Lost(e);
                        }
                        session::Held::Lost(e) => e,
                    };
                    lost.log("ready");
                    // #830 review MED-2: the lost place is passed over until it is replaced, so the gap's requests go
                    // to the live sessions (a META-only session has a META place only, an exec one an exec place only);
                    // q81 (#1666 MED-2): so is every other session that has ended meanwhile, not only this one
                    let (exec_at, meta_at) = places(i, n_exec, !shared);
                    mark(i);
                    sweep_finished(&tasks, &mark);
                    tracing::warn!(
                        session = i,
                        "storage session lost after READY: lb.s3 keeps serving and the session is re-established"
                    );
                    // q81: retried until it forms or a stop arrives (`None`), never given up; each attempt is cut at
                    // SESSION_ATTEMPT_BUDGET so a storage that accepts and never answers cannot stall the retries
                    let lost_at = tokio::time::Instant::now();
                    let mut wait = SESSION_RETRY;
                    // a session with an exec place is re-formed as an exec session, a META-only one as META-only
                    let kind = if exec_at.is_some() {
                        session::SessionKind::Exec
                    } else {
                        session::SessionKind::Meta
                    };
                    let again = loop {
                        tokio::select! {
                            r = tokio::time::timeout(
                                SESSION_ATTEMPT_BUDGET,
                                session::establish_as(me, ins, params, kind),
                            ) => match r {
                                Ok(Ok(r)) => break Some(r),
                                Ok(Err(e)) => e.log("re-establish"),
                                Err(_) => tracing::warn!(
                                    session = i,
                                    budget_s = SESSION_ATTEMPT_BUDGET.as_secs(),
                                    "a storage session re-establish attempt timed out"
                                ),
                            },
                            _ = stop_watch.wait_for(|s| *s) => break None,
                        }
                        // q81 (#1666 MED-2): a session that ended while this one is retried is passed over at once
                        sweep_finished(&tasks, &mark);
                        if !degraded && lost_at.elapsed() >= SESSION_DEGRADED_AFTER {
                            degraded = true;
                            tracing::error!(
                                session = i,
                                after_s = SESSION_DEGRADED_AFTER.as_secs(),
                                "storage session not re-established: lb degraded, lb.s3 stays open and answers 503 \
                                 (Retry-After) while the session is retried"
                            );
                            notify_status(note, "degraded: storage session down, lb.s3 answers 503 while it is re-established");
                        }
                        tokio::select! {
                            () = tokio::time::sleep(wait) => {}
                            _ = stop_watch.wait_for(|s| *s) => break None,
                        }
                        wait = wait.saturating_mul(2).min(SESSION_RETRY_MAX);
                    };
                    let Some(r) = again else {
                        break session::Held::Stopped;
                    };
                    let (c, e, t) = session::serve_exec(r, stop_one(stop_rx.clone()));
                    if let Some(x) = exec_at {
                        pool_places.replace(x, pipeline::exec::ExecClient::new(c.clone(), e));
                    }
                    if let Some(m) = meta_at {
                        meta_places.replace(m, c);
                    }
                    if let Some(slot) = tasks.get_mut(i) {
                        *slot = tokio::spawn(t);
                    }
                    tracing::info!(session = i, "storage session re-established");
                    if degraded {
                        degraded = false;
                        tracing::info!(session = i, "lb no longer degraded: storage session re-established");
                        notify_status(note, "serving");
                    }
                }
            };
            let stop_all = async move {
                stop.await;
                let _ = stop_tx.send(true);
            };
            // the accept loop lives in this block only: its end closes lb.s3, so nothing is accepted after it
            let h = {
                tokio::pin!(supervise, serving, stop_all);
                let mut stopping = false;
                loop {
                    tokio::select! {
                        h = &mut supervise => break h,
                        never = &mut serving => match never {},
                        () = &mut stop_all, if !stopping => stopping = true,
                    }
                }
            };
            // the producer's epoch ends gracefully with the process: every connection task ended, then one `final`
            // checkpoint per namespace seen (review HIGH: sealed while connections still ran, a late count was lost)
            let _final = serve::close(&mut connections, metering.as_deref()).await;
            h
        };
        #[cfg(not(feature = "provider-cp-021"))]
        let held = {
            // no producer without CP-021: dropping the set at the end aborts every connection
            let mut connections = tokio::task::JoinSet::new();
            let serving = serve::run(
                bound,
                listener.acceptor.clone(),
                start.serve,
                None,
                &mut connections,
            );
            tokio::select! {
                h = session::hold(ready, stop) => h,
                never = serving => match never {},
            }
        };
        match held {
            session::Held::Stopped => {
                tracing::info!("stop signal: STOPPING=1, GOAWAY sent, lb.s3 closed");
                EXIT_OK
            }
            session::Held::Lost(e) => {
                // §0: never READY without a session: exit 75, systemd restarts the lb and READY is earned again. With
                // CP-021 only a session lost while stopping ends here; the zero-plugin build still exits on any loss
                e.log("ready");
                e.exit_code()
            }
        }
    })
}

/// `STOPPING=1` (SEAM-19 §3.12): an orderly stop has begun.
#[cfg(feature = "bed-file-identity")]
fn notify_stopping(n: &nv_stx_runtime::notify::Notifier) {
    if let Err(e) = n.stopping() {
        tracing::warn!(error = %e, "STOPPING=1 cannot be sent");
    }
}

/// `STATUS=` (SEAM-19 §3.12): the supervisor's view of a running lb (q81: degraded while a storage session is down).
#[cfg(all(feature = "bed-file-identity", feature = "provider-cp-021"))]
fn notify_status(n: &nv_stx_runtime::notify::Notifier, status: &str) {
    if let Err(e) = n.status(status) {
        tracing::warn!(error = %e, "STATUS= cannot be sent");
    }
}

/// Resolves on the first stop signal (a reload is not a stop, and this service has none).
#[cfg(feature = "bed-file-identity")]
async fn stopped(signals: &mut nv_stx_runtime::service::ShutdownSignals) {
    loop {
        match signals.next().await {
            Some(nv_stx_runtime::service::SignalEvent::Stop(_)) | None => return,
            Some(nv_stx_runtime::service::SignalEvent::Reload) => {}
        }
    }
}

/// The load-time checks after the configuration parses: a bed build verifies its admission files (SEAM-13 §3.15a)
/// before anything connects or sends a HELLO.
#[cfg(feature = "bed-file-identity")]
fn loaded(
    cfg: &config::LbConfig,
    uids: config::UidView,
) -> Result<admission::Identity, config::LbConfigError> {
    tracing::info!(identity = ?cfg.identity, "bed file identity (paths only)");
    let now_ms = admission::system_now_ms()?;
    let id = admission::load(&cfg.identity, uids, now_ms)?;
    // The verdict, with the decision's id and generation and the clock it was judged on (SEAM-18 fields); never the
    // bytes (SEAM-13 INV-ID-14 for the key, and the decision is not logged either)
    tracing::info!(
        admission_id = %id.admission_ref.admission,
        admission_generation = id.admission_ref.generation.get(),
        node_id = %id.admission_ref.service.node,
        not_after_ms = id.not_after_ms,
        now_ms,
        clock = admission::CLOCK_SOURCE,
        "admission decision verified at load (refusal-only precheck, SEAM-13 §3.15a)"
    );
    Ok(id)
}

/// The S3 front end's load-time inputs (P5-3d-2): checked before any HELLO or bind, so a refusal is exit 78.
#[cfg(all(feature = "provider-cp-021", feature = "bed-file-identity"))]
struct FrontInputs {
    adapter: nv_stx_cp_021_s3::adapter::Cp021Adapter,
    endpoints: pipeline::EndpointDirectory,
    /// WP-D0-11 PR-2b: the admitted stage spool directory (dev trust domain only), if configured.
    stage_spool: Option<std::path::PathBuf>,
    /// WP-D3-20 task 1: the admitted producer assignment (dev trust domain only) and the directory of its epoch
    /// counter; `None`: no producer, nothing counted (SEAM-25 owner ruling B2).
    metering: Option<(config::MeteringConfig, std::path::PathBuf)>,
    clock: pipeline::BedClock,
    config_generation: core::num::NonZeroU64,
    cluster: nv_stx_types::id::ClusterId,
    /// RDMA R2: the cuObject direct-client provider, when the config names its device (dev-only); `None` keeps the
    /// 501 for a GET with an `x-amz-rdma-token`.
    direct: Option<std::sync::Arc<dyn nv_stx_transport::cuobject::DirectClientWriter>>,
    /// RDMA R3: the same provider, for a cuObject PutObject's RDMA_READ (dev-only); `None` keeps the 501.
    direct_read: Option<std::sync::Arc<dyn nv_stx_transport::cuobject::DirectClientReader>>,
}

#[cfg(all(feature = "provider-cp-021", feature = "bed-file-identity"))]
impl FrontInputs {
    /// The pipeline over the session's META and EXEC clients.
    fn into_pipeline(
        self,
        meta: meta::MetaClient,
        exec: pipeline::exec::ExecPool,
    ) -> pipeline::Pipeline {
        // WP-D0-11 PR-2b: instrumentation never stops serving: a spool that cannot be opened is a warning
        let meters = std::sync::Arc::new(pipeline::stage::LbMeters::default());
        let spool = self.stage_spool.as_deref().and_then(|dir| {
            match pipeline::stage::StageSpool::start(
                dir,
                std::sync::Arc::clone(&meters),
                pipeline::stage::EXPORT_INTERVAL,
            ) {
                Ok(s) => {
                    tracing::info!(file = ?dir.join(pipeline::stage::STAGE_FILE), "lb: stage meters to the spool");
                    // PR-3: the log lines follow the stage lines into the spool (stderr until now)
                    match bed_log::LOG.attach(dir) {
                        Ok(()) => tracing::info!(file = ?dir.join(bed_log::LOG_FILE), "lb: log lines to the spool"),
                        Err(e) => tracing::warn!(error = %e, "lb: the log spool cannot be opened; log lines stay on stderr"),
                    }
                    // PR-4b: and the request spans
                    match bed_spans::SPANS.attach(dir) {
                        Ok(()) => tracing::info!(file = ?dir.join(bed_spans::SPAN_FILE), "lb: request spans to the spool"),
                        Err(e) => tracing::warn!(error = %e, "lb: the span spool cannot be opened; requests are served without spans"),
                    }
                    Some(s)
                }
                Err(e) => {
                    tracing::warn!(error = %e, "lb: the stage spool cannot be opened; the lb serves without it");
                    None
                }
            }
        });
        // WP-D3-20 task 1: the producer, only with an installed ProducerId (SEAM-25 owner ruling B2); metering is
        // disabled, so a producer that cannot start is a warning and the lb serves (and counts) without it
        let metering = self.metering.as_ref().and_then(|(m, dir)| {
            match pipeline::metering::LbMetering::open(*m, dir, Some(self.clock)) {
                Ok(lm) => {
                    let lm = std::sync::Arc::new(lm);
                    let period = std::time::Duration::from_millis(
                        u64::try_from(nv_stx_billing::producer::CHECKPOINT_PERIOD_MS).unwrap_or(60_000),
                    );
                    match lm.spawn_period(period) {
                        Ok(()) => Some(lm),
                        Err(e) => {
                            tracing::warn!(error = %e, "lb metering: the period task cannot start; the lb serves without a producer");
                            None
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, dir = ?dir, "lb metering: the producer cannot start; the lb serves without it");
                    None
                }
            }
        });
        pipeline::Pipeline {
            adapter: self.adapter,
            endpoints: self.endpoints,
            clock: Some(pipeline::HeadClock::Bed(self.clock)),
            meta,
            policy_cache: pipeline::authz::PolicyCache::default(),
            bucket_hints: pipeline::authz::BucketHints::default(),
            keys: signing::LbSigningKeyProvider::new(
                pipeline::authn::CacheOnly,
                pipeline::BoottimeClock,
            ),
            config_generation: self.config_generation,
            cluster: self.cluster,
            exec: Some(exec),
            direct: self.direct,
            direct_read: self.direct_read,
            stage: pipeline::stage::LbStage {
                meters,
                _spool: spool,
            },
            metering,
            warns: &pipeline::warn_gate::PRE_AUTH,
            #[cfg(test)]
            probe: pipeline::Probe::default(),
        }
    }
}

/// The bed clock (refused outside a dev trust domain, SEAM-06 OD-LK-25), the endpoint directory (SEAM-03 OD-MD-29) and
/// CP-021's adapter, for the lb admitted as `id`.
#[cfg(all(feature = "provider-cp-021", feature = "bed-file-identity"))]
fn front_end_inputs(
    cfg: &config::LbConfig,
    id: &admission::Identity,
    start: &Start,
) -> Result<FrontInputs, config::LbConfigError> {
    let trust_domain = id.peers.trust_domain.as_str();
    #[cfg(test)]
    let trust_domain = start.trust_domain.unwrap_or(trust_domain);
    #[cfg(not(test))]
    let _ = start;
    // SEAM-06 OD-LK-25: the named bed exception: a dev trust domain in a bed build, else exit 78 and nothing served
    let clock = pipeline::BedClock::admit(trust_domain, id.admission_ref.service.node)?;
    let endpoints = match &cfg.identity.endpoints {
        Some(path) => pipeline::EndpointDirectory::load(path, trust_domain)?,
        None => pipeline::EndpointDirectory::empty(),
    };
    // WP-D0-11 PR-2b: like the endpoint directory, a stage spool exists only on a dev trust domain
    let stage_spool = cfg
        .identity
        .stage_spool
        .as_deref()
        .map(|p| pipeline::stage::admit(p, trust_domain))
        .transpose()?;
    // WP-D3-20 task 1: likewise the bed's producer assignment; its epoch counter lives under the runtime directory
    let metering = cfg
        .metering
        .map(|m| pipeline::metering::admit(m, trust_domain))
        .transpose()?
        .map(|m| (m, pipeline::metering::bed_state_dir(&cfg.runtime_dir)));
    tracing::info!(
        endpoints = endpoints.len(),
        "S3 front end: endpoint directory loaded (bed fixture, OD-MD-29)"
    );
    let config_generation =
        core::num::NonZeroU64::new(cfg.generation).ok_or(config::field("generation", "is 0"))?;
    // WP-D0-17 task 1: the linked CP-018 decides only for namespaces that select this exact release
    #[cfg(feature = "provider-cp-018")]
    if let Some(release) = cfg.cp018_provider
        && !pipeline::authz::admit_cp018(release)
    {
        return Err(config::field(
            "authz.cp018_provider",
            "another CP-018 release is admitted already",
        ));
    }
    // SEAM-14 INV-AUZ-13: an S3 principal acts under the cluster the lb was admitted to (the admission signers', whose
    // decoder already refuses an all-zero id), never a node's
    let cluster = nv_stx_types::id::ClusterId::from_bytes(id.peers.cluster_id).map_err(|_| {
        config::field(
            "identity.files",
            "the admission signers name an all-zero cluster",
        )
    })?;
    // interim (P5-3d-2): the adapter is named by the role release's digest until the lb's build record is readable at
    // run time; one CP-021 instance per process
    let adapter = nv_stx_cp_021_s3::adapter::Cp021Adapter::new(
        nv_stx_types::ArtifactDigest(cfg.release),
        core::num::NonZeroU64::MIN,
    );
    let (adapter, direct, direct_read) = cuobject_provider(cfg, adapter)?;
    Ok(FrontInputs {
        adapter,
        endpoints,
        stage_spool,
        metering,
        clock,
        config_generation,
        cluster,
        direct,
        direct_read,
    })
}

/// The adapter (with its cuObject flags) and the provider's writer and reader halves (RDMA R2, R3).
#[cfg(all(feature = "provider-cp-021", feature = "bed-file-identity"))]
type CuObjectWiring = (
    nv_stx_cp_021_s3::adapter::Cp021Adapter,
    Option<std::sync::Arc<dyn nv_stx_transport::cuobject::DirectClientWriter>>,
    Option<std::sync::Arc<dyn nv_stx_transport::cuobject::DirectClientReader>>,
);

/// The adapter's cuObject flag and the provider it relays through (RDMA R2, dev-only): both only when the config's
/// `cuobject` table names a device, which opens before anything is served (a device that does not open is exit 78).
#[cfg(all(feature = "provider-cp-021", feature = "bed-file-identity"))]
fn cuobject_provider(
    cfg: &config::LbConfig,
    adapter: nv_stx_cp_021_s3::adapter::Cp021Adapter,
) -> Result<CuObjectWiring, config::LbConfigError> {
    #[cfg(feature = "provider-cuobject-rdma")]
    if let Some(c) = &cfg.cuobject {
        let p = nv_stx_cuobject_rdma::CuObjectRdma::open(c.clone()).map_err(|e| {
            tracing::error!(error = %e, device = %c.device, "cuobject-rdma: the provider did not open");
            config::field("cuobject.device", "the RDMA device did not open")
        })?;
        tracing::warn!(
            device = %c.device,
            "cuobject-rdma: GET and PUT with x-amz-rdma-token admitted (DEVELOPMENT-ONLY, not M0-qualified)"
        );
        let p = std::sync::Arc::new(p);
        return Ok((
            adapter.with_cuobject_get().with_cuobject_put(),
            Some(p.clone()),
            Some(p),
        ));
    }
    #[cfg(not(feature = "provider-cuobject-rdma"))]
    let _ = cfg;
    Ok((adapter, None, None))
}

/// The META-only sessions: how many beside a pool, and where a re-established session goes.
#[cfg(all(test, feature = "bed-file-identity", feature = "provider-cp-021"))]
mod meta_sessions {
    use super::{META_SESSIONS, config::MAX_EXEC_SESSIONS, meta_sessions, places, sweep_finished};

    #[test]
    fn a_pool_gets_meta_only_sessions_and_a_lone_session_shares() {
        assert_eq!(meta_sessions(1), 0, "a single session carries META too");
        assert_eq!(meta_sessions(2), META_SESSIONS);
        assert_eq!(meta_sessions(MAX_EXEC_SESSIONS), META_SESSIONS);
    }

    #[test]
    fn a_re_established_session_goes_back_to_its_own_place() {
        // 32 exec sessions, then 4 META-only ones
        assert_eq!(
            places(0, 32, true),
            (Some(0), None),
            "an exec session is never a META one"
        );
        assert_eq!(places(31, 32, true), (Some(31), None));
        assert_eq!(
            places(32, 32, true),
            (None, Some(0)),
            "a META-only session is never an exec one"
        );
        assert_eq!(places(35, 32, true), (None, Some(3)));
        // shared: a single session is both
        assert_eq!(places(0, 1, false), (Some(0), Some(0)));
    }

    /// q81 (#1666 MED-2): two sessions that end together are both passed over at the first wake, not one per
    /// re-establish, so every pick goes to the one healthy place while both are down.
    #[test]
    fn two_places_down_at_once_are_both_marked_lost_and_traffic_goes_to_the_healthy_one() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let down_a = tokio::spawn(async {});
            let healthy = tokio::spawn(std::future::pending::<()>());
            let down_b = tokio::spawn(async {});
            while !(down_a.is_finished() && down_b.is_finished()) {
                tokio::task::yield_now().await;
            }
            let tasks = vec![down_a, healthy, down_b];
            let pool = crate::pipeline::exec::ExecPool::new(vec![10_u32, 11, 12]).unwrap();
            assert!(!pool.any_lost());
            let mut swept = Vec::new();
            sweep_finished(&tasks, |j| {
                swept.push(j);
                if let (Some(x), _) = places(j, 3, true) {
                    pool.mark_lost(x);
                }
            });
            assert_eq!(
                swept,
                vec![0, 2],
                "both ended sessions, and only they, are swept"
            );
            assert!(pool.any_lost());
            let held: Vec<u32> = (0..8).map(|_| *pool.pick()).collect();
            assert_eq!(held, vec![11; 8], "every pick goes to the healthy place");
            tasks[1].abort();
        });
    }
}

/// CT-FFI-11 (SEAM-10 §10, unit half, generic host): with or without CP-015 built in, this process maps no shim or
/// vendor library, locks no memory and holds no device context. CP-015 is never activated here, so its being linked
/// must change nothing. The test binary links this crate's graph with the same features.
#[cfg(all(test, target_os = "linux"))]
mod ct_ffi_11 {
    use nv_stx_testkit::native_absence::observe_self;

    #[test]
    fn ct_ffi_11_idle_lb_loads_no_native_code() {
        // The real start path up to the first configuration read (no arguments: usage, 64). `main` would read this
        // test binary's own argv and exit the process.
        assert_eq!(super::run(std::iter::empty()), super::EXIT_USAGE);
        let o = observe_self().unwrap();
        assert!(
            o.harness_healthy(),
            "harness: NO DATA, /proc/self unreadable: {o:?}"
        );
        assert!(o.is_clean(), "idle lb holds native state: {o:?}");
    }
}
