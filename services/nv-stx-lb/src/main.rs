//! `nv-stx-lb`: nv-stx-lb service binary (skeleton); first-party edges per SEAM-01 §3.6.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! Bodies arrive with the work packages that own this crate.
#![forbid(unsafe_code)]

// D36 D7: the SEAM-07 §3.6.4 SigningKeyProvider; the S3 front end (WP-D0-16 P5-3d-2, `pipeline`) wires it into CP-021
#[cfg_attr(
    not(feature = "provider-cp-021"),
    allow(
        dead_code,
        reason = "only the S3 front end (CP-021 builds) constructs it; unit-tested here"
    )
)]
mod signing;

// WP-D0-16 P5-3a: the lb's SEAM-19 §3.10 effective configuration (`nv-stx.lb-config.v1`)
mod config;

// WP-D0-16 P5-3c-1: the bed admission files, checked at load (SEAM-13 §3.15a; their decoder bed builds only,
// INV-ID-56); P3a of the product data path: the product identity (`identity.store`) in every build, the one a product
// start loads (S1.23)
mod admission;
// WP-D3-17 L2: the lb's service decision from nv-stx-agent (`agent.svcadmit.local`), refreshed without a restart; the
// provisioned file is the fallback in a dev-* trust domain only
mod agent_admission;
// S1.23 (XO ruling, 10 November 2026): the nvstx.log.v1 subscriber `main` installs first, every build
mod log;
// S6.29 (XO ruling): the soft open-file limit raised to the hard limit at start
mod nofile;
// XO, 12 November 2026: the S3 responses the lb answered, by status class, as one summary log line, every build
mod status_count;
// S5.10 task 3 (SEAM-09 §3.17): the payload pool bytes gauge, one log line per change, every build
mod registered_bytes;
// WP-D0-11 PR-3: the bed's log spool (where the bed's log lines go once attached) and the spool's bounded file
#[cfg(feature = "bed-file-identity")]
mod bed_log;
// WP-D0-11 PR-4b: one span per answered S3 request to the same spool
#[cfg(feature = "bed-file-identity")]
mod bed_spans;
// S1.23: the spans the S3 front end times into: the bed's, or a product build's no-op stand-in
mod spans;
// S1.23 P8: the product's synchronised kernel clock (SEAM-06 OD-LK-25 widened, q89 A); a bed start never reads it
#[cfg(any(
    not(feature = "bed-file-identity"),
    all(test, feature = "provider-cp-021")
))]
mod kernel_time;

// WP-D0-16 P5-3c-2: the nvrpc/1 client session to storage (SEAM-08 §3.6). S1.23: every build, on
// `admission::Identity`, bed or product
mod session;

// WP-D0-16 P5-3d-1: the C2 META client on the storage session (SEAM-08 §3.20, §3.28; SEAM-03 §3.16)
#[cfg_attr(
    not(feature = "provider-cp-021"),
    allow(
        dead_code,
        reason = "only the S3 front end (CP-021 builds) calls it; unit-tested here"
    )
)]
mod meta;

// WP-D0-16 P5-3d-0: the `lb.s3` listener and its not-ready 503 (SEAM-12 §3.4, §3.6, §3.7; SEAM-07 §3.22, §3.23);
// every build (S1.23)
mod serve;

// S5.8 slice 4 (WP-D4-08 task 2): `lb.readiness`, the per-pool readiness endpoint (SEAM-12 §3.11.1); a product start
// binds it with `[readiness]`, a bed build refuses the table
#[cfg_attr(
    feature = "bed-file-identity",
    allow(dead_code, reason = "a bed build never binds lb.readiness")
)]
mod readiness;

// WP-D0-16 P5-3d-2: the S3 front end (SEAM-07 §3.2-§3.6; SEAM-14 §3.11.1): CP-021 builds (S1.23: bed or product;
// without CP-021 the listener keeps the 503)
#[cfg(feature = "provider-cp-021")]
mod pipeline;

// S4.22 task 2 slice 1b: the lb's supervisor channel (SEAM-17 §3.21.1 tags 12/13), the agent's pull of the
// per-namespace S3 request metrics; CP-021 builds only (no recorder without the pipeline: no SCC served)
#[cfg(feature = "provider-cp-021")]
mod scc;

// D503: the storage sessions' supervision after READY (node-wide marking, independent re-establish)
#[cfg(feature = "provider-cp-021")]
mod supervise;

// S6.23 M5a: the routing view of the ClusterMembership record (CP-021 builds; S6.23 L1: every start reads the record)
#[cfg(feature = "provider-cp-021")]
mod membership;

/// SEAM-19 L553 exit codes. A clean stop.
const EXIT_OK: u8 = 0;
/// Usage error (no `--config`, an extra argument): never restarted.
const EXIT_USAGE: u8 = 64;
/// Internal error (plan §0: any start failure that is not a configuration, usage or session failure).
const EXIT_SOFTWARE: u8 = session::EXIT_SOFTWARE;
/// Configuration invalid: never restarted (`RestartPreventExitStatus=64 69 78`).
const EXIT_CONFIG: u8 = 78;
/// The first wait between attempts to re-establish a storage session lost after READY; each later wait doubles, up to
/// [`SESSION_RETRY_MAX`].
#[cfg(feature = "provider-cp-021")]
const SESSION_RETRY: std::time::Duration = std::time::Duration::from_secs(1);
/// The longest wait between re-establish attempts (q81: a storage that comes back is served again within this).
#[cfg(feature = "provider-cp-021")]
const SESSION_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(8);
/// One re-establish attempt is cut here, so a storage that accepts and never answers cannot stall the retries.
#[cfg(feature = "provider-cp-021")]
const SESSION_ATTEMPT_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);
/// How long a storage session lost after READY may stay down before the lb reports itself degraded (`STATUS=`, one
/// ERROR). q81 (XO, 9 November 2026) replaced #830 review MED-1's exit 75 at this point: a restart left clients with
/// refused connections for the outage, where a running lb answers each request a clean 503 with Retry-After and is
/// served again, with no restart, as soon as the session forms.
#[cfg(feature = "provider-cp-021")]
const SESSION_DEGRADED_AFTER: std::time::Duration = std::time::Duration::from_secs(30);
/// The storage sessions that carry META only, beside an exec pool of more than one session (`config::META_SESSIONS`).
#[cfg(feature = "provider-cp-021")]
use config::META_SESSIONS;
// SEAM-08 INV-RPC-16: storage holds at most 40 sessions on a card, 56 on a generic host (nv-stx-storage
// `acceptor::MAX_SESSIONS`); one lb's full pool
// (`lbs_per_storage` 1) and these leave one free for a re-established session whose lost one has not yet released its
// slot
#[cfg(feature = "provider-cp-021")]
const _: () = assert!(
    matches!(config::exec_sessions_for(1), Some(n) if n == config::MAX_EXEC_SESSIONS)
        && config::MAX_EXEC_SESSIONS + META_SESSIONS < config::STORAGE_MAX_SESSIONS
);

/// How many META-only sessions the lb holds beside `exec` exec sessions: none beside a single session, which then
/// carries META too.
#[cfg(feature = "provider-cp-021")]
fn meta_sessions(exec: u32) -> u32 {
    if exec > 1 { META_SESSIONS } else { 0 }
}

/// Where re-established session `i` goes: its place in the exec pool (the first `n_exec` sessions), and its place in
/// the META client (the sessions after them when `meta_only`, else the same place as in the pool).
#[cfg(feature = "provider-cp-021")]
fn places(i: usize, n_exec: usize, meta_only: bool) -> (Option<usize>, Option<usize>) {
    if meta_only {
        ((i < n_exec).then_some(i), i.checked_sub(n_exec))
    } else {
        (Some(i), Some(i))
    }
}

/// WP-D3-17 L2a review M1: a session's drain signal (`session::serve_exec`'s `drain`): the deadline its sender gives
/// (the replaced session's decision's `not_after`); a sender dropped unsent never starts a drain.
#[cfg(feature = "provider-cp-021")]
async fn drain_on(
    own: tokio::sync::oneshot::Receiver<tokio::time::Instant>,
) -> tokio::time::Instant {
    match own.await {
        Ok(at) => at,
        Err(_) => std::future::pending().await,
    }
}

/// q81 (#1666 review MED-2, raised to HIGH by the XO): `lose` is called with the index of every session task that has
/// ended, so its places are marked lost at once. While the supervise loop retries one lost session, no other dead
/// session keeps drawing traffic (the pool picks the least-loaded place, and a dead one's relays fail at once, so it
/// would stay the least loaded). A task still running is left alone; an ended one is still re-established when the
/// loop reaches it, and marking a place twice is harmless.
#[cfg(feature = "provider-cp-021")]
fn sweep_finished<T>(tasks: &[tokio::task::JoinHandle<T>], mut lose: impl FnMut(usize)) {
    for (j, t) in tasks.iter().enumerate() {
        if t.is_finished() {
            lose(j);
        }
    }
}

/// WP-D3-17 L2b (the SEAM-19 key owner's condition 3): the lb's refreshed decisions `rx`, each given to `check` as it
/// arrives (the feed's [`session::LbFeed::check_lifetime`]), then passed on unchanged and in order to the supervisor
/// (`supervise::Identities::next`); the returned receiver closes when `rx` does. Without a check, `rx` itself.
#[cfg(feature = "provider-cp-021")]
fn on_each_refresh<T: Send + 'static>(
    mut rx: tokio::sync::mpsc::Receiver<T>,
    check: Option<impl Fn(&T) + Send + 'static>,
) -> tokio::sync::mpsc::Receiver<T> {
    let Some(check) = check else {
        return rx;
    };
    let (tx, out) = tokio::sync::mpsc::channel(1);
    tokio::spawn(async move {
        while let Some(id) = rx.recv().await {
            check(&id);
            if tx.send(id).await.is_err() {
                break;
            }
        }
    });
    out
}

/// D503: the lb's places of each storage session, as the supervisor marks them: session `i`'s exec place, its META
/// place, or both when shared ([`places`]).
#[cfg(feature = "provider-cp-021")]
struct LbPlaces {
    pool: pipeline::exec::ExecPool,
    meta: meta::MetaClient,
    n_exec: usize,
    meta_only: bool,
}

#[cfg(feature = "provider-cp-021")]
impl supervise::Places for LbPlaces {
    fn ended(&self, i: usize) {
        let (x, m) = places(i, self.n_exec, self.meta_only);
        if let Some(x) = x {
            self.pool.mark_lost(x);
        }
        if let Some(m) = m {
            self.meta.mark_lost(m);
        }
    }

    fn suspect(&self, i: usize) {
        let (x, m) = places(i, self.n_exec, self.meta_only);
        if let Some(x) = x {
            self.pool.mark_suspect(x);
        }
        if let Some(m) = m {
            self.meta.mark_suspect(m);
        }
    }

    fn live(&self, i: usize) {
        let (x, m) = places(i, self.n_exec, self.meta_only);
        if let Some(x) = x {
            self.pool.mark_live(x);
        }
        if let Some(m) = m {
            self.meta.mark_live(m);
        }
    }
}

// The exit status is returned from `main`, so destructors run (no `std::process::exit`, which the workspace denies:
// services exit through nv-stx-runtime, which has no exit API yet).
fn main() -> std::process::ExitCode {
    // S1.23 (XO ruling, 10 November 2026): the log first, in every build (`log`): one `nvstx.log.v1` line per event
    // under `RUST_LOG`, else `info`, to stderr (journald); a bed build's lines move to its stage spool once attached
    #[cfg(not(feature = "bed-file-identity"))]
    log::install(log::Stderr);
    #[cfg(feature = "bed-file-identity")]
    log::install(&bed_log::LOG);
    let code = run(std::env::args_os().skip(1));
    // the exit's count line, on every exit path `run` returns from after READY (an orderly stop among them); a start
    // refused before READY answered nothing and writes none
    status_count::log_final();
    #[cfg(feature = "provider-cp-021")]
    pipeline::exec::place::log_final();
    // the spool writers linger between batches; their statics are never dropped, so the last lines (the exit's own
    // reason among them) are flushed here, bounded
    #[cfg(feature = "bed-file-identity")]
    {
        bed_spans::SPANS.flush(bed_log::EXIT_FLUSH);
        bed_log::LOG.flush(bed_log::EXIT_FLUSH);
    }
    std::process::ExitCode::from(code)
}

/// What the start may vary: the product uses [`Start::default`]; tests shorten the session's start budget.
#[derive(Clone, Copy, Default)]
struct Start {
    session: session::StartParams,
    /// The `lb.s3` bounds (SEAM-07 §3.3's values by default).
    serve: serve::Limits,
    /// (S1.23, product builds) The kernel clock and the storage account the start reads; tests inject them.
    #[cfg(not(feature = "bed-file-identity"))]
    product: ProductSources,
    /// (P5-3d-2, tests only) The trust domain the bed clock is admitted for, in place of the admission-signers file's:
    /// the signers decoder refuses every non-dev domain first (SEAM-13 INV-ID-56), so the bed clock's own refusal is
    /// reached through the start path only this way.
    #[cfg(all(test, feature = "provider-cp-021", feature = "bed-file-identity"))]
    trust_domain: Option<&'static str>,
}

/// The SEAM-19 service account storage runs as (SEAM-09 OD-TR-05: distinct service uids).
#[cfg(not(feature = "bed-file-identity"))]
const STORAGE_ACCOUNT: &str = "nvstx-storage";

/// A product start's outside inputs (S1.23): the kernel clock (`adjtimex`) and the storage account. The product reads
/// the real ones ([`ProductSources::default`]); tests inject readings and a uid.
#[cfg(not(feature = "bed-file-identity"))]
#[derive(Clone, Copy)]
struct ProductSources {
    /// The kernel clock: the start's sync check and the S3 front end's `SyncedClock`.
    read: kernel_time::KernelRead,
    /// The identity checks' clock on the same kernel clock (`kernel_time::kernel_identity_now`): the lb's own
    /// decision and endpoint certificate at load, storage's credentials at HELLO_ACK.
    identity_clock: admission::Clock,
    /// The [`STORAGE_ACCOUNT`] uid, from `/etc/passwd` without NSS (`proc_ids::read_account_uid`).
    storage_uid: fn() -> Result<u32, nv_stx_net::proc_ids::AccountRefusal>,
}

#[cfg(not(feature = "bed-file-identity"))]
impl Default for ProductSources {
    fn default() -> ProductSources {
        ProductSources {
            read: nv_stx_kernel_clock::read,
            identity_clock: kernel_time::kernel_identity_now,
            storage_uid: || nv_stx_net::proc_ids::read_account_uid(STORAGE_ACCOUNT),
        }
    }
}

/// The lb's start, from its arguments (SEAM-19 §3.2: `nv-stx-lb --config <path>`, nothing else).
fn run(args: impl IntoIterator<Item = std::ffi::OsString>) -> u8 {
    run_with(args, &Start::default())
}

/// [`run`] with `start`.
///
/// The configuration is validated (exit 64 or 78), then the storage session starts ([`start_client`]), then the
/// `lb.s3` listener and sd_notify `READY=1` (P5-3d-0). A refusal is a `tracing::error!` event naming the rule, written
/// as an `nvstx.log.v1` line by the subscriber `main` installs (`log`, every build, S1.23), and the exit status carries
/// the outcome. The configuration holds paths and addresses only, never a secret (SEAM-08 INV-RPC-19).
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
        md5_workers = ?cfg.md5_workers,
        lbs_per_storage = cfg.lbs_per_storage,
        exec_sessions = cfg.exec_sessions,
        "configuration valid"
    );
    // S6.29: the soft open-file limit to the hard limit, before any socket (a failure is a warning, never a refused
    // start). After the usage and configuration checks, so a refused start logs only its refusal
    nofile::raise_to_hard();
    // S6.27: the PUT-ETag MD5 pool's size, before any PUT can start the pool
    #[cfg(feature = "provider-cp-021")]
    pipeline::configure_md5_workers(cfg.md5_workers);
    // Quiet placement (SEAM-19 §3.10, default off): the lb's load is its relays in flight to storage
    if let Some(p) = &cfg.placement {
        nv_stx_runtime::placement::install(p.cpus.clone(), p.threshold, p.settle_ms);
    }
    start_client(&cfg, &listener_start(&cfg, start))
}

/// The start the lb serves with: the configured per-source cap of `lb.s3`
/// (`net.listeners.lb_s3.max_connections_per_source`) replaces the default in the limits `serve::run` builds its gate
/// from.
fn listener_start(cfg: &config::LbConfig, start: &Start) -> Start {
    Start {
        serve: start.serve.with_per_source(cfg.lb_s3_per_source),
        ..*start
    }
}

fn config_refused(e: &config::LbConfigError) -> u8 {
    // SEAM-19 INV-DEP-30: exit 78 is never restarted and never looks ready
    tracing::error!(rule = e.rule(), error = %e, "configuration refused");
    EXIT_CONFIG
}

/// The start's load-time inputs, every one checked before any HELLO or bind.
struct Loaded {
    /// The lb's verified identity: the bed's `identity.files`, or a product build's `identity.store`.
    id: admission::Identity,
    /// The storage sessions' inputs, one per storage target (E4b); a product start has one.
    targets: Vec<session::Inputs>,
    /// The `lb.s3` inputs: the bed resolver's certificate, or a product build's endpoint certificate.
    listener: serve::Inputs,
    /// The S3 front end's inputs.
    #[cfg(feature = "provider-cp-021")]
    front: FrontInputs,
    /// WP-D3-17 L2b: the revocation feed's client over `[identity.feed]` (a bed or a product build, the XO's HIGH 2); its
    /// alert is the `STATUS=` line's advisories ([`StatusLine`]).
    feed: Option<std::sync::Arc<session::LbFeed>>,
    /// WP-D3-17 L2b, the SEAM-19 key owner's condition (b): no `[identity.feed]` in a `dev-*` trust domain, the advisory
    /// `revocation_feed_unconfigured`.
    feed_unconfigured: bool,
    /// S5.8 slice 4: `lb.readiness`, when `[readiness]` is configured (product builds).
    readiness: Option<readiness::Prepared>,
}

/// [`session::configure_feed`]'s outcome as [`Loaded`]'s two feed fields.
fn feed_fields(s: session::FeedSetup) -> (Option<std::sync::Arc<session::LbFeed>>, bool) {
    match s {
        session::FeedSetup::Running(f) => (Some(f), false),
        session::FeedSetup::Unconfigured => (None, true),
    }
}

/// [`serve::Inputs`] or the start's exit: 78 for a configuration refusal, 70 for an internal one.
fn listener_inputs(r: Result<serve::Inputs, serve::LoadError>) -> Result<serve::Inputs, u8> {
    match r {
        Ok(l) => Ok(l),
        Err(serve::LoadError::Config(e)) => Err(config_refused(&e)),
        Err(serve::LoadError::Internal(what)) => {
            tracing::error!(what, "the lb.s3 TLS configuration cannot be built");
            Err(EXIT_SOFTWARE)
        }
    }
}

/// The bed build's load (plan §0): the admission files (SEAM-13 §3.15a), the bed clock, the session's trust bundle and
/// the bed resolver's `lb.s3` files; a refusal is 78.
#[cfg(feature = "bed-file-identity")]
fn load(cfg: &config::LbConfig, start: &Start) -> Result<Loaded, u8> {
    let id = loaded(cfg, start.session.uids).map_err(|e| config_refused(&e))?;
    let id = bed_identity(cfg, id)?;
    #[cfg(feature = "provider-cp-021")]
    let front = front_end_inputs(cfg, &id, start).map_err(|e| config_refused(&e))?;
    // E4b: one set of inputs per storage target (node)
    let mut targets = session::Inputs::load_targets(cfg).map_err(|e| config_refused(&e))?;
    // SEAM-08 INV-RPC-05: (S4.20) bit 14 is offered only by an lb whose producer appends (`metering.append` with an
    // admitted producer assignment), on every session it forms
    #[cfg(feature = "provider-cp-021")]
    if front.metering_append && front.metering.is_some() {
        targets = targets
            .into_iter()
            .map(session::Inputs::with_meter_checkpoint)
            .collect();
    }
    // WP-D3-17 L2b (SEAM-13 INV-ID-10): the feed starts before any HELLO, so every session checks storage's decision
    // against it; a stale feed is an alert, never a refusal; without the table the bed's dev-* domain has the advisory
    let (feed, feed_unconfigured) = session::configure_feed(
        &id,
        &mut targets,
        cfg.identity_feed.as_ref(),
        &session::FeedKeys::bed(&id),
        session::bed_feed_clock,
    )
    .map(feed_fields)
    .map_err(|e| config_refused(&e))?;
    let listener = listener_inputs(serve::Inputs::load(cfg, id.admission_ref.service.node))?;
    Ok(Loaded {
        id,
        targets,
        listener,
        #[cfg(feature = "provider-cp-021")]
        front,
        feed,
        feed_unconfigured,
        // the configuration refused `[readiness]` (no frontend plane in a bed build)
        readiness: None,
    })
}

/// WP-D3-17 L2b: the product feed's clock, the synchronised kernel clock's upper bound (SEAM-13 §3.16: freshness and
/// every feed message's `issued_at_ms` on trusted time); 0 when unsynchronised, so every message is future-dated and
/// refused and the feed stays stale (an alert, never a refusal of a peer).
#[cfg(not(feature = "bed-file-identity"))]
fn product_feed_clock() -> u64 {
    kernel_time::kernel_identity_now().map_or(0, |(ms, _)| ms)
}

/// A product build's load (S1.23), in order, each before any HELLO or bind:
/// 1. `[identity.store]` and its five `endpoint_*` keys are required: without either, 78 (the bed's `identity.files`
///    is never a product fallback);
/// 2. the [`STORAGE_ACCOUNT`] uid from `/etc/passwd`, distinct from the lb's own: missing, malformed, ambiguous or the
///    lb's own, 78;
/// 3. the kernel clock synchronised within its bound (SEAM-06 OD-LK-25 widened, q89 A): else 75, restarted, never
///    READY;
/// 4. the lb's identity (`admission::load_product`) and its endpoint certificate (`admission::load_endpoint`) on the
///    kernel clock: a refusal is 78;
/// 5. the S3 front end on that clock (`SyncedClock`), with the endpoint directory of the signed metadata catalog
///    (`[metadata] catalog`, `pipeline::catalog_door`, S1.23 P11; empty without one or when it is refused, never a
///    78), and the `lb.s3` inputs from the endpoint certificate under the `Production` profile.
#[cfg(not(feature = "bed-file-identity"))]
fn load(cfg: &config::LbConfig, start: &Start) -> Result<Loaded, u8> {
    let p = start.product;
    // SEAM-19 INV-DEP-30: a missing identity never loops: 78 is in RestartPreventExitStatus, fail closed
    let Some(store) = &cfg.identity_store else {
        return Err(config_refused(&config::field(
            "identity.store",
            "a product start needs [identity.store] (identity.files is bed-only)",
        )));
    };
    // SEAM-12 INV-NET-25: lb.s3 serves its configured endpoint certificate only, never a bed or default one
    if store.endpoint.is_none() {
        return Err(config_refused(&config::field(
            "identity.store",
            "a product start needs the five identity.store.endpoint_* keys (the lb.s3 certificate)",
        )));
    }
    let storage_uid =
        storage_account(p.storage_uid, start.session.uids).map_err(|e| config_refused(&e))?;
    // SEAM-06 OD-LK-25: no synchronised kernel clock, no identity check: 75 (restarted), before any bind, never READY
    if kernel_time::interval(p.read).is_none() {
        tracing::error!(
            od = "OD-LK-25",
            clock = kernel_time::SYNC_CLOCK_SOURCE,
            max_error_us = kernel_time::SYNC_MAX_ERROR_US,
            "the kernel clock is not synchronised within its bound: lb.s3 is not bound and READY is withheld \
             (exit 75, restarted)"
        );
        return Err(session::EXIT_TEMPFAIL);
    }
    let (id, anchors, bundle) = product_identity(cfg, store, p.identity_clock)?;
    let resolver = match admission::load_endpoint(store, p.identity_clock) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return Err(config_refused(&config::field(
                "identity.store",
                "names no endpoint certificate",
            )));
        }
        Err(e) => return Err(config_refused(&e)),
    };
    tracing::info!(
        admission_id = %id.admission_ref.admission,
        admission_generation = id.admission_ref.generation.get(),
        node_id = %id.admission_ref.service.node,
        not_after_ms = id.not_after_ms,
        bundle_generation = id.bundle_generation,
        clock = id.clock_label,
        storage_uid,
        "product identity and lb.s3 endpoint certificate verified at load (refusal-only prechecks)"
    );
    // S1.23 P11: the endpoint directory from the signed catalog, under the bundle just verified, for the one alias the
    // endpoint certificate serves; before the session and the lb.s3 bind, and never a refusal of the start
    // S5.6-3a: the same svc-plane CAs as `anchors`, DER, for a tcp:// target's TLS check
    let svc_anchors = bundle.plane_anchor_certs(nv_stx_identity::trust::Plane::Svc);
    #[cfg(feature = "provider-cp-021")]
    let front = front_end_inputs(cfg, &id, start, (&bundle, resolver.alias()))
        .map_err(|e| config_refused(&e))?;
    // S5.6: a product start dials every storage target (`storage_targets`; absent, the one registry socket)
    let mut targets: Vec<session::Inputs> =
        session::Inputs::product_targets(cfg, &anchors, storage_uid)
            .into_iter()
            .map(|i| i.with_svc_anchors(&svc_anchors))
            .collect();
    // SEAM-08 INV-RPC-05: (S4.21 5b-2b, XO ruling (d) of 17 November 2026) a product lb with the S3 front end asks
    // OwnMeterProducer (method 15, gated on bit 14) at start whatever `metering.append` says, so every session offers
    // bit 14 (supported, never required): methods 15 and 7 go only to a storage that negotiated it, and one that did
    // not forms its session alike; method 7 is sent only with `metering.append` on (the S4.20 gate)
    #[cfg(feature = "provider-cp-021")]
    {
        targets = targets
            .into_iter()
            .map(session::Inputs::with_meter_checkpoint)
            .collect();
    }
    // WP-D3-17 L2b (the XO's HIGH 2; the SEAM-19 key owner's condition (b)): the feed starts before any HELLO, on the
    // product identity (the verified bundle's feed-sign members as the voters' keys, the lb's product leaf and key store
    // for the client); no `[identity.feed]` is 78 outside a dev-* trust domain (the verified bundle's)
    let (feed, feed_unconfigured) = product_feed(cfg, &id, &mut targets, &bundle)?;
    let listener = listener_inputs(serve::Inputs::endpoint(
        cfg,
        id.admission_ref.service.node,
        resolver,
    ))?;
    // S5.8 slice 4: lb.readiness under the verified bundle's frontend plane; without CP-021 the node has no S3
    #[cfg(feature = "provider-cp-021")]
    let s3 = (true, front.endpoints.len());
    #[cfg(not(feature = "provider-cp-021"))]
    let s3 = (false, 0);
    let readiness = cfg
        .readiness
        .as_ref()
        .map(|r| readiness::Prepared::load(r, cfg.generation, &id, &bundle, s3))
        .transpose()
        .map_err(|e| config_refused(&e))?;
    Ok(Loaded {
        id,
        targets,
        listener,
        #[cfg(feature = "provider-cp-021")]
        front,
        feed,
        feed_unconfigured,
        readiness,
    })
}

/// WP-D3-17 L2b (the XO's HIGH 2): a product start's revocation feed over `[identity.feed]` on the product identity `id`
/// under its verified `bundle` ([`session::configure_feed`] with [`session::FeedKeys::product`], on
/// [`product_feed_clock`]); a refusal is 78.
#[cfg(not(feature = "bed-file-identity"))]
fn product_feed(
    cfg: &config::LbConfig,
    id: &admission::Identity,
    targets: &mut [session::Inputs],
    bundle: &nv_stx_identity::trust::VerifiedTrustBundle,
) -> Result<(Option<std::sync::Arc<session::LbFeed>>, bool), u8> {
    session::configure_feed(
        id,
        targets,
        cfg.identity_feed.as_ref(),
        &session::FeedKeys::product(bundle),
        product_feed_clock,
    )
    .map(feed_fields)
    .map_err(|e| config_refused(&e))
}

/// WP-D3-17 L2 (the XO's condition): no usable decision in a non-`dev-*` trust domain. The lb does not serve
/// storage.rpc: one WARN and `STATUS=` naming [`agent_admission::MISSING_REASON`], then 75 (restarted: the agent may
/// answer later), before any storage session.
fn admission_missing(trust_domain: &str) -> u8 {
    tracing::warn!(
        reason = agent_admission::MISSING_REASON,
        trust_domain,
        "no service decision from the agent and the provisioned admission_result is accepted only in a dev-* trust \
         domain: the lb does not serve storage.rpc (exit 75, restarted)"
    );
    if let Ok(n) = nv_stx_runtime::notify::Notifier::from_env()
        && let Err(e) = n.status(&format!("not ready: {}", agent_admission::MISSING_REASON))
    {
        tracing::warn!(error = %e, "STATUS= cannot be sent");
    }
    session::EXIT_TEMPFAIL
}

/// WP-D3-17 L2, the bed's source of the lb's decision: the agent's when it serves one that passes every check
/// (`Identity::adopt` on the loaded files' identity, the skew cap included), else the provisioned file, which the
/// signers decoder already holds to a `dev-*` trust domain (SEAM-13 INV-ID-56; checked again here).
#[cfg(feature = "bed-file-identity")]
fn bed_identity(
    cfg: &config::LbConfig,
    file: admission::Identity,
) -> Result<admission::Identity, u8> {
    let served = agent_admission::AgentClient::new(
        &cfg.runtime_dir,
        std::sync::Arc::clone(&file.service_key),
    )
    .and_then(|mut c| c.fetch_at_start(agent_admission::START_WAIT, agent_admission::START_RETRY));
    if let Some(bytes) = served {
        match (file.clock)()
            .ok_or("no time")
            .and_then(|(now_ms, _)| file.adopt(&bytes, now_ms))
        {
            Ok(id) => {
                tracing::info!(
                    admission_generation = id.admission_ref.generation.get(),
                    not_after_ms = id.not_after_ms,
                    "the lb's service decision is the agent's (WP-D3-17)"
                );
                return Ok(id);
            }
            Err(rule) => tracing::warn!(
                rule,
                "the agent's service decision is refused; the provisioned file is the fallback (dev-* only)"
            ),
        }
    }
    // SEAM-13 INV-ID-56: the provisioned file bypasses the revocation bound, so it is a dev-* source only
    if !nv_stx_identity::names::is_dev_trust_domain(&file.peers.trust_domain) {
        return Err(admission_missing(&file.peers.trust_domain));
    }
    Ok(file)
}

/// WP-D3-17 L2, a product build's source of the lb's decision, in order:
/// 1. the agent's, when the identity apart from its decision loads (`admission::load_product_base`) and the agent
///    serves a decision that passes every check (`ProductBase::identity`, the skew cap included);
/// 2. otherwise, in a non-`dev-*` trust domain: none ([`admission_missing`], 75, before any storage session);
/// 3. otherwise the provisioned file (`admission::load_product`, its refusals as before L2: a base that does not load
///    is refused there).
#[cfg(not(feature = "bed-file-identity"))]
fn product_identity(
    cfg: &config::LbConfig,
    store: &config::IdentityStore,
    clock: admission::Clock,
) -> Result<
    (
        admission::Identity,
        Vec<nv_stx_identity::cert::TrustAnchor<'static>>,
        nv_stx_identity::trust::VerifiedTrustBundle,
    ),
    u8,
> {
    let label = kernel_time::SYNC_CLOCK_SOURCE;
    if let Ok((base, anchors, bundle)) = admission::load_product_base(store, clock, label) {
        let served = agent_admission::AgentClient::new(&cfg.runtime_dir, base.service_key())
            .and_then(|mut c| {
                c.fetch_at_start(agent_admission::START_WAIT, agent_admission::START_RETRY)
            });
        if let Some(bytes) = served {
            match clock()
                .ok_or("no trusted time")
                .and_then(|(now_ms, _)| base.identity(&bytes, now_ms))
            {
                Ok(id) => {
                    tracing::info!(
                        admission_generation = id.admission_ref.generation.get(),
                        not_after_ms = id.not_after_ms,
                        "the lb's service decision is the agent's (WP-D3-17)"
                    );
                    return Ok((id, anchors, bundle));
                }
                Err(rule) => tracing::warn!(rule, "the agent's service decision is refused"),
            }
        }
        // SEAM-13 INV-ID-56: the provisioned file bypasses the revocation bound, so it is a dev-* source only
        if !base.is_dev() {
            return Err(admission_missing(base.trust_domain()));
        }
    }
    let (id, anchors, bundle) =
        admission::load_product(store, clock, label).map_err(|e| config_refused(&e))?;
    // SEAM-13 INV-ID-56: the same rule on the file path's own bundle
    if !nv_stx_identity::names::is_dev_trust_domain(&id.peers.trust_domain) {
        return Err(admission_missing(&id.peers.trust_domain));
    }
    Ok((id, anchors, bundle))
}

/// The [`STORAGE_ACCOUNT`] uid (`lookup`), refused when the lookup fails closed or names this process's own uid
/// (`uids`): storage and the lb run as distinct accounts (SEAM-09 OD-TR-05, SEAM-19 accounts). Exit 78: an account
/// table that does not name storage is not fixed by a restart.
#[cfg(not(feature = "bed-file-identity"))]
fn storage_account(
    lookup: fn() -> Result<u32, nv_stx_net::proc_ids::AccountRefusal>,
    uids: config::UidView,
) -> Result<u32, config::LbConfigError> {
    use nv_stx_net::proc_ids::AccountRefusal;
    const K: &str = "/etc/passwd nvstx-storage";
    let uid = lookup().map_err(|e| {
        tracing::error!(
            rule = "DEP_CONFIG_INVALID",
            account = STORAGE_ACCOUNT,
            error = %e,
            "the storage account cannot be established; storage is not dialled"
        );
        config::field(
            K,
            match e {
                AccountRefusal::Unreadable => "/etc/passwd is unreadable",
                AccountRefusal::Malformed => "/etc/passwd holds a malformed line",
                AccountRefusal::Absent => "the account is not in /etc/passwd",
                AccountRefusal::Ambiguous => "the account or its uid is listed more than once",
                AccountRefusal::Reserved => "the account's uid is 0 or 4294967295",
                _ => "refused",
            },
        )
    })?;
    // SEAM-09 OD-TR-05: SO_PEERCRED plus distinct service uids; the lb's own uid never stands for storage
    if uid == uids("storage account")?.euid {
        return Err(config::field(
            K,
            "is the lb's own uid; storage and the lb run as distinct service accounts",
        ));
    }
    Ok(uid)
}

/// Every build (plan §0 and P5-3d-0 "Order and exits"): every load-time input first ([`load`]: the identity, the
/// session's inputs, the `lb.s3` inputs; then `NOTIFY_SOCKET`; a refusal is 78, a product build's unsynchronised clock
/// 75, all before any HELLO or bind), then on the service runtime: the storage session (75 for no session, 70 for a
/// local failure), the `lb.s3` bind (78 or 70), and only then `READY=1`. After READY: a stop signal is `STOPPING=1`,
/// (with `[readiness]`, S5.8 slice 8) the bounded drain window, GOAWAY on the session, the listener closed, exit 0; with CP-021 a lost session is re-established in its place with
/// no exit (q81), and in the zero-plugin build a lost session is exit 75.
fn start_client(cfg: &config::LbConfig, start: &Start) -> u8 {
    let Loaded {
        id,
        targets,
        listener,
        #[cfg(feature = "provider-cp-021")]
        front,
        feed,
        feed_unconfigured,
        readiness,
    } = match load(cfg, start) {
        Ok(l) => l,
        Err(code) => return code,
    };
    // E4b: one set of inputs per storage target (node); target 0's also carries the META-only sessions
    let Some(inputs) = targets.first() else {
        return EXIT_SOFTWARE;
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
                r = session::establish(&id, inputs, &start.session) => r,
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
                    let e = inputs.first_refused(cfg.lbs_per_storage, e);
                    e.log();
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
            // E4b: `exec_sessions` sessions on every target (target 0's first is `ready`), then the META-only ones
            #[cfg(feature = "provider-cp-021")]
            match session::establish_pool(
                &id,
                &targets,
                &start.session,
                cfg.exec_sessions,
                meta_sessions(cfg.exec_sessions),
                cfg.lbs_per_storage,
            )
            .await
            {
                Ok((m, o)) => {
                    more.extend(m);
                    meta_only.extend(o);
                }
                Err(e) => {
                    e.log();
                    return e.exit_code();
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
            Ok(sent) => {
                tracing::info!(?sent, "READY=1");
                // serving: the response status counts are written every SUMMARY_EVERY from here on
                status_count::spawn_summary();
                // and the registered payload pool bytes, on change
                registered_bytes::spawn();
                // S6.29-AIS-L1 option C: and the PUT placement counts, on the same period
                #[cfg(feature = "provider-cp-021")]
                pipeline::exec::place::spawn_summary();
            }
            Err(e) => {
                tracing::error!(error = %e, "READY=1 cannot be sent");
                return EXIT_SOFTWARE;
            }
        }
        // WP-D3-17 L2b: the STATUS= line from here on, with the feed's advisories (q122: an alert, never a refusal; and
        // never a readiness reason, the SEAM-19 key owner's condition (a)); a never-read feed is stale, so a start before
        // the first apply says so at once
        let status = StatusLine::new(&notifier);
        let feed_watch = watch_feed(&status, feed.clone(), feed_unconfigured);
        // S5.8 slice 4: lb.readiness from READY on, beside lb.s3; its live inputs are written below
        let probe = readiness.as_ref().map(readiness::Prepared::signals);
        // S5.8 slice 8: the stop's drain window bound, and lb.s3's open connections it waits on
        let drain_bound = readiness.as_ref().map(|r| r.drain);
        let open = std::sync::Arc::new(serve::OpenConnections::default());
        let probes = async move {
            match readiness {
                Some(r) => r.serve(serve::Limits::probe()).await,
                None => std::future::pending().await,
            }
        };
        // The accept loop never ends by itself: when the session ends (a stop or a loss), the select drops it, which
        // closes lb.s3 and every connection
        let stop = async {
            stopped(&mut signals).await;
            // SEAM-12 INV-NET-12: readiness answers draining (404), re-evaluated at once, before anything closes
            if let Some(p) = &probe {
                p.drain();
            }
            // plan §0: STOPPING=1 first, then GOAWAY (the session task's stop path), then the listener
            notify_stopping(&notifier);
            // S5.8 slice 8 (WP-D4-08 task 3): with lb.readiness, this future stays pending through the bounded drain
            // window, while the caller's loop keeps lb.readiness answering 404 and lb.s3 serving; only then do the
            // stop paths below run (GOAWAY, or with metering appends the lb.s3 close and the final flush). A second
            // stop signal ends the window at once
            if let (Some(p), Some(bound)) = (&probe, drain_bound) {
                let _end = readiness::drain_window(p, &open, bound, stopped(&mut signals)).await;
            }
        };
        // P5-3d-2: with CP-021, the session's stream client goes to the S3 front end; without it, the listener keeps
        // the not-ready 503 and the session is only held
        #[cfg(feature = "provider-cp-021")]
        let held = {
            // pilot goal 1: each session's EXEC part (cap key, permit key, storage facts) goes to the relay; D9-4c: one
            // stop reaches every session, META is spread over all of them, and a session lost after READY is
            // re-established in its place (below)
            let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
            // the lb's stop, for every session
            let stop_one = |mut rx: tokio::sync::watch::Receiver<bool>| async move {
                let _ = rx.wait_for(|s| *s).await;
            };
            // WP-D3-17 L2 (L2a review M1): each session also has its own drain signal (`drain_on`), so a session
            // re-formed on a refreshed decision drains its predecessor alone; one whose sender is dropped never fires
            let mut stoppers: Vec<Option<tokio::sync::oneshot::Sender<tokio::time::Instant>>> =
                Vec::new();
            let own_stop =
                |stoppers: &mut Vec<Option<tokio::sync::oneshot::Sender<tokio::time::Instant>>>| {
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    stoppers.push(Some(tx));
                    drain_on(rx)
                };
            let (client, exec, task) = session::serve_exec(
                ready,
                stop_one(stop_rx.clone()),
                own_stop(&mut stoppers),
            );
            // S6.23 M5a: the lb routes by the ClusterMembership record (read below); S6.23 L1: a product lb too, by the
            // product rule (only Fenced and Removed barred, the XO's ruling Q1)
            #[cfg(feature = "bed-file-identity")]
            let membership = Some(std::sync::Arc::new(membership::MembershipView::default()));
            #[cfg(not(feature = "bed-file-identity"))]
            let membership = Some(std::sync::Arc::new(membership::MembershipView::product()));
            let exec_client = |c, e| {
                pipeline::exec::ExecClient::new(c, e).with_membership(membership.clone())
            };
            // S6.23 M5a (lb owner MED-1): each META place's storage node, so META calls follow the membership too
            let mut meta_nodes = vec![*exec.storage.node_id.as_bytes()];
            let mut members = vec![(0, exec_client(client.clone(), exec))];
            // D503: each META place with its storage target, so a call lost before any answer is retried on another node
            let mut metas = vec![(0, client)];
            // E4b: each session task's target, so a lost session is re-established on its own node
            let mut task_target = vec![0];
            // each session's task on the runtime's workers (b1 GET c32: polled inline here, all 32 shared this one
            // thread at 97% CPU and GET throughput stayed flat from c4 to c32)
            let mut tasks = vec![tokio::spawn(task)];
            for (target, r) in more {
                let (c, e, t) =
                    session::serve_exec(r, stop_one(stop_rx.clone()), own_stop(&mut stoppers));
                meta_nodes.push(*e.storage.node_id.as_bytes());
                members.push((target, exec_client(c.clone(), e)));
                metas.push((target, c));
                tasks.push(tokio::spawn(t));
                task_target.push(target);
            }
            let Some(pool) = pipeline::exec::ExecPool::with_targets(members) else {
                return EXIT_SOFTWARE;
            };
            // S6.29-AIS-L1 option C: a PutObject prefers the lb's own node only when the config turns it on (default
            // off); either way a node that declines a namespace is cached and passed over
            let pool = pool
                .with_put_local_preference(cfg.put_local_preference)
                .with_membership(membership.clone(), pipeline::exec::membership_node)
                // CT-RPC-40: a member is scored local only at the pool's current topology generation
                .with_topology(pipeline::exec::session_topology);
            tracing::info!(sessions = pool.len(), targets = pool.targets(), "exec pool serving");
            // META calls are spread over the META-only sessions in turn (over every session when there are none):
            // storage answers them one at a time per session
            let n_exec = pool.len();
            let shared = meta_only.is_empty();
            if !shared {
                metas = Vec::with_capacity(meta_only.len());
                meta_nodes = Vec::with_capacity(meta_only.len());
                for (target, r) in meta_only {
                    // a META-only session's exec keys are never used; its storage node routes it (S6.23 M5a)
                    let (c, exec, t) =
                        session::serve_exec(r, stop_one(stop_rx.clone()), own_stop(&mut stoppers));
                    meta_nodes.push(*exec.storage.node_id.as_bytes());
                    metas.push((target, c));
                    tasks.push(tokio::spawn(t));
                    task_target.push(target);
                }
            }
            tracing::info!(sessions = metas.len(), shared, "META sessions serving");
            let Some(meta_client) = meta::MetaClient::over_targets(metas) else {
                return EXIT_SOFTWARE;
            };
            let meta_client = meta_client.with_membership(membership.clone(), meta_nodes);
            // the pipeline's pool and META client share their places with these clones, so a lost session is replaced
            // in place while lb.s3 keeps serving
            let (pool_places, meta_places) = (pool.clone(), meta_client.clone());
            // S6.23 M5a: the membership poller (S6.23 L1: bed and product), beside the agent poll below (never inside the
            // META client): every 2 s and on a session loss, through C2 `ReadClusterMembership` on the META sessions
            if let (Some(view), Some(generation)) = (
                membership.clone(),
                core::num::NonZeroU64::new(cfg.generation),
            ) {
                let meta = meta_client.clone();
                tokio::spawn(membership::poll(view, move || {
                    let meta = meta.clone();
                    async move { membership::read_through(&meta, generation).await }
                }));
            }
            let front = std::sync::Arc::new(front.into_pipeline(meta_client, pool));
            // S4.22 slice 1b: the supervisor channel serves the recorder's namespace snapshot on its own threads; without
            // a launch token (none on main yet, ruling R13) it warns and serves nothing
            scc::start(&cfg.runtime_dir, std::sync::Arc::clone(&front.s3_metrics));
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
                &open,
            );
            let (ins, params) = (&targets, &start.session);
            // WP-D3-17 L2: the lb's current identity; the agent poll replaces it with each refreshed decision
            // (`agent_admission::refresh`), and every session formed after that (a re-form or a re-establish) uses it
            let cur = std::sync::Arc::new(id);
            let (id_tx, id_rx) = tokio::sync::mpsc::channel(1);
            let refreshed = match agent_admission::AgentClient::new(
                &cfg.runtime_dir,
                std::sync::Arc::clone(&cur.service_key),
            ) {
                Some(c) => {
                    tokio::spawn(agent_admission::refresh(c, std::sync::Arc::clone(&cur), id_tx));
                    Some(id_rx)
                }
                None => {
                    tracing::warn!("the lb's service key is not a P-256 key: its decision is never refreshed");
                    None
                }
            };
            // WP-D3-17 L2b (the SEAM-19 key owner's condition 3): each refreshed decision's lifetime against the feed's
            // threshold, as it arrives
            // S5.8 slice 4: and lb.readiness's decision bound and server leaf follow each refreshed decision
            let probe_refresh = probe.clone();
            let refreshed = refreshed.map(|rx| {
                on_each_refresh(
                    rx,
                    (feed.is_some() || probe_refresh.is_some()).then(|| {
                        let feed = feed.clone();
                        move |id: &std::sync::Arc<admission::Identity>| {
                            if let Some(f) = &feed {
                                f.check_lifetime(id.issued_at_ms, id.not_after_ms);
                            }
                            if let (Some(p), Some(leaf)) = (&probe_refresh, readiness::leaf_of(id)) {
                                p.adopt(id.not_after_ms, leaf);
                            }
                        }
                    }),
                )
            });
            // WP-D3-17 L2: per session, the not_after of the decision it was formed on (its drain never runs past it)
            let mut formed_after = vec![cur.not_after_ms; tasks.len()];
            let stop_watch = stop_rx.clone();
            // XO order, 6 November 2026 (S1.13: a 20 s TiKV stall timed a session out and the lb exited, so S3 stayed
            // down): a session lost after READY no longer ends the lb. It is logged and re-established in its place;
            // its place is passed over meanwhile and the other sessions keep serving. q81 (XO, 9 November 2026: during
            // an outage clients get a clean S3 503 with Retry-After, never a refused connection): the retries never
            // end and the lb never exits for a storage that stays away. They back off from SESSION_RETRY to
            // SESSION_RETRY_MAX; past SESSION_DEGRADED_AFTER the lb reports itself degraded (`STATUS=`, one ERROR) and
            // lb.s3 stays open, answering 503, until the session forms again. A stop still ends the lb (exit 0).
            //
            // D503 (S5.6 3a): every session of a node is passed over as soon as any one of them is seen ended, and each
            // ended session is re-established in its own loop, so one blocked attempt stalls no other (`supervise`).
            // WP-D3-17 L2: on each refreshed decision the supervisor re-forms every session formed on an older one, in
            // turn, make-before-break; the install below drains the session each replaces.
            // WP-D3-17 L2b: the STATUS= line carries the feed's advisories beside degraded or serving
            let note = &status;
            let probe_degraded = probe.clone();
            let lb_places = LbPlaces {
                pool: pool_places.clone(),
                meta: meta_places.clone(),
                n_exec,
                meta_only: !shared,
            };
            let supervise = async move {
                supervise::supervise(
                    tasks,
                    &task_target,
                    &lb_places,
                    // WP-D3-17 L2: every session on an older identity is re-formed on the refreshed one
                    supervise::Identities {
                        cur,
                        next: refreshed,
                    },
                    |i, me: std::sync::Arc<admission::Identity>| {
                        // a session with an exec place is re-formed as an exec session, a META-only one as META-only
                        let kind = if places(i, n_exec, !shared).0.is_some() {
                            session::SessionKind::Exec
                        } else {
                            session::SessionKind::Meta
                        };
                        let input = task_target
                            .get(i)
                            .and_then(|t| ins.get(*t))
                            .unwrap_or(inputs);
                        // WP-D3-17 L2: formed on the lb's current identity
                        async move { session::establish_as(&me, input, params, kind).await }
                    },
                    |i, me: &std::sync::Arc<admission::Identity>, r| {
                        let (exec_at, meta_at) = places(i, n_exec, !shared);
                        // WP-D3-17 L2 (L2a review M1): the new session's own drain signal
                        let (own_tx, own_rx) = tokio::sync::oneshot::channel();
                        let (c, e, t) =
                            session::serve_exec(r, stop_one(stop_rx.clone()), drain_on(own_rx));
                        let node = *e.storage.node_id.as_bytes();
                        // SEAM-13 INV-ID-09: make-before-break: every new dispatch goes to the new session; the one
                        // it replaces takes none from here on
                        if let Some(x) = exec_at {
                            pool_places.replace(
                                x,
                                pipeline::exec::ExecClient::new(c.clone(), e)
                                    .with_membership(membership.clone()),
                            );
                        }
                        if let Some(m) = meta_at {
                            meta_places.replace(m, c);
                            // S6.23 M5a: the re-established session's node routes its place
                            meta_places.set_node(m, node);
                        }
                        // WP-D3-17 L2: the session it replaces, if it still runs (a re-form), drains (L2a review M1,
                        // `streams::serve_draining`): it takes no new request, its open streams run to their own ends
                        // however long they take (a long GET or PUT, a multipart Complete in flight), and once none is
                        // open it sends GOAWAY and closes; only its decision's not_after bounds the drain (then
                        // GOAWAY, and what is still open ends lost). A lost one's signal reaches nobody.
                        let old_after = formed_after.get(i).copied().unwrap_or(0);
                        if let Some(f) = formed_after.get_mut(i) {
                            *f = me.not_after_ms;
                        }
                        let old_stop = stoppers.get_mut(i).and_then(|o| o.replace(own_tx));
                        // SEAM-13 INV-ID-09: the drain's only bound is the old decision's not_after (no trusted
                        // time: none)
                        let bound = (me.clock)().map_or(std::time::Duration::ZERO, |(now, _)| {
                            std::time::Duration::from_millis(old_after.saturating_sub(now))
                        });
                        if let Some(tx) = old_stop
                            && tx.send(tokio::time::Instant::now() + bound).is_ok()
                        {
                            tracing::info!(
                                session = i,
                                admission_generation = me.admission_ref.generation.get(),
                                drain_bound_ms = u64::try_from(bound.as_millis()).unwrap_or(u64::MAX),
                                "storage session re-formed on the refreshed service decision (make-before-break); \
                                 the old one drains until its streams end (bounded by its decision's not_after), then \
                                 GOAWAY"
                            );
                        }
                        tokio::spawn(t)
                    },
                    // q81: degraded or serving again, with the feed's advisories (WP-D3-17 L2b); S5.8 slice 4: a session
                    // down is lb.readiness's transient metadata_unreachable
                    |on| {
                        note.set_degraded(on);
                        if let Some(p) = &probe_degraded {
                            p.set_degraded(on);
                        }
                    },
                    &stop_watch,
                    supervise::Timing {
                        retry: SESSION_RETRY,
                        retry_max: SESSION_RETRY_MAX,
                        attempt_budget: SESSION_ATTEMPT_BUDGET,
                        degraded_after: SESSION_DEGRADED_AFTER,
                    },
                )
                .await
            };
            // S4.20: a producer that appends sends its `final` checkpoints over the storage sessions, so on a stop it
            // ends lb.s3 and its connections and flushes them before the sessions are stopped (GOAWAY); without one
            // the order is unchanged (the sessions stop first and lb.s3 closes once supervision has ended). S4.21
            // 5b-2b: a product producer may be installed while lb.s3 serves, so whether one appends is read at the
            // stop, as the slot is closed to installs
            tokio::pin!(supervise);
            // the accept loop lives in this block only: its end closes lb.s3, so nothing is accepted after it
            let ended = {
                tokio::pin!(serving, stop, feed_watch, probes);
                let mut stopping = false;
                loop {
                    tokio::select! {
                        h = &mut supervise => break Some(h),
                        never = &mut serving => match never {},
                        never = &mut feed_watch => match never {},
                        never = &mut probes => match never {},
                        // S5.8 slice 8: `stop` resolves only after the drain window, so lb.readiness has answered 404
                        // throughout it before either path below drops it
                        () = &mut stop, if !stopping => {
                            if metering.close().is_some_and(|m| m.appends()) {
                                break None;
                            }
                            stopping = true;
                            let _ = stop_tx.send(true);
                        }
                    }
                }
            };
            // the producer's epoch ends gracefully with the process: every connection task ended, then one `final`
            // checkpoint per namespace seen (review HIGH: sealed while connections still ran, a late count was lost)
            let _final = serve::close(&mut connections, metering.close().as_deref()).await;
            match ended {
                Some(h) => h,
                // §3.9 rule 3 (SEAM-25, S4.20): the final flush ran on live sessions; now they stop, as before
                None => {
                    let _ = stop_tx.send(true);
                    supervise.await
                }
            }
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
                &open,
            );
            tokio::select! {
                h = session::hold(ready, stop) => h,
                never = serving => match never {},
                never = feed_watch => match never {},
                never = probes => match never {},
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
fn notify_stopping(n: &nv_stx_runtime::notify::Notifier) {
    if let Err(e) = n.stopping() {
        tracing::warn!(error = %e, "STOPPING=1 cannot be sent");
    }
}

/// `STATUS=` (SEAM-19 §3.12): the supervisor's view of a running lb (q81: degraded while a storage session is down).
fn notify_status(n: &nv_stx_runtime::notify::Notifier, status: &str) {
    if let Err(e) = n.status(status) {
        tracing::warn!(error = %e, "STATUS= cannot be sent");
    }
}

/// The running lb's `STATUS=` line: "serving" or (q81) degraded, then (WP-D3-17 L2b) the revocation feed's advisories
/// (never readiness reasons: the SEAM-19 key owner's condition (a)). S4.17's q122 follow-up: the agent reads them back
/// from this unit's `StatusText` into `GET /v1/readiness` `data.advisories`
/// (`AdvisoryCode::status_part`/`from_status`); the feed watch's WARN carries the same alert in the log.
struct StatusLine<'a> {
    note: &'a nv_stx_runtime::notify::Notifier,
    degraded: std::cell::Cell<bool>,
    advisories: std::cell::RefCell<Vec<nv_stx_config::readiness::AdvisoryCode>>,
}

impl<'a> StatusLine<'a> {
    fn new(note: &'a nv_stx_runtime::notify::Notifier) -> Self {
        Self {
            note,
            degraded: std::cell::Cell::new(false),
            advisories: std::cell::RefCell::new(Vec::new()),
        }
    }

    /// q81: degraded while a storage session is down, or serving again.
    #[cfg_attr(
        not(feature = "provider-cp-021"),
        allow(dead_code, reason = "only CP-021 re-establishes a lost session")
    )]
    fn set_degraded(&self, degraded: bool) {
        self.degraded.set(degraded);
        self.send();
    }

    /// The feed's advisories now; the line is resent only when they changed.
    fn set_advisories(&self, advisories: Vec<nv_stx_config::readiness::AdvisoryCode>) {
        if *self.advisories.borrow() == advisories {
            return;
        }
        *self.advisories.borrow_mut() = advisories;
        self.send();
    }

    fn send(&self) {
        notify_status(
            self.note,
            &status_text(self.degraded.get(), &self.advisories.borrow()),
        );
    }
}

/// The `STATUS=` text of [`StatusLine`].
fn status_text(degraded: bool, advisories: &[nv_stx_config::readiness::AdvisoryCode]) -> String {
    let base = if degraded {
        "degraded: storage session down, lb.s3 answers 503 while it is re-established"
    } else {
        "serving"
    };
    if advisories.is_empty() {
        base.to_owned()
    } else {
        // S4.17: the one form the agent reads back into `GET /v1/readiness` `data.advisories`
        format!(
            "{base}; {}",
            nv_stx_config::readiness::AdvisoryCode::status_part(advisories)
        )
    }
}

/// WP-D3-17 L2b: the feed's advisories onto `status`, read every [`nv_stx_identity::revocation::watch::WATCH_TICK`];
/// never ends. Without a feed: `revocation_feed_unconfigured` once when `unconfigured` (a `dev-*` domain with no
/// `[identity.feed]`), then pending.
async fn watch_feed(
    status: &StatusLine<'_>,
    feed: Option<std::sync::Arc<session::LbFeed>>,
    unconfigured: bool,
) -> std::convert::Infallible {
    let Some(feed) = feed else {
        if unconfigured {
            status.set_advisories(vec![
                nv_stx_config::readiness::AdvisoryCode::RevocationFeedUnconfigured,
            ]);
        }
        return std::future::pending().await;
    };
    let mut tick = tokio::time::interval(nv_stx_identity::revocation::watch::WATCH_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        status.set_advisories(feed.advisories());
    }
}

/// Resolves on the first stop signal (a reload is not a stop, and this service has none).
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
#[cfg(feature = "provider-cp-021")]
struct FrontInputs {
    adapter: nv_stx_cp_021_s3::adapter::Cp021Adapter,
    endpoints: pipeline::EndpointDirectory,
    /// WP-D0-11 PR-2b: the admitted stage spool directory (dev trust domain only), if configured.
    #[cfg(feature = "bed-file-identity")]
    stage_spool: Option<std::path::PathBuf>,
    /// WP-D3-20 task 1: the admitted producer assignment (dev trust domain only) and the directory of its epoch
    /// counter; `None`: no producer, nothing counted (SEAM-25 owner ruling B2).
    #[cfg(feature = "bed-file-identity")]
    metering: Option<(config::MeteringConfig, std::path::PathBuf)>,
    /// S4.20: `metering.append` (inert without a producer); S4.21 5b-2b: a product build's too (the S4.20 gate).
    metering_append: bool,
    /// The head-time producer: the bed clock in a bed build, the synchronised kernel clock in a product build (S1.23).
    clock: pipeline::HeadClock,
    config_generation: core::num::NonZeroU64,
    cluster: nv_stx_types::id::ClusterId,
    /// RDMA R2: the cuObject direct-client provider, when the config names its device (dev-only); `None` keeps the
    /// 501 for a GET with an `x-amz-rdma-token`.
    direct: Option<std::sync::Arc<dyn nv_stx_transport::cuobject::DirectClientWriter>>,
    /// RDMA R3: the same provider, for a cuObject PutObject's RDMA_READ (dev-only); `None` keeps the 501.
    direct_read: Option<std::sync::Arc<dyn nv_stx_transport::cuobject::DirectClientReader>>,
    /// S2.7: PutObject's put.admit gate; `None` is the zero-plugin host.
    gate: Option<std::sync::Arc<dyn nv_stx_extension_api::dispatch::HookDispatcher>>,
}

#[cfg(feature = "provider-cp-021")]
impl FrontInputs {
    /// The pipeline over the session's META and EXEC clients.
    fn into_pipeline(
        self,
        meta: meta::MetaClient,
        exec: pipeline::exec::ExecPool,
    ) -> pipeline::Pipeline {
        // WP-D0-11 PR-2b: instrumentation never stops serving: a spool that cannot be opened is a warning
        let meters = std::sync::Arc::new(pipeline::stage::LbMeters::default());
        #[cfg(feature = "bed-file-identity")]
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
        #[cfg(feature = "bed-file-identity")]
        let metering = self.metering.as_ref().and_then(|(m, dir)| {
            match pipeline::metering::LbMetering::open(*m, dir, Some(self.clock)) {
                Ok(lm) => {
                    let lm = std::sync::Arc::new(lm);
                    // S4.20: with metering.append, before the first cut, the appender over this pipeline's META
                    // client; off, owner ruling B1 (sealed, inspected, discarded)
                    if self.metering_append {
                        match tokio::runtime::Handle::try_current() {
                            Ok(handle) => {
                                let sink = pipeline::metering::append::MetaSink {
                                    meta: meta.clone(),
                                    endpoints: self.endpoints.clone(),
                                    config_generation: self.config_generation,
                                };
                                lm.attach(std::sync::Arc::new(sink), handle);
                            }
                            Err(_) => tracing::error!(
                                "lb metering: metering.append is on but no runtime is current; checkpoints are discarded"
                            ),
                        }
                    }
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
        // SEAM-25 INV-BIL-30: S4.21 5b-2b, XO ruling (d) of 17 November 2026 (lb metering un-gated in a product build,
        // fail closed until answered; the SEAM-25 owner ruling B2 text goes to the daily docs PR): the producer is the
        // one storage answers to C2 OwnMeterProducer, asked in the background; nothing is counted until then, and no
        // request waits on it. The S4.20 gate (XO, 17 November 2026, measure first): it appends (C2 method 7) only with
        // `metering.append` on, default on since the S4.20 A/B (XO ruling of 17 November 2026), exactly as the bed's;
        // off, its checkpoints are sealed, inspected and discarded (owner ruling B1)
        #[cfg(not(feature = "bed-file-identity"))]
        let metering = pipeline::metering::own::start(
            meta.clone(),
            self.endpoints.clone(),
            self.config_generation,
            Some(self.clock),
            std::path::PathBuf::from(pipeline::metering::own::PRODUCT_STATE_DIR),
            self.metering_append,
            pipeline::metering::own::Timing::PRODUCT,
        );
        pipeline::Pipeline {
            adapter: self.adapter,
            endpoints: self.endpoints,
            clock: Some(self.clock),
            meta,
            policy_cache: pipeline::authz::PolicyCache::default(),
            bucket_hints: pipeline::authz::BucketHints::default(),
            holder_hints: pipeline::holder_hint::HolderHints::default(),
            keys: signing::LbSigningKeyProvider::new(
                pipeline::authn::CacheOnly,
                pipeline::BoottimeClock,
            ),
            config_generation: self.config_generation,
            cluster: self.cluster,
            exec: Some(exec),
            direct: self.direct,
            direct_read: self.direct_read,
            gate: self.gate,
            stage: pipeline::stage::LbStage {
                meters,
                #[cfg(feature = "bed-file-identity")]
                _spool: spool,
            },
            #[cfg(feature = "bed-file-identity")]
            metering: pipeline::metering::MeterSlot::fixed(metering),
            #[cfg(not(feature = "bed-file-identity"))]
            metering,
            // S4.22 slice 1a: always on, in every build (SEAM-18 owner ruling, 16 November 2026)
            s3_metrics: std::sync::Arc::new(pipeline::s3_metrics::S3RequestMetrics::new()),
            warns: &pipeline::warn_gate::PRE_AUTH,
            // S1.16: SEAM-07 §3.3 "Signature failures per source"
            sig_fails: std::sync::Arc::new(pipeline::sig_budget::SigFailBudget::s3()),
            #[cfg(test)]
            probe: pipeline::Probe::default(),
        }
    }
}

/// What [`bed_front`] admits: the clock, the endpoint directory, the stage spool and the producer assignment with its
/// state directory.
#[cfg(all(feature = "provider-cp-021", feature = "bed-file-identity"))]
type BedFront = (
    pipeline::HeadClock,
    pipeline::EndpointDirectory,
    Option<std::path::PathBuf>,
    Option<(config::MeteringConfig, std::path::PathBuf)>,
);

/// The bed's head-time inputs: the bed clock (refused outside a dev trust domain, SEAM-06 OD-LK-25), the endpoint
/// directory file (SEAM-03 OD-MD-29) and the stage spool, each on a dev trust domain only.
#[cfg(all(feature = "provider-cp-021", feature = "bed-file-identity"))]
fn bed_front(
    cfg: &config::LbConfig,
    id: &admission::Identity,
    start: &Start,
) -> Result<BedFront, config::LbConfigError> {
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
    Ok((
        pipeline::HeadClock::Bed(clock),
        endpoints,
        stage_spool,
        metering,
    ))
}

/// A product build's head-time inputs (S1.23): the synchronised kernel clock (`SyncedClock`, SEAM-06 OD-LK-25
/// widened, q89 A) and the endpoint directory of `cfg`'s signed metadata catalog (S1.23 P11, `pipeline::catalog_door`)
/// under `bundle`, for the alias `covered` the endpoint certificate serves. No catalog, or a refused one, is an empty
/// directory (every `lb.s3` request answers 421), logged once by the door; never a 78.
#[cfg(all(feature = "provider-cp-021", not(feature = "bed-file-identity")))]
fn product_front(
    cfg: &config::LbConfig,
    id: &admission::Identity,
    start: &Start,
    (bundle, covered): ProductDoor<'_>,
) -> (pipeline::HeadClock, pipeline::EndpointDirectory) {
    let endpoints = pipeline::catalog_door::directory(cfg.catalog.as_ref(), bundle, covered);
    (
        pipeline::HeadClock::Synced(pipeline::SyncedClock::with_source(
            id.admission_ref.service.node,
            start.product.read,
        )),
        endpoints,
    )
}

/// The catalog door's inputs at a product start: the trust bundle `load_product` verified and the endpoint
/// certificate's alias.
#[cfg(all(feature = "provider-cp-021", not(feature = "bed-file-identity")))]
type ProductDoor<'a> = (&'a nv_stx_identity::trust::VerifiedTrustBundle, &'a str);

/// The head-time inputs (the bed's, or a product build's) and CP-021's adapter, for the lb admitted as `id`.
#[cfg(feature = "provider-cp-021")]
fn front_end_inputs(
    cfg: &config::LbConfig,
    id: &admission::Identity,
    start: &Start,
    #[cfg(not(feature = "bed-file-identity"))] door: ProductDoor<'_>,
) -> Result<FrontInputs, config::LbConfigError> {
    #[cfg(feature = "bed-file-identity")]
    let (clock, endpoints, stage_spool, metering) = bed_front(cfg, id, start)?;
    #[cfg(not(feature = "bed-file-identity"))]
    let (clock, endpoints) = product_front(cfg, id, start, door);
    let config_generation =
        core::num::NonZeroU64::new(cfg.generation).ok_or(config::field("generation", "is 0"))?;
    // SEAM-14 INV-AUZ-62: (WP-D0-17 task 1; S1.17, the same step on the bed and the product start) the linked CP-018
    // decides only for namespaces that select this exact release; with no `authz.cp018_provider` none is admitted, so
    // a namespace that selects a provider is 503
    #[cfg(feature = "provider-cp-018")]
    if let Some(release) = cfg.cp018_provider {
        if !pipeline::authz::admit_cp018(release) {
            return Err(config::field(
                "authz.cp018_provider",
                "another CP-018 release is admitted already",
            ));
        }
        tracing::info!(
            release = %release.release.to_text(),
            "authz: CP-018 admitted for namespaces selecting this release"
        );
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
        #[cfg(feature = "bed-file-identity")]
        stage_spool,
        #[cfg(feature = "bed-file-identity")]
        metering,
        metering_append: cfg.metering_append,
        clock,
        config_generation,
        cluster,
        direct,
        direct_read,
        gate: put_admit_gate(cfg)?,
    })
}

/// S2.7: PutObject's put.admit gate. A `dev-worker` build with a `[dev_worker]` table: the worker supervisor's gate over
/// that executable (local-development launch, never isolation evidence), whose launcher thread must start before
/// anything is served (exit 78 otherwise). Every other build or config: `None`, the zero-plugin host (the product
/// start of S1.23 included: `dev-worker` implies `bed-file-identity`).
#[cfg(feature = "provider-cp-021")]
#[allow(
    clippy::unnecessary_wraps,
    reason = "a build without dev-worker never refuses here"
)]
fn put_admit_gate(
    cfg: &config::LbConfig,
) -> Result<
    Option<std::sync::Arc<dyn nv_stx_extension_api::dispatch::HookDispatcher>>,
    config::LbConfigError,
> {
    #[cfg(feature = "dev-worker")]
    if let Some(w) = &cfg.dev_worker {
        let g = pipeline::put_admit::supervised_gate(w).map_err(|e| {
            tracing::error!(error = %e, exe = ?w.exe, "dev_worker: the worker supervisor did not start");
            config::field("dev_worker", "the worker supervisor did not start")
        })?;
        tracing::warn!(
            exe = ?w.exe,
            "dev_worker: PutObject runs put.admit on a supervised worker (local-development launch, never isolation \
             evidence)"
        );
        return Ok(Some(g));
    }
    #[cfg(not(feature = "dev-worker"))]
    let _ = cfg;
    Ok(None)
}

/// The adapter (with its cuObject flags) and the provider's writer and reader halves (RDMA R2, R3).
#[cfg(feature = "provider-cp-021")]
type CuObjectWiring = (
    nv_stx_cp_021_s3::adapter::Cp021Adapter,
    Option<std::sync::Arc<dyn nv_stx_transport::cuobject::DirectClientWriter>>,
    Option<std::sync::Arc<dyn nv_stx_transport::cuobject::DirectClientReader>>,
);

/// The adapter's cuObject flag and the provider it relays through (RDMA R2, dev-only): both only when the config's
/// `cuobject` table names a device, which opens before anything is served (a device that does not open is exit 78). A
/// product build has no such table (bed only), so its cuObject GET and PUT stay 501.
#[cfg(feature = "provider-cp-021")]
fn cuobject_provider(
    cfg: &config::LbConfig,
    adapter: nv_stx_cp_021_s3::adapter::Cp021Adapter,
) -> Result<CuObjectWiring, config::LbConfigError> {
    #[cfg(all(feature = "bed-file-identity", feature = "provider-cuobject-rdma"))]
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
    #[cfg(not(all(feature = "bed-file-identity", feature = "provider-cuobject-rdma")))]
    let _ = cfg;
    Ok((adapter, None, None))
}

/// WP-D3-17 L2b: the `STATUS=` line names the feed's advisories (never readiness reasons) beside "serving" or degraded,
/// and drops them when the feed recovers.
#[cfg(test)]
mod status_line {
    use super::status_text;
    use nv_stx_config::readiness::AdvisoryCode;
    use nv_stx_identity::revocation::watch::{
        FEED_STALE_ADVISORY, STALENESS_NOT_BELOW_LIFETIME_ADVISORY,
    };

    #[test]
    fn the_status_line_names_the_feed_advisories_and_drops_them_on_recovery() {
        assert_eq!(status_text(false, &[]), "serving");
        assert_eq!(
            status_text(false, &[FEED_STALE_ADVISORY]),
            "serving; advisories: revocation_feed_stale"
        );
        assert_eq!(
            status_text(
                true,
                &[FEED_STALE_ADVISORY, STALENESS_NOT_BELOW_LIFETIME_ADVISORY]
            ),
            "degraded: storage session down, lb.s3 answers 503 while it is re-established; advisories: \
             revocation_feed_stale, revocation_feed_staleness_not_below_admission_lifetime"
        );
        assert_eq!(
            status_text(false, &[AdvisoryCode::RevocationFeedUnconfigured]),
            "serving; advisories: revocation_feed_unconfigured"
        );
        assert_eq!(
            status_text(true, &[]),
            "degraded: storage session down, lb.s3 answers 503 while it is re-established"
        );
        // S4.17: what the agent reads back from this unit's StatusText is the advisories, in either state
        for (degraded, set) in [
            (false, vec![FEED_STALE_ADVISORY]),
            (
                true,
                vec![FEED_STALE_ADVISORY, STALENESS_NOT_BELOW_LIFETIME_ADVISORY],
            ),
            (false, vec![]),
        ] {
            assert_eq!(AdvisoryCode::from_status(&status_text(degraded, &set)), set);
        }
    }
}

/// WP-D3-17 L2b: every refreshed decision reaches the feed's lifetime check and then the supervisor, in order, and the
/// supervisor's receiver closes with the agent poll's.
#[cfg(all(test, feature = "provider-cp-021"))]
mod refresh_lifetime {
    use std::sync::{Arc, Mutex};

    use super::on_each_refresh;

    #[test]
    fn each_refresh_is_checked_then_passed_on_in_order() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let s = Arc::clone(&seen);
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            let mut out = on_each_refresh(rx, Some(move |n: &u32| s.lock().unwrap().push(*n)));
            for n in [7u32, 8, 9] {
                tx.send(n).await.unwrap();
                assert_eq!(out.recv().await, Some(n), "passed on unchanged, in order");
                assert_eq!(
                    seen.lock().unwrap().last(),
                    Some(&n),
                    "checked before it was passed on"
                );
            }
            drop(tx);
            assert_eq!(
                out.recv().await,
                None,
                "closes with the agent poll's channel"
            );
            assert_eq!(*seen.lock().unwrap(), vec![7, 8, 9]);
            // without a feed, the agent poll's receiver itself
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            let mut out = on_each_refresh(rx, None::<fn(&u32)>);
            tx.send(1u32).await.unwrap();
            assert_eq!(out.recv().await, Some(1));
        });
    }
}

/// The META-only sessions: how many beside a pool, and where a re-established session goes.
#[cfg(all(test, feature = "provider-cp-021"))]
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
