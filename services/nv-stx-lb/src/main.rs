//! `nv-stx-lb`: nv-stx-lb service binary (skeleton); first-party edges per SEAM-01 §3.6.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! Bodies arrive with the work packages that own this crate.
#![forbid(unsafe_code)]

// D36 D7: the SEAM-07 §3.6.4 SigningKeyProvider; the lb pipeline (WP-D0-16 P5-3) wires it into CP-021
#[allow(
    dead_code,
    reason = "constructed by the lb pipeline in WP-D0-16 P5-3; unit-tested here"
)]
mod signing;

// WP-D0-16 P5-3a: the lb's SEAM-19 §3.10 effective configuration (`nv-stx.lb-config.v1`)
mod config;

// WP-D0-16 P5-3c-1: the bed admission files, checked at load (SEAM-13 §3.15a); bed builds only (INV-ID-56)
#[cfg(feature = "bed-file-identity")]
mod admission;

// WP-D0-16 P5-3c-2: the nvrpc/1 client session to storage (SEAM-08 §3.6); bed builds only (XO D-R3)
#[cfg(feature = "bed-file-identity")]
mod session;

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

// The exit status is returned from `main`, so destructors run (no `std::process::exit`, which the workspace denies:
// services exit through nv-stx-runtime, which has no exit API yet).
fn main() -> std::process::ExitCode {
    std::process::ExitCode::from(run(std::env::args_os().skip(1)))
}

/// What the start may vary: the product uses [`Start::default`]; tests shorten the session's start budget.
#[derive(Clone, Copy, Default)]
struct Start {
    #[cfg(feature = "bed-file-identity")]
    session: session::StartParams,
}

/// The lb's start, from its arguments (SEAM-19 §3.2: `nv-stx-lb --config <path>`, nothing else).
fn run(args: impl IntoIterator<Item = std::ffi::OsString>) -> u8 {
    run_with(args, &Start::default())
}

/// [`run`] with `start`.
///
/// The configuration is validated (exit 64 or 78), then the storage session starts ([`start_client`]). The `lb.s3`
/// listener and sd_notify `READY=1` follow in P5-3d-0. A refusal is a `tracing::error!` event naming the rule (SEAM-18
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
    tracing::error!(
        rule = "DEP_CONFIG_INVALID",
        "a production build has no service identity to dial storage with (XO D-R3); the storage client is not started"
    );
    EXIT_CONFIG
}

/// The bed build: the admission files (SEAM-13 §3.15a, exit 78), the session's inputs (exit 78), then the session
/// itself on the service runtime (plan §0: exit 75 for no or lost session, 70 for any other start failure, 0 on a stop
/// signal).
#[cfg(feature = "bed-file-identity")]
fn start_client(cfg: &config::LbConfig, start: &Start) -> u8 {
    let id = match loaded(cfg, start.session.uids) {
        Ok(id) => id,
        Err(e) => return config_refused(&e),
    };
    let inputs = match session::Inputs::load(cfg) {
        Ok(i) => i,
        Err(e) => return config_refused(&e),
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
        let established = tokio::select! {
            r = session::establish(&id, &inputs, &start.session) => r,
            () = stopped(&mut signals) => {
                tracing::info!("stop signal before the storage session formed");
                return EXIT_OK;
            }
        };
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
        match session::hold(ready, stopped(&mut signals)).await {
            session::Held::Stopped => {
                tracing::info!("stop signal: GOAWAY sent, storage session closed");
                EXIT_OK
            }
            session::Held::Lost(e) => {
                e.log("ready");
                e.exit_code()
            }
        }
    })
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
) -> Result<admission::BedIdentity, config::LbConfigError> {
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
