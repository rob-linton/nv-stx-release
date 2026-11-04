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

/// SEAM-19 L553 exit codes.
const EXIT_OK: u8 = 0;
/// Usage error (no `--config`, an extra argument): never restarted.
const EXIT_USAGE: u8 = 64;
/// Configuration invalid: never restarted (`RestartPreventExitStatus=64 69 78`).
const EXIT_CONFIG: u8 = 78;

// The exit status is returned from `main`, so destructors run (no `std::process::exit`, which the workspace denies:
// services exit through nv-stx-runtime, which has no exit API yet).
fn main() -> std::process::ExitCode {
    std::process::ExitCode::from(run(std::env::args_os().skip(1)))
}

/// The lb's start, from its arguments (SEAM-19 §3.2: `nv-stx-lb --config <path>`, nothing else).
///
/// P5-3a validates the configuration and stops. The storage session, the `lb.s3` listener and the sd_notify
/// `READY=1` follow in P5-3c/d. A refusal is a `tracing::error!` event naming the rule and the key path (SEAM-18
/// owns the subscriber; until it is installed the event is not written anywhere, and the exit status alone carries
/// the outcome). The configuration holds paths and addresses only, never a secret (SEAM-08 INV-RPC-19).
fn run(args: impl IntoIterator<Item = std::ffi::OsString>) -> u8 {
    let mut args = args.into_iter();
    let path = match (args.next(), args.next(), args.next()) {
        (Some(flag), Some(path), None) if flag == "--config" => std::path::PathBuf::from(path),
        _ => {
            tracing::error!(rule = "usage", "nv-stx-lb takes exactly `--config <path>`");
            return EXIT_USAGE;
        }
    };
    match config::load(&path).and_then(|cfg| loaded(&cfg).map(|()| cfg)) {
        Ok(cfg) => {
            tracing::info!(
                generation = cfg.generation,
                frontend = ?cfg.frontend.addresses,
                interface = cfg.frontend.interface.as_str(),
                lb_s3_port = ?cfg.lb_s3.port,
                storage_rpc = %cfg.storage_rpc_socket().display(),
                storage_payload = %cfg.storage_payload_socket().display(),
                "configuration valid"
            );
            #[cfg(feature = "bed-file-identity")]
            tracing::info!(identity = ?cfg.identity, "bed file identity (paths only)");
            EXIT_OK
        }
        Err(e) => {
            // SEAM-19 INV-DEP-30: exit 78 is never restarted and never looks ready
            tracing::error!(rule = e.rule(), error = %e, "configuration refused");
            EXIT_CONFIG
        }
    }
}

/// The load-time checks after the configuration parses. A bed build verifies its admission files (SEAM-13 §3.15a)
/// before anything binds or sends a HELLO; a production build has none.
#[cfg(feature = "bed-file-identity")]
fn loaded(cfg: &config::LbConfig) -> Result<(), config::LbConfigError> {
    let now_ms = admission::system_now_ms()?;
    let id = admission::load(&cfg.identity, config::process_uids, now_ms)?;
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
    Ok(())
}

#[cfg(not(feature = "bed-file-identity"))]
fn loaded(_cfg: &config::LbConfig) -> Result<(), config::LbConfigError> {
    Ok(())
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
