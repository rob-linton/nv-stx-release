//! `nv-stx-cp-020-rack-telemetry` provider process entry point (link-mode "process"; SEAM-16 §3.19.5, OD-EXT-36 (a)).
//!
//! The order is fixed, as in CP-023:
//! 1. adopt the socket units' two listeners, `nvpv` and `mgmt`, first, while this is the only thread (`listenfd`
//!    removes `LISTEN_PID` and `LISTEN_FDS` from the environment); a refusal, including a missing `mgmt` listener, is
//!    exit 69 with `EXT_PROVIDER_UNAVAILABLE` on stderr (CP-020 declares `nv-stx.mgmt-handler.v1`, so its
//!    `nv-stx-provider-mgmt@cp-020.socket` is required; SEAM-16 §3.19.5, SEAM-19 §3.5);
//! 2. read the environment the unit writes; a refusal is exit 78 naming the variable, never the value;
//! 3. draw the baseline's key and epoch (kept only in memory); a CSPRNG failure is exit 70;
//! 4. serve management sessions on `mgmt` (nv-stx-agent only, `nv-stx.mgmt-handler.v1` only) and `nvpv/1` sessions
//!    on `nvpv` (the hosting service only), each on its own thread, until the unit stops the process. A thread that
//!    cannot start, either loop panicking, or the management loop ending is exit 70 (`EX_SOFTWARE`, restarted by
//!    systemd): the provider never serves `nvpv` without its management socket.
//!
//! No tracing subscriber is installed: no provider main in this workspace installs one yet, so the accept loops'
//! `tracing` events go nowhere until one is added.
#![forbid(unsafe_code)]

use std::io::Write as _;
use std::os::unix::net::UnixListener;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use nv_stx_cp_020_rack_telemetry::baseline::BaselineConfig;
#[cfg(feature = "quic")]
use nv_stx_cp_020_rack_telemetry::fast;
use nv_stx_cp_020_rack_telemetry::provider::{self, LoopsEnded, ProviderConfig, ProviderState};
use nv_stx_provider_sdk::activation::ActivationError;

/// sysexits(3) `EX_UNAVAILABLE` (SEAM-19 §3.5, never restarted): the socket units' listeners were not adopted. Every
/// activation refusal is `EXT_PROVIDER_UNAVAILABLE` for the host.
const EX_UNAVAILABLE: u8 = nv_stx_runtime::exit::UNAVAILABLE;

/// sysexits(3) `EX_SOFTWARE`: the baseline key could not be drawn, or an accept loop did not start, panicked, or (the
/// management loop) ended.
const EX_INTERNAL: u8 = nv_stx_runtime::exit::INTERNAL;

/// One line on stderr, for the unit's journal. A failed write changes nothing: the exit status still says why.
fn report(line: std::fmt::Arguments<'_>) {
    let _ = writeln!(std::io::stderr(), "nv-stx-cp-020-rack-telemetry: {line}");
}

/// S4.21: the fast listener of [`fast::ENV_FAST_ADDR`] on its own thread. Unset: none. The value is `ip:port`, or a
/// bare IP address that takes the SEAM-12 §3.3 row's port ([`fast::listen_addr`]). A value that does not parse is
/// exit 78 (never restarted); a wildcard or port 0 is refused, and an address that cannot be bound, leave the
/// listener absent and the sessions route `ERR_FEATURE_DISABLED` (SEAM-12 §3.4: never a restart loop).
#[cfg(feature = "quic")]
fn fast_listener() -> Result<Option<Arc<fast::FastHub>>, u8> {
    let Ok(raw) = std::env::var(fast::ENV_FAST_ADDR) else {
        return Ok(None);
    };
    let addr = match fast::listen_addr(&raw) {
        Ok(a) => a,
        Err(e @ fast::AddrError::Unparsable) => {
            report(format_args!("{}: {e}", fast::ENV_FAST_ADDR));
            return Err(provider::EX_CONFIG);
        }
        Err(e) => {
            // SEAM-12 INV-NET-01: refused, never bound; the variable and the rule, never the value
            report(format_args!(
                "fast listener not bound: {}: {e}",
                fast::ENV_FAST_ADDR
            ));
            return Ok(None);
        }
    };
    let socket = match fast::server::bind(addr) {
        Ok(s) => s,
        Err(e) => {
            report(format_args!("fast listener not bound: {e}"));
            return Ok(None);
        }
    };
    let url = format!("https://{addr}{}", fast::URL_PATH);
    let hub = match fast::FastHub::start(
        url,
        Arc::new(fast::SystemClock::start()),
        Arc::new(fast::NoFastSource),
    ) {
        Ok(h) => Arc::new(h),
        Err(e) => {
            report(format_args!("{e}"));
            return Err(EX_INTERNAL);
        }
    };
    if let Err(e) = fast::server::spawn(socket, Arc::clone(&hub)) {
        report(format_args!("fast listener not started: {e}"));
        return Ok(None);
    }
    Ok(Some(hub))
}

fn main() -> ExitCode {
    // SEAM-16 INV-EXT-39: listeners that are not adopted serve nothing; the host sees EXT_PROVIDER_UNAVAILABLE
    let adopted =
        nv_stx_provider_sdk::activation::listeners(&[provider::FD_NAME, provider::MGMT_FD_NAME]);
    let [listener, mgmt_listener] = match adopted.map(<[UnixListener; 2]>::try_from) {
        Ok(Ok(pair)) => pair,
        // listeners() returns one listener per requested name or an error; anything else adopts nothing
        Ok(Err(_)) => {
            let e = ActivationError::FdCount;
            report(format_args!("{}: {e}", e.code_name()));
            return ExitCode::from(EX_UNAVAILABLE);
        }
        Err(e) => {
            report(format_args!("{}: {e}", e.code_name()));
            return ExitCode::from(EX_UNAVAILABLE);
        }
    };
    let cfg = match ProviderConfig::from_env(|k| std::env::var(k).ok()) {
        Ok(cfg) => cfg,
        Err(e) => {
            // the error's text is the variable and the reason, never the value
            report(format_args!("{e}"));
            return ExitCode::from(e.exit_code());
        }
    };
    let state = match ProviderState::start(BaselineConfig::default()) {
        Ok(s) => s,
        Err(e) => {
            report(format_args!("{e}"));
            return ExitCode::from(EX_INTERNAL);
        }
    };
    // S4.21: the 30 Hz fast listener, when the build has the QUIC stack and the unit names an address
    #[cfg(feature = "quic")]
    let state = match fast_listener() {
        Ok(Some(hub)) => state.with_fast(hub),
        Ok(None) => state,
        Err(code) => return ExitCode::from(code),
    };
    let state: provider::SharedState = Arc::new(std::sync::Mutex::new(state));
    // nothing sets the flag: the unit stops the process with a signal
    let stop = Arc::new(AtomicBool::new(false));
    let (mgmt_cfg, mgmt_stop, mgmt_state) = (cfg.clone(), Arc::clone(&stop), Arc::clone(&state));
    // S4.21: both sessions share the one baseline: nvpv feeds it, the management session's racks snapshot reads it
    let ended = provider::supervise_loops(
        move || {
            provider::serve_listener_shared(&listener, &cfg, &state, &stop);
        },
        move || {
            provider::serve_mgmt_listener_with(&mgmt_listener, &mgmt_cfg, &mgmt_state, &mgmt_stop);
        },
    );
    match ended {
        LoopsEnded::NvpvStopped => ExitCode::SUCCESS,
        // a management loop that ends or panics takes the process down, so systemd restarts it with both listeners
        LoopsEnded::Failed(why) => {
            report(format_args!("ERR_INTERNAL: {why}"));
            ExitCode::from(EX_INTERNAL)
        }
    }
}
