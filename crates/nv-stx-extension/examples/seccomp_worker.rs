//! Development fixture for the sandbox tests (SEAM-16 0.3 §3.21, design note §3.5 step 3): the `rust-multi-hook`
//! template's two hooks (and `list.admit`, which echoes the binding's settings) on the real SDK worker loop
//! (`nv_stx_plugin_sdk::run`, what `plugin!` generates), so the production seccomp allowlist is derived from, and
//! tested against, the real runtime. It is an example target: built by `cargo test`, never packaged or shipped.
//!
//! `argv[0]` selects the mode:
//! - `forbidden`: one syscall outside the allowlist (`socket`, through `UdpSocket::bind`) before serving;
//! - `panic`: `put.admit` panics (the SDK's abort hook ends the process);
//! - `spin`: `put.admit` busy-waits 3 s before answering (a slow gate for the F82 deadline and kill tests; it spins on
//!   `Instant`, which the vDSO serves, because a sleep syscall is outside the allowlist);
//! - `forbidden-hook`: `put.admit` makes the forbidden `socket` call while its invocation is in flight;
//! - `listen`: tries to open a TCP listener (`TcpListener::bind`, so `socket`, `bind`, `listen`) before serving,
//!   the CT-EXT-54 case "no plugin can open a listener";
//! - anything else: the normal worker.
//!
//! In every mode, `put.admit` busy-waits for the number of microseconds in the `m4-spin-us` user-metadata entry, if
//! there is one: the injected gate delay of the M4 harness's falsification arm (`gate_overhead`).
#![forbid(unsafe_code)]
#![allow(clippy::panic)] // the `panic` mode is the fixture's purpose; SEAM-01 §3.11 allows panics in test code

use std::process::ExitCode;

use nv_stx_plugin_sdk::prelude::*;

fn mode() -> Option<std::ffi::OsString> {
    std::env::args_os().next()
}

#[hook("put.admit")]
fn require_dataset_id(ctx: &MetadataContext) -> Decision {
    let mode = mode();
    if mode.as_deref() == Some("panic".as_ref()) {
        panic!("seccomp_worker fixture: panic mode");
    }
    if mode.as_deref() == Some("spin".as_ref()) {
        let t0 = std::time::Instant::now();
        while t0.elapsed() < std::time::Duration::from_secs(3) {
            std::hint::spin_loop();
        }
    }
    if mode.as_deref() == Some("forbidden-hook".as_ref()) {
        let _ = std::net::UdpSocket::bind("127.0.0.1:0");
    }
    // the M4 harness's falsification knob (`gate_overhead`, design note §5.3): busy-wait this many microseconds
    if let Some(us) = ctx
        .user_metadata("m4-spin-us")
        .and_then(|v| v.parse::<u64>().ok())
    {
        let t0 = std::time::Instant::now();
        while t0.elapsed() < std::time::Duration::from_micros(us) {
            std::hint::spin_loop();
        }
    }
    match ctx.user_metadata("dataset-id") {
        Some(id) if !id.is_empty() => Decision::Continue,
        _ => Decision::deny("dataset-id metadata is required"),
    }
}

#[hook("head.admit")]
fn allow_head(_ctx: &MetadataContext) -> Decision {
    Decision::Continue
}

/// WP-D2-02 slice 4: denies with the binding's settings as its reason, so a test sees exactly what reached the worker.
#[hook("list.admit")]
fn echo_config(ctx: &MetadataContext) -> Decision {
    Decision::deny(ctx.config_json())
}

fn main() -> ExitCode {
    if mode().as_deref() == Some("forbidden".as_ref()) {
        // the result does not matter: under the production allowlist the process never returns from `socket`
        let _ = std::net::UdpSocket::bind("127.0.0.1:0");
    }
    if mode().as_deref() == Some("listen".as_ref()) {
        // CT-EXT-54: under the production allowlist the process is killed at `socket`; if a listener ever opened, the
        // worker would still go on to serve, and the test's DENY half would fail
        let _listener = std::net::TcpListener::bind("127.0.0.1:0");
    }
    nv_stx_plugin_sdk::run(
        "seccomp-worker",
        &[
            require_dataset_id::ENTRY,
            allow_head::ENTRY,
            echo_config::ENTRY,
        ],
    )
}
