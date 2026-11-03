//! WP-D0-04 S2: the service runtime builder and the stop signals (SEAM-19 §3.13; SEAM-01 §3.13).
//! Only this file sends signals, from one `#[test]`, to its own process; the handlers are registered before any
//! signal is sent, and a SIGHUP round trip proves it before a stop signal goes out (a failed round trip is a
//! "harness:" failure, NO DATA, not a product result).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::num::NonZeroUsize;
use std::time::Duration;

use nv_stx_runtime::service::{
    RuntimeError, RuntimeSpec, ShutdownSignals, SignalEvent, StopSignal, build_runtime,
};

/// PRESERVE: the spec's worker count and thread name reach the runtime.
#[test]
fn runtime_builder_honours_worker_count_and_thread_name() {
    let spec = RuntimeSpec::new("nvstx-t").with_worker_threads(NonZeroUsize::new(2).unwrap());
    let rt = build_runtime(&spec).unwrap();
    assert_eq!(rt.handle().metrics().num_workers(), 2);
    let name = rt.block_on(async {
        tokio::spawn(async { std::thread::current().name().map(str::to_owned) })
            .await
            .unwrap()
    });
    assert_eq!(name.as_deref(), Some("nvstx-t-rt"));
    // the default spec builds too, with tokio's default worker count (at least one)
    let rt = build_runtime(&RuntimeSpec::new("nvstx-d")).unwrap();
    assert!(rt.handle().metrics().num_workers() >= 1);
}

/// DENY: installing signals outside a runtime is an error, not a panic.
#[test]
fn signals_outside_a_runtime_are_refused() {
    assert!(matches!(
        ShutdownSignals::install(),
        Err(RuntimeError::NoRuntime)
    ));
}

fn send(sig: &str) {
    let status = std::process::Command::new("kill")
        .args([sig, &std::process::id().to_string()])
        .status()
        .unwrap_or_else(|e| panic!("harness: cannot run kill: {e}"));
    assert!(status.success(), "harness: kill {sig} exited {status}");
}

async fn next_within(s: &mut ShutdownSignals, what: &str) -> Option<SignalEvent> {
    tokio::time::timeout(Duration::from_secs(2), s.next())
        .await
        .unwrap_or_else(|_| panic!("{what} was not observed within 2 s"))
}

/// PRESERVE: SIGTERM and SIGINT are stops, SIGHUP is a reload, and the process survives each.
/// DENY: no event without a signal, and SIGHUP is never a stop.
#[test]
fn stop_and_reload_signals() {
    let rt = build_runtime(&RuntimeSpec::new("nvstx-sig")).unwrap();
    rt.block_on(async {
        let mut s = ShutdownSignals::install().unwrap();
        // DENY: nothing is reported without a signal
        assert!(
            tokio::time::timeout(Duration::from_millis(50), s.next())
                .await
                .is_err(),
            "an event was reported without a signal"
        );
        // harness handshake, which is also the SIGHUP case: the registration is live before a stop signal is sent
        send("-HUP");
        let hup = tokio::time::timeout(Duration::from_secs(2), s.next())
            .await
            .unwrap_or_else(|_| panic!("harness: SIGHUP not observed; NO DATA"));
        assert_eq!(
            hup,
            Some(SignalEvent::Reload),
            "SIGHUP must be a reload, never a stop"
        );
        send("-TERM");
        assert_eq!(
            next_within(&mut s, "SIGTERM").await,
            Some(SignalEvent::Stop(StopSignal::Terminate))
        );
        send("-INT");
        assert_eq!(
            next_within(&mut s, "SIGINT").await,
            Some(SignalEvent::Stop(StopSignal::Interrupt))
        );
    });
    // the process is still alive here: none of the three took its default action
}
