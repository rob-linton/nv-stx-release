//! SEAM-18 `nvstx_transport_registered_bytes{service,pool}` (SEAM-09 §3.17; S5.10 task 3, buffer retirement):
//! storage's payload pool bytes (`nv_stx_transport::registered::PROCESS`: the kernel broker's heap pools as `host`, the
//! relay pools adopted from the lb's sessions as `relay`), checked every [`EVERY`] and written as one log line per pool
//! when a value changed, and once at start with the idle value. An lb restart or crash closes its sessions; the `relay`
//! line back at its idle value, once the last lease on those slots is released, shows their pools retired.

use std::time::Duration;

use nv_stx_transport::registered::{Changes, PROCESS};

/// How often the gauge is read (a line is written only on a change).
pub(crate) const EVERY: Duration = Duration::from_secs(1);

/// The lines' tracing target.
pub(crate) const TARGET: &str = "nvstx.transport.registered";

// CT-TEL-20: the gauge field these lines log is a registered metric; removing or renaming its row fails this build
const _: () = assert!(nv_stx_telemetry::metric::const_str_eq(
    nv_stx_telemetry::metric::metrics::TRANSPORT_REGISTERED_BYTES.name,
    "nvstx_transport_registered_bytes"
));

/// Starts the thread that writes the gauge on change for the life of the process. A thread that cannot be started is
/// logged and storage serves on.
pub(crate) fn spawn() {
    let started = std::thread::Builder::new()
        .name("st-registered-bytes".to_owned())
        .spawn(|| {
            let mut changes = Changes::default();
            loop {
                if let Some(now) = changes.next(&PROCESS) {
                    for (pool, bytes) in now {
                        tracing::info!(
                            target: TARGET,
                            nvstx_transport_registered_bytes = bytes,
                            service = "storage",
                            pool = pool.label(),
                            "payload pool registered bytes"
                        );
                    }
                }
                std::thread::sleep(EVERY);
            }
        });
    if let Err(e) = started {
        tracing::warn!(error = %e, "the registered-bytes gauge thread cannot be started");
    }
}
