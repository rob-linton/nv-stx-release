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

fn main() {}

/// CT-FFI-11 (SEAM-10 §10, unit half, generic host): with or without CP-015 built in, this process maps no shim or
/// vendor library, locks no memory and holds no device context. CP-015 is never activated here, so its being linked
/// must change nothing. The test binary links this crate's graph with the same features.
#[cfg(all(test, target_os = "linux"))]
mod ct_ffi_11 {
    use nv_stx_testkit::native_absence::observe_self;

    #[test]
    fn ct_ffi_11_idle_lb_loads_no_native_code() {
        super::main();
        let o = observe_self().unwrap();
        assert!(
            o.harness_healthy(),
            "harness: NO DATA, /proc/self unreadable: {o:?}"
        );
        assert!(o.is_clean(), "idle lb holds native state: {o:?}");
    }
}
