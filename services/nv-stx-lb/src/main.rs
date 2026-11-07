//! `nv-stx-lb`: the lb service binary in the split profile (B5: the service is the `nv_stx_lb` library).
#![forbid(unsafe_code)]

// The exit status is returned from `main`, so destructors run (no `std::process::exit`, which the workspace denies:
// services exit through nv-stx-runtime, which has no exit API yet).
fn main() -> std::process::ExitCode {
    std::process::ExitCode::from(nv_stx_lb::run_main(
        std::env::args_os().skip(1),
        nv_stx_lb::Host::default(),
    ))
}
