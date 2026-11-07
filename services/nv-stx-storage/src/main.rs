//! `nv-stx-storage`: the storage service binary in the split profile (B5: the service is the `nv_stx_storage` library).
#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    std::process::ExitCode::from(nv_stx_storage::run_main(
        std::env::args_os().skip(1),
        nv_stx_storage::Host::default(),
    ))
}
