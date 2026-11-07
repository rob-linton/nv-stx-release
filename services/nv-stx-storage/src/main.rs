//! `nv-stx-storage`: the storage service binary in the split profile (B5: the service is the `nv_stx_storage` library).
#![forbid(unsafe_code)]

/// Internal error (the library's `EXIT_INTERNAL`).
const EXIT_INTERNAL: u8 = 70;

fn main() -> std::process::ExitCode {
    // SEAM-01 INV-WS-52: in this target's own sources, where `xtask dist`'s audit looks
    if !nv_stx_storage::install_crypto_provider() {
        return std::process::ExitCode::from(EXIT_INTERNAL);
    }
    std::process::ExitCode::from(nv_stx_storage::run_main(
        std::env::args_os().skip(1),
        nv_stx_storage::Host::default(),
    ))
}
