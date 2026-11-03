//! `bed-seed-credential`: writes one real S3 credential (`0x08` + `0x45`) for the dev bed and emits its bed-source
//! fragment (the XO's Q1 (b) ruling; SEAM-03 0.21 OD-MD-29). Bed tooling, built only with `bed-config-source`, never
//! packaged (SEAM-01 INV-WS-50). See `seed.rs`.
#![forbid(unsafe_code)]

mod seed;

fn main() -> std::process::ExitCode {
    let code = seed::run(
        std::env::args_os().skip(1),
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    );
    // the codes are 0, 1 and 2 (seed.rs); anything else would be a defect, reported as refused
    std::process::ExitCode::from(u8::try_from(code).unwrap_or(1))
}
