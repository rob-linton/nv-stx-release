//! `bed-seed-bucket`: writes one real bucket for the dev bed (its catalog entry `0x02`, record `0x03`, `S` bucket
//! policy stripes and owner-only policy document `0x06`) into a namespace `bed-seed-credential` already wrote (D36
//! P5-3d Q9 PR-1; SEAM-03 OD-MD-29). Bed tooling, built only with `bed-config-source`, never packaged (SEAM-01
//! INV-WS-50). See `seed.rs`.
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
