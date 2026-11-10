//! `bed-seed-time-policy`: writes the bed's TimePolicy `0x0F` (SEAM-06 §3.15.2), the sources storage's time sampler
//! qualifies against (TrustedTime T2; design note §4: "for the bed only, the launcher seeds the policy (two NTS
//! sources)"). Bed tooling, built only with `bed-config-source`, never packaged (SEAM-01 INV-WS-50). See `seed.rs`.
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
