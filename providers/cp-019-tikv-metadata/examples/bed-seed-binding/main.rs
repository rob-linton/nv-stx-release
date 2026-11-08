//! `bed-seed-binding`: writes a bucket's first PluginBinding `0x80` (generation 1, `Enabled` and `Active`) with its
//! binding-set head row into a bucket `bed-seed-bucket` already wrote (WP-D1-07 task 3 (2b); SEAM-03 §3.6.11
//! R22/R23). Bed tooling, built only with `bed-config-source`, never packaged (SEAM-01 INV-WS-50). See `seed.rs`.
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
