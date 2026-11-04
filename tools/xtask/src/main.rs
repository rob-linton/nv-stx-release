//! `cargo xtask` entry point (SEAM-01 §3.21). See `lib.rs`.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a CLI tool (SEAM-01 §3.11)

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match xtask::run(&args) {
        Ok(true) => std::process::ExitCode::SUCCESS,
        Ok(false) => std::process::ExitCode::FAILURE,
        Err(e) => {
            eprintln!("xtask: error: {e:#}");
            // 3: bad input (a typed BadInput, seam-stamp/seam-changelog); 4: cannot verify (NO DATA); else 2
            std::process::ExitCode::from(xtask::seam_stamp::exit_code(&e))
        }
    }
}
