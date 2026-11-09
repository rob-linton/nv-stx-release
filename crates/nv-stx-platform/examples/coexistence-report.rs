//! The coexistence report v1 for one card (SEAM-26 §3.10; WP-M0-04 task 7): reads a `CoexistenceInput` JSON file and
//! prints the report (`schemas/records/nvp/coexistence-report.v1.schema.json`) on stdout. Exit 0 Fits, 1 Unfit,
//! 2 Inconclusive, 64 a usage or input error.
//!
//!     cargo run -p nv-stx-platform --example coexistence-report -- \
//!         schemas/records/nvp/fixtures/coexistence-report/v1/fsp01-baseline.input.json

#![allow(clippy::print_stdout, clippy::print_stderr)] // a tool: the report is its stdout (workspace lints, tools allow)

use nv_stx_platform::baseline::{CoexistenceInput, FitVerdict, assess};
use std::process::ExitCode;

fn main() -> ExitCode {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: coexistence-report INPUT.json");
        return ExitCode::from(64);
    };
    let input: CoexistenceInput = match std::fs::read_to_string(&path)
        .map_err(|e| e.to_string())
        .and_then(|t| serde_json::from_str(&t).map_err(|e| e.to_string()))
    {
        Ok(i) => i,
        Err(e) => {
            eprintln!("coexistence-report: {path}: {e}");
            return ExitCode::from(64);
        }
    };
    match assess(input) {
        Ok(r) => {
            match serde_json::to_string_pretty(&r) {
                Ok(s) => println!("{s}"),
                Err(e) => {
                    eprintln!("coexistence-report: {e}");
                    return ExitCode::from(64);
                }
            }
            ExitCode::from(match r.verdict {
                FitVerdict::Fits => 0,
                FitVerdict::Unfit { .. } => 1,
                FitVerdict::Inconclusive { .. } => 2,
            })
        }
        Err(e) => {
            eprintln!("coexistence-report: invalid input: {e}");
            ExitCode::from(64)
        }
    }
}
