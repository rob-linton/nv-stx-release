//! Service process exit statuses (SEAM-19 §3.5: 0, 64 usage, 69 platform unsupported, 70 internal, 75 temporary,
//! 78 configuration invalid). These are process statuses for the supervisor, not the SEAM-20 §3.26 CLI exit table.
//!
//! The unit files carry `RestartPreventExitStatus=64 69 78`: a usage error, an unsupported platform and an invalid
//! configuration stay failed and never become a restart loop (SEAM-19 INV-DEP-30). Every service main takes its
//! statuses from here, so there is one definition. One status is not a main's: 150, a native (CP-015) fail-stop, is
//! `nv_stx_nvidia::FAIL_STOP_EXIT_STATUS` (S0.9 task 5), which this crate cannot link; it is always restarted.

/// A clean stop (after `STOPPING=1`).
pub const OK: u8 = 0;
/// sysexits `EX_USAGE`: the command line is not one the service accepts. Never restarted (INV-DEP-30).
pub const USAGE: u8 = 64;
/// sysexits `EX_UNAVAILABLE`: the platform is not a qualified one (§6 `DEP_PLATFORM_UNSUPPORTED`). Never restarted.
pub const UNAVAILABLE: u8 = 69;
/// sysexits `EX_SOFTWARE`: an internal error; the supervisor may restart the unit.
pub const INTERNAL: u8 = 70;
/// sysexits `EX_TEMPFAIL`: a temporary failure; the supervisor may restart the unit.
pub const TEMPORARY: u8 = 75;
/// sysexits `EX_CONFIG`: the configuration is invalid. Never restarted (§3.12 step 2, INV-DEP-30).
pub const CONFIG: u8 = 78;

/// The statuses the supervisor never restarts (`RestartPreventExitStatus=`, SEAM-19 INV-DEP-30).
pub const NEVER_RESTARTED: [u8; 3] = [USAGE, UNAVAILABLE, CONFIG];

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test module; SEAM-01 §3.11

    use super::*;

    /// The sorted `RestartPreventExitStatus=` of the shipped unit `rel` (relative to `packaging/`).
    fn restart_prevented(rel: &str) -> Vec<u8> {
        let unit = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../packaging")
                .join(rel),
        )
        .unwrap_or_else(|e| panic!("harness: {rel} is not readable (NO DATA): {e}"));
        let line = unit
            .lines()
            .find_map(|l| l.trim().strip_prefix("RestartPreventExitStatus="))
            .unwrap_or_else(|| panic!("harness: no RestartPreventExitStatus= in {rel} (NO DATA)"));
        let mut listed: Vec<u8> = line
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        listed.sort_unstable();
        listed
    }

    /// SEAM-19 §3.5 and INV-DEP-30 (CT-DEP-28's unit half): the six statuses and their values, and the never-restarted
    /// set equals the agent unit's and the console unit's `RestartPreventExitStatus=` (an independent oracle: the
    /// shipped unit text).
    #[test]
    fn ct_dep_28_exit_statuses_match_the_units_restart_prevention() {
        assert_eq!(
            [OK, USAGE, UNAVAILABLE, INTERNAL, TEMPORARY, CONFIG],
            [0, 64, 69, 70, 75, 78]
        );
        assert_eq!(
            restart_prevented("core/systemd/nv-stx-agent.service"),
            NEVER_RESTARTED
        );
        assert_eq!(
            restart_prevented("console/systemd/nv-stx-console.service"),
            NEVER_RESTARTED
        );
    }
}
