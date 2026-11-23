//! Storage's open-file limit (operator order, Rob, 19 November 2026: "artificially throttling because of a file handle
//! limit is crazy"). At start the soft `RLIMIT_NOFILE` is raised to the hard limit, as the lb does (S6.29); a limit
//! still below [`NEED`] is logged at error naming the unit and both figures. Never a refused start and never a throttle:
//! the limit is a capacity, and CP-014 absorbs a residual EMFILE inside the call (its idle lanes closed, the open retried).
//!
//! [`NEED`] is derived (S5.6-3a-R1, the XO's addition to nv-stx8's session-budget ruling: the fd budget counts every
//! session slot) as the sum of:
//!
//! - [`REQUEST_FDS`], the request path, from the measured need: a c32 load (32 concurrent 4+2 PUTs, then 32 concurrent
//!   GETs, on a six-pool bed) peaks at 49 open descriptors in the whole test process, 34 above the bed at rest, about
//!   one per request in flight (CP-014 holds three per open lane and one, or two in the `direct` read mode, per read for
//!   the call). 65,536 leaves more than a thousandfold headroom over that load;
//! - [`LB_SESSION_FDS`], the lb pool at its largest (56, a big generic host) times 2: the session's socket and the
//!   relay-pool descriptor a `rpc.sock` session may hold (bit 19);
//! - [`PEER_SESSION_FDS`], the C4 peer budget at its cap (16) times 1: the `storage.rpc` TCP socket;
//! - [`OTHER_FDS`], a reserve for the rest (the two listeners, the supervisor, broker and agent sockets, the metadata
//!   client's connections, log and state files): a reserve, not a measurement.
//!
//! 66,688 in all, a quarter of the unit's `LimitNOFILE` (262,144) with room; the opt-in preset
//! `dev-combined-bf3-b3220@3` caps storage at 69,632 (`dev-combined-bf3-b3220@2`'s 65,536 is below the sum), as does the
//! generic evidence preset `dev-generic-c7i-16xlarge@4` (its `@3`'s 65,536 is below the sum).

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

/// The unit whose `LimitNOFILE` sets the hard limit storage runs under.
pub(crate) const UNIT: &str = "nv-stx-storage.service";

/// The request path's descriptors (module docs).
pub(crate) const REQUEST_FDS: u64 = 65_536;
/// The lb pool's descriptors: the largest pool ([`crate::acceptor::max_sessions_for`] a big generic host), 2 each.
pub(crate) const LB_SESSION_FDS: u64 = 2 * crate::acceptor::max_sessions_for(true) as u64;
/// The C4 peer budget's descriptors: [`crate::acceptor::session_budget::MAX_PEER_SESSIONS`], 1 each.
pub(crate) const PEER_SESSION_FDS: u64 = crate::acceptor::session_budget::MAX_PEER_SESSIONS as u64;
/// The reserve for every other descriptor (module docs).
pub(crate) const OTHER_FDS: u64 = 1_024;
/// The open descriptors storage is sized for: the sum (module docs).
pub(crate) const NEED: u64 = REQUEST_FDS + LB_SESSION_FDS + PEER_SESSION_FDS + OTHER_FDS;

/// Raises the soft `RLIMIT_NOFILE` to the hard limit, logs both, and logs at error when the soft limit in force is below
/// [`NEED`]. Returns the soft limit in force (`None`: unlimited).
pub(crate) fn raise_and_check() -> Option<u64> {
    let before = getrlimit(Resource::Nofile);
    if before.current != before.maximum
        && let Err(error) = setrlimit(
            Resource::Nofile,
            Rlimit {
                current: before.maximum,
                maximum: before.maximum,
            },
        )
    {
        tracing::warn!(
            soft = ?before.current,
            hard = ?before.maximum,
            %error,
            "storage: raising the soft open-file limit to the hard limit failed; the start goes on"
        );
    }
    let after = getrlimit(Resource::Nofile);
    tracing::info!(
        soft_before = ?before.current,
        soft_after = ?after.current,
        hard = ?after.maximum,
        need = NEED,
        "storage: the soft open-file limit is the hard limit"
    );
    if let Err(why) = check(after.current, NEED, UNIT) {
        tracing::error!(soft = ?after.current, need = NEED, unit = UNIT, "{why}");
    }
    after.current
}

/// The start's verdict on the soft limit `soft` (`None`: unlimited) against `need`: the error to log, naming `unit` and
/// both figures, when it is below.
pub(crate) fn check(soft: Option<u64>, need: u64, unit: &str) -> Result<(), String> {
    match soft {
        Some(s) if s < need => Err(format!(
            "storage: the open-file limit is {s}, below the {need} storage is sized for; raise LimitNOFILE in {unit} \
             (the limit is a capacity: storage serves on, and an fd it cannot open is an internal error, never a throttle)"
        )),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DENY: a limit below the need is reported, naming the unit and both figures. ALLOW: at or above the need, or
    /// unlimited, nothing is reported.
    #[test]
    fn the_start_reports_an_open_file_limit_below_the_need() {
        let low = check(Some(1024), NEED, UNIT).unwrap_err();
        for part in ["1024", "66688", "nv-stx-storage.service", "LimitNOFILE"] {
            assert!(low.contains(part), "{part} in {low}");
        }
        assert_eq!(check(Some(NEED), NEED, UNIT), Ok(()));
        assert_eq!(check(Some(262_144), NEED, UNIT), Ok(()));
        assert_eq!(check(None, NEED, UNIT), Ok(()));
    }

    /// The `LimitNOFILE` the preset `id`, as shipped, gives storage (plain JSON, read as shipped: the independent oracle).
    fn shipped_storage_cap(id: &str) -> u64 {
        let path = format!(
            "{}/../../packaging/core/share/presets/{id}.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("harness: {path} unreadable (NO DATA): {e}"));
        let v: serde_json::Value = serde_json::from_str(&text).expect("harness: preset JSON");
        v["slices"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|s| s["units"].as_array().into_iter().flatten())
            .find(|u| u["unit"] == UNIT)
            .and_then(|u| u["nofile_max"].as_u64())
            .expect("harness: the preset budgets nv-stx-storage.service")
    }

    /// S5.6-3a-R1 (test 5): the derived fd budget counts the C4 peer slots (16, one socket each) and the lb pool at its
    /// largest (56, two each), and stays within the shipped `dev-combined-bf3-b3220@3` storage cap and the unit's own
    /// `LimitNOFILE` (both read from the shipped files). `@2`'s cap, left byte-identical, is below it: the reason for @3.
    #[test]
    fn s56_3ar1_the_storage_fd_budget_counts_the_peer_slots_and_fits_the_preset() {
        assert_eq!(PEER_SESSION_FDS, 16);
        assert_eq!(LB_SESSION_FDS, 112);
        assert_eq!(NEED, 65_536 + 112 + 16 + 1_024);
        assert_eq!(NEED, 66_688);
        let at3 = shipped_storage_cap("dev-combined-bf3-b3220@3");
        assert!(NEED <= at3, "NEED {NEED} over dev-combined@3's {at3}");
        assert_eq!(at3, 69_632);
        assert_eq!(check(Some(at3), NEED, UNIT), Ok(()));
        let at2 = shipped_storage_cap("dev-combined-bf3-b3220@2");
        assert_eq!(at2, 65_536);
        assert!(check(Some(at2), NEED, UNIT).is_err());
        let unit = std::fs::read_to_string(format!(
            "{}/../../packaging/storage/systemd/nv-stx-storage.service",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("harness: the storage unit (NO DATA)");
        let limit: u64 = unit
            .lines()
            .find_map(|l| l.strip_prefix("LimitNOFILE="))
            .and_then(|v| v.trim().parse().ok())
            .expect("harness: the unit's LimitNOFILE");
        assert!(NEED <= limit, "NEED {NEED} over the unit's {limit}");
    }

    /// The generic c7i evidence presets the bed and bench kits install (relative to the repository).
    const GENERIC_DIR: &str = "evidence/bom/generic-x86_64-c7i.16xlarge-dev";

    /// The preset at `rel` (relative to the repository, plain JSON, read as committed): its id and the `LimitNOFILE` it
    /// gives storage (`None`: unbudgeted, no `slices`).
    fn preset_storage_cap(rel: &str) -> (String, Option<u64>) {
        let path = format!("{}/../../{rel}", env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("harness: {path} unreadable (NO DATA): {e}"));
        let v: serde_json::Value = serde_json::from_str(&text).expect("harness: preset JSON");
        let id = v["id"].as_str().expect("harness: preset id").to_owned();
        let Some(slices) = v["slices"].as_array() else {
            return (id, None);
        };
        let cap = slices
            .iter()
            .flat_map(|s| s["units"].as_array().into_iter().flatten())
            .find(|u| u["unit"] == UNIT)
            .and_then(|u| u["nofile_max"].as_u64())
            .unwrap_or_else(|| panic!("{rel}: a budgeted preset that does not budget {UNIT}"));
        (id, Some(cap))
    }

    /// S5.6-3a-R1 (XO ruling of 22 November 2026, folded into #3684): every budgeted preset storage starts under (each
    /// shipped one in `packaging/core/share/presets/`, listed, and the generic c7i `@4`) passes storage's own start
    /// check with the `nofile_max` read from the file. Exempt by name, each asserted still on disk: the superseded
    /// `dev-combined-bf3-b3220@2` and generic `@1`-`@3` (published evidence, superseded by generic `@4`). DENY: generic
    /// `@3`'s 65,536, read from its file, is reported by the same check.
    #[test]
    fn s56_3ar1_every_budgeted_preset_passes_storages_start_check() {
        const EXEMPT: [&str; 4] = [
            "dev-combined-bf3-b3220@2",
            "dev-generic-c7i-16xlarge@1",
            "dev-generic-c7i-16xlarge@2",
            "dev-generic-c7i-16xlarge@3",
        ];
        let shipped_dir = format!(
            "{}/../../packaging/core/share/presets",
            env!("CARGO_MANIFEST_DIR")
        );
        let mut rels: Vec<String> = std::fs::read_dir(&shipped_dir)
            .unwrap_or_else(|e| panic!("harness: {shipped_dir} unreadable (NO DATA): {e}"))
            .map(|e| e.expect("harness: dir entry").file_name())
            .filter_map(|n| n.to_str().map(str::to_owned))
            .filter(|n| n.ends_with(".json"))
            .map(|n| format!("packaging/core/share/presets/{n}"))
            .collect();
        rels.sort();
        rels.push(format!("{GENERIC_DIR}/dev-generic-c7i-16xlarge@4.json.raw"));
        let mut checked = Vec::new();
        let mut exempted = Vec::new();
        for rel in &rels {
            let (id, cap) = preset_storage_cap(rel);
            if EXEMPT.contains(&id.as_str()) {
                exempted.push(id);
                continue;
            }
            let Some(cap) = cap else { continue }; // unbudgeted: no cap
            assert!(
                check(Some(cap), NEED, UNIT).is_ok(),
                "{id}: storage's start check refuses its nofile_max {cap} (need {NEED})"
            );
            checked.push(id);
        }
        // never vacuous: both budgeted presets are checked, and every exemption still exists
        assert!(
            checked.iter().any(|i| i == "dev-combined-bf3-b3220@3"),
            "{checked:?}"
        );
        // S4.27 PR-1: the dev-combined-kms preset @4 keeps @3's storage cap
        assert!(
            checked.iter().any(|i| i == "dev-combined-bf3-b3220@4"),
            "{checked:?}"
        );
        // XO ruling 23 Nov 2026: @5 (lb memlock trimmed to 192 MiB) keeps @4's storage cap
        assert!(
            checked.iter().any(|i| i == "dev-combined-bf3-b3220@5"),
            "{checked:?}"
        );
        assert!(
            checked.iter().any(|i| i == "dev-generic-c7i-16xlarge@4"),
            "{checked:?}"
        );
        for n in 1..=3 {
            let rel = format!("{GENERIC_DIR}/dev-generic-c7i-16xlarge@{n}.json.raw");
            exempted.push(preset_storage_cap(&rel).0);
        }
        exempted.sort();
        assert_eq!(exempted, EXEMPT, "every exemption names a preset on disk");
        // DENY: generic @3's cap, from its file, is below NEED and storage's check says so
        let (id, at3) = preset_storage_cap(&format!(
            "{GENERIC_DIR}/dev-generic-c7i-16xlarge@3.json.raw"
        ));
        assert_eq!(
            (id.as_str(), at3),
            ("dev-generic-c7i-16xlarge@3", Some(65_536))
        );
        assert!(check(at3, NEED, UNIT).is_err());
    }

    /// S5.6-3a-R1: nv-stx-config's preset-fit test checks every shipped budgeted preset against a mirror of [`NEED`]
    /// (`STORAGE_NOFILE_NEED` in `crates/nv-stx-config/tests/ct_dep_26_preset_fit.rs`; that crate cannot see this
    /// service). The mirror, read from that file, equals [`NEED`], so neither number drifts alone.
    #[test]
    fn s56_3ar1_the_preset_fit_mirror_equals_need() {
        let path = format!(
            "{}/../../crates/nv-stx-config/tests/ct_dep_26_preset_fit.rs",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("harness: {path} unreadable (NO DATA): {e}"));
        let mirrors: Vec<u64> = text
            .lines()
            .filter_map(|l| l.trim().strip_prefix("const STORAGE_NOFILE_NEED: u64 = "))
            .map(|v| {
                v.trim_end_matches(';')
                    .replace('_', "")
                    .parse()
                    .expect("harness: the mirror is an integer literal")
            })
            .collect();
        assert_eq!(mirrors, [NEED], "the mirror in {path}");
    }

    /// After the start's call the soft limit equals the hard limit and never fell.
    #[test]
    fn the_start_raises_the_soft_limit_to_the_hard_limit() {
        let before = getrlimit(Resource::Nofile);
        let soft = raise_and_check();
        let after = getrlimit(Resource::Nofile);
        assert_eq!(soft, after.current);
        assert_eq!(after.current, after.maximum, "soft == hard after the call");
        assert_eq!(after.maximum, before.maximum, "the hard limit is unchanged");
    }
}
