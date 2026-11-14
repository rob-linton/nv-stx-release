//! Readiness record types (SEAM-19 §3.11; OD-DEP-29, adopting SEAM-11 OD-TOP-25 (a): the readiness record types live
//! in L1 `nv-stx-config`). INV-DEP-31: management and data readiness are separate signals, kept per role.
//!
//! A role's data readiness: of the §3.11 data-readiness types, only `DataReady` and its two code sets live here so far
//! (the footprint states below are separate). `NodeReadiness`, `RoleReadiness`
//! and the rest of the §3.11 sketch arrive with the agent's supervisor channel (WP-M0-08 task 5), which is also what
//! carries a role's `DataReady` to the agent. Until then no wire form exists, and a role holds its `DataReady` in
//! process.
//!
//! - `NotReady { reasons }`: the role's own preconditions are not met yet (starting, not opened, not admitted).
//! - `Unavailable { dependency }`: a required external dependency is down or failing.
//! - `Unconfigured`: the empty host, with no data function configured (never a configured role that is not ready).
//!
//! Both code sets are append-only `u16`s with 0 invalid; a code this build does not know is kept as `Unknown` and never
//! reads as ready. Their snake_case names are the wire names SEAM-17's projection will use. Where a reason has a
//! counterpart in SEAM-12's listener `ReasonCode` it carries the same name; the two enums stay separate.
//!
//! The footprint states (`FootprintState`, `RunningState`; WP-D0-04 task 9) live here too. `nv-stx-mgmt-api` has no
//! edge to this crate yet; it re-exports these types later, when SEAM-17's `Footprint` view is built, as that change's
//! own edge. Until then the agent uses `nv_stx_config::readiness` directly.

use core::num::NonZeroU16;

use serde::{Deserialize, Serialize};

/// A non-zero code this build does not know, kept as received (SEAM-19 §3.11, 0.39). It is used by both `ReasonCode`
/// and `DependencyRef`. Only their `from_code` builds one, and only for a code it does not know, so `Unknown` can never
/// carry a known code:
///
/// ```compile_fail
/// use core::num::NonZeroU16;
/// use nv_stx_config::readiness::{ReasonCode, UnknownCode};
/// let _ = ReasonCode::Unknown(UnknownCode(NonZeroU16::new(3).unwrap()));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnknownCode(NonZeroU16);

impl UnknownCode {
    /// The code as received.
    pub const fn get(self) -> u16 {
        self.0.get()
    }
}

/// Why a role's own preconditions are not met (SEAM-19 §3.11 table; append-only, 0 invalid).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReasonCode {
    /// A stage of an engine has no live worker; its supervisor may still replace one. (1)
    EngineStageNoWorker,
    /// A stage of an engine has no live worker and reached its respawn cap: only a restart clears it. (2)
    EngineStageCapped,
    /// The role's configured pools are not open yet. (3)
    PoolsNotOpen,
    /// The role's admission is not current (pending or expired; SEAM-13 INV-ID-47). (4)
    AdmissionNotCurrent,
    /// The node's clock is not trusted (SEAM-12's `ClockUntrusted`). (5)
    ClockUntrusted,
    /// A code this build does not know. It never reads as ready.
    Unknown(UnknownCode),
}

impl ReasonCode {
    /// The code (append-only).
    pub const fn code(self) -> u16 {
        match self {
            Self::EngineStageNoWorker => 1,
            Self::EngineStageCapped => 2,
            Self::PoolsNotOpen => 3,
            Self::AdmissionNotCurrent => 4,
            Self::ClockUntrusted => 5,
            Self::Unknown(n) => n.get(),
        }
    }

    /// The reason for `code`; `None` for the invalid 0. A code this build does not know is `Unknown`:
    ///
    /// ```
    /// use nv_stx_config::readiness::ReasonCode;
    /// let r = ReasonCode::from_code(6).expect("6 is not 0");
    /// assert!(matches!(r, ReasonCode::Unknown(u) if u.get() == 6));
    /// ```
    pub const fn from_code(code: u16) -> Option<Self> {
        Some(match code {
            1 => Self::EngineStageNoWorker,
            2 => Self::EngineStageCapped,
            3 => Self::PoolsNotOpen,
            4 => Self::AdmissionNotCurrent,
            5 => Self::ClockUntrusted,
            n => match NonZeroU16::new(n) {
                Some(n) => Self::Unknown(UnknownCode(n)),
                None => return None,
            },
        })
    }

    /// The snake_case wire name (`unknown` for a code this build does not know).
    pub const fn name(self) -> &'static str {
        match self {
            Self::EngineStageNoWorker => "engine_stage_no_worker",
            Self::EngineStageCapped => "engine_stage_capped",
            Self::PoolsNotOpen => "pools_not_open",
            Self::AdmissionNotCurrent => "admission_not_current",
            Self::ClockUntrusted => "clock_untrusted",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// A required external dependency of a role (SEAM-19 §3.11; append-only, 0 invalid). An absent data-KMS that is not
/// selected is not a failing dependency (§3.11: unused providers are not unhealthy).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DependencyRef {
    /// The metadata store (TiKV/PD through CP-019). (1)
    Metadata,
    /// An opened data pool that failed. (2)
    Pools,
    /// The selected data-KMS. (3)
    Kms,
    /// A dependency this build does not know.
    Unknown(UnknownCode),
}

impl DependencyRef {
    /// The code (append-only).
    pub const fn code(self) -> u16 {
        match self {
            Self::Metadata => 1,
            Self::Pools => 2,
            Self::Kms => 3,
            Self::Unknown(n) => n.get(),
        }
    }

    /// The dependency for `code`; `None` for the invalid 0. A code this build does not know is `Unknown`.
    pub const fn from_code(code: u16) -> Option<Self> {
        Some(match code {
            1 => Self::Metadata,
            2 => Self::Pools,
            3 => Self::Kms,
            n => match NonZeroU16::new(n) {
                Some(n) => Self::Unknown(UnknownCode(n)),
                None => return None,
            },
        })
    }

    /// The snake_case wire name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Metadata => "metadata",
            Self::Pools => "pools",
            Self::Kms => "kms",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// A role's data readiness (SEAM-19 §3.11 sketch). Only `Ready` is ready.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DataReady {
    Unconfigured,
    NotReady { reasons: Vec<ReasonCode> },
    Ready,
    Unavailable { dependency: DependencyRef },
}

impl DataReady {
    /// Whether the role is ready: `Ready` and nothing else.
    pub const fn is_ready(&self) -> bool {
        matches!(self, Self::Ready)
    }

    /// The snake_case state name.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Unconfigured => "unconfigured",
            Self::NotReady { .. } => "not_ready",
            Self::Ready => "ready",
            Self::Unavailable { .. } => "unavailable",
        }
    }
}

/// WP-D3-17 L2b (the SEAM-19 key owner's condition (a)): readiness's closed advisory set (`data.advisories`, never
/// `data.reasons`), declared in [`crate::advisory`].
pub use crate::advisory::AdvisoryCode;

/// The five footprint states of MVP §18 L1358, as SEAM-17 §3.11.1 `Footprint.state` names them, in snake_case JSON.
///
/// `Absent` and `Dormant` describe a node where no nv-stx process runs, so only an observer outside the agent (an
/// installer, the console, a run record) can report them; the agent's own report carries a [`RunningState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FootprintState {
    /// `absent`: the core package is not installed.
    Absent,
    /// `dormant`: installed and not enabled; no process, listener, timer or traffic (SEAM-19 INV-DEP-01).
    Dormant,
    /// `enabled_empty`: enabled with zero installations; the agent is the only resident process (INV-DEP-02).
    EnabledEmpty,
    /// `active_management`: enabled and serving management requests.
    ActiveManagement,
    /// `enrolled_maintenance`: enrolled, with its maintenance traffic.
    EnrolledMaintenance,
}

/// The footprint states a running agent can be in. The agent's own report only carries a running state, so it cannot
/// emit `absent` or `dormant`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunningState {
    /// See [`FootprintState::EnabledEmpty`].
    EnabledEmpty,
    /// See [`FootprintState::ActiveManagement`].
    ActiveManagement,
    /// See [`FootprintState::EnrolledMaintenance`].
    EnrolledMaintenance,
}

impl From<RunningState> for FootprintState {
    fn from(s: RunningState) -> Self {
        match s {
            RunningState::EnabledEmpty => FootprintState::EnabledEmpty,
            RunningState::ActiveManagement => FootprintState::ActiveManagement,
            RunningState::EnrolledMaintenance => FootprintState::EnrolledMaintenance,
        }
    }
}

/// Whether a role is meant to run on this node (SEAM-19 §3.11 sketch). The artifact and configuration generation of
/// `Present` arrive with the supervisor's desired state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoleDesired {
    /// Not installed or not selected: the role is not part of this node.
    Absent,
    /// Installed and selected to run.
    Present,
}

/// A role process's state (SEAM-19 §3.11 sketch and state diagram). `Failed` carries its SEAM-20 code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessState {
    NotInstalled,
    Stopped,
    Starting,
    Running,
    Draining,
    Stopping,
    /// Device work or registered memory is unresolved (INV-DEP-24): never cleared by process exit alone.
    FencePending,
    Failed {
        code: nv_stx_errors::ErrorCode,
    },
}

/// One role's readiness on this node (SEAM-19 §3.11 sketch; WP-D0-04 task 7). INV-DEP-31: its data readiness is its
/// own, never the node's management readiness. Admission, generations, the loaded artifact and restart counts arrive
/// with the supervisor channel (WP-M0-08 task 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleReadiness {
    pub role: nv_stx_types::topology::ServiceRole,
    pub desired: RoleDesired,
    pub process: ProcessState,
    pub data_ready: DataReady,
}

/// The node's readiness (SEAM-19 §3.11 sketch; WP-D0-04 task 7): management readiness and the per-role data
/// readiness, kept apart (INV-DEP-31). The journal state, mode and development epoch of the sketch arrive with the
/// SEAM-17 projection. No wire form yet (the module doc): the agent shows it in `STATUS=` and its log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeReadiness {
    pub host_live: bool,
    /// True on a healthy empty host (ADMIN §1.1 L42): management never waits for a data role.
    pub management_ready: bool,
    pub footprint_state: FootprintState,
    pub roles: Vec<RoleReadiness>,
}

/// A role's display name (the SEAM-18 `svc` spellings); exhaustive, so a new role must be named here.
pub(crate) const fn role_name(role: nv_stx_types::topology::ServiceRole) -> &'static str {
    use nv_stx_types::topology::ServiceRole as R;
    match role {
        R::Agent => "agent",
        R::Lb => "lb",
        R::Storage => "storage",
        R::Kms => "kms",
        R::Console => "console",
        R::Verifier => "verifier",
        R::PluginWorker => "plugin-worker",
        R::MetadataTikv => "metadata-tikv",
        R::MetadataPd => "metadata-pd",
        R::Frontend => "frontend",
    }
}

impl NodeReadiness {
    /// A live host with no role selected, in `state`: management ready as `management_ready` says, data
    /// `Unconfigured` (SEAM-19 §3.11: "An empty healthy host reports management_ready = true and data readiness
    /// Unconfigured").
    pub fn empty_host(management_ready: bool, state: RunningState) -> Self {
        Self {
            host_live: true,
            management_ready,
            footprint_state: state.into(),
            roles: Vec::new(),
        }
    }

    /// The node's data readiness name: `unconfigured` when no role is selected (the empty host; a selected role is
    /// never `Unconfigured`, so a selected role that reports it counts as not ready), `ready` only when every selected
    /// role is `Ready`, else `not_ready`.
    pub fn data_name(&self) -> &'static str {
        let mut selected = self
            .roles
            .iter()
            .filter(|r| r.desired == RoleDesired::Present)
            .peekable();
        if selected.peek().is_none() {
            return "unconfigured";
        }
        if selected.all(|r| r.data_ready.is_ready()) {
            "ready"
        } else {
            "not_ready"
        }
    }

    /// One display line (`STATUS=` text is display only, never a readiness signal, SEAM-19 L547):
    /// `management ready; data unconfigured; roles: none` or `...; roles: storage=not_ready lb=ready`.
    pub fn summary(&self) -> String {
        let mut s = format!(
            "management {}; data {}; roles:",
            if self.management_ready {
                "ready"
            } else {
                "not_ready"
            },
            self.data_name()
        );
        let mut any = false;
        for r in self
            .roles
            .iter()
            .filter(|r| r.desired == RoleDesired::Present)
        {
            s.push(' ');
            s.push_str(role_name(r.role));
            s.push('=');
            s.push_str(r.data_ready.name());
            any = true;
        }
        if !any {
            s.push_str(" none");
        }
        s
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )] // test module; SEAM-01 §3.11
    use super::*;

    const REASONS: [(u16, &str); 5] = [
        (1, "engine_stage_no_worker"),
        (2, "engine_stage_capped"),
        (3, "pools_not_open"),
        (4, "admission_not_current"),
        (5, "clock_untrusted"),
    ];

    /// The codes and names are pinned: append-only, so a renumbering or a rename fails here.
    #[test]
    fn the_reason_and_dependency_codes_are_pinned_and_round_trip() {
        for (code, name) in REASONS {
            let r = ReasonCode::from_code(code).unwrap();
            assert!(!matches!(r, ReasonCode::Unknown(_)), "{code} is known");
            assert_eq!((r.code(), r.name()), (code, name));
        }
        for (code, name) in [(1, "metadata"), (2, "pools"), (3, "kms")] {
            let d = DependencyRef::from_code(code).unwrap();
            assert!(!matches!(d, DependencyRef::Unknown(_)));
            assert_eq!((d.code(), d.name()), (code, name));
        }
        assert_eq!(ReasonCode::from_code(0), None, "0 is invalid");
        assert_eq!(DependencyRef::from_code(0), None, "0 is invalid");
        // LOW 2: the first unassigned code of each set is pinned as Unknown, so assigning it is a visible change here
        let r = ReasonCode::from_code(6).unwrap();
        assert!(matches!(r, ReasonCode::Unknown(u) if u.get() == 6));
        assert_eq!((r.code(), r.name()), (6, "unknown"));
        let d = DependencyRef::from_code(4).unwrap();
        assert!(matches!(d, DependencyRef::Unknown(u) if u.get() == 4));
        assert_eq!((d.code(), d.name()), (4, "unknown"));
        // LOW 3: every known code round-trips to its own variant, never to Unknown, across the whole u16 space
        for c in 1..=u16::MAX {
            let r = ReasonCode::from_code(c).unwrap();
            assert_eq!(r.code(), c);
            assert_eq!(matches!(r, ReasonCode::Unknown(_)), c > 5, "{c}");
            let d = DependencyRef::from_code(c).unwrap();
            assert_eq!(d.code(), c);
            assert_eq!(matches!(d, DependencyRef::Unknown(_)), c > 3, "{c}");
        }
    }

    /// MED-1 (D9 E2b): no wire form exists yet for the data-readiness types (module doc), so nothing may encode
    /// `DataReady`, `ReasonCode`, `DependencyRef` or `UnknownCode`. The attributes on each of those declarations name no
    /// serde trait, protobuf derive, DM-CBE or byte encoder; `readiness.rs` names no protobuf, DM-CBE or byte encoder at
    /// all; and no file of this crate implements a serde trait for them. The footprint states in this file are
    /// SEAM-19 0.36's (#666) and serialise by design, so `readiness.rs` names a serde trait on exactly three lines, all
    /// #666's: its `use serde` line and the derive line above `FootprintState` and above `RunningState`. Any other line
    /// naming one (a wire struct carrying `DataReady`, a `serialize_with` helper, a manual impl) fails. Every needle is
    /// built with `concat!`, so this scan never finds its own source.
    #[test]
    fn readiness_types_have_no_encoding_yet() {
        fn rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    rs_files(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        rs_files(&src, &mut files);
        // harness: the scan sees this file and the rest of the crate, or it proves nothing
        assert!(files.len() >= 2, "harness: {files:?}");
        let me = std::fs::read_to_string(src.join("readiness.rs")).unwrap();
        for needle in [
            concat!("pro", "st"),
            concat!("Cb", "e"),
            concat!("to_", "bytes"),
        ] {
            assert!(!me.contains(needle), "readiness.rs names {needle}");
        }
        let encoders = [
            concat!("Seri", "alize"),
            concat!("Deseri", "alize"),
            concat!("pro", "st"),
            concat!("Cb", "e"),
        ];
        let lines: Vec<&str> = me.lines().collect();
        for decl in [
            "pub enum DataReady ",
            "pub enum ReasonCode ",
            "pub enum DependencyRef ",
            "pub struct UnknownCode(",
        ] {
            let at = lines
                .iter()
                .position(|l| l.starts_with(decl))
                .unwrap_or_else(|| panic!("harness: {decl} not found"));
            // every non-comment line directly above the declaration, up to the previous blank line: the attributes,
            // including the continuation lines of a derive list rustfmt has wrapped
            let attrs: Vec<&&str> = lines[..at]
                .iter()
                .rev()
                .take_while(|l| !l.trim().is_empty())
                .filter(|l| !l.trim_start().starts_with("//"))
                .collect();
            // harness: each declaration's derive line is in view, or the scan proves nothing
            assert!(
                attrs.iter().any(|a| a.contains("derive(")),
                "harness: no derive above {decl}"
            );
            for a in attrs {
                let hit = encoders.iter().find(|e| a.contains(*e));
                assert!(hit.is_none(), "{decl}: {a}");
            }
        }
        // the whole file: a serde trait is named only on #666's three lines
        let use_line = concat!("use serde::{Deseri", "alize, Seri", "alize};");
        let mut allowed = vec![
            lines
                .iter()
                .position(|l| *l == use_line)
                .unwrap_or_else(|| panic!("harness: no {use_line}")),
        ];
        for decl in ["pub enum FootprintState ", "pub enum RunningState "] {
            let at = lines
                .iter()
                .position(|l| l.starts_with(decl))
                .unwrap_or_else(|| panic!("harness: {decl} not found"));
            let derive = (0..at)
                .rev()
                .take_while(|&i| !lines[i].trim().is_empty())
                .find(|&i| lines[i].starts_with("#[derive("))
                .unwrap_or_else(|| panic!("harness: no derive above {decl}"));
            allowed.push(derive);
        }
        let mut named = 0;
        for (i, l) in lines.iter().enumerate() {
            if encoders[..2].iter().any(|e| l.contains(e)) {
                assert!(allowed.contains(&i), "readiness.rs:{}: {l}", i + 1);
                named += 1;
            }
        }
        // harness: the scan saw #666's three lines, or it proves nothing
        assert_eq!(named, 3, "harness: serde lines in readiness.rs");
        let traits = [concat!("Seri", "alize"), concat!("Deseri", "alize")];
        let types = ["DataReady", "ReasonCode", "DependencyRef", "UnknownCode"];
        for f in &files {
            let text = std::fs::read_to_string(f).unwrap();
            for line in text
                .lines()
                .filter(|l| l.trim_start().starts_with(concat!("im", "pl")))
            {
                let encodes = traits.iter().any(|t| line.contains(t));
                let ours = types.iter().any(|t| line.contains(&format!(" for {t}")));
                assert!(!(encodes && ours), "{}: {line}", f.display());
            }
        }
    }

    /// DENY (lane nv-stx's ruling): a code this build does not know is kept, and a role reporting it is not ready;
    /// no state but `Ready` is ready. PRESERVE: `Ready` is ready.
    #[test]
    fn an_unknown_code_is_kept_and_never_ready_only_ready_is_ready() {
        let r = ReasonCode::from_code(999).unwrap();
        assert_eq!((r.code(), r.name()), (999, "unknown"));
        let d = DependencyRef::from_code(77).unwrap();
        assert_eq!(d.code(), 77);
        for s in [
            DataReady::Unconfigured,
            DataReady::NotReady { reasons: vec![r] },
            DataReady::NotReady { reasons: vec![] },
            DataReady::Unavailable { dependency: d },
        ] {
            assert!(!s.is_ready(), "{s:?}");
        }
        assert!(DataReady::Ready.is_ready());
        assert_eq!(DataReady::Ready.name(), "ready");
    }

    const ALL: [(FootprintState, &str); 5] = [
        (FootprintState::Absent, "\"absent\""),
        (FootprintState::Dormant, "\"dormant\""),
        (FootprintState::EnabledEmpty, "\"enabled_empty\""),
        (FootprintState::ActiveManagement, "\"active_management\""),
        (
            FootprintState::EnrolledMaintenance,
            "\"enrolled_maintenance\"",
        ),
    ];

    #[test]
    fn footprint_state_round_trips_all_five_snake_case_strings() {
        for (state, json) in ALL {
            assert_eq!(serde_json::to_string(&state).unwrap(), json);
            assert_eq!(serde_json::from_str::<FootprintState>(json).unwrap(), state);
        }
    }

    #[test]
    fn unknown_or_misspelt_state_is_refused() {
        for bad in [
            "\"running\"",
            "\"EnabledEmpty\"",
            "\"enabled-empty\"",
            "\"\"",
            "0",
            "null",
        ] {
            assert!(
                serde_json::from_str::<FootprintState>(bad).is_err(),
                "{bad} accepted"
            );
        }
        // A running state cannot hold the two states only an outside observer reports.
        for bad in ["\"absent\"", "\"dormant\""] {
            assert!(
                serde_json::from_str::<RunningState>(bad).is_err(),
                "{bad} accepted as a running state"
            );
        }
    }

    #[test]
    fn running_state_maps_to_the_matching_footprint_state() {
        for r in [
            RunningState::EnabledEmpty,
            RunningState::ActiveManagement,
            RunningState::EnrolledMaintenance,
        ] {
            // Exhaustive: a new running state breaks this test until it names its footprint state.
            let expected = match r {
                RunningState::EnabledEmpty => FootprintState::EnabledEmpty,
                RunningState::ActiveManagement => FootprintState::ActiveManagement,
                RunningState::EnrolledMaintenance => FootprintState::EnrolledMaintenance,
            };
            assert_eq!(FootprintState::from(r), expected);
            // The two enums share their JSON spelling.
            assert_eq!(
                serde_json::to_string(&r).unwrap(),
                serde_json::to_string(&FootprintState::from(r)).unwrap()
            );
        }
    }

    fn role(role: nv_stx_types::topology::ServiceRole, data_ready: DataReady) -> RoleReadiness {
        RoleReadiness {
            role,
            desired: RoleDesired::Present,
            process: ProcessState::Running,
            data_ready,
        }
    }

    /// WP-D0-04 task 7: the empty host is management-ready and data `unconfigured`, with no role.
    #[test]
    fn an_empty_host_is_management_ready_and_data_unconfigured() {
        let n = NodeReadiness::empty_host(true, RunningState::EnabledEmpty);
        assert!(n.host_live && n.management_ready);
        assert_eq!(n.footprint_state, FootprintState::EnabledEmpty);
        assert_eq!(n.data_name(), "unconfigured");
        assert_eq!(
            n.summary(),
            "management ready; data unconfigured; roles: none"
        );
    }

    /// INV-DEP-31: data readiness is per role and separate from management: a selected role that is not ready makes the
    /// node's data `not_ready` while management stays ready; only all-`Ready` is ready; an absent role does not count.
    #[test]
    fn data_readiness_is_per_role_and_separate_from_management() {
        use nv_stx_types::topology::ServiceRole;
        let mut n = NodeReadiness::empty_host(true, RunningState::EnabledEmpty);
        n.roles.push(role(
            ServiceRole::Storage,
            DataReady::NotReady {
                reasons: vec![ReasonCode::PoolsNotOpen],
            },
        ));
        n.roles.push(role(ServiceRole::Lb, DataReady::Ready));
        assert!(n.management_ready);
        assert_eq!(n.data_name(), "not_ready");
        assert_eq!(
            n.summary(),
            "management ready; data not_ready; roles: storage=not_ready lb=ready"
        );
        n.roles[0].data_ready = DataReady::Ready;
        assert_eq!(n.data_name(), "ready");
        // a selected role never reads Unconfigured as ready
        n.roles[0].data_ready = DataReady::Unconfigured;
        assert_eq!(n.data_name(), "not_ready");
        // an absent role is not part of the node's data readiness
        n.roles[0].desired = RoleDesired::Absent;
        assert_eq!(n.data_name(), "ready");
    }
}
