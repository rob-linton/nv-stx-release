//! The supervision profile `nv-stx.supervision-profile.v1` (SEAM-19 §3.22, 0.38), shipped by the core-only package as
//! `/usr/lib/nv-stx/core/share/supervision-profile.json` so recovery tooling never guesses a unit name (INV-DEP-37).
//!
//! [`SupervisionProfile::parse`] reads it strictly: no duplicate key at any depth, no unknown or missing member at any
//! level, then the rules R1-R9 of §3.22 in order. It is pure (bytes in, a value or a refusal out) and does no I/O.
//! The refusals carry no registered SEAM-20 code, like this crate's other refusals without `DEP_CONFIG_INVALID`.

use std::collections::BTreeSet;
use std::fmt;

use serde::Deserialize;

use crate::strict_json;

/// The schema ID (R1).
pub const SCHEMA: &str = "nv-stx.supervision-profile.v1";

/// Where the core's executables live (R4).
pub const CORE_BIN_PREFIX: &str = "/usr/lib/nv-stx/core/bin/";

/// Where the readiness socket and the state file live (R4).
pub const RUN_PREFIX: &str = "/run/nv-stx/";

/// Where the core's log directory lives (R4).
pub const STATE_PREFIX: &str = "/var/lib/nv-stx/";

/// The closed member set of each object of v1 (object path, members); the empty path is the top level.
pub const DECLARED_KEYS: &[(&str, &[&str])] = &[
    (
        "",
        &["schema", "core", "role_units", "state_file", "forbidden"],
    ),
    (
        "core",
        &[
            "unit",
            "executable",
            "user",
            "readiness",
            "logs",
            "restart",
            "start_limit",
        ],
    ),
    ("core.readiness", &["local_socket", "route"]),
    ("core.logs", &["journald_unit", "dir"]),
    ("core.start_limit", &["interval_s", "burst"]),
];

/// A parsed profile that meets R1-R9.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupervisionProfile {
    /// Checked by R1 and kept, so a re-encoding names its schema.
    pub schema: String,
    /// The core unit and how to inspect and restart it.
    pub core: CoreUnit,
    /// The units the agent supervises (never worker instances, never the core unit).
    pub role_units: Vec<String>,
    /// The advisory runtime state file.
    pub state_file: String,
    /// Actions recovery tooling must never take.
    pub forbidden: Vec<String>,
}

/// `core`: the agent's unit.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreUnit {
    /// The core `.service` unit.
    pub unit: String,
    /// The agent executable.
    pub executable: String,
    /// The account the unit runs as.
    pub user: String,
    /// The local readiness probe.
    pub readiness: Readiness,
    /// Where the logs are.
    pub logs: Logs,
    /// The only restart command recovery tooling may run.
    pub restart: Vec<String>,
    /// The unit's start limit.
    pub start_limit: StartLimit,
}

/// `core.readiness`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Readiness {
    /// The local management socket.
    pub local_socket: String,
    /// The readiness route, `GET /…`.
    pub route: String,
}

/// `core.logs`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Logs {
    /// The journald unit, the core unit itself.
    pub journald_unit: String,
    /// The log directory.
    pub dir: String,
}

/// `core.start_limit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartLimit {
    /// `StartLimitIntervalSec=`, at least 1.
    pub interval_s: u32,
    /// `StartLimitBurst=`, at least 1.
    pub burst: u32,
}

/// Why a profile is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileError {
    /// Not strict JSON: invalid, or an object holds one key twice.
    NotJson(String),
    /// A member is unknown, missing or of the wrong type.
    Shape(String),
    /// R1: `schema` is not [`SCHEMA`].
    Schema(String),
    /// R2: a unit name has the wrong form (the member is named).
    UnitName(String),
    /// R2: `core.logs.journald_unit` is not `core.unit`.
    JournaldUnit,
    /// R3: `core.restart` is not `systemctl restart <core.unit>`.
    Restart,
    /// R4: a path is not absolute and normalised, or not under its prefix (the member is named).
    Path(String),
    /// R5: `core.user` has the wrong form.
    User,
    /// R6: a start-limit member is 0 (the member is named).
    StartLimit(&'static str),
    /// R7: `role_units` is empty, repeats a unit, or names the core unit.
    RoleUnits(String),
    /// R8: `forbidden` is empty or holds an empty entry.
    Forbidden,
    /// R9: `core.readiness.route` is not a `GET /…` route.
    Route,
}

impl ProfileError {
    /// The §3.22 rule this refusal enforces (`"R1"`..`"R9"`), or `"strict"` for the JSON and shape refusals.
    #[must_use]
    pub fn rule(&self) -> &'static str {
        match self {
            Self::NotJson(_) | Self::Shape(_) => "strict",
            Self::Schema(_) => "R1",
            Self::UnitName(_) | Self::JournaldUnit => "R2",
            Self::Restart => "R3",
            Self::Path(_) => "R4",
            Self::User => "R5",
            Self::StartLimit(_) => "R6",
            Self::RoleUnits(_) => "R7",
            Self::Forbidden => "R8",
            Self::Route => "R9",
        }
    }
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotJson(m) => write!(f, "the supervision profile is not strict JSON: {m}"),
            Self::Shape(m) => write!(f, "the supervision profile has the wrong shape: {m}"),
            Self::Schema(s) => write!(f, "schema `{s}` is not `{SCHEMA}` (R1)"),
            Self::UnitName(m) => write!(f, "{m} is not an nv-stx unit name (R2)"),
            Self::JournaldUnit => write!(f, "core.logs.journald_unit is not core.unit (R2)"),
            Self::Restart => write!(
                f,
                "core.restart is not exactly [\"systemctl\", \"restart\", <core.unit>] (R3)"
            ),
            Self::Path(m) => write!(
                f,
                "{m} is not a normalised absolute path under its prefix (R4)"
            ),
            Self::User => write!(f, "core.user is not an nvstx- account name (R5)"),
            Self::StartLimit(m) => write!(f, "core.start_limit.{m} is 0 (R6)"),
            Self::RoleUnits(m) => write!(f, "role_units: {m} (R7)"),
            Self::Forbidden => write!(f, "forbidden is empty or holds an empty entry (R8)"),
            Self::Route => write!(f, "core.readiness.route is not a GET route (R9)"),
        }
    }
}

impl std::error::Error for ProfileError {}

impl SupervisionProfile {
    /// Parses and checks a profile.
    ///
    /// # Errors
    /// [`ProfileError`] for the first refusal: strict JSON, R1 (on the raw value, before the shape), the shape, then
    /// R2-R9 in order.
    pub fn parse(text: &str) -> Result<Self, ProfileError> {
        let value = strict_json::parse(text).map_err(|e| ProfileError::NotJson(e.to_string()))?;
        if let Some(s) = value.get("schema").and_then(serde_json::Value::as_str) {
            if s != SCHEMA {
                return Err(ProfileError::Schema(s.to_owned()));
            }
        }
        let p: Self =
            serde_json::from_value(value).map_err(|e| ProfileError::Shape(e.to_string()))?;
        if p.schema != SCHEMA {
            return Err(ProfileError::Schema(p.schema));
        }
        p.check()?;
        Ok(p)
    }

    fn check(&self) -> Result<(), ProfileError> {
        let c = &self.core;
        // SEAM-19 INV-DEP-37: the tooling acts only on a well-formed nv-stx unit name, never a guessed or widened one
        if !is_unit_name(&c.unit) || c.unit.contains('@') || !c.unit.ends_with(".service") {
            return Err(ProfileError::UnitName("core.unit".to_owned()));
        }
        if c.logs.journald_unit != c.unit {
            return Err(ProfileError::JournaldUnit);
        }
        for (i, u) in self.role_units.iter().enumerate() {
            if !is_unit_name(u) {
                return Err(ProfileError::UnitName(format!("role_units[{i}]")));
            }
        }
        // SEAM-19 INV-DEP-37: the one restart command restarts the core unit and nothing else
        let restart: Vec<&str> = c.restart.iter().map(String::as_str).collect();
        if restart != ["systemctl", "restart", c.unit.as_str()] {
            return Err(ProfileError::Restart);
        }
        for (member, path, prefix) in [
            ("core.executable", &c.executable, CORE_BIN_PREFIX),
            (
                "core.readiness.local_socket",
                &c.readiness.local_socket,
                RUN_PREFIX,
            ),
            ("core.logs.dir", &c.logs.dir, STATE_PREFIX),
            ("state_file", &self.state_file, RUN_PREFIX),
        ] {
            if !is_normal_path(path) || !path.starts_with(prefix) {
                return Err(ProfileError::Path(member.to_owned()));
            }
        }
        if !c.user.strip_prefix("nvstx-").is_some_and(is_name_tail) {
            return Err(ProfileError::User);
        }
        if c.start_limit.interval_s == 0 {
            return Err(ProfileError::StartLimit("interval_s"));
        }
        if c.start_limit.burst == 0 {
            return Err(ProfileError::StartLimit("burst"));
        }
        if self.role_units.is_empty() {
            return Err(ProfileError::RoleUnits("empty".to_owned()));
        }
        let mut seen = BTreeSet::new();
        for u in &self.role_units {
            if u == &c.unit {
                return Err(ProfileError::RoleUnits(format!("names the core unit {u}")));
            }
            if !seen.insert(u.as_str()) {
                return Err(ProfileError::RoleUnits(format!("repeats {u}")));
            }
        }
        if self.forbidden.is_empty() || self.forbidden.iter().any(|s| s.trim().is_empty()) {
            return Err(ProfileError::Forbidden);
        }
        if !c
            .readiness
            .route
            .strip_prefix("GET ")
            .is_some_and(|p| p.starts_with('/') && p.bytes().all(|b| b.is_ascii_graphic()))
        {
            return Err(ProfileError::Route);
        }
        Ok(())
    }
}

/// `[a-z0-9-]+`.
fn is_name_tail(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// R2: `nv-stx-` + `[a-z0-9-]+`, an optional `@` template marker, then `.service` or `.socket`.
fn is_unit_name(u: &str) -> bool {
    let Some(stem) = u
        .strip_suffix(".service")
        .or_else(|| u.strip_suffix(".socket"))
    else {
        return false;
    };
    let stem = stem.strip_suffix('@').unwrap_or(stem);
    stem.strip_prefix("nv-stx-").is_some_and(is_name_tail)
}

/// R4's form: absolute; every component non-empty, not `.` or `..`; printable ASCII only (no whitespace, no control).
fn is_normal_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix('/') else {
        return false;
    };
    p.bytes().all(|b| b.is_ascii_graphic())
        && rest
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
}
