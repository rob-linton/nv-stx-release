//! The static supervision profile `nv-stx.supervision-profile.v1` the core-only package ships at
//! `/usr/lib/nv-stx/core/share/supervision-profile.json` (SEAM-19 §3.22).
//!
//! Recovery tooling and `nv-stxctl core disable`'s busy check discover unit names here instead of guessing them.
//! [`SupervisionProfile::parse`] reads the bytes with closed key sets at every level, checks the schema tag first
//! (another version is never read with v1's rules) and checks every unit name. It reads no file.
//!
//! `role_units` lists templates by their `@.` form; a consumer expands each one to an `@*` glob with [`unit_glob`].
//! No consumer may act on every entry at once (for example restart them all), because that would restart workers
//! (SEAM-19 §3.22, 0.30).

use std::collections::BTreeSet;
use std::fmt;

use serde::Deserialize;
use serde_json::Value;

/// The schema tag of v1.
pub const SCHEMA: &str = "nv-stx.supervision-profile.v1";

/// Where the core-only package installs the profile (SEAM-19 §3.9).
pub const PROFILE_PATH: &str = "/usr/lib/nv-stx/core/share/supervision-profile.json";

/// The largest profile a reader accepts, in bytes. The shipped profile is under 2 KiB.
pub const MAX_PROFILE_BYTES: u64 = 64 << 10;

/// The parsed profile.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupervisionProfile {
    /// Always [`SCHEMA`].
    pub schema: String,
    /// The core agent unit.
    pub core: CoreProfile,
    /// The role, provider, third-party and worker units, templates in their `@.` form.
    pub role_units: Vec<String>,
    /// The agent's supervision state file (`supervision-state.json`), in its state directory so it survives a crash.
    pub state_file: String,
    /// The actions recovery tooling must never take, as prose.
    pub forbidden: Vec<String>,
}

/// The `core` object.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreProfile {
    /// The agent's unit name.
    pub unit: String,
    /// The agent's executable.
    pub executable: String,
    /// The account the agent runs as.
    pub user: String,
    /// Where the agent's readiness is read.
    pub readiness: ReadinessProbe,
    /// Where the agent's logs are.
    pub logs: LogLocation,
    /// The argv that restarts the agent.
    pub restart: Vec<String>,
    /// The unit's start limit.
    pub start_limit: StartLimit,
}

/// `core.readiness`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadinessProbe {
    /// The local management socket.
    pub local_socket: String,
    /// The readiness route on it.
    pub route: String,
    /// The account the supervision tooling probes it as (`root`: the route is node-root only, SEAM-17 OD-MGT-13); the
    /// agent's test asks the route as this identity, so a probe declared for an account the route refuses fails there
    /// (S0.8 card row 32 C3, 16 November 2026).
    pub run_as: String,
}

/// `core.logs`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogLocation {
    /// The journald unit to read.
    pub journald_unit: String,
    /// The bounded log ring directory.
    pub dir: String,
}

/// `core.start_limit`: systemd's `StartLimitIntervalSec=` and `StartLimitBurst=`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartLimit {
    /// The interval, in seconds.
    pub interval_s: u32,
    /// The number of starts allowed within it.
    pub burst: u32,
}

/// Why a profile was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileError {
    /// Larger than [`MAX_PROFILE_BYTES`].
    TooLarge,
    /// Not JSON.
    Syntax,
    /// `schema` missing, not a string, or another version.
    UnsupportedSchema {
        /// The tag found, if it was a string.
        found: Option<String>,
    },
    /// A missing, unknown or mistyped key.
    Shape,
    /// A unit name that is not an nv-stx `.service` or `.socket` name (a template keeps its `@.` form), at the
    /// named place.
    UnitName {
        /// `core.unit`, `core.logs.journald_unit` or `role_units`.
        at: &'static str,
    },
    /// A unit listed twice in `role_units`.
    DuplicateUnit,
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(
                f,
                "supervision profile larger than {MAX_PROFILE_BYTES} bytes"
            ),
            Self::Syntax => f.write_str("supervision profile is not JSON"),
            Self::UnsupportedSchema { found: Some(s) } => {
                write!(f, "supervision profile schema {s:?} is not {SCHEMA}")
            }
            Self::UnsupportedSchema { found: None } => {
                write!(f, "supervision profile has no schema string")
            }
            Self::Shape => {
                f.write_str("supervision profile has a missing, unknown or mistyped key")
            }
            Self::UnitName { at } => {
                write!(f, "supervision profile {at} is not an nv-stx unit name")
            }
            Self::DuplicateUnit => f.write_str("supervision profile lists a role unit twice"),
        }
    }
}

impl std::error::Error for ProfileError {}

/// Whether `name` is an nv-stx unit name the profile may carry: `nv-stx-` or `nvstx-` prefixed, ending in
/// `.service` or `.socket`, of ASCII letters, digits, `-` and `_` otherwise, and either no `@` or exactly one `@`
/// directly before the suffix (a template in its `@.` form).
#[must_use]
pub fn is_unit_name(name: &str) -> bool {
    let Some(stem) = name
        .strip_suffix(".service")
        .or_else(|| name.strip_suffix(".socket"))
    else {
        return false;
    };
    let base = stem.strip_suffix('@').unwrap_or(stem);
    (base.starts_with("nv-stx-") || base.starts_with("nvstx-"))
        && base
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Whether `unit` is a template in its `@.` form (`nvstx-worker@.service`).
#[must_use]
pub fn is_template(unit: &str) -> bool {
    unit.contains("@.")
}

/// The pattern that matches every instance of `unit`: a template `x@.service` becomes `x@*.service`; any other unit
/// is returned unchanged (SEAM-19 §3.22).
#[must_use]
pub fn unit_glob(unit: &str) -> String {
    unit.replacen("@.", "@*.", 1)
}

impl SupervisionProfile {
    /// Parses and checks a profile's bytes.
    ///
    /// # Errors
    /// [`ProfileError`]: too large, not JSON, another schema, a missing, unknown or mistyped key, a bad unit name or
    /// a unit listed twice.
    pub fn parse(bytes: &[u8]) -> Result<Self, ProfileError> {
        if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_PROFILE_BYTES) {
            return Err(ProfileError::TooLarge);
        }
        let value: Value = serde_json::from_slice(bytes).map_err(|_| ProfileError::Syntax)?;
        // The schema tag first: another version is never read with v1's rules (SEAM-19 §5).
        match value.get("schema") {
            Some(Value::String(s)) if s == SCHEMA => {}
            Some(Value::String(s)) => {
                return Err(ProfileError::UnsupportedSchema {
                    found: Some(s.clone()),
                });
            }
            _ => return Err(ProfileError::UnsupportedSchema { found: None }),
        }
        let profile: Self = serde_json::from_value(value).map_err(|_| ProfileError::Shape)?;
        if !is_unit_name(&profile.core.unit) || is_template(&profile.core.unit) {
            return Err(ProfileError::UnitName { at: "core.unit" });
        }
        if !is_unit_name(&profile.core.logs.journald_unit)
            || is_template(&profile.core.logs.journald_unit)
        {
            return Err(ProfileError::UnitName {
                at: "core.logs.journald_unit",
            });
        }
        let mut seen = BTreeSet::new();
        for unit in &profile.role_units {
            if !is_unit_name(unit) {
                return Err(ProfileError::UnitName { at: "role_units" });
            }
            if !seen.insert(unit.as_str()) {
                return Err(ProfileError::DuplicateUnit);
            }
        }
        Ok(profile)
    }

    /// The role units as listed, templates in their `@.` form.
    #[must_use]
    pub fn role_units(&self) -> &[String] {
        &self.role_units
    }

    /// The role units as `systemctl` patterns: each template expanded to its `@*` glob ([`unit_glob`]).
    #[must_use]
    pub fn role_unit_globs(&self) -> Vec<String> {
        self.role_units.iter().map(|u| unit_glob(u)).collect()
    }
}
