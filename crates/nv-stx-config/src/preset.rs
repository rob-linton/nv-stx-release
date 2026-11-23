//! The preset → BOM binding the agent's preflight reads (SEAM-19 §3.27, §3.8; 0.29).
//!
//! `node.toml` `resources.preset` selects `<name>@<revision>`; the agent reads
//! `/usr/lib/nv-stx/core/share/presets/<name>@<revision>.json` (§3.9). [`PresetBinding`] reads exactly three members
//! of that `ResourcePreset` file: `schema`, `id` and `bom`. The full record of §3.8 (the budget block: card totals,
//! platform baseline, reserves, slices and unit budgets) is [`ResourcePreset`], read strictly against
//! `schemas/config/resource-preset.v1.schema.json`, and [`check_fit`] is its fit check (rules 1-7, `DEP_PRESET_UNFIT`).

use std::fmt;

use serde_json::Value;

use crate::bom::is_lower_hex_64;

mod dropin;
mod fit;
mod model;

pub use dropin::{
    META_DEFAULT_PRESET, META_ROLE_UNITS, PRESET_DROPIN, PresetDropIn, meta_role_default,
};
pub use fit::{
    AGENT_MEMORY_FLOOR_BYTES, AGENT_TASKS_FLOOR, FitFailure, FitOutcome, FitRule, FitSummary,
    Observed, PresetUnfit, REGISTERED_HARD_CAP_BYTES, check_fit, needs_worker_pool, provider_unit,
    required_units, units,
};
pub use model::{
    AcceleratorBudget, AcceleratorKind, BaselineMeasurement, Budget, CardTotals, CpuSet,
    MAX_ACCELERATORS, MAX_BASELINE_SERVICES, MAX_ID, MAX_SAFE_INTEGER, MAX_SERVICE_NAME,
    MAX_SLICES, MAX_TEXT, MAX_UNITS_PER_SLICE, MAX_WEIGHT, PlacementProfile, PlatformBaseline,
    PresetStatus, RegisteredBudget, Reserves, ResourcePreset, SliceBudget, UnitBudget,
    WorkerLimits, WorkerPoolBudget, cpu_list, is_slice_name, is_unit_name,
};

/// The preset record's schema tag.
pub const SCHEMA: &str = "nv-stx.resource-preset.v1";

/// What the preflight needs of a preset file: its id and the digest of the BOM it was measured on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresetBinding {
    /// `<name>@<revision>`, as the file states it (the caller compares it with the selection and the file name).
    pub id: String,
    /// The bound BOM's `bom_digest`, 64 lowercase hex digits.
    pub bom: String,
}

/// Why a preset file was refused (exit 78 at the agent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresetFileError {
    /// Not JSON, a duplicate key, or not an object.
    Syntax(String),
    /// `schema` is absent or names another schema.
    Schema {
        /// The value found, if it was a string.
        found: Option<String>,
    },
    /// `id` is absent or not a string ([`ResourcePreset::from_json`]: or not `<name>@<revision>`).
    Id,
    /// `bom` is absent or not 64 lowercase hex digits.
    Bom,
    /// The full record breaks the schema or a rule it cannot state ([`ResourcePreset::from_json`] only).
    Invalid(String),
}

impl fmt::Display for PresetFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(m) => write!(f, "not a preset record: {m}"),
            Self::Schema { found: Some(s) } => write!(f, "schema {s:?} is not {SCHEMA:?}"),
            Self::Schema { found: None } => write!(f, "schema must be {SCHEMA:?}"),
            Self::Id => f.write_str("`id` must be a `<name>@<revision>` string"),
            Self::Bom => f.write_str("`bom` must be 64 lowercase hex digits"),
            Self::Invalid(m) => write!(f, "not a valid resource preset: {m}"),
        }
    }
}

impl std::error::Error for PresetFileError {}

impl PresetBinding {
    /// Reads `schema`, `id` and `bom` of a preset file (strict JSON: a duplicate key is refused).
    ///
    /// # Errors
    /// [`PresetFileError`] for each member that is absent or of the wrong form.
    pub fn from_json(text: &str) -> Result<Self, PresetFileError> {
        let v =
            crate::strict_json::parse(text).map_err(|e| PresetFileError::Syntax(e.to_string()))?;
        let Value::Object(o) = &v else {
            return Err(PresetFileError::Syntax("not an object".into()));
        };
        match o.get("schema") {
            Some(Value::String(s)) if s == SCHEMA => {}
            Some(Value::String(s)) => {
                return Err(PresetFileError::Schema {
                    found: Some(s.clone()),
                });
            }
            _ => return Err(PresetFileError::Schema { found: None }),
        }
        let id = match o.get("id") {
            Some(Value::String(s)) => s.clone(),
            _ => return Err(PresetFileError::Id),
        };
        let bom = match o.get("bom") {
            Some(Value::String(s)) if is_lower_hex_64(s) => s.clone(),
            _ => return Err(PresetFileError::Bom),
        };
        Ok(Self { id, bom })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test module; SEAM-01 §3.11

    use super::*;

    const BOM: &str = "040bc8c16077fba497b278b9c6861685365afda3f217f312e74bbd981979cfe0";

    /// SEAM-19 §3.27 (0.29). PRESERVE: the three members read, other members ignored (the §3.8 slice's). DENY: each
    /// member wrong, a duplicate key, and an uppercase digest.
    #[test]
    fn ct_dep_43_preset_binding_reads_three_members_and_fails_closed() {
        let ok = format!(
            r#"{{"schema":"{SCHEMA}","id":"empty-core@1","bom":"{BOM}","slices":{{"agent":1}}}}"#
        );
        assert_eq!(
            PresetBinding::from_json(&ok).unwrap(),
            PresetBinding {
                id: "empty-core@1".into(),
                bom: BOM.into()
            }
        );
        let cases = [
            (
                format!(r#"{{"id":"empty-core@1","bom":"{BOM}"}}"#),
                PresetFileError::Schema { found: None },
            ),
            (
                format!(r#"{{"schema":"nv-stx.resource-preset.v2","id":"e@1","bom":"{BOM}"}}"#),
                PresetFileError::Schema {
                    found: Some("nv-stx.resource-preset.v2".into()),
                },
            ),
            (
                format!(r#"{{"schema":"{SCHEMA}","id":1,"bom":"{BOM}"}}"#),
                PresetFileError::Id,
            ),
            (
                format!(
                    r#"{{"schema":"{SCHEMA}","id":"e@1","bom":"{}"}}"#,
                    BOM.to_uppercase()
                ),
                PresetFileError::Bom,
            ),
            (
                format!(r#"{{"schema":"{SCHEMA}","id":"e@1"}}"#),
                PresetFileError::Bom,
            ),
        ];
        for (text, want) in cases {
            assert_eq!(PresetBinding::from_json(&text), Err(want), "{text}");
        }
        let dup = format!(r#"{{"schema":"{SCHEMA}","id":"a@1","id":"b@1","bom":"{BOM}"}}"#);
        assert!(matches!(
            PresetBinding::from_json(&dup),
            Err(PresetFileError::Syntax(_))
        ));
        assert!(matches!(
            PresetBinding::from_json("[]"),
            Err(PresetFileError::Syntax(_))
        ));
    }

    /// The presets the core package ships (`packaging/core/share/presets/`), read as shipped: `empty-core@1`
    /// still binds the fsp01 r2 BOM, and `empty-core@2` binds r3 (a revision is immutable, SEAM-19 §5, so the new BOM
    /// is a new revision); the budgeted `dev-combined-bf3-b3220@2`, `@3`, `@4` and `@5` bind r3 too. The digests are
    /// `bom-digest.py --check`'s, never recomputed here.
    #[test]
    fn ct_dep_43_both_shipped_presets_bind_their_own_bom() {
        for (id, bom) in [
            ("empty-core@1", BOM),
            (
                "empty-core@2",
                "c2bd9cecdb0b1619f4f294a9ed9af161e515ad2056083b087ee421cf4ceb626a",
            ),
            (
                "dev-combined-bf3-b3220@2",
                "c2bd9cecdb0b1619f4f294a9ed9af161e515ad2056083b087ee421cf4ceb626a",
            ),
            (
                "dev-combined-bf3-b3220@3",
                "c2bd9cecdb0b1619f4f294a9ed9af161e515ad2056083b087ee421cf4ceb626a",
            ),
            (
                "dev-combined-bf3-b3220@4",
                "c2bd9cecdb0b1619f4f294a9ed9af161e515ad2056083b087ee421cf4ceb626a",
            ),
            (
                "dev-combined-bf3-b3220@5",
                "c2bd9cecdb0b1619f4f294a9ed9af161e515ad2056083b087ee421cf4ceb626a",
            ),
        ] {
            let text = std::fs::read_to_string(format!(
                "{}/../../packaging/core/share/presets/{id}.json",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap_or_else(|e| panic!("harness: shipped preset {id} unreadable (NO DATA): {e}"));
            assert_eq!(
                PresetBinding::from_json(&text).unwrap(),
                PresetBinding {
                    id: id.into(),
                    bom: bom.into()
                }
            );
        }
    }
}
