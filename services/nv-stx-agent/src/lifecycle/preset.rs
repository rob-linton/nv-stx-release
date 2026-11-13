//! The BOM the selected preset binds (SEAM-19 §3.27 "The BOM bound to the selected preset", §3.9; 0.29).
//!
//! `node.toml` `resources.preset` names a `ResourcePreset` `<name>@<revision>`, read from
//! `<share>/presets/<name>@<revision>.json`. Its `bom` (a `bom_digest`) selects `<share>/bom/<bom>.json`. The BOM is
//! accepted only when four values are equal: the file-name stem (by construction: the file is opened by the preset's
//! `bom`), the record's own `bom_digest`, the digest recomputed over the record (`nv_stx_config::bom::digest_of`,
//! never the file's SHA-256), and the preset's `bom`. Lookup is by digest, never by a card slug or an unbound file.
//! Every gap fails closed with exit 78 naming what is absent (XO, 4 November 2026: no invented default). The core
//! package ships two presets (`packaging/core/share/`): `empty-core@2` (the `node.toml` default, SEAM-19 §3.10), bound
//! to the fsp01 r3 BOM (the DMI part-number form), and `empty-core@1`, still bound to r2 (a revision is immutable,
//! SEAM-19 §5). Every other
//! selection, and every host the selected preset's BOM does not admit, is refused.
//!
//! The preset is read whole (`nv_stx_config::preset::ResourcePreset`, §3.8), and [`fit`] is the §3.12 "preset fit
//! check" after the BOM preflight: a budgeted preset is checked against the node's MemTotal and online CPUs, and an
//! unfit one stops the start with exit 78 and `DEP_PRESET_UNFIT` before READY. The shipped `empty-core` presets carry
//! no budget: their fit is not evaluated (logged, never a pass) and nothing more is read.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use nv_stx_config::bom::{BomExpectation, BoundBomError, load_bound};
use nv_stx_config::bootstrap::PresetRef;
use nv_stx_config::preset::{FitOutcome, Observed, PresetFileError, ResourcePreset, check_fit};

use super::StartupError;
use super::probe::{MissingFacts, PlatformProber};

/// The production directory holding `presets/` and `bom/` (SEAM-19 §3.9, 0.29).
pub(crate) const PRODUCTION_SHARE_DIR: &str = "/usr/lib/nv-stx/core/share";

/// A preset file is a few KiB at most; anything larger is refused unread.
pub(crate) const MAX_PRESET_BYTES: u64 = 64 << 10;
/// The fsp01 BOM is under 8 KiB; 256 KiB bounds a mistaken or hostile file.
pub(crate) const MAX_BOM_BYTES: u64 = 256 << 10;

/// Why the preset's BOM could not be resolved. Each names the preset and, once known, the BOM digest.
#[derive(Debug)]
pub(crate) enum PresetError {
    /// No preset file for the selected preset.
    PresetAbsent { preset: String },
    /// The preset file exists but cannot be read, or is over [`MAX_PRESET_BYTES`].
    PresetUnreadable { preset: String, why: String },
    /// The preset file is not a valid binding (schema, id or bom), or names another preset.
    PresetInvalid { preset: String, why: String },
    /// No BOM file for the preset's `bom`.
    BomAbsent { preset: String, digest: String },
    /// The BOM file exists but cannot be read, or is over [`MAX_BOM_BYTES`].
    BomUnreadable {
        preset: String,
        digest: String,
        why: String,
    },
    /// The BOM file is not the record the preset binds (strict JSON, canonical subset, the four-way digest equality)
    /// or not a readable `nv-stx.platform-bom.v1` record.
    BomInvalid {
        preset: String,
        digest: String,
        error: BoundBomError,
    },
}

impl fmt::Display for PresetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PresetAbsent { preset } => write!(f, "preset `{preset}` not found"),
            Self::PresetUnreadable { preset, why } => {
                write!(f, "preset `{preset}` is unreadable: {why}")
            }
            Self::PresetInvalid { preset, why } => write!(f, "preset `{preset}` is invalid: {why}"),
            Self::BomAbsent { preset, digest } => {
                write!(f, "BOM `{digest}` for preset `{preset}` not found")
            }
            Self::BomUnreadable {
                preset,
                digest,
                why,
            } => write!(
                f,
                "BOM `{digest}` for preset `{preset}` is unreadable: {why}"
            ),
            Self::BomInvalid {
                preset,
                digest,
                error,
            } => write!(f, "BOM `{digest}` for preset `{preset}`: {error}"),
        }
    }
}

impl std::error::Error for PresetError {}

/// Why a bounded read failed.
enum ReadFailure {
    NotFound,
    Io(io::ErrorKind),
    TooLarge(u64),
    NotUtf8,
}

impl ReadFailure {
    fn describe(&self) -> String {
        match self {
            Self::NotFound => "not found".to_owned(),
            Self::Io(k) => k.to_string(),
            Self::TooLarge(max) => format!("larger than {max} bytes"),
            Self::NotUtf8 => "not UTF-8".to_owned(),
        }
    }
}

/// Reads at most `max` bytes of `path` as UTF-8; a larger file is refused without being read whole.
fn read_bounded(path: &Path, max: u64) -> Result<String, ReadFailure> {
    let file = File::open(path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => ReadFailure::NotFound,
        k => ReadFailure::Io(k),
    })?;
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| ReadFailure::Io(e.kind()))?;
    if u64::try_from(bytes.len()).map_or(true, |n| n > max) {
        return Err(ReadFailure::TooLarge(max));
    }
    String::from_utf8(bytes).map_err(|_| ReadFailure::NotUtf8)
}

/// The selected preset, read whole, and the BOM it binds.
#[derive(Debug)]
pub(crate) struct Resolved {
    /// The `nv-stx.resource-preset.v1` record.
    pub(crate) preset: ResourcePreset,
    /// The BOM its `bom` digest selects.
    pub(crate) bom: BomExpectation,
}

/// Resolves `preset` to its record and the BOM it binds, under `share` (production: [`PRODUCTION_SHARE_DIR`]).
///
/// # Errors
/// [`PresetError`] for every gap; the service exits 78 naming it.
pub(crate) fn resolve(share: &Path, preset: &PresetRef) -> Result<Resolved, PresetError> {
    let id = preset.to_string();
    // PresetRef admits only `[a-z0-9-]` names and a decimal revision, so the file name cannot leave `presets/`
    let text = read_bounded(
        &share.join("presets").join(format!("{id}.json")),
        MAX_PRESET_BYTES,
    )
    .map_err(|e| match e {
        ReadFailure::NotFound => PresetError::PresetAbsent { preset: id.clone() },
        other => PresetError::PresetUnreadable {
            preset: id.clone(),
            why: other.describe(),
        },
    })?;
    let record = ResourcePreset::from_json(&text).map_err(|e: PresetFileError| {
        PresetError::PresetInvalid {
            preset: id.clone(),
            why: e.to_string(),
        }
    })?;
    // the BOM is the one bound to the SELECTED preset (SEAM-19 §3.27); a file naming another preset (its `id`
    // differing from the selection and the file-name stem) is refused
    if record.id != id {
        return Err(PresetError::PresetInvalid {
            preset: id,
            // `{:?}`: the value comes from the file and may hold control characters (/check-security L2)
            why: format!("its `id` is {:?}", record.id),
        });
    }
    // `record.bom` is 64 lowercase hex (checked by ResourcePreset), so the file name cannot leave `bom/`
    let digest = record.bom.clone();
    let bom_text = read_bounded(
        &share.join("bom").join(format!("{digest}.json")),
        MAX_BOM_BYTES,
    )
    .map_err(|e| match e {
        ReadFailure::NotFound => PresetError::BomAbsent {
            preset: id.clone(),
            digest: digest.clone(),
        },
        other => PresetError::BomUnreadable {
            preset: id.clone(),
            digest: digest.clone(),
            why: other.describe(),
        },
    })?;
    let bom = load_bound(&bom_text, &digest).map_err(|error| PresetError::BomInvalid {
        preset: id,
        digest,
        error,
    })?;
    Ok(Resolved {
        preset: record,
        bom,
    })
}

/// The fact names [`fit`] reports when a node fact it needs has no value.
pub(crate) const FACT_MEM_TOTAL: &str = "/proc/meminfo MemTotal";
/// See [`FACT_MEM_TOTAL`].
pub(crate) const FACT_ONLINE_CPUS: &str = "/sys/devices/system/cpu/online";

/// The §3.12 preset fit check (SEAM-19 §3.8), run after the BOM preflight and before READY. A budgeted preset reads
/// MemTotal and the online CPUs from `prober` (a missing one is [`StartupError::Facts`], exit 78, never a default);
/// an unbudgeted one reads nothing and is logged as not evaluated. `hosted` is `node.toml`'s `[providers] hosted`.
///
/// # Errors
/// [`StartupError::Facts`] (78) when a budgeted preset's node facts are unknowable; [`StartupError::Unfit`] (78,
/// `DEP_PRESET_UNFIT`) naming every broken rule.
pub(crate) fn fit(
    preset: &ResourcePreset,
    prober: &PlatformProber,
    hosted: &[String],
) -> Result<FitOutcome, StartupError> {
    let observed = if preset.is_budgeted() {
        match (prober.mem_total_bytes(), prober.online_cpus()) {
            (Ok(ram_bytes), Ok(online_cpus)) => Some(Observed {
                ram_bytes,
                online_cpus,
            }),
            (ram, cpus) => {
                let facts = [(FACT_MEM_TOTAL, ram.err()), (FACT_ONLINE_CPUS, cpus.err())]
                    .into_iter()
                    .filter_map(|(name, e)| e.map(|e| (name, e)))
                    .collect();
                return Err(StartupError::Facts(MissingFacts { facts }));
            }
        }
    } else {
        None
    };
    // SEAM-19 INV-DEP-27: a preset whose summed budgets do not fit the node never starts a role
    let outcome = check_fit(preset, observed.as_ref(), hosted).map_err(StartupError::Unfit)?;
    match &outcome {
        FitOutcome::Unbudgeted => tracing::info!(
            f.preset = %preset.id,
            "agent: the preset carries no budget; fit not evaluated (not a pass)"
        ),
        FitOutcome::Fits(s) => tracing::info!(
            f.preset = %preset.id,
            f.memory_need_bytes = s.memory_need_bytes,
            f.memory_have_bytes = s.memory_have_bytes,
            f.cpu_quota_milli = s.cpu_quota_milli,
            f.cpu_capacity_milli = s.cpu_capacity_milli,
            "agent: the preset fits the node"
        ),
    }
    Ok(outcome)
}
