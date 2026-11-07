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

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use nv_stx_config::bom::{BomExpectation, BoundBomError, load_bound};
use nv_stx_config::bootstrap::PresetRef;
use nv_stx_config::preset::{PresetBinding, PresetFileError};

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

/// Resolves `preset` to the BOM it binds, under `share` (production: [`PRODUCTION_SHARE_DIR`]).
///
/// # Errors
/// [`PresetError`] for every gap; the service exits 78 naming it.
pub(crate) fn resolve(share: &Path, preset: &PresetRef) -> Result<BomExpectation, PresetError> {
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
    let binding = PresetBinding::from_json(&text).map_err(|e: PresetFileError| {
        PresetError::PresetInvalid {
            preset: id.clone(),
            why: e.to_string(),
        }
    })?;
    // the BOM is the one bound to the SELECTED preset (SEAM-19 §3.27); a file naming another preset (its `id`
    // differing from the selection and the file-name stem) is refused
    if binding.id != id {
        return Err(PresetError::PresetInvalid {
            preset: id,
            // `{:?}`: the value comes from the file and may hold control characters (/check-security L2)
            why: format!("its `id` is {:?}", binding.id),
        });
    }
    // `binding.bom` is 64 lowercase hex (checked by PresetBinding), so the file name cannot leave `bom/`
    let digest = binding.bom;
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
    load_bound(&bom_text, &digest).map_err(|error| PresetError::BomInvalid {
        preset: id,
        digest,
        error,
    })
}
