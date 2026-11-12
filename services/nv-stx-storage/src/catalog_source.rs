//! S1.23 P6 slice 2: storage's door to the signed metadata catalog (SEAM-03 OD-MD-36 C1, lane nv-stx8's conditions).
//! [`stand_ins`] turns `[metadata] catalog` ([`CatalogConfig`]) into CP-019's [`ProductStandIns`]:
//! - no catalog configured is [`ProductStandIns::None`], exactly CP-019's `NoStandIns`: the adapter answers
//!   `MD_VALUE_MALFORMED` before any snapshot;
//! - a catalog CP-019's [`SignedCatalog::load_signed`] refuses (another root or pin, another trust domain or cluster, a
//!   generation below the floor, a missing, oversized or malformed file) is `None` too, logged once at error with its
//!   rule, with no fallback to another source and nothing served partly;
//! - an accepted catalog is [`ProductStandIns::Catalog`].
//!
//! The floor (SEAM-13 INV-ID-12): the floor in force is max(`catalog_min_generation`, the floor file). The file holds
//! the highest generation storage has accepted, as canonical decimal and a newline, written atomically (a 0600 temporary
//! file, fsync, rename, directory fsync) before the catalog counts. An absent file uses the configured minimum and is
//! created on the first accept; a file that cannot be read or holds no generation of at least 1 refuses the catalog,
//! never reads as 0. A floor that cannot be made durable refuses the catalog too, so a restart can never lower it.
//!
//! P5b's product META host calls [`stand_ins`] at start with the service identity's verified bundle.

use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;

use nv_stx_cp_019_tikv_metadata::catalog::{Catalog, ProductStandIns, SignedCatalog, SourceError};
use nv_stx_identity::trust::VerifiedTrustBundle;
use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;

use crate::config::CatalogConfig;

/// The most bytes a floor file holds: `u64::MAX` in decimal (20 digits) and a newline.
const FLOOR_FILE_MAX: u64 = 21;

/// Why a configured catalog was refused. Never a value from the file.
#[derive(Debug)]
pub(crate) enum CatalogRefusal {
    /// CP-019 refused the catalog (its rule: `ID_CERT_CHAIN_INVALID`, `ID_FLOOR_ROLLBACK`, a `DEP_CONFIG_*` rule).
    Catalog(SourceError),
    /// The floor file is not a regular file storage can read, or holds no generation of at least 1.
    Floor(&'static str),
    /// The accepted generation could not be made durable.
    FloorWrite(std::io::Error),
}

impl CatalogRefusal {
    /// The rule name the error log carries.
    pub(crate) fn rule(&self) -> &'static str {
        match self {
            Self::Catalog(e) => e.rule(),
            Self::Floor(_) => "MD_VALUE_MALFORMED",
            Self::FloorWrite(_) => "ERR_INTERNAL",
        }
    }
}

impl core::fmt::Display for CatalogRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Catalog(e) => write!(f, "{e}"),
            Self::Floor(rule) => write!(f, "the catalog floor file {rule}"),
            Self::FloorWrite(e) => write!(f, "the catalog floor file cannot be written: {e}"),
        }
    }
}

/// The product stand-ins of `cfg` for a node whose trust bundle `bundle` verified under its root pin (module docs).
pub(crate) fn stand_ins(
    cfg: Option<&CatalogConfig>,
    bundle: &VerifiedTrustBundle,
) -> ProductStandIns {
    let Some(cfg) = cfg else {
        return ProductStandIns::None;
    };
    match load(cfg, bundle) {
        Ok(catalog) => {
            // S1.23 run 9 DIAGNOSIS (scratch, never pushed): the catalog this start serves
            tracing::warn!(
                diag = "s123-run9",
                generation = ?catalog.generation(),
                endpoints = ?catalog.endpoints(),
                assignments = ?catalog.assignments(),
                "storage: metadata catalog loaded"
            );
            ProductStandIns::Catalog(Arc::new(catalog))
        }
        Err(e) => {
            // SEAM-03 INV-MD-61: a refused catalog holds no stand-in; the rule and the key only, never a file value
            tracing::error!(
                rule = e.rule(),
                key = crate::config::CATALOG_KEY,
                "metadata catalog refused, no stand-in is served: {e}"
            );
            ProductStandIns::None
        }
    }
}

/// The catalog of `cfg` under the floor in force, with the floor file raised to its generation (module docs).
///
/// # Errors
/// [`CatalogRefusal`] (module docs); the floor file is unchanged on every refusal.
pub(crate) fn load(
    cfg: &CatalogConfig,
    bundle: &VerifiedTrustBundle,
) -> Result<Catalog, CatalogRefusal> {
    let stored = read_floor(&cfg.floor)?;
    let floor = stored.map_or(cfg.min_generation.get(), |s| {
        s.max(cfg.min_generation.get())
    });
    let catalog =
        Catalog::load_signed(&cfg.path, bundle, floor).map_err(CatalogRefusal::Catalog)?;
    let generation = catalog
        .generation()
        .ok_or(CatalogRefusal::Floor("has no signed generation to keep"))?;
    // SEAM-13 INV-ID-12: the accepted generation is durable before the catalog counts, so a restart never lowers it
    if stored.is_none_or(|s| generation > s) {
        write_floor(&cfg.floor, generation)?;
    }
    Ok(catalog)
}

/// The stored floor: `None` when the file does not exist.
fn read_floor(path: &Path) -> Result<Option<u64>, CatalogRefusal> {
    let fd = match rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => return Err(CatalogRefusal::Floor("is a symlink")),
        Err(_) => return Err(CatalogRefusal::Floor("cannot be opened")),
    };
    let file = std::fs::File::from(fd);
    let meta = file
        .metadata()
        .map_err(|_| CatalogRefusal::Floor("cannot be read"))?;
    if !meta.file_type().is_file() {
        return Err(CatalogRefusal::Floor("is not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(FLOOR_FILE_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| CatalogRefusal::Floor("cannot be read"))?;
    parse_floor(&bytes).map(Some).ok_or(CatalogRefusal::Floor(
        "does not hold a generation of at least 1",
    ))
}

/// Canonical decimal (no sign, no leading zero) of a generation of at least 1, and one newline.
fn parse_floor(bytes: &[u8]) -> Option<u64> {
    let digits = bytes.strip_suffix(b"\n")?;
    if digits.is_empty() || digits.first() == Some(&b'0') || !digits.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    core::str::from_utf8(digits).ok()?.parse::<u64>().ok()
}

/// Replaces the floor file with `generation`, atomically and durably.
fn write_floor(path: &Path, generation: u64) -> Result<(), CatalogRefusal> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(CatalogRefusal::Floor("has no parent directory"));
    };
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(".tmp");
    let tmp = dir.join(tmp_name);
    let write = || -> std::io::Result<()> {
        // a temporary left by a crash before its rename is never the floor; replace it
        match std::fs::remove_file(&tmp) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let fd = rustix::fs::open(
            &tmp,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?;
        let mut file = std::fs::File::from(fd);
        file.write_all(format!("{generation}\n").as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)?;
        std::fs::File::open(dir)?.sync_all()
    };
    write().map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        CatalogRefusal::FloorWrite(e)
    })
}

#[cfg(test)]
mod tests;
