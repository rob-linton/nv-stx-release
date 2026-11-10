//! S1.23 P11: the lb's catalog door. In a product build the `lb.s3` endpoint directory comes from the same root-signed
//! metadata catalog storage loads (`[metadata] catalog`, [`CatalogConfig`]), never from a file of the lb's own. This is
//! the only lb module that names `Catalog::from_verified` (check-layers lets the lb name it; the lb never names
//! `Catalog::parse_unsigned`).
//!
//! **Order** (CP-019's `SignedCatalog::from_signed`, copied exactly): the catalog file is read bounded at
//! [`MAX_FILE_LEN`] with `O_NOFOLLOW` and judged as the regular file actually opened, then verified by SEAM-13
//! `trust::verify_catalog` (the only signature verifier) under the root pin the lb's own trust bundle verified under,
//! then handed to `Catalog::from_verified` with that bundle's trust domain and cluster and the floor in force. Then
//! [`EndpointDirectory::from_catalog`] builds the directory for the alias the lb's endpoint certificate serves.
//!
//! **Outcomes** (the start calls [`directory`] after the `[identity.store]` product load, whose bundle was verified at
//! the synchronised clock, and before the `lb.s3` bind):
//! - no `[metadata] catalog`: the empty directory and one WARN (every `lb.s3` request answers 421);
//! - accepted: the directory, and the floor file raised to the catalog's generation, durable before the directory is
//!   returned, so before any request is resolved against it;
//! - refused (any `verify_catalog` or `from_verified` refusal, a catalog or floor file error, a row rule of
//!   `from_catalog`): an EMPTY directory and ONE error line with the rule and the key, never a value. Never exit 78 and
//!   never a half-applied directory (SEAM-03 OD-MD-36 C1; nv-stx8's condition F4): the start goes on and binds
//!   `lb.s3`, where every request answers 421, and the floor file is unchanged.
//!
//! **The floor** (SEAM-13 INV-ID-12): the floor in force is max(`catalog_min_generation`, the floor file). The file
//! holds the highest generation this lb has accepted, as canonical decimal and a newline, written atomically (a 0600
//! temporary file, fsync, rename, directory fsync) only after a full accept. An absent file uses the configured minimum
//! and is created on the first accept; a file that cannot be read or holds no generation of at least 1 refuses the
//! catalog, never reads as 0. A floor that cannot be made durable refuses the catalog too, so a restart never lowers
//! it.
//!
//! The floor helpers are a copy of their twin in nv-stx-storage, `src/catalog_source.rs` (`read_floor`, `parse_floor`,
//! `write_floor`), kept in step by hand. No crate both binaries link fits them without a new edge: nv-stx-identity
//! reads files with std only (no `O_NOFOLLOW` open), nv-stx-net owns listeners and endpoints, not a catalog's floor,
//! and nv-stx-metadata and nv-stx-config do no file I/O of this kind.
#![cfg_attr(
    feature = "bed-file-identity",
    allow(
        dead_code,
        reason = "a bed build keeps its identity.files.endpoints directory; its tests verify catalogs here"
    )
)]

#[cfg(not(feature = "bed-file-identity"))]
use std::io::{Read, Write};
#[cfg(not(feature = "bed-file-identity"))]
use std::path::Path;

use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::trust::{VerifiedTrustBundle, verify_catalog};
#[cfg(not(feature = "bed-file-identity"))]
use nv_stx_metadata::catalog::MAX_FILE_LEN;
use nv_stx_metadata::catalog::{Catalog, DocumentError};
#[cfg(not(feature = "bed-file-identity"))]
use rustix::fs::{Mode, OFlags};
#[cfg(not(feature = "bed-file-identity"))]
use rustix::io::Errno;

#[cfg(not(feature = "bed-file-identity"))]
use super::EndpointDirectory;
#[cfg(not(feature = "bed-file-identity"))]
use crate::config::{CATALOG_FLOOR_KEY, CATALOG_KEY, CatalogConfig};

/// The most bytes a floor file holds: `u64::MAX` in decimal (20 digits) and a newline.
#[cfg(not(feature = "bed-file-identity"))]
const FLOOR_FILE_MAX: u64 = 21;

/// Why a configured catalog was refused. Never a value from either file.
#[derive(Debug)]
pub(crate) enum CatalogRefusal {
    /// `verify_catalog` refused the signature, the root, the content type or the payload shape.
    Trust(IdCode),
    /// `Catalog::from_verified` refused the document (the floor, the trust domain, the cluster, a row), or
    /// `from_catalog` refused a `front` row.
    Document(DocumentError),
    /// The catalog file is not a regular file the lb can read within [`MAX_FILE_LEN`].
    File(&'static str),
    /// The floor file is not a regular file the lb can read, or holds no generation of at least 1.
    Floor(&'static str),
    /// The accepted generation could not be made durable.
    FloorWrite(std::io::Error),
}

impl CatalogRefusal {
    /// The rule name the error line carries (storage's names).
    pub(crate) fn rule(&self) -> &'static str {
        match self {
            Self::Trust(c) => c.as_str(),
            Self::Document(e) => e.rule(),
            Self::File(_) => "DEP_CONFIG_INVALID",
            Self::Floor(_) => "MD_VALUE_MALFORMED",
            Self::FloorWrite(_) => "ERR_INTERNAL",
        }
    }

    /// The configuration key the refusal is of.
    #[cfg(not(feature = "bed-file-identity"))]
    pub(crate) fn key(&self) -> &'static str {
        match self {
            Self::Floor(_) | Self::FloorWrite(_) => CATALOG_FLOOR_KEY,
            Self::Trust(_) | Self::Document(_) | Self::File(_) => CATALOG_KEY,
        }
    }
}

impl core::fmt::Display for CatalogRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Trust(c) => write!(
                f,
                "not a metadata catalog signed by the trust bundle's root: {}",
                c.as_str()
            ),
            Self::Document(e) => write!(f, "{e}"),
            Self::File(rule) => write!(f, "the catalog file {rule}"),
            Self::Floor(rule) => write!(f, "the catalog floor file {rule}"),
            Self::FloorWrite(e) => {
                write!(f, "the catalog floor file cannot be written: {}", e.kind())
            }
        }
    }
}

/// The catalog in `signed`, verified under `bundle`'s root pin at a generation not below `floor` (CP-019's
/// `SignedCatalog::from_signed`, in its order).
///
/// # Errors
/// [`CatalogRefusal::Trust`] for `verify_catalog`'s refusal; [`CatalogRefusal::Document`] for `from_verified`'s.
pub(crate) fn accept(
    signed: &[u8],
    bundle: &VerifiedTrustBundle,
    floor: u64,
) -> Result<Catalog, CatalogRefusal> {
    // SEAM-13 INV-ID-57: the catalog counts only under the root pin the lb's own bundle verified under, with the
    // catalog's own content type; no second pin can be paired
    let verified = verify_catalog(signed, bundle.root_pin())
        .map_err(|e| CatalogRefusal::Trust(e.id_code()))?;
    // SEAM-13 INV-ID-12: the floor, with the trust domain (INV-ID-17), the cluster and the ring rule (SEAM-03
    // INV-MD-61), is nv-stx-metadata's one post-signature check, over the bundle's own values
    Catalog::from_verified(
        verified.generation,
        &verified.document,
        floor,
        bundle.trust_domain(),
        &bundle.cluster_id(),
    )
    .map_err(CatalogRefusal::Document)
}

/// What an accepted catalog gave.
#[cfg(not(feature = "bed-file-identity"))]
#[derive(Debug)]
pub(crate) struct Accepted {
    /// The catalog's signed generation, now the floor.
    pub(crate) generation: u64,
    /// `front` rows this lb's certificate does not serve, not bound.
    pub(crate) unbound: usize,
}

/// The product start's endpoint directory (module docs): `cfg`'s catalog for an lb whose trust bundle `bundle` verified
/// under its root pin and whose endpoint certificate serves `covered`. Never an error: a refusal is the empty
/// directory and one error line.
#[cfg(not(feature = "bed-file-identity"))]
pub(crate) fn directory(
    cfg: Option<&CatalogConfig>,
    bundle: &VerifiedTrustBundle,
    covered: &str,
) -> EndpointDirectory {
    let Some(cfg) = cfg else {
        tracing::warn!(
            od = "OD-MD-29",
            // `setting`, never `key`: the nvstx.log.v1 encoder redacts any field named with a `key` segment
            setting = CATALOG_KEY,
            "S3 front end: no product endpoint source is configured ([metadata] catalog, S1.23 P11); the endpoint \
             directory is empty and every lb.s3 request answers 421"
        );
        return EndpointDirectory::empty();
    };
    match load(cfg, bundle, covered) {
        Ok((dir, a)) => {
            // SEAM-07 INV-S3-39: counts only, never an alias
            tracing::info!(
                generation = a.generation,
                bound = dir.len(),
                not_bound = a.unbound,
                "S3 front end: endpoint directory loaded from the signed metadata catalog"
            );
            if dir.len() == 0 {
                tracing::warn!(
                    setting = CATALOG_KEY,
                    not_bound = a.unbound,
                    "S3 front end: the metadata catalog binds no endpoint this lb's certificate serves; every lb.s3 \
                     request answers 421"
                );
            }
            dir
        }
        Err(e) => {
            // SEAM-03 OD-MD-36: (C1) a refused catalog binds nothing and never stops the start; the rule and the key
            // only, never a file value
            tracing::error!(
                rule = e.rule(),
                setting = e.key(),
                reason = %e,
                "S3 front end: the metadata catalog is refused; the endpoint directory is empty and every lb.s3 \
                 request answers 421"
            );
            EndpointDirectory::empty()
        }
    }
}

/// The directory of `cfg`'s catalog under the floor in force, with the floor file raised to its generation before it
/// is returned (module docs).
///
/// # Errors
/// [`CatalogRefusal`]; the floor file is unchanged on every refusal.
#[cfg(not(feature = "bed-file-identity"))]
pub(crate) fn load(
    cfg: &CatalogConfig,
    bundle: &VerifiedTrustBundle,
    covered: &str,
) -> Result<(EndpointDirectory, Accepted), CatalogRefusal> {
    let stored = read_floor(&cfg.floor)?;
    let floor = stored.map_or(cfg.min_generation.get(), |s| {
        s.max(cfg.min_generation.get())
    });
    let signed = read_catalog(&cfg.path)?;
    let catalog = accept(&signed, bundle, floor)?;
    let generation = catalog
        .generation()
        .ok_or(CatalogRefusal::Floor("has no signed generation to keep"))?;
    // nv-stx8 F4: every row is checked before any is bound; a refusal here leaves the floor as it was
    let (dir, unbound) =
        EndpointDirectory::from_catalog(&catalog, covered).map_err(CatalogRefusal::Document)?;
    // SEAM-13 INV-ID-12: the accepted generation is durable before the directory is used, so a restart never lowers it
    if stored.is_none_or(|s| generation > s) {
        write_floor(&cfg.floor, generation)?;
    }
    Ok((
        dir,
        Accepted {
            generation,
            unbound,
        },
    ))
}

/// The catalog file at `path`: opened without following a final symlink and without blocking on a FIFO, judged as the
/// regular file actually opened, at most [`MAX_FILE_LEN`] bytes (one more is a refusal, never truncated).
#[cfg(not(feature = "bed-file-identity"))]
fn read_catalog(path: &Path) -> Result<Vec<u8>, CatalogRefusal> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|e| {
        CatalogRefusal::File(match e {
            Errno::LOOP => "is a symlink",
            Errno::NOENT => "does not exist",
            _ => "cannot be opened",
        })
    })?;
    let file = std::fs::File::from(fd);
    let meta = file
        .metadata()
        .map_err(|_| CatalogRefusal::File("cannot be read"))?;
    if !meta.file_type().is_file() {
        return Err(CatalogRefusal::File("is not a regular file"));
    }
    if meta.len() > MAX_FILE_LEN {
        return Err(CatalogRefusal::File("is larger than 64 KiB"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE_LEN.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| CatalogRefusal::File("cannot be read"))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_FILE_LEN {
        return Err(CatalogRefusal::File("is larger than 64 KiB"));
    }
    Ok(bytes)
}

/// The stored floor: `None` when the file does not exist. (Twin: nv-stx-storage `catalog_source::read_floor`.)
#[cfg(not(feature = "bed-file-identity"))]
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
    file.take(FLOOR_FILE_MAX.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| CatalogRefusal::Floor("cannot be read"))?;
    parse_floor(&bytes).map(Some).ok_or(CatalogRefusal::Floor(
        "does not hold a generation of at least 1",
    ))
}

/// Canonical decimal (no sign, no leading zero) of a generation of at least 1, and one newline. (Twin: nv-stx-storage
/// `catalog_source::parse_floor`.)
#[cfg(not(feature = "bed-file-identity"))]
fn parse_floor(bytes: &[u8]) -> Option<u64> {
    let digits = bytes.strip_suffix(b"\n")?;
    if digits.is_empty() || digits.first() == Some(&b'0') || !digits.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    core::str::from_utf8(digits).ok()?.parse::<u64>().ok()
}

/// Replaces the floor file with `generation`, atomically and durably. (Twin: nv-stx-storage
/// `catalog_source::write_floor`.)
#[cfg(not(feature = "bed-file-identity"))]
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
pub(crate) mod tests;
