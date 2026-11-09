//! The verified manifest kept beside each staged tree: `staged/<digest>.manifest.json` (SEAM-19 owner ruling Q1 of
//! 8 November 2026, for nv-stx4's #1461 and the core updater's request).
//!
//! The staged tree holds only the manifest's files, so the manifest itself is kept next to it: exactly the JCS bytes
//! the verifier hashed into the artifact digest ([`nv_stx_package::verify::Verified::manifest_bytes`]), with the tree's
//! owner and mode (the agent's, 0640). Every reader re-checks `sha256(bytes) == digest` before it reads a field, and a
//! mismatch or a missing file fails closed ([`read`]). The file lives and dies with its tree: written when the tree is
//! staged, removed with it, and kept by the start-up fold only for a digest a `0x8030` record names.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use nv_stx_package::sha256;
use nv_stx_types::ArtifactDigest;

/// The suffix after the digest text.
pub(crate) const SUFFIX: &str = ".manifest.json";

/// The largest manifest kept: the container's own bound.
const MAX_BYTES: u64 = nv_stx_config::core_update::MAX_MANIFEST_BYTES as u64;

/// `staged/<digest>.manifest.json`.
pub(crate) fn path(staged: &Path, digest: &ArtifactDigest) -> PathBuf {
    staged.join(format!("{digest}{SUFFIX}"))
}

/// The digest a directory entry's name gives when it is a kept manifest's name, else `None`.
pub(crate) fn digest_of_name(name: &str) -> Option<ArtifactDigest> {
    name.strip_suffix(SUFFIX)
        .and_then(|d| ArtifactDigest::from_str(d).ok())
}

/// Why a kept manifest cannot be used.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ManifestError {
    /// No file, or not a regular file reached without a symlink.
    Missing,
    /// Larger than any manifest can be.
    TooLarge,
    /// The bytes do not hash to the digest.
    DigestMismatch,
    /// The file could not be read.
    Io,
}

/// Writes `bytes` as `digest`'s kept manifest, unless a file with exactly those bytes is there already. The bytes must
/// hash to `digest`; the file is written to a temporary name, synced and renamed into place.
pub(crate) fn write(
    staged: &Path,
    digest: &ArtifactDigest,
    bytes: &[u8],
    tmp_tag: &str,
) -> io::Result<()> {
    if sha256(bytes) != digest.0 {
        return Err(io::Error::other(
            "the manifest bytes do not hash to the artifact digest",
        ));
    }
    let dest = path(staged, digest);
    if read(staged, digest).is_ok() {
        return Ok(());
    }
    let tmp = staged.join(format!(".tmp-{tmp_tag}{SUFFIX}"));
    let _ = fs::remove_file(&tmp);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(&tmp)?;
    let done = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = done.and_then(|()| fs::rename(&tmp, &dest)) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// `digest`'s kept manifest bytes, after checking they hash to it. Opened without following a symlink, bounded.
pub(crate) fn read(staged: &Path, digest: &ArtifactDigest) -> Result<Vec<u8>, ManifestError> {
    let p = path(staged, digest);
    let f = OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(&p)
        .map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => ManifestError::Missing,
            _ if e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) => {
                ManifestError::Missing
            }
            _ => ManifestError::Io,
        })?;
    let meta = f.metadata().map_err(|_| ManifestError::Io)?;
    if !meta.is_file() {
        return Err(ManifestError::Missing);
    }
    if meta.len() > MAX_BYTES {
        return Err(ManifestError::TooLarge);
    }
    let mut bytes = Vec::new();
    File::take(f, MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ManifestError::Io)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(ManifestError::TooLarge);
    }
    if sha256(&bytes) != digest.0 {
        return Err(ManifestError::DigestMismatch);
    }
    Ok(bytes)
}

/// Removes `digest`'s kept manifest, if any.
pub(crate) fn remove(staged: &Path, digest: &ArtifactDigest) {
    let _ = fs::remove_file(path(staged, digest));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest_of(b: &[u8]) -> ArtifactDigest {
        ArtifactDigest(sha256(b))
    }

    /// A fresh directory under the system temp dir, removed on drop.
    struct Scratch(PathBuf);
    impl Scratch {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "nvstx-staged-manifest-{tag}-{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Scratch(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_kept_manifest_reads_back_only_under_its_own_digest() {
        let d = Scratch::new("a");
        let bytes = br#"{"name":"nv-stx-core"}"#;
        let dg = digest_of(bytes);
        write(d.path(), &dg, bytes, "u1").unwrap();
        assert_eq!(read(d.path(), &dg).unwrap(), bytes);
        let name = path(d.path(), &dg)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(digest_of_name(&name), Some(dg));
        assert_eq!(
            digest_of_name(&dg.to_string()),
            None,
            "the tree's own name is not a manifest's"
        );
        // a second write of the same bytes keeps the file; no temporary is left
        write(d.path(), &dg, bytes, "u2").unwrap();
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
    }

    #[test]
    fn bytes_that_do_not_hash_to_the_digest_are_neither_written_nor_read() {
        let d = Scratch::new("b");
        let bytes = br#"{"name":"nv-stx-core"}"#;
        let dg = digest_of(bytes);
        assert!(write(d.path(), &dg, b"{}", "u1").is_err());
        assert_eq!(read(d.path(), &dg), Err(ManifestError::Missing));
        write(d.path(), &dg, bytes, "u1").unwrap();
        fs::write(path(d.path(), &dg), br#"{"name":"evil"}"#).unwrap();
        assert_eq!(read(d.path(), &dg), Err(ManifestError::DigestMismatch));
        remove(d.path(), &dg);
        assert_eq!(read(d.path(), &dg), Err(ManifestError::Missing));
    }

    #[test]
    fn a_symlinked_manifest_is_missing() {
        let d = Scratch::new("c");
        let bytes = br#"{"name":"nv-stx-core"}"#;
        let dg = digest_of(bytes);
        let elsewhere = d.path().join("elsewhere.json");
        fs::write(&elsewhere, bytes).unwrap();
        std::os::unix::fs::symlink(&elsewhere, path(d.path(), &dg)).unwrap();
        assert_eq!(read(d.path(), &dg), Err(ManifestError::Missing));
    }
}
