//! The files an operator's webhook configuration names (S4.23 piece B): a destination's signing key and the trust
//! anchors. One reader for every host that configures [`super::WebhookEgress`] (storage's `[dev_worker]` and
//! `nv-stx-plugin dev`), so a key is read the same way everywhere.
//!
//! Each file is opened once, with `O_NOFOLLOW` (a symlink is refused, never followed) and `O_NONBLOCK` (a FIFO cannot
//! hold the open), and checked on that open descriptor (`fstat`), so the file read is the file checked (review L2 of
//! piece A: no check-by-path, then reopen-by-path).

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// The largest trust-anchor file read.
pub const MAX_ANCHOR_FILE: u64 = 64 * 1024;
/// The largest key file read: one byte past the signer's 64, so a longer key is refused (by the destination's
/// length check), never truncated.
pub const MAX_KEY_READ: u64 = 65;

/// Why a configuration file was refused. `Display` names the rule, never the file's content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileError {
    /// It could not be opened or read (a symlink is refused here: `O_NOFOLLOW`).
    Io(std::io::ErrorKind),
    /// It is not a regular file.
    NotRegular,
    /// A key file readable or writable by group or others.
    Exposed,
    /// Over the size limit.
    TooLarge,
}

impl std::fmt::Display for FileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(k) => write!(f, "cannot be read ({k}; a symlink is refused)"),
            Self::NotRegular => f.write_str("not a regular file"),
            Self::Exposed => {
                f.write_str("readable or writable by group or others (mode must be 0600 or 0400)")
            }
            Self::TooLarge => f.write_str("over the size limit"),
        }
    }
}

impl std::error::Error for FileError {}

/// Opens `path` without following a symlink and checks, on the open descriptor, that it is a regular file.
fn open_regular(path: &Path) -> Result<File, FileError> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| FileError::Io(e.kind()))?;
    let meta = f.metadata().map_err(|e| FileError::Io(e.kind()))?;
    if !meta.file_type().is_file() {
        return Err(FileError::NotRegular);
    }
    Ok(f)
}

/// A signing key file: a regular file nobody but its owner may read or write (mode 0600 or 0400), holding the raw key,
/// read up to [`MAX_KEY_READ`] bytes. The bytes go straight into a [`super::WebhookDestination`], which zeroes them.
///
/// # Errors
/// [`FileError`]: not openable (or a symlink), not a regular file, or group or other access.
pub fn read_key_file(path: &Path) -> Result<Vec<u8>, FileError> {
    let f = open_regular(path)?;
    let meta = f.metadata().map_err(|e| FileError::Io(e.kind()))?;
    // the key is a secret: group or other access refuses it, as ssh refuses a readable private key
    if meta.mode() & 0o077 != 0 {
        return Err(FileError::Exposed);
    }
    let mut bytes = Vec::with_capacity(MAX_KEY_READ as usize);
    f.take(MAX_KEY_READ)
        .read_to_end(&mut bytes)
        .map_err(|e| FileError::Io(e.kind()))?;
    Ok(bytes)
}

/// A regular file of at most `max` bytes (the trust anchors: [`MAX_ANCHOR_FILE`]).
///
/// # Errors
/// [`FileError`]: not openable (or a symlink), not a regular file, or over `max`.
pub fn read_bounded_file(path: &Path, max: u64) -> Result<Vec<u8>, FileError> {
    let f = open_regular(path)?;
    let mut bytes = Vec::new();
    f.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| FileError::Io(e.kind()))?;
    if bytes.len() as u64 > max {
        return Err(FileError::TooLarge);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // unit tests; SEAM-01 §3.11

    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn scratch(tag: &str) -> std::path::PathBuf {
        let d =
            std::env::temp_dir().join(format!("nvstx-webhook-files-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn write(path: &Path, bytes: &[u8], mode: u32) {
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// ALLOW: an owner-only key is read whole (0600 and 0400); a bounded file at its limit is read.
    #[test]
    fn owner_only_keys_and_bounded_files_are_read() {
        let d = scratch("allow");
        for mode in [0o600, 0o400] {
            let k = d.join(format!("k{mode:o}"));
            write(&k, &[7u8; 32], mode);
            assert_eq!(read_key_file(&k).unwrap(), vec![7u8; 32]);
        }
        let a = d.join("ca.pem");
        write(&a, &[b'x'; 16], 0o644);
        assert_eq!(read_bounded_file(&a, 16).unwrap().len(), 16);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// DENY: group or other access, a symlink (even to an owner-only key), a directory, a missing file and a file
    /// over its limit are refused, and no refusal shows the content.
    #[test]
    fn exposed_linked_and_oversized_files_are_refused() {
        let d = scratch("deny");
        for mode in [0o640, 0o604, 0o660, 0o644] {
            let k = d.join(format!("k{mode:o}"));
            write(&k, b"0123456789abcdef0123456789abcdef", mode);
            let e = read_key_file(&k).unwrap_err();
            assert_eq!(e, FileError::Exposed, "{mode:o}");
            assert!(!e.to_string().contains("0123456789abcdef"));
        }
        let real = d.join("real");
        write(&real, &[7u8; 32], 0o600);
        let link = d.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(matches!(read_key_file(&link), Err(FileError::Io(_))));
        assert_eq!(read_key_file(&d), Err(FileError::NotRegular));
        assert!(matches!(
            read_key_file(&d.join("absent")),
            Err(FileError::Io(std::io::ErrorKind::NotFound))
        ));
        let a = d.join("ca.pem");
        write(&a, &[b'x'; 17], 0o644);
        assert_eq!(read_bounded_file(&a, 16), Err(FileError::TooLarge));
        let _ = std::fs::remove_dir_all(&d);
    }
}
