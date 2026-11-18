//! The BMC credential, by reference (SEAM-26 INV-NVP-34; XO ruling of 16 November 2026): the configuration names a
//! file a launcher fills; this crate reads it and never fetches, logs or echoes it.
//!
//! The file is one line, `<user>:<password>` (a trailing newline is ignored), at most [`CREDENTIAL_MAX`] bytes. It is
//! read with the repository's private-file rule (CP-019's `read_private_file`, nv-stx-identity's key store): an
//! absolute path to a regular file (not a symlink), mode 0600 or tighter, owned by this process's effective uid by
//! SEAM-13's one owner rule (`nv_stx_net::proc_ids`, INV-ID-58), and the inode opened is the inode checked. A file
//! that is group- or world-readable, or another user's, is refused, never repaired or read.
//!
//! The bytes live only in a [`Credential`]: wiped on drop, and its `Debug` prints `<redacted>`. The only use is the
//! HTTP basic-authentication header value, built into a wiped buffer per request ([`crate::client`]).

use std::fmt;
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use nv_stx_net::proc_ids::{self, OwnerRefusal, ProcessIds};
use zeroize::Zeroizing;

/// The largest credential file accepted.
pub const CREDENTIAL_MAX: usize = 1024;

/// Why the credential file was refused: the rule only, never the path's content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredentialError {
    /// The rule that failed.
    pub rule: &'static str,
}

impl fmt::Display for CredentialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "credential file: {}", self.rule)
    }
}

impl std::error::Error for CredentialError {}

const fn bad(rule: &'static str) -> CredentialError {
    CredentialError { rule }
}

/// A BMC basic-authentication credential. Its value is reachable only inside this crate, and only as the header
/// value; it is wiped on drop and never shown.
pub struct Credential {
    /// `Basic <base64(user:password)>`.
    header_value: Zeroizing<String>,
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-26 INV-NVP-34: no secret in diagnostics
        f.write_str("Credential(<redacted>)")
    }
}

impl Credential {
    /// The header value, for the client's request head only.
    pub(crate) fn header_value(&self) -> &str {
        &self.header_value
    }

    /// A credential from its file content `<user>:<password>[\n]`.
    fn from_content(content: &[u8]) -> Result<Self, CredentialError> {
        let content = content
            .strip_suffix(b"\n")
            .map(|c| c.strip_suffix(b"\r").unwrap_or(c))
            .unwrap_or(content);
        let text = std::str::from_utf8(content).map_err(|_| bad("is not UTF-8"))?;
        let (user, password) = text
            .split_once(':')
            .ok_or(bad("must be one line <user>:<password>"))?;
        if user.is_empty() || password.is_empty() {
            return Err(bad("must be one line <user>:<password>"));
        }
        if text.chars().any(char::is_control) {
            return Err(bad("must be one line <user>:<password>"));
        }
        let mut header_value = Zeroizing::new(String::with_capacity(
            6usize.saturating_add(content.len().saturating_mul(4) / 3 + 4),
        ));
        header_value.push_str("Basic ");
        base64_into(content, &mut header_value);
        Ok(Self { header_value })
    }
}

/// Reads the credential file at `path` (module doc).
///
/// # Errors
/// [`CredentialError`] naming the rule.
pub fn read_credential_file(path: &Path) -> Result<Credential, CredentialError> {
    read_credential_file_with(path, process_uids)
}

/// Where the owner check reads this process's uids. The product always passes [`process_uids`]; only this crate's
/// tests pass another view. It is never in a public signature, so no caller can supply a view that makes another
/// user's file pass (CP-019's `UidView` precedent).
pub(crate) type UidView = fn() -> Result<ProcessIds, &'static str>;

/// This process's ids from SEAM-13's one reader; an unreadable source refuses.
pub(crate) fn process_uids() -> Result<ProcessIds, &'static str> {
    // SEAM-13 INV-ID-58: the ids come only from nv_stx_net::proc_ids, and a reader refusal refuses the file
    proc_ids::current().map_err(|_| "cannot establish file ownership")
}

/// [`read_credential_file`] with ownership judged against `uids`.
pub(crate) fn read_credential_file_with(
    path: &Path,
    uids: UidView,
) -> Result<Credential, CredentialError> {
    if !path.is_absolute() {
        return Err(bad("must be an absolute path"));
    }
    let before = std::fs::symlink_metadata(path).map_err(|_| bad("cannot be read"))?;
    if !before.file_type().is_file() {
        return Err(bad("must be a regular file (no symlink)"));
    }
    // SEAM-26 INV-NVP-34: a credential another account can read is refused, never read
    if before.mode() & 0o077 != 0 {
        return Err(bad("must be mode 0600 or tighter"));
    }
    let ids = uids().map_err(bad)?;
    // SEAM-13 INV-ID-58: the one owner rule, the unmapped refusal first
    match proc_ids::owner_rule(before.uid(), ids) {
        Ok(()) => {}
        Err(OwnerRefusal::NotOwner) => return Err(bad("must be owned by this process's uid")),
        Err(_) => return Err(bad("cannot establish file ownership")),
    }
    let f = std::fs::File::open(path).map_err(|_| bad("cannot be read"))?;
    // the file opened is the file checked: a swap between the check and the open changes the inode
    let after = f.metadata().map_err(|_| bad("cannot be read"))?;
    if (after.dev(), after.ino()) != (before.dev(), before.ino()) {
        return Err(bad("changed while it was being opened"));
    }
    if after.mode() & 0o077 != 0 {
        return Err(bad("must be mode 0600 or tighter"));
    }
    let cap = u64::try_from(CREDENTIAL_MAX)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut bytes = Zeroizing::new(Vec::with_capacity(CREDENTIAL_MAX.saturating_add(1)));
    f.take(cap)
        .read_to_end(&mut bytes)
        .map_err(|_| bad("cannot be read"))?;
    if bytes.len() > CREDENTIAL_MAX {
        return Err(bad("is longer than its format allows"));
    }
    Credential::from_content(&bytes)
}

/// Standard base64 (RFC 4648 §4, padded) of `input`, appended to `out`. Written here so the secret passes through no
/// further crate.
fn base64_into(input: &[u8], out: &mut String) {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let sym = |i: u32| char::from(ALPHABET.get((i & 0x3f) as usize).copied().unwrap_or(b'='));
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk.first().copied().unwrap_or(0));
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(sym(n >> 18));
        out.push(sym(n >> 12));
        out.push(if chunk.len() > 1 { sym(n >> 6) } else { '=' });
        out.push(if chunk.len() > 2 { sym(n) } else { '=' });
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::path::PathBuf;

    /// A fresh private scratch directory under the target's temp dir.
    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nvi11-cred-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        d
    }

    fn write(dir: &Path, mode: u32, content: &[u8]) -> PathBuf {
        let p = dir.join("credential");
        std::fs::write(&p, content).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        // RFC 4648 §10 test vectors: an independent oracle for the encoder
        for (i, o) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            let mut s = String::new();
            base64_into(i.as_bytes(), &mut s);
            assert_eq!(s, o, "{i}");
        }
    }

    #[test]
    fn allow_0600_owned_file() {
        let d = scratch("allow");
        let p = write(&d, 0o600, b"reader:FAKE-ECHO-hunter2\n");
        let c = read_credential_file(&p).unwrap();
        // RFC 7617 §2: base64 of "reader:FAKE-ECHO-hunter2"
        assert_eq!(c.header_value(), "Basic cmVhZGVyOkZBS0UtRUNITy1odW50ZXIy");
        assert_eq!(format!("{c:?}"), "Credential(<redacted>)");
        // 0400 is tighter than 0600 and passes too
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(read_credential_file(&p).is_ok());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn deny_group_or_world_readable() {
        // DENY: 0640 and 0644 are refused before a byte is read
        let d = scratch("perm");
        for mode in [0o640, 0o644, 0o604, 0o660] {
            let p = write(&d, mode, b"reader:FAKE-ECHO-hunter2\n");
            let e = read_credential_file(&p).unwrap_err();
            assert_eq!(e.rule, "must be mode 0600 or tighter", "{mode:o}");
            assert!(!e.to_string().contains("hunter2"));
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    fn other_owner() -> Result<ProcessIds, &'static str> {
        let ids = proc_ids::current().map_err(|_| "unreadable")?;
        // this process seen as another uid: the file (owned by the real euid) is someone else's
        Ok(ProcessIds {
            euid: ids.euid.wrapping_add(1),
            overflow: ids.overflow,
        })
    }

    fn unmapped() -> Result<ProcessIds, &'static str> {
        Ok(ProcessIds {
            euid: 65534,
            overflow: 65534,
        })
    }

    #[test]
    fn deny_another_owner_and_unmapped_namespace() {
        // DENY: a 0600 file owned by another uid is refused; so is one whose owner cannot be established
        let d = scratch("owner");
        let p = write(&d, 0o600, b"reader:FAKE-ECHO-hunter2\n");
        let e = read_credential_file_with(&p, other_owner).unwrap_err();
        assert_eq!(e.rule, "must be owned by this process's uid");
        let e = read_credential_file_with(&p, unmapped).unwrap_err();
        assert_eq!(e.rule, "cannot establish file ownership");
        // ALLOW half: the same file with this process's real ids is read
        assert!(read_credential_file_with(&p, process_uids).is_ok());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn deny_symlink_relative_oversized_and_malformed() {
        let d = scratch("shape");
        let p = write(&d, 0o600, b"reader:FAKE-ECHO-hunter2\n");
        let link = d.join("link");
        symlink(&p, &link).unwrap();
        assert_eq!(
            read_credential_file(&link).unwrap_err().rule,
            "must be a regular file (no symlink)"
        );
        assert_eq!(
            read_credential_file(Path::new("credential"))
                .unwrap_err()
                .rule,
            "must be an absolute path"
        );
        let big = write(&d, 0o600, &vec![b'a'; CREDENTIAL_MAX + 1]);
        assert_eq!(
            read_credential_file(&big).unwrap_err().rule,
            "is longer than its format allows"
        );
        for content in [
            &b"no-colon\n"[..],
            b":nouser\n",
            b"user:\n",
            b"user:pw\nsecond:line\n",
            b"user:p\x07w",
        ] {
            let p = write(&d, 0o600, content);
            assert!(read_credential_file(&p).is_err());
        }
        std::fs::remove_dir_all(&d).unwrap();
    }
}
