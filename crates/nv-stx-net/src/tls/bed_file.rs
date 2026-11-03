//! The file-backed endpoint [`CertResolver`] of the bed and development profile (SEAM-12 0.5 §3.6, INV-NET-37).
//!
//! Compiled only with the feature `bed-file-identity`, which no package's `default` or `generic` feature set enables;
//! nv-stx-lb's own `bed-file-identity` feature forwards it, so a production lb has neither the configuration table
//! (`identity.files`, P5-3a) nor this resolver. The production resolver is SEAM-13's `EndpointIdentity` (§3.18).
//!
//! [`BedFileResolver`] serves one endpoint certificate chain and its private key, loaded once from PEM files, for a
//! fixed set of SNI names (lowercase DNS names, looked up whole). The key lives only inside the provider's signing
//! key; the PEM buffer is zeroized; neither `Debug` nor any error carries key or file contents.

use core::fmt;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;

use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, DnsName, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use zeroize::Zeroizing;

use super::CertResolver;

/// The largest PEM file read (a chain of a few certificates, or one key, is far smaller).
pub const MAX_PEM_BYTES: u64 = 1 << 20;

/// Which input file a refusal is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BedFile {
    /// The endpoint certificate chain (lb `identity.files.s3_cert_chain`).
    CertChain,
    /// The endpoint private key (lb `identity.files.s3_key`).
    Key,
}

impl fmt::Display for BedFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            BedFile::CertChain => "certificate chain file",
            BedFile::Key => "private key file",
        })
    }
}

/// Why the bed resolver refused its inputs. No variant carries file contents.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BedFileError {
    /// The SNI name set is empty: the resolver would serve nobody.
    NoNames,
    /// A name contains `*`: SNI is a whole name, never a pattern.
    WildcardName(String),
    /// A name is not a valid DNS name.
    InvalidName(String),
    /// The file cannot be opened or read.
    Unreadable(BedFile),
    /// The file is larger than [`MAX_PEM_BYTES`].
    TooLarge(BedFile),
    /// The key path is a symlink or not a regular file.
    KeyNotRegularFile,
    /// The key file grants group or other any access (it must be 0600 or tighter).
    KeyPermissions,
    /// The key file is not owned by this process's uid.
    KeyOwner,
    /// This process's effective uid cannot be established (unreadable, or unmapped in a user namespace).
    KeyOwnerUnknown,
    /// The opened key file is not the file that was checked (replaced between the check and the open).
    KeyChanged,
    /// The chain file holds no certificate.
    NoCertificate,
    /// The chain file is not well-formed PEM.
    ChainMalformed,
    /// The key file holds no well-formed PEM private key.
    KeyMalformed,
    /// The provider cannot use the key.
    KeyUnsupported,
    /// The key is not the leaf certificate's, or the match cannot be proven.
    KeyMismatch,
}

impl fmt::Display for BedFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BedFileError::NoNames => f.write_str("no SNI name configured"),
            BedFileError::WildcardName(n) => write!(f, "SNI name {n:?} is a wildcard"),
            BedFileError::InvalidName(n) => write!(f, "SNI name {n:?} is not a DNS name"),
            BedFileError::Unreadable(b) => write!(f, "the {b} cannot be read"),
            BedFileError::TooLarge(b) => write!(f, "the {b} is larger than {MAX_PEM_BYTES} bytes"),
            BedFileError::KeyNotRegularFile => {
                f.write_str("the private key file must be a regular file (no symlink)")
            }
            BedFileError::KeyPermissions => {
                f.write_str("the private key file must be mode 0600 or tighter")
            }
            BedFileError::KeyOwner => {
                f.write_str("the private key file must be owned by this process's uid")
            }
            BedFileError::KeyOwnerUnknown => {
                f.write_str("this process's uid cannot be established, so the key file's owner cannot be checked")
            }
            BedFileError::KeyChanged => {
                f.write_str("the private key file changed between its check and its open")
            }
            BedFileError::NoCertificate => {
                f.write_str("the certificate chain file holds no certificate")
            }
            BedFileError::ChainMalformed => {
                f.write_str("the certificate chain file is not well-formed PEM")
            }
            BedFileError::KeyMalformed => {
                f.write_str("the private key file holds no PEM private key")
            }
            BedFileError::KeyUnsupported => f.write_str("the private key type is not supported"),
            BedFileError::KeyMismatch => {
                f.write_str("the private key does not belong to the leaf certificate")
            }
        }
    }
}

impl std::error::Error for BedFileError {}

/// One endpoint certificate and key for a fixed set of SNI names (bed and development profile only, INV-NET-37).
pub struct BedFileResolver {
    names: Vec<String>,
    certified: Arc<CertifiedKey>,
}

impl fmt::Debug for BedFileResolver {
    // SEAM-12 INV-NET-37: the names only; never the certificate or key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BedFileResolver")
            .field("names", &self.names)
            .finish()
    }
}

/// Reads at most [`MAX_PEM_BYTES`] of an open file into a buffer that is zeroized on drop.
fn read_bounded(f: File, which: BedFile) -> Result<Zeroizing<Vec<u8>>, BedFileError> {
    let mut buf = Zeroizing::new(Vec::new());
    f.take(MAX_PEM_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|_| BedFileError::Unreadable(which))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_PEM_BYTES {
        return Err(BedFileError::TooLarge(which));
    }
    Ok(buf)
}

/// The effective uid in a `/proc/self/status` text (the second field of its `Uid:` line), unless it equals the kernel
/// overflow uid `overflow` (an unmapped uid, whose files cannot be told apart from other unmapped owners).
fn euid_from(status: &str, overflow: &str) -> Option<u32> {
    let euid = status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|ids| ids.split_whitespace().nth(1))
        .and_then(|e| e.parse::<u32>().ok())?;
    let overflow = overflow.trim().parse::<u32>().ok()?;
    (euid != overflow).then_some(euid)
}

/// This process's effective uid, the same view as nv-stx-lb's P5-3a key-file check: the `Uid:` line of
/// `/proc/self/status`, never the owner of `/proc/self`, which reads as root for a non-dumpable process (for example
/// one started from a binary with file capabilities). An unreadable or unmapped uid fails closed.
fn process_euid() -> Result<u32, BedFileError> {
    let status =
        std::fs::read_to_string("/proc/self/status").map_err(|_| BedFileError::KeyOwnerUnknown)?;
    let overflow = std::fs::read_to_string("/proc/sys/kernel/overflowuid")
        .map_err(|_| BedFileError::KeyOwnerUnknown)?;
    euid_from(&status, &overflow).ok_or(BedFileError::KeyOwnerUnknown)
}

/// Opens the key file after the same checks as the lb's P5-3a validation (regular file, no symlink, 0600 or tighter,
/// owned by this process's uid), and refuses an open handle that is not the checked file.
fn open_key(path: &Path) -> Result<File, BedFileError> {
    let md = std::fs::symlink_metadata(path).map_err(|_| BedFileError::Unreadable(BedFile::Key))?;
    if !md.file_type().is_file() {
        return Err(BedFileError::KeyNotRegularFile);
    }
    // SEAM-12 INV-NET-37: an endpoint key readable by anyone else is refused, never loaded.
    if md.mode() & 0o077 != 0 {
        return Err(BedFileError::KeyPermissions);
    }
    let me = process_euid()?;
    if md.uid() != me {
        return Err(BedFileError::KeyOwner);
    }
    let f = File::open(path).map_err(|_| BedFileError::Unreadable(BedFile::Key))?;
    let held = f
        .metadata()
        .map_err(|_| BedFileError::Unreadable(BedFile::Key))?;
    if held.dev() != md.dev() || held.ino() != md.ino() || !held.file_type().is_file() {
        return Err(BedFileError::KeyChanged);
    }
    Ok(f)
}

/// The SNI names, validated and lowercased (aliases are lowercase A-labels, SEAM-12 §3.8).
fn names(names: &[&str]) -> Result<Vec<String>, BedFileError> {
    if names.is_empty() {
        return Err(BedFileError::NoNames);
    }
    names
        .iter()
        .map(|n| {
            // SEAM-12 INV-NET-25: an SNI name is looked up whole; a wildcard would be a default for a whole zone.
            if n.contains('*') {
                return Err(BedFileError::WildcardName((*n).to_owned()));
            }
            DnsName::try_from(*n)
                .map(|d| d.as_ref().to_ascii_lowercase())
                .map_err(|_| BedFileError::InvalidName((*n).to_owned()))
        })
        .collect()
}

impl BedFileResolver {
    /// Loads the chain at `chain_pem` (every `CERTIFICATE` block, leaf first) and the private key at `key_pem`, and
    /// serves them for `sni_names`.
    ///
    /// # Errors
    /// A [`BedFileError`] for an empty or invalid name set, an unreadable, oversized or malformed file, a key file
    /// that is not a private regular file of this uid, an unsupported key, or a key that is not the leaf's.
    pub fn load(
        chain_pem: &Path,
        key_pem: &Path,
        sni_names: &[&str],
    ) -> Result<Self, BedFileError> {
        let names = names(sni_names)?;
        let chain_file =
            File::open(chain_pem).map_err(|_| BedFileError::Unreadable(BedFile::CertChain))?;
        let chain_bytes = read_bounded(chain_file, BedFile::CertChain)?;
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&chain_bytes)
            .collect::<Result<_, _>>()
            .map_err(|_| BedFileError::ChainMalformed)?;
        if chain.is_empty() {
            return Err(BedFileError::NoCertificate);
        }
        let key_bytes = read_bounded(open_key(key_pem)?, BedFile::Key)?;
        // The DER moves into the provider, which zeroizes it (aws-lc-rs `load_private_key`); the PEM buffer is
        // zeroized when `key_bytes` drops.
        let der =
            PrivateKeyDer::from_pem_slice(&key_bytes).map_err(|_| BedFileError::KeyMalformed)?;
        let key = aws_lc_rs::default_provider()
            .key_provider
            .load_private_key(der)
            .map_err(|_| BedFileError::KeyUnsupported)?;
        let certified = CertifiedKey::new(chain, key);
        // SEAM-12 INV-NET-37: the key must provably be the leaf's; an unprovable match is refused too.
        certified
            .keys_match()
            .map_err(|_| BedFileError::KeyMismatch)?;
        Ok(BedFileResolver {
            names,
            certified: Arc::new(certified),
        })
    }

    /// The configured SNI names, lowercase.
    pub fn names(&self) -> &[String] {
        &self.names
    }
}

impl CertResolver for BedFileResolver {
    fn resolve(&self, sni: &str) -> Option<Arc<CertifiedKey>> {
        // SEAM-12 INV-NET-25: only a configured name, compared whole; anything else has no certificate.
        let sni = sni.to_ascii_lowercase();
        self.names
            .contains(&sni)
            .then(|| Arc::clone(&self.certified))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // test helpers; clippy.toml's allow-in-tests covers only #[test] bodies
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    /// A fresh directory for one test.
    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nvstx-net-bed-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn write(path: &Path, body: &str, mode: u32) {
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A PEM block of `label` around arbitrary base64: the PEM layer accepts it, X.509 or key parsing does not.
    fn block(label: &str) -> String {
        format!("-----BEGIN {label}-----\nAAECAwQFBgcICQ==\n-----END {label}-----\n")
    }

    fn key_label() -> &'static str {
        concat!("PRIVATE", " KEY")
    }

    /// CT-NET-46 DENY (no valid key needed): the name set.
    #[test]
    fn ct_net_46_name_set_is_checked() {
        let d = dir("names");
        let (c, k) = (d.join("chain.pem"), d.join("key.pem"));
        write(&c, &block("CERTIFICATE"), 0o644);
        write(&k, &block(key_label()), 0o600);
        assert_eq!(
            BedFileResolver::load(&c, &k, &[]).unwrap_err(),
            BedFileError::NoNames
        );
        assert_eq!(
            BedFileResolver::load(&c, &k, &["*.s3.example"]).unwrap_err(),
            BedFileError::WildcardName("*.s3.example".into())
        );
        assert_eq!(
            BedFileResolver::load(&c, &k, &["bucket.s3.example", "bad name"]).unwrap_err(),
            BedFileError::InvalidName("bad name".into())
        );
        // PRESERVE pair: valid names pass the name check and fail later, on the fake key.
        assert_eq!(
            BedFileResolver::load(&c, &k, &["Bucket.S3.example"]).unwrap_err(),
            BedFileError::KeyUnsupported
        );
        assert_eq!(
            names(&["Bucket.S3.example"]).unwrap(),
            ["bucket.s3.example"]
        );
    }

    /// CT-NET-46, INV-NET-37: the owner check compares against the effective uid of `/proc/self/status` (the lb's view),
    /// not the owner of `/proc/self`, which is root for a non-dumpable process. PRESERVE: the effective uid (second
    /// field) is read, also when it differs from the real one. DENY: an unmapped uid (equal to the overflow uid), a
    /// missing or malformed `Uid:` line and an unreadable overflow uid establish no uid.
    #[test]
    fn ct_net_46_owner_check_uses_the_effective_uid() {
        let status =
            "Name:\tnv-stx-lb\nUid:\t1000\t1001\t1001\t1001\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(euid_from(status, "65534\n"), Some(1001));
        assert_eq!(
            euid_from("Uid:\t65534\t65534\t65534\t65534\n", "65534\n"),
            None
        );
        assert_eq!(euid_from("Gid:\t1000\t1000\n", "65534\n"), None);
        assert_eq!(euid_from("Uid:\t1000\n", "65534\n"), None);
        assert_eq!(euid_from("Uid:\t1000\tx\n", "65534\n"), None);
        assert_eq!(euid_from(status, ""), None);
    }

    /// CT-NET-46 DENY (no valid key needed): the chain and key files.
    #[test]
    fn ct_net_46_files_are_checked() {
        let d = dir("files");
        let n = ["bucket.s3.example"];
        let (c, k) = (d.join("chain.pem"), d.join("key.pem"));
        let missing = d.join("missing.pem");
        write(&c, &block("CERTIFICATE"), 0o644);
        write(&k, &block(key_label()), 0o600);
        let load = |c: &Path, k: &Path| BedFileResolver::load(c, k, &n).unwrap_err();

        assert_eq!(
            load(&missing, &k),
            BedFileError::Unreadable(BedFile::CertChain)
        );
        assert_eq!(load(&c, &missing), BedFileError::Unreadable(BedFile::Key));

        let empty = d.join("empty-chain.pem");
        write(&empty, &block(key_label()), 0o644);
        assert_eq!(load(&empty, &k), BedFileError::NoCertificate);

        let big = d.join("big-chain.pem");
        let over = usize::try_from(MAX_PEM_BYTES.saturating_add(1)).unwrap();
        write(&big, &"A".repeat(over), 0o644);
        assert_eq!(load(&big, &k), BedFileError::TooLarge(BedFile::CertChain));

        let open = d.join("open-key.pem");
        write(&open, &block(key_label()), 0o644);
        assert_eq!(load(&c, &open), BedFileError::KeyPermissions);
        let group = d.join("group-key.pem");
        write(&group, &block(key_label()), 0o640);
        assert_eq!(load(&c, &group), BedFileError::KeyPermissions);

        let link = d.join("link-key.pem");
        std::os::unix::fs::symlink(&k, &link).unwrap();
        assert_eq!(load(&c, &link), BedFileError::KeyNotRegularFile);

        let nokey = d.join("cert-as-key.pem");
        write(&nokey, &block("CERTIFICATE"), 0o600);
        assert_eq!(load(&c, &nokey), BedFileError::KeyMalformed);

        // A key block the PEM layer accepts but no provider can load.
        assert_eq!(load(&c, &k), BedFileError::KeyUnsupported);

        // Display names the file role and the rule, never contents.
        let shown = BedFileError::KeyPermissions.to_string();
        assert!(!shown.contains("AAEC"));
        assert_eq!(
            BedFileError::Unreadable(BedFile::Key).to_string(),
            "the private key file cannot be read"
        );
    }
}
