//! The file-backed `ServiceKeyStore` baseline (SEAM-13 §3.5 "File-backed `ServiceKeyStore` baseline", 0.14;
//! OD-ID-14 closed at "file 0600 under the role uid").
//!
//! One ECDSA P-256 key per file, as a PKCS#8 v1 document, in a directory owned by the process uid with no group or
//! other permission bits. A key is created once (`O_EXCL` temporary, `fsync`, no-replace `link(2)`, directory
//! `fsync`), so a crash leaves either no key or a complete durable one, and an existing name is never overwritten.
//! The store hands out the public key, signatures and HKDF-derived secrets; no call returns, logs or formats private
//! key bytes (SEAM-13 INV-ID-14), and every in-memory copy of a PKCS#8 document is zeroized on drop.
//!
//! The process uid is read from the owner of `/proc/self` (Linux), so this crate stays `forbid(unsafe_code)`.

use core::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Salt};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use zeroize::Zeroizing;

/// HKDF salt of [`ServiceKeyStore::derive_secret`] (SEAM-13 §3.5 baseline item 3).
pub const DERIVE_SALT_V1: &[u8] = b"nv-stx/keystore-derive/v1";

/// The only key algorithm of the baseline, as recorded in activation output (OD-ID-02).
pub const KEY_ALGORITHM: &str = "ecdsa-p256-sha256";

/// Largest PKCS#8 document the store reads; a P-256 document is about 138 bytes.
const MAX_KEY_FILE_BYTES: u64 = 4096;

/// Why a key-store operation failed. Messages name the key, never key bytes.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyStoreError {
    /// A key name outside `[a-z0-9-]{1,64}`.
    BadName,
    /// The key already exists; it was left unchanged.
    Exists,
    /// No key of that name.
    NotFound,
    /// The directory or key file is not private to the process uid (permission bits, owner, symlink or file type).
    /// Never repaired or read.
    Insecure(String),
    /// The file is not a P-256 PKCS#8 key this store wrote.
    Malformed,
    /// A cryptographic operation failed.
    Crypto,
    /// A filesystem operation failed.
    Io(io::Error),
}

impl fmt::Display for KeyStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyStoreError::BadName => f.write_str("key name must match [a-z0-9-]{1,64}"),
            KeyStoreError::Exists => f.write_str("key already exists"),
            KeyStoreError::NotFound => f.write_str("key not found"),
            KeyStoreError::Insecure(why) => write!(f, "key store not private: {why}"),
            KeyStoreError::Malformed => f.write_str("key file is not a P-256 PKCS#8 key"),
            KeyStoreError::Crypto => f.write_str("cryptographic operation failed"),
            KeyStoreError::Io(e) => write!(f, "key store I/O: {e}"),
        }
    }
}

impl std::error::Error for KeyStoreError {}

impl From<io::Error> for KeyStoreError {
    fn from(e: io::Error) -> Self {
        KeyStoreError::Io(e)
    }
}

/// A role key store (SEAM-13 §3.2 `src/keystore.rs`). Private keys never leave it.
pub trait ServiceKeyStore {
    /// Creates key `name` once and returns its DER SubjectPublicKeyInfo; an existing name is
    /// [`KeyStoreError::Exists`] and stays unchanged.
    fn generate(&self, name: &str) -> Result<Vec<u8>, KeyStoreError>;
    /// The DER SubjectPublicKeyInfo of key `name`.
    fn public_key_spki(&self, name: &str) -> Result<Vec<u8>, KeyStoreError>;
    /// An ECDSA P-256 SHA-256 signature (ASN.1 DER) over `msg` with key `name`.
    fn sign(&self, name: &str, msg: &[u8]) -> Result<Vec<u8>, KeyStoreError>;
    /// 32 bytes of HKDF-SHA256 (salt [`DERIVE_SALT_V1`], input keying material the key's PKCS#8 document, `info`),
    /// zeroized on drop. Deterministic per key and `info` (SEAM-13 §3.5 baseline item 3).
    fn derive_secret(&self, name: &str, info: &[u8]) -> Result<Zeroizing<[u8; 32]>, KeyStoreError>;
}

/// The file-backed baseline: one 0600 PKCS#8 file per key in a directory private to the process uid.
pub struct FileKeyStore {
    dir: PathBuf,
}

impl fmt::Debug for FileKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-13 INV-ID-14: the store prints its location only.
        f.debug_struct("FileKeyStore")
            .field("dir", &self.dir)
            .finish()
    }
}

fn process_uid() -> Result<u32, KeyStoreError> {
    // Linux: /proc/self is owned by the process's effective uid.
    Ok(fs::metadata("/proc/self")?.uid())
}

fn check_name(name: &str) -> Result<(), KeyStoreError> {
    let ok = (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(KeyStoreError::BadName)
    }
}

/// A key-pair holder that forgets its PKCS#8 bytes as soon as the pair is parsed.
struct Loaded {
    pair: EcdsaKeyPair,
    pkcs8: Zeroizing<Vec<u8>>,
}

impl FileKeyStore {
    /// Opens the store at `dir`, which must exist, be a real directory owned by the process uid, and carry no group
    /// or other permission bits.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, KeyStoreError> {
        let dir = dir.into();
        let m = fs::symlink_metadata(&dir)?;
        if !m.file_type().is_dir() {
            return Err(KeyStoreError::Insecure(format!(
                "{} is not a directory",
                dir.display()
            )));
        }
        // SEAM-13 INV-ID-14: the store is private to its role uid (OD-ID-14).
        if m.uid() != process_uid()? {
            return Err(KeyStoreError::Insecure(format!(
                "{} is not owned by the process uid",
                dir.display()
            )));
        }
        if m.permissions().mode() & 0o077 != 0 {
            return Err(KeyStoreError::Insecure(format!(
                "{} has group or other permission bits",
                dir.display()
            )));
        }
        Ok(Self { dir })
    }

    /// Creates `dir` with mode 0700 (refusing an existing path) and opens it.
    pub fn create(dir: impl Into<PathBuf>) -> Result<Self, KeyStoreError> {
        let dir = dir.into();
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        Self::open(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.p8"))
    }

    fn load(&self, name: &str) -> Result<Loaded, KeyStoreError> {
        check_name(name)?;
        let path = self.path(name);
        let m = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(KeyStoreError::NotFound),
            Err(e) => return Err(e.into()),
        };
        // SEAM-13 INV-ID-14: refuse, never repair or read, a key file that is not private.
        if !m.file_type().is_file() {
            return Err(KeyStoreError::Insecure(format!(
                "key {name} is not a regular file"
            )));
        }
        if m.uid() != process_uid()? {
            return Err(KeyStoreError::Insecure(format!(
                "key {name} is not owned by the process uid"
            )));
        }
        if m.permissions().mode() & 0o777 != 0o600 {
            return Err(KeyStoreError::Insecure(format!(
                "key {name} is not mode 0600"
            )));
        }
        if m.len() > MAX_KEY_FILE_BYTES {
            return Err(KeyStoreError::Malformed);
        }
        let pkcs8 = Zeroizing::new(fs::read(&path)?);
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8)
            .map_err(|_| KeyStoreError::Malformed)?;
        Ok(Loaded { pair, pkcs8 })
    }

    fn sync_dir(&self) -> Result<(), KeyStoreError> {
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }
}

fn spki(pair: &EcdsaKeyPair) -> Result<Vec<u8>, KeyStoreError> {
    let der = pair
        .public_key()
        .as_der()
        .map_err(|_| KeyStoreError::Crypto)?;
    Ok(der.as_ref().to_vec())
}

/// Writes `bytes` to a new 0600 file `tmp`, makes it durable, then publishes it as `path` without replacing an
/// existing file (`link(2)` fails on an existing name).
fn write_new(tmp: &Path, path: &Path, bytes: &[u8]) -> Result<(), KeyStoreError> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    match fs::hard_link(tmp, path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(KeyStoreError::Exists),
        Err(e) => Err(e.into()),
    }
}

struct Len32;
impl KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

impl ServiceKeyStore for FileKeyStore {
    fn generate(&self, name: &str) -> Result<Vec<u8>, KeyStoreError> {
        check_name(name)?;
        let path = self.path(name);
        // The no-replace link in write_new is the one existence check (race-free); no pre-check duplicates it.
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| KeyStoreError::Crypto)?;
        let pkcs8 = Zeroizing::new(doc.as_ref().to_vec());
        drop(doc);
        let tmp = self
            .dir
            .join(format!(".{name}.p8.tmp-{}", std::process::id()));
        let written = write_new(&tmp, &path, &pkcs8);
        // The temporary name is only a staging link; removing it never touches the published key. A failed removal
        // leaves a stray 0600 file the next generate of this name refuses to reuse (create_new), never a wrong key.
        let _ = fs::remove_file(&tmp);
        written?;
        self.sync_dir()?;
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8)
            .map_err(|_| KeyStoreError::Crypto)?;
        spki(&pair)
    }

    fn public_key_spki(&self, name: &str) -> Result<Vec<u8>, KeyStoreError> {
        spki(&self.load(name)?.pair)
    }

    fn sign(&self, name: &str, msg: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
        let l = self.load(name)?;
        let sig = l
            .pair
            .sign(&SystemRandom::new(), msg)
            .map_err(|_| KeyStoreError::Crypto)?;
        Ok(sig.as_ref().to_vec())
    }

    fn derive_secret(&self, name: &str, info: &[u8]) -> Result<Zeroizing<[u8; 32]>, KeyStoreError> {
        let l = self.load(name)?;
        let prk = Salt::new(HKDF_SHA256, DERIVE_SALT_V1).extract(&l.pkcs8);
        let info = [info];
        let okm = prk
            .expand(&info, Len32)
            .map_err(|_| KeyStoreError::Crypto)?;
        let mut out = Zeroizing::new([0u8; 32]);
        okm.fill(&mut out[..]).map_err(|_| KeyStoreError::Crypto)?;
        Ok(out)
    }
}

/// Test helper: the path of key `name` (to plant or tamper with files in tests).
#[doc(hidden)]
pub fn key_path(store: &FileKeyStore, name: &str) -> PathBuf {
    store.path(name)
}

/// A one-key store over a PKCS#8 P-256 document the caller has read (SEAM-13 §3.15a, 0.22): the bed's file-backed
/// service key (`identity.files.service_key`) behind the [`ServiceKeyStore`] surface, so [`crate::peer_binding`]
/// signs the same way in the bed as with a [`FileKeyStore`]. Only in builds with feature `bed-files` (enabled by
/// nv-stx-lb's or nv-stx-storage's `bed-file-identity`, SEAM-13 0.23), never in a production build. It answers only
/// for its own key name, cannot
/// generate, and zeroizes its copy of the document on drop.
#[cfg(feature = "bed-files")]
pub struct Pkcs8KeyStore {
    name: String,
    pair: EcdsaKeyPair,
    pkcs8: Zeroizing<Vec<u8>>,
}

#[cfg(feature = "bed-files")]
impl Pkcs8KeyStore {
    /// Wraps the DER PKCS#8 document `pkcs8` (the caller decodes the PEM) under key name `name`.
    ///
    /// # Errors
    /// [`KeyStoreError::BadName`] for a name outside `[a-z0-9-]{1,64}`; [`KeyStoreError::Malformed`] when the document
    /// is not a P-256 PKCS#8 key.
    pub fn new(name: &str, pkcs8: Zeroizing<Vec<u8>>) -> Result<Self, KeyStoreError> {
        check_name(name)?;
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8)
            .map_err(|_| KeyStoreError::Malformed)?;
        Ok(Self {
            name: name.to_owned(),
            pair,
            pkcs8,
        })
    }

    /// Like [`Pkcs8KeyStore::new`], over a PEM file's bytes (`identity.files.service_key`, SEAM-13 0.23): the first
    /// `PRIVATE KEY` section, decoded straight into a zeroizing buffer. A document with no such section (an
    /// `EC PRIVATE KEY` included) is `Malformed`.
    ///
    /// # Errors
    /// As [`Pkcs8KeyStore::new`]; [`KeyStoreError::Malformed`] for an unreadable PEM or no `PRIVATE KEY` section.
    pub fn from_pem(name: &str, pem: &[u8]) -> Result<Self, KeyStoreError> {
        use rustls::pki_types::pem::{PemObject, SectionKind};
        for section in <(SectionKind, Vec<u8>)>::pem_slice_iter(pem) {
            let (kind, der) = section.map_err(|_| KeyStoreError::Malformed)?;
            // SEAM-13 INV-ID-14: the key bytes go into a zeroizing buffer at once
            let der = Zeroizing::new(der);
            if kind == SectionKind::PrivateKey {
                return Self::new(name, der);
            }
        }
        Err(KeyStoreError::Malformed)
    }

    fn own(&self, name: &str) -> Result<(), KeyStoreError> {
        if name == self.name {
            Ok(())
        } else {
            Err(KeyStoreError::NotFound)
        }
    }
}

#[cfg(feature = "bed-files")]
impl fmt::Debug for Pkcs8KeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-13 INV-ID-14: the key's name only, never its bytes
        f.debug_struct("Pkcs8KeyStore")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "bed-files")]
impl ServiceKeyStore for Pkcs8KeyStore {
    fn generate(&self, name: &str) -> Result<Vec<u8>, KeyStoreError> {
        // the bed key exists before the process starts; a one-key store never creates one
        self.own(name)?;
        Err(KeyStoreError::Exists)
    }

    fn public_key_spki(&self, name: &str) -> Result<Vec<u8>, KeyStoreError> {
        self.own(name)?;
        spki(&self.pair)
    }

    fn sign(&self, name: &str, msg: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
        self.own(name)?;
        let sig = self
            .pair
            .sign(&SystemRandom::new(), msg)
            .map_err(|_| KeyStoreError::Crypto)?;
        Ok(sig.as_ref().to_vec())
    }

    fn derive_secret(&self, name: &str, info: &[u8]) -> Result<Zeroizing<[u8; 32]>, KeyStoreError> {
        self.own(name)?;
        let prk = Salt::new(HKDF_SHA256, DERIVE_SALT_V1).extract(&self.pkcs8);
        let info = [info];
        let okm = prk
            .expand(&info, Len32)
            .map_err(|_| KeyStoreError::Crypto)?;
        let mut out = Zeroizing::new([0u8; 32]);
        okm.fill(&mut out[..]).map_err(|_| KeyStoreError::Crypto)?;
        Ok(out)
    }
}

/// The store directory.
impl AsRef<Path> for FileKeyStore {
    fn as_ref(&self) -> &Path {
        &self.dir
    }
}
