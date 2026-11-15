//! The file-backed `ServiceKeyStore` baseline (SEAM-13 §3.5 "File-backed `ServiceKeyStore` baseline", 0.14;
//! OD-ID-14 closed at "file 0600 under the role uid").
//!
//! One ECDSA P-256 key per file, as a PKCS#8 v1 document, in a directory owned by the process uid with no group or
//! other permission bits. A key is created once (`O_EXCL` temporary, `fsync`, no-replace `link(2)`, directory
//! `fsync`), so a crash leaves either no key or a complete durable one, and an existing name is never overwritten.
//! The store hands out the public key, signatures and HKDF-derived secrets; no call returns, logs or formats private
//! key bytes (SEAM-13 INV-ID-14), and every in-memory copy of a PKCS#8 document is zeroized on drop.
//!
//! Ownership fails closed (SEAM-13 §3.5 item 1, 0.24; INV-ID-58). The process uid is the effective uid, taken from the
//! one reader [`nv_stx_net::proc_ids`] (field 2 of the `Uid:` line of the process status file; no `unsafe`, so this
//! crate stays `forbid(unsafe_code)`), never the owner of a `/proc` path. In a user namespace with no uid map, every
//! file's owner and the process's own uid read as the kernel overflow uid, so "owned by me" would hold for anyone's
//! file: the store refuses whenever the effective uid equals the overflow uid (`owner_rule`'s `Unmapped`), and
//! whenever the ids cannot be read. [`check_owned_by_process`] and [`check_uid_is_process`] give every other holder
//! the same rule under their SEAM-13 names.

use core::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use aws_lc_rs::encoding::{AsBigEndian, AsDer};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Salt};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_net::proc_ids::{self, OwnerRefusal, ProcessIds};
use rustls::crypto::hpke::{EncapsulatedSecret, Hpke, HpkePrivateKey};
/// The zeroizing buffer of [`ServiceKeyStore::derive_secret`], re-exported so a consumer holds derived secrets and
/// other key-adjacent plaintext in the same type without naming `zeroize` itself.
pub use zeroize::Zeroizing;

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
    /// The store does not perform this operation.
    Unsupported,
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
            KeyStoreError::Unsupported => {
                f.write_str("the key store does not perform this operation")
            }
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
    /// Moves key `from` over key `to` in one atomic step, destroying the key `to` held (SEAM-13 §3.5 `MK` rotation:
    /// the new `MK`, generated under a staging name, replaces the old one only after the rotation batch is durable).
    /// `from` must be a key the store reads; afterwards `from` no longer exists. A store that cannot replace keys
    /// refuses with [`KeyStoreError::Unsupported`] and changes nothing.
    fn replace(&self, from: &str, to: &str) -> Result<(), KeyStoreError> {
        let _ = (from, to);
        Err(KeyStoreError::Unsupported)
    }
    /// Removes key `name` (an orphan staging key a crashed rotation left). A missing key is
    /// [`KeyStoreError::NotFound`]. A store that cannot remove keys refuses with [`KeyStoreError::Unsupported`].
    fn destroy(&self, name: &str) -> Result<(), KeyStoreError> {
        let _ = name;
        Err(KeyStoreError::Unsupported)
    }
}

/// The file-backed baseline: one 0600 PKCS#8 file per key in a directory private to the process uid.
pub struct FileKeyStore {
    dir: PathBuf,
    /// The process's ids, read once at `open`: nv-stx roles never change uid after start (SEAM-19 §3.4), so a later
    /// check against them is the same check.
    ids: ProcessIds,
}

/// The refusal text when ownership cannot be established (the effective uid is the overflow uid, or the ids could not
/// be read). Tests assert it, because `Insecure` also carries the permission-bit refusals.
const NO_OWNERSHIP: &str = "cannot establish file ownership";

/// The refusal for ids that cannot be read, or for an unmapped namespace.
fn no_ownership(why: impl fmt::Display) -> KeyStoreError {
    KeyStoreError::Insecure(format!("{NO_OWNERSHIP}: {why}"))
}

/// This process's ids from the one reader; every read or parse failure is a refusal (fails closed).
fn current_ids() -> Result<ProcessIds, KeyStoreError> {
    proc_ids::current().map_err(no_ownership)
}

/// [`proc_ids::owner_rule`] mapped onto the key store's errors: `Unmapped` (and any later refusal) is
/// [`NO_OWNERSHIP`]; `NotOwner` is `not_owner`'s text.
fn map_refusal(
    r: Result<(), OwnerRefusal>,
    not_owner: impl FnOnce() -> String,
) -> Result<(), KeyStoreError> {
    match r {
        Ok(()) => Ok(()),
        Err(OwnerRefusal::NotOwner) => Err(KeyStoreError::Insecure(not_owner())),
        Err(e) => Err(no_ownership(e)),
    }
}

/// The ownership check at both sites (the store directory and each key file): refuses when ownership cannot be
/// established, or when `owner` is not the effective uid.
fn check_owner(owner: u32, ids: ProcessIds, what: &dyn fmt::Display) -> Result<(), KeyStoreError> {
    // SEAM-13 INV-ID-58: one rule, the unmapped refusal first, then the owner comparison
    map_refusal(proc_ids::owner_rule(owner, ids), || {
        format!("{what} is not owned by the process uid")
    })
}

/// Refuses ids under which no ownership can be established (an unmapped namespace), before any filesystem change.
fn establishable(ids: ProcessIds) -> Result<(), KeyStoreError> {
    // SEAM-13 INV-ID-58: ownership that cannot be established is refused, never assumed
    check_owner(ids.euid, ids, &"the process")
}

/// Whether `meta` (of a file the caller opened) is owned by this process, with the key store's fail-closed rule
/// (SEAM-13 §3.5 item 1, INV-ID-58): the effective uid from [`nv_stx_net::proc_ids`], refused when it is the overflow
/// uid or cannot be read. Available to any other private-key holder that wants the store's refusal under its SEAM-13
/// name; nv-stx-lb's and nv-stx-storage's bed key files, the bed file identity and CP-019's bed source call
/// `proc_ids::current` and `owner_rule` directly to keep their own refusal texts, so there is one rule, not several.
///
/// # Errors
/// [`KeyStoreError::Insecure`] when ownership cannot be established or the owner is another uid.
pub fn check_owned_by_process(meta: &fs::Metadata) -> Result<(), KeyStoreError> {
    check_owner(meta.uid(), current_ids()?, &"the file")
}

/// Whether `uid` (a peer's uid from `SO_PEERCRED`) is this process's effective uid, with the same fail-closed rule as
/// [`check_owned_by_process`] (SEAM-13 §3.5 item 1, INV-ID-58): in an unmapped namespace a peer's uid reads as the
/// overflow uid just as a file's owner does.
///
/// # Errors
/// [`KeyStoreError::Insecure`] when ownership cannot be established or `uid` is another uid.
pub fn check_uid_is_process(uid: u32) -> Result<(), KeyStoreError> {
    map_refusal(proc_ids::owner_rule(uid, current_ids()?), || {
        format!("peer uid {uid} is not the process uid")
    })
}

impl fmt::Debug for FileKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-13 INV-ID-14: the store prints its location only.
        f.debug_struct("FileKeyStore")
            .field("dir", &self.dir)
            .finish()
    }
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
        Self::open_with_ids(dir.into(), current_ids()?)
    }

    /// Creates `dir` with mode 0700 (refusing an existing path) and opens it. The ids are read and judged first, so a
    /// store whose ownership cannot be established leaves no directory behind.
    pub fn create(dir: impl Into<PathBuf>) -> Result<Self, KeyStoreError> {
        Self::create_with_ids(dir.into(), current_ids()?)
    }

    /// [`FileKeyStore::open`] with the ids given (the in-crate seam that lets tests simulate an unmapped namespace;
    /// never public, since a caller-chosen view could reopen the hole INV-ID-58 closes).
    pub(crate) fn open_with_ids(dir: PathBuf, ids: ProcessIds) -> Result<Self, KeyStoreError> {
        establishable(ids)?;
        let m = fs::symlink_metadata(&dir)?;
        if !m.file_type().is_dir() {
            return Err(KeyStoreError::Insecure(format!(
                "{} is not a directory",
                dir.display()
            )));
        }
        // SEAM-13 INV-ID-14: the store is private to its role uid (OD-ID-14).
        // SEAM-13 INV-ID-58: the directory's owner is checked only where ownership can be established
        check_owner(m.uid(), ids, &dir.display())?;
        if m.permissions().mode() & 0o077 != 0 {
            return Err(KeyStoreError::Insecure(format!(
                "{} has group or other permission bits",
                dir.display()
            )));
        }
        Ok(Self { dir, ids })
    }

    /// [`FileKeyStore::create`] with the ids given (in-crate seam, see [`FileKeyStore::open_with_ids`]).
    pub(crate) fn create_with_ids(dir: PathBuf, ids: ProcessIds) -> Result<Self, KeyStoreError> {
        establishable(ids)?;
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        Self::open_with_ids(dir, ids)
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
        // SEAM-13 INV-ID-58: each key file's owner is checked against the ids read at open, failing closed
        check_owner(m.uid(), self.ids, &format_args!("key {name}"))?;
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

    /// HPKE base-mode open (RFC 9180) with key `name` as the recipient key `skR` (SEAM-13 §3.19 rule 1). The scalar is
    /// taken from the PKCS#8 document into an `HpkePrivateKey`, which zeroizes on drop, and never leaves this call;
    /// the plaintext comes back zeroizing. Crate-private: only [`crate::secrets`] opens ring envelopes.
    pub(crate) fn hpke_open(
        &self,
        name: &str,
        suite: &dyn Hpke,
        enc: &[u8],
        info: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeyStoreError> {
        let l = self.load(name)?;
        let scalar = l
            .pair
            .private_key()
            .as_be_bytes()
            .map_err(|_| KeyStoreError::Crypto)?;
        // SEAM-13 INV-ID-14: the private key enters rustls only as an HpkePrivateKey (zeroized on drop)
        let sk = HpkePrivateKey::from(scalar.as_ref().to_vec());
        drop(scalar);
        suite
            .open(&EncapsulatedSecret(enc.to_vec()), info, aad, ct, &sk)
            .map(Zeroizing::new)
            .map_err(|_| KeyStoreError::Crypto)
    }

    fn floor_path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.gen"))
    }

    /// The persisted generation floor `name` (SEAM-13 §3.19 rule 5: the installed generation of a ring, kept beside the
    /// ring-recipient key so a restart that reuses the key does not reset it). `None` when no floor was written. The
    /// file is read under the key files' rules (regular, owned by the process uid, mode 0600) and is exactly 8 bytes,
    /// big-endian.
    pub(crate) fn read_floor(&self, name: &str) -> Result<Option<u64>, KeyStoreError> {
        check_name(name)?;
        let path = self.floor_path(name);
        let m = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if !m.file_type().is_file() {
            return Err(KeyStoreError::Insecure(format!(
                "floor {name} is not a regular file"
            )));
        }
        // SEAM-13 INV-ID-58: the floor is refused, never read, unless it is the process's own private file
        check_owner(m.uid(), self.ids, &format_args!("floor {name}"))?;
        if m.permissions().mode() & 0o777 != 0o600 {
            return Err(KeyStoreError::Insecure(format!(
                "floor {name} is not mode 0600"
            )));
        }
        let bytes = fs::read(&path)?;
        let be: [u8; 8] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| KeyStoreError::Malformed)?;
        Ok(Some(u64::from_be_bytes(be)))
    }

    /// Replaces floor `name` with `value` atomically: a new 0600 temporary, `fsync`, `rename(2)` over the old file,
    /// directory `fsync`. A crash leaves the old floor or the new one, never a torn file.
    pub(crate) fn write_floor(&self, name: &str, value: u64) -> Result<(), KeyStoreError> {
        check_name(name)?;
        let path = self.floor_path(name);
        let tmp = self
            .dir
            .join(format!(".{name}.gen.tmp-{}", std::process::id()));
        // A stray temporary from a crashed write of this process id is ours (the directory is private): clear it.
        let _ = fs::remove_file(&tmp);
        let written = (|| -> Result<(), KeyStoreError> {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&value.to_be_bytes())?;
            f.sync_all()?;
            fs::rename(&tmp, &path)?;
            Ok(())
        })();
        if written.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        written?;
        self.sync_dir()
    }
}

pub(crate) fn spki(pair: &EcdsaKeyPair) -> Result<Vec<u8>, KeyStoreError> {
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

    fn replace(&self, from: &str, to: &str) -> Result<(), KeyStoreError> {
        check_name(to)?;
        if from == to {
            return Err(KeyStoreError::BadName);
        }
        // SEAM-13 INV-ID-14: only a key the store would read (private, owned, P-256 PKCS#8) ever becomes `to`
        drop(self.load(from)?);
        // rename(2) replaces `to` atomically: a crash leaves the old key or the new one, never neither
        fs::rename(self.path(from), self.path(to))?;
        self.sync_dir()
    }

    fn destroy(&self, name: &str) -> Result<(), KeyStoreError> {
        check_name(name)?;
        match fs::remove_file(self.path(name)) {
            Ok(()) => self.sync_dir(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(KeyStoreError::NotFound),
            Err(e) => Err(e.into()),
        }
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

/// SEAM-13 CT-ID-68 (0.24; INV-ID-58): key-store ownership fails closed, both halves. The in-crate seam simulates an
/// unmapped user namespace on a real directory, so every case runs in every environment; the real constructor and the
/// two public checks are checked against an independent oracle (`/proc/self/uid_map`). The reader's own parse table and
/// rule are `nv_stx_net::proc_ids`'s CT-ID-68 tests.
#[cfg(test)]
mod ct_id_68 {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use nv_stx_net::proc_ids::ProcIdsError;

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nvstx-ct-id-68-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    fn unmapped_namespace() -> bool {
        fs::read_to_string("/proc/self/uid_map")
            .unwrap()
            .trim()
            .is_empty()
    }

    /// This process's own effective uid, read independently of the reader (the second `Uid:` field).
    fn own_euid() -> u32 {
        let status = fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find_map(|l| l.strip_prefix("Uid:")).unwrap();
        line.split_whitespace().nth(1).unwrap().parse().unwrap()
    }

    /// The ids of a mapped namespace: our own uid and an overflow uid no real file has.
    fn mapped() -> ProcessIds {
        ProcessIds {
            euid: own_euid(),
            overflow: u32::MAX,
        }
    }

    /// The ids of an unmapped namespace, simulated: the effective uid IS the overflow uid. The directory really is owned
    /// by that uid here, so only the overflow rule can refuse it.
    fn unmapped() -> ProcessIds {
        let own = own_euid();
        ProcessIds {
            euid: own,
            overflow: own,
        }
    }

    fn refused_for_ownership(r: Result<impl Sized, KeyStoreError>, what: &str) {
        match r {
            Err(KeyStoreError::Insecure(m)) => assert!(m.contains(NO_OWNERSHIP), "{what}: {m}"),
            Err(e) => panic!("{what}: wrong refusal {e:?}"),
            Ok(_) => panic!("{what}: accepted"),
        }
    }

    /// The rule as the store applies it, both halves (the XO's two cases: the process uid is the overflow uid; a file's
    /// owner reads as the overflow uid in a mapped namespace), and every reader refusal maps onto the ownership refusal.
    #[test]
    fn ct_id_68_the_owner_rule() {
        let ids = |euid, overflow| ProcessIds { euid, overflow };
        // DENY: unmapped, whatever the owner (root's file reads as 65534 there, as does our own)
        for (owner, euid) in [(65_534, 65_534), (0, 65_534), (1000, 65_534)] {
            refused_for_ownership(
                check_owner(owner, ids(euid, 65_534), &"f"),
                &format!("owner {owner} euid {euid}"),
            );
        }
        // DENY: mapped, but the file is not ours (another uid, or an unmapped owner)
        for owner in [0, 65_534] {
            assert!(matches!(
                check_owner(owner, ids(1000, 65_534), &"f"),
                Err(KeyStoreError::Insecure(m)) if m.contains("not owned by the process uid")
            ));
        }
        // PRESERVE: mapped and ours
        check_owner(1000, ids(1000, 65_534), &"f").unwrap();
        // DENY: ids the reader could not read are an ownership refusal, never a default
        for e in [
            ProcIdsError::StatusUnreadable,
            ProcIdsError::StatusMalformed,
            ProcIdsError::OverflowUnreadable,
            ProcIdsError::OverflowMalformed,
        ] {
            refused_for_ownership(Err::<(), _>(no_ownership(e)), &format!("{e:?}"));
        }
    }

    /// The real directory path: under the simulated unmapped ids a directory this process really owns is refused at
    /// create and at open, and a refused create leaves no directory; with mapped ids the same steps work end to end.
    #[test]
    fn ct_id_68_the_store_directory_is_refused_when_ownership_cannot_be_established() {
        let d = scratch("dir");
        refused_for_ownership(
            FileKeyStore::create_with_ids(d.clone(), unmapped()),
            "create",
        );
        assert!(!d.exists(), "a refused create leaves no directory");
        // PRESERVE: mapped ids create, generate, reopen and sign
        let s = FileKeyStore::create_with_ids(d.clone(), mapped()).unwrap();
        s.generate("mk").unwrap();
        let again = FileKeyStore::open_with_ids(d.clone(), mapped()).unwrap();
        assert!(!again.sign("mk", b"m").unwrap().is_empty());
        // DENY: the same directory, really owned by this uid, opened under unmapped ids
        refused_for_ownership(FileKeyStore::open_with_ids(d.clone(), unmapped()), "open");
        let _ = fs::remove_dir_all(&d);
    }

    /// The key-file site: a store opened with mapped ids whose ids then read as unmapped refuses every key use, so the
    /// check in `load` holds on its own, not only through the directory check.
    #[test]
    fn ct_id_68_each_key_file_is_refused_when_ownership_cannot_be_established() {
        let d = scratch("key");
        let mut s = FileKeyStore::create_with_ids(d.clone(), mapped()).unwrap();
        s.generate("mk").unwrap();
        assert!(!s.sign("mk", b"m").unwrap().is_empty());
        s.ids = unmapped();
        refused_for_ownership(s.sign("mk", b"m"), "sign");
        refused_for_ownership(s.public_key_spki("mk"), "public_key_spki");
        refused_for_ownership(s.derive_secret("mk", b"i"), "derive_secret");
        // PRESERVE: the same store and key with mapped ids again
        s.ids = mapped();
        assert!(!s.sign("mk", b"m").unwrap().is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    /// `check_owned_by_process`, both halves, against the same oracle. Where a uid map exists: a file this process just
    /// created passes (PRESERVE), and `/` (root's) is refused as not ours unless it reads as our uid, where it must pass. Where
    /// none exists: both are refused because ownership cannot be established.
    #[test]
    fn ct_id_68_check_owned_by_process_matches_the_environment() {
        let unmapped_ns = unmapped_namespace();
        let d = scratch("free");
        fs::DirBuilder::new().mode(0o700).create(&d).unwrap();
        let own = fs::metadata(&d).unwrap();
        let root = fs::metadata("/").unwrap();
        if unmapped_ns {
            refused_for_ownership(check_owned_by_process(&own), "own file, unmapped");
            refused_for_ownership(check_owned_by_process(&root), "root's file, unmapped");
        } else {
            check_owned_by_process(&own).unwrap();
            // `/` is ours only when we are root and host root is mapped; a root-mapped namespace reads it as overflow
            if root.uid() == own_euid() {
                check_owned_by_process(&root).unwrap();
            } else {
                assert!(matches!(
                    check_owned_by_process(&root),
                    Err(KeyStoreError::Insecure(m)) if m.contains("not owned by the process uid")
                ));
            }
        }
        let _ = fs::remove_dir_all(&d);
    }

    /// `check_uid_is_process` (the `SO_PEERCRED` form), both halves, against the same oracle. Where a uid map exists:
    /// our own effective uid passes and another uid is refused as not ours. Where none exists: both are refused because
    /// ownership cannot be established.
    #[test]
    fn ct_id_68_check_uid_is_process_matches_the_environment() {
        let own = own_euid();
        let other = own.wrapping_add(1);
        if unmapped_namespace() {
            refused_for_ownership(check_uid_is_process(own), "own uid, unmapped");
            refused_for_ownership(check_uid_is_process(other), "another uid, unmapped");
        } else {
            check_uid_is_process(own).unwrap();
            assert!(matches!(
                check_uid_is_process(other),
                Err(KeyStoreError::Insecure(m)) if m.contains("is not the process uid")
            ));
        }
    }

    /// The real constructor against an independent oracle: a user namespace with no uid map has an empty
    /// `/proc/self/uid_map`. There the store refuses; elsewhere it works. Either way it agrees with the reader under the
    /// rule (the reader itself does not refuse an unmapped view; `owner_rule` does).
    #[test]
    fn ct_id_68_the_real_constructor_matches_the_environment() {
        let unmapped_ns = unmapped_namespace();
        let d = scratch("real");
        let r = FileKeyStore::create(&d);
        let now = proc_ids::current().expect("harness: the reader's two files");
        assert_eq!(
            proc_ids::owner_rule(own_euid(), now) == Err(OwnerRefusal::Unmapped),
            unmapped_ns
        );
        if unmapped_ns {
            refused_for_ownership(r, "create in an unmapped namespace");
            assert!(!d.exists());
        } else {
            r.unwrap();
        }
        let _ = fs::remove_dir_all(&d);
    }
}
