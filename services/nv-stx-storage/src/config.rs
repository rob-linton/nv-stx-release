//! The nv-stx-storage release configuration (`nv-stx.storage-config.v1`): the `values` of its SEAM-19 §3.10 effective
//! config, and their validation into the inputs the storage process uses (D36 D9-1a; the lb's P5-3a is the model).
//!
//! Every level refuses unknown keys (SEAM-19 INV-DEP-41). The file-backed identity table `identity.files` exists only
//! in a build with the `bed-file-identity` feature. SEAM-19 §3.10: a development posture is never a configuration key,
//! so a production build refuses the table as an unknown key. The configuration holds paths and addresses only, never
//! a secret (SEAM-08 INV-RPC-19), and no S3 credential source (D9-1a plan Q1, an operator decision).

use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};

use nv_stx_config::effective::{ConfigError, EffectiveConfig};
use serde::Deserialize;

/// SEAM-19 §3.9: the runtime directory.
pub(crate) const DEFAULT_RUNTIME_DIR: &str = "/run/nv-stx";
/// SEAM-12 §3.3 listener 0x0021 `storage.rpc.local`, relative to the runtime directory.
pub(crate) const STORAGE_RPC_SOCKET: &str = "storage/rpc.sock";
/// SEAM-12 §3.3 listener 0x0022 `storage.payload.local`, relative to the runtime directory.
pub(crate) const STORAGE_PAYLOAD_SOCKET: &str = "storage/payload.sock";
/// The socket type of each local listener (SEAM-12 §3.3 transport column).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LocalKind {
    /// `AF_UNIX` seqpacket (0x0021, SEAM-08 §3.7).
    Seqpacket,
    /// `AF_UNIX` stream (0x0022, SEAM-09 §3.13).
    Stream,
}
/// 0x0021's socket type.
pub(crate) const STORAGE_RPC_KIND: LocalKind = LocalKind::Seqpacket;
/// 0x0022's socket type.
pub(crate) const STORAGE_PAYLOAD_KIND: LocalKind = LocalKind::Stream;
/// The longest Unix socket path `bind` takes: `sun_path` is 108 bytes on Linux, one of them the NUL.
pub(crate) const MAX_SOCKET_PATH: usize = 107;
/// The pool root inside each configured mount (SEAM-04 §3.4: `<mount_ref>/nv-stx/`, owner storage, mode 0700, holding
/// `POOL.desc`, `LOCK` and the segment tree). The T1 launcher's `empty` (A3.7) removes exactly this.
pub(crate) const POOL_SUBTREE: &str = "nv-stx";
/// The SEAM-02 `ServiceRole` name the effective config must carry.
pub(crate) const ROLE: &str = "storage";
/// Bounds of the `pools` list.
pub(crate) const MAX_POOLS: usize = 16;
/// Bounds of the `metadata.pd_endpoints` list.
pub(crate) const MAX_PD_ENDPOINTS: usize = 3;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Values {
    pools: Vec<String>,
    metadata: Metadata,
    #[serde(default)]
    runtime_dir: Option<String>,
    #[cfg(feature = "bed-file-identity")]
    identity: Identity,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    pd_endpoints: Vec<String>,
}

#[cfg(feature = "bed-file-identity")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    files: IdentityFiles,
}

/// The bed's file-backed identity inputs (the lb's precedent: a file-backed SEAM-13 `CertResolver` for the bed and dev
/// profile only). Paths only: no key bytes in the config (SEAM-08 INV-RPC-19). There is no S3 credential source here:
/// how the bed's credential reaches storage is D9-1a plan Q1, an operator decision.
#[cfg(feature = "bed-file-identity")]
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct IdentityFiles {
    /// Storage's service certificate chain for the nvrpc HELLO (SEAM-08 §3.6).
    pub(crate) service_cert_chain: PathBuf,
    /// Its private key (0600, owned by storage's uid).
    pub(crate) service_key: PathBuf,
    /// The CA bundle storage verifies its peers against.
    pub(crate) trust_bundle: PathBuf,
    /// CP-019's meta-plane client certificate chain for PD/TiKV mTLS.
    pub(crate) metadata_cert_chain: PathBuf,
    /// Its private key (0600, owned by storage's uid).
    pub(crate) metadata_key: PathBuf,
}

/// The validated configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StorageConfig {
    /// The CP-014 pool roots, absolute and normalized, none inside another (SEAM-04).
    pub(crate) pools: Vec<PathBuf>,
    /// CP-019's PD endpoints (SEAM-03 §3.1), each a named address and a non-zero port.
    pub(crate) pd_endpoints: Vec<SocketAddr>,
    /// The SEAM-19 runtime directory.
    pub(crate) runtime_dir: PathBuf,
    /// The bed's identity files.
    #[cfg(feature = "bed-file-identity")]
    pub(crate) identity: IdentityFiles,
    /// The effective-config generation.
    pub(crate) generation: u64,
}

impl StorageConfig {
    /// `<runtime_dir>/storage/rpc.sock` (SEAM-12 0x0021).
    pub(crate) fn rpc_socket(&self) -> PathBuf {
        self.runtime_dir.join(STORAGE_RPC_SOCKET)
    }

    /// `<runtime_dir>/storage/payload.sock` (SEAM-12 0x0022).
    pub(crate) fn payload_socket(&self) -> PathBuf {
        self.runtime_dir.join(STORAGE_PAYLOAD_SOCKET)
    }

    /// `<mount>/nv-stx`, the SEAM-04 §3.4 pool root: the only place storage writes in each configured mount.
    pub(crate) fn pool_subtrees(&self) -> impl Iterator<Item = PathBuf> + '_ {
        self.pools.iter().map(|p| p.join(POOL_SUBTREE))
    }
}

/// Why storage refuses its configuration. Each is exit 78 (SEAM-19 L553).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StorageConfigError {
    /// The effective-config envelope or `values` shape (SEAM-19 §3.10).
    Effective(ConfigError),
    /// A field breaks its rule.
    Field {
        /// The key path.
        key: &'static str,
        /// The rule.
        rule: &'static str,
    },
}

impl StorageConfigError {
    /// The SEAM-19 §6 rule name.
    pub(crate) fn rule(&self) -> &'static str {
        match self {
            StorageConfigError::Effective(e) => e.rule(),
            StorageConfigError::Field { .. } => "DEP_CONFIG_INVALID",
        }
    }
}

impl core::fmt::Display for StorageConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            StorageConfigError::Effective(e) => write!(f, "{e}"),
            StorageConfigError::Field { key, rule } => write!(f, "`{key}`: {rule}"),
        }
    }
}

fn field(key: &'static str, rule: &'static str) -> StorageConfigError {
    StorageConfigError::Field { key, rule }
}

/// An absolute path made only of the root and normal components: no `.`, no `..`, so two spellings of one directory
/// cannot pass the duplicate and nesting checks.
fn normalized_absolute(p: &str, key: &'static str) -> Result<PathBuf, StorageConfigError> {
    let path = PathBuf::from(p);
    if !path.is_absolute() {
        return Err(field(key, "must be an absolute path"));
    }
    // the raw segments too: `Path::components` drops an interior `.` silently
    if p.split('/').any(|s| s == "." || s == "..")
        || path
            .components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(field(key, "must not contain `.` or `..`"));
    }
    Ok(path.components().collect())
}

fn pools(raw: &[String]) -> Result<Vec<PathBuf>, StorageConfigError> {
    if raw.is_empty() || raw.len() > MAX_POOLS {
        return Err(field("pools", "must list 1-16 pool roots"));
    }
    let mut out: Vec<PathBuf> = Vec::with_capacity(raw.len());
    for p in raw {
        let path = normalized_absolute(p, "pools")?;
        if path.parent().is_none() {
            return Err(field("pools", "must not be the root directory"));
        }
        // SEAM-04 INV-PF-10: paths resolve beneath one pool; no pool lies inside another, so no write under one
        // mount's `nv-stx/` pool root lands in another, and `empty` of one pool never removes another's data
        if out
            .iter()
            .any(|q| q.starts_with(&path) || path.starts_with(q))
        {
            return Err(field("pools", "must not repeat or nest pool roots"));
        }
        out.push(path);
    }
    Ok(out)
}

fn pd_endpoints(raw: &[String]) -> Result<Vec<SocketAddr>, StorageConfigError> {
    const KEY: &str = "metadata.pd_endpoints";
    if raw.is_empty() || raw.len() > MAX_PD_ENDPOINTS {
        return Err(field(KEY, "must list 1-3 PD endpoints"));
    }
    let mut out: Vec<SocketAddr> = Vec::with_capacity(raw.len());
    for s in raw {
        let a: SocketAddr = s
            .parse()
            .map_err(|_| field(KEY, "must be IP:port literals"))?;
        // SEAM-12 INV-NET-01: a named address only; never a wildcard, multicast or broadcast destination
        let named = match a.ip() {
            IpAddr::V4(v4) => !(v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast()),
            IpAddr::V6(v6) => !(v6.is_unspecified() || v6.is_multicast()),
        };
        if !named {
            return Err(field(KEY, "must name a unicast address, never a wildcard"));
        }
        if a.port() == 0 {
            return Err(field(KEY, "port must be 1-65535"));
        }
        if out.contains(&a) {
            return Err(field(KEY, "must not repeat an endpoint"));
        }
        out.push(a);
    }
    Ok(out)
}

/// A private key file: a regular file, mode 0600 or tighter (no group or other bits), owned by this process's uid.
#[cfg(feature = "bed-file-identity")]
fn private_key_file(p: &Path, key: &'static str) -> Result<(), StorageConfigError> {
    use std::os::unix::fs::MetadataExt;
    let md = std::fs::symlink_metadata(p).map_err(|_| field(key, "cannot be read"))?;
    if !md.file_type().is_file() {
        return Err(field(key, "must be a regular file (no symlink)"));
    }
    if md.mode() & 0o077 != 0 {
        return Err(field(key, "must be mode 0600 or tighter"));
    }
    // The owner of /proc/self is this process's effective uid (no libc call needed).
    let me = std::fs::metadata("/proc/self")
        .map_err(|_| field(key, "cannot read this process's uid"))?;
    if md.uid() != me.uid() {
        return Err(field(key, "must be owned by storage's uid"));
    }
    Ok(())
}

/// Reads and validates storage's effective configuration (SEAM-19 §3.10, `nv-stx.storage-config.v1`).
pub(crate) fn parse(bytes: &[u8]) -> Result<StorageConfig, StorageConfigError> {
    // SEAM-19 INV-DEP-41: the envelope, its digest, the role and every unknown key are refused here
    let eff =
        EffectiveConfig::<Values>::parse(bytes, ROLE).map_err(StorageConfigError::Effective)?;
    let v = eff.values;
    let pools = pools(&v.pools)?;
    let pd_endpoints = pd_endpoints(&v.metadata.pd_endpoints)?;
    let runtime_dir = normalized_absolute(
        v.runtime_dir.as_deref().unwrap_or(DEFAULT_RUNTIME_DIR),
        "runtime_dir",
    )?;
    // a socket path `bind` cannot take is a configuration error now, never a confusing start failure later
    for rel in [STORAGE_RPC_SOCKET, STORAGE_PAYLOAD_SOCKET] {
        if runtime_dir.join(rel).as_os_str().len() > MAX_SOCKET_PATH {
            return Err(field(
                "runtime_dir",
                "too long: a socket path must fit in 107 bytes",
            ));
        }
    }
    #[cfg(feature = "bed-file-identity")]
    let identity = {
        let f = v.identity.files;
        for (p, key) in [
            (&f.service_cert_chain, "identity.files.service_cert_chain"),
            (&f.service_key, "identity.files.service_key"),
            (&f.trust_bundle, "identity.files.trust_bundle"),
            (&f.metadata_cert_chain, "identity.files.metadata_cert_chain"),
            (&f.metadata_key, "identity.files.metadata_key"),
        ] {
            if !p.is_absolute() {
                return Err(field(key, "must be an absolute path"));
            }
        }
        // SEAM-08 INV-RPC-19: only paths in the config; private keys must not be readable by anyone else
        private_key_file(&f.service_key, "identity.files.service_key")?;
        private_key_file(&f.metadata_key, "identity.files.metadata_key")?;
        f
    };
    Ok(StorageConfig {
        pools,
        pd_endpoints,
        runtime_dir,
        #[cfg(feature = "bed-file-identity")]
        identity,
        generation: eff.generation,
    })
}

/// Reads the file at `path`, bounded (SEAM-19 §3.10), then [`parse`].
pub(crate) fn load(path: &Path) -> Result<StorageConfig, StorageConfigError> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|_| field("--config", "cannot be opened"))?;
    let mut bytes = Vec::new();
    let limit = u64::try_from(nv_stx_config::effective::MAX_FILE_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    f.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|_| field("--config", "cannot be read"))?;
    parse(&bytes)
}

#[cfg(test)]
mod tests;
