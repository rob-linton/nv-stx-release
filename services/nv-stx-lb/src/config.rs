//! The nv-stx-lb release configuration (`nv-stx.lb-config.v1`): the `values` of its SEAM-19 §3.10 effective config,
//! and their validation into the inputs the lb's listener and its storage session use (WP-D0-16 P5-3a).
//!
//! Every level refuses unknown keys (SEAM-19 INV-DEP-41). The file-backed identity table `identity.files` exists only
//! in a build with the `bed-file-identity` feature. SEAM-19 §3.10: a development posture is never a configuration key,
//! so a production build refuses the table as an unknown key.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use nv_stx_config::effective::{ConfigError, EffectiveConfig};
use nv_stx_net::plane::{IfName, ListenerOverride, NetworkPlane, PlaneBinding};
use nv_stx_net::registry::ListenerId;
use serde::Deserialize;

/// SEAM-12 §3.3 listener 0x0010 `lb.s3`.
pub(crate) const LB_S3: ListenerId = ListenerId(0x0010);
/// SEAM-12 §3.3: `lb.s3`'s default port.
pub(crate) const LB_S3_DEFAULT_PORT: u16 = 443;
/// SEAM-19 §3.9: the runtime directory.
pub(crate) const DEFAULT_RUNTIME_DIR: &str = "/run/nv-stx";
/// SEAM-12 §3.3 listener 0x0021 `storage.rpc.local`, relative to the runtime directory.
pub(crate) const STORAGE_RPC_SOCKET: &str = "storage/rpc.sock";
/// SEAM-12 §3.3 listener 0x0022 `storage.payload.local`, relative to the runtime directory.
pub(crate) const STORAGE_PAYLOAD_SOCKET: &str = "storage/payload.sock";
/// The SEAM-02 `ServiceRole` name the effective config must carry.
pub(crate) const ROLE: &str = "lb";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Values {
    net: Net,
    #[serde(default)]
    runtime_dir: Option<String>,
    #[cfg(feature = "bed-file-identity")]
    identity: Identity,
    /// P5-3c-2: the SEAM-19 bootstrap `[topology]` keys `site`, `rack` and `server` (node.toml, SEAM-19 §3.10; SEAM-11
    /// owns their meaning), carried into the effective config for the lb's HELLO `topology` (SEAM-08 §3.6). No new key
    /// is defined here. Required in a bed build, whose HELLO needs them; absent elsewhere (a production build starts no
    /// client, XO D-R3), where the table is an unknown key.
    #[cfg(feature = "bed-file-identity")]
    topology: Topology,
}

/// The SEAM-19 bootstrap `topology.site`, `topology.rack` and `topology.server` keys, as the HELLO carries them.
#[cfg(feature = "bed-file-identity")]
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Topology {
    /// SEAM-02 `SiteName`.
    pub(crate) site: String,
    /// SEAM-02 `RackName`.
    pub(crate) rack: String,
    /// SEAM-02 `ServerName`.
    pub(crate) server: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Net {
    frontend: Frontend,
    #[serde(default)]
    listeners: Listeners,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frontend {
    interface: String,
    address: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Listeners {
    #[serde(default)]
    lb_s3: LbS3,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LbS3 {
    #[serde(default)]
    port: Option<u32>,
}

#[cfg(feature = "bed-file-identity")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    files: IdentityFiles,
}

/// The bed's file-backed identity inputs (the XO's ruling: a file-backed SEAM-13 `CertResolver` for the bed and dev
/// profile only). Paths only: no key bytes in the config (SEAM-08 INV-RPC-19).
#[cfg(feature = "bed-file-identity")]
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct IdentityFiles {
    pub(crate) service_cert_chain: PathBuf,
    pub(crate) service_key: PathBuf,
    pub(crate) trust_bundle: PathBuf,
    pub(crate) s3_cert_chain: PathBuf,
    pub(crate) s3_key: PathBuf,
    /// SEAM-13 §3.15a (0.22): the raw COSE_Sign1 kind-2 `ServiceAdmissionDecision` of this lb, at most 4,096 bytes,
    /// read and verified at load by [`crate::admission::load`]. Required: READY needs a verified decision.
    pub(crate) admission_result: PathBuf,
    /// SEAM-13 §3.15a (0.22): the bed's unsigned admission-signers file (`dev-*` only, INV-ID-56). Required.
    pub(crate) admission_signers: PathBuf,
}

/// The validated configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LbConfig {
    /// The `Frontend` plane binding that `lb.s3` binds on (SEAM-12 §3.2).
    pub(crate) frontend: PlaneBinding,
    /// The `lb.s3` override: its port (SEAM-12 §3.2 `ListenerOverride`).
    pub(crate) lb_s3: ListenerOverride,
    /// The SEAM-19 runtime directory.
    pub(crate) runtime_dir: PathBuf,
    /// The bed's identity files.
    #[cfg(feature = "bed-file-identity")]
    pub(crate) identity: IdentityFiles,
    /// The topology labels of the lb's HELLO (each 1-63 bytes, SEAM-08 §3.6).
    #[cfg(feature = "bed-file-identity")]
    pub(crate) topology: Topology,
    /// The effective-config generation.
    pub(crate) generation: u64,
}

impl LbConfig {
    /// `<runtime_dir>/storage/rpc.sock` (SEAM-12 0x0021).
    pub(crate) fn storage_rpc_socket(&self) -> PathBuf {
        self.runtime_dir.join(STORAGE_RPC_SOCKET)
    }

    /// `<runtime_dir>/storage/payload.sock` (SEAM-12 0x0022).
    pub(crate) fn storage_payload_socket(&self) -> PathBuf {
        self.runtime_dir.join(STORAGE_PAYLOAD_SOCKET)
    }
}

/// Why the lb refuses its configuration. Each is exit 78 (SEAM-19 L553).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LbConfigError {
    /// The effective-config envelope or `values` shape (SEAM-19 §3.10).
    Effective(ConfigError),
    /// A field breaks its rule.
    Field {
        /// The key path.
        key: &'static str,
        /// The rule.
        rule: &'static str,
    },
    /// The bed admission decision was refused by SEAM-13 §3.10 rule 2 at load (§3.15a): a field refusal of
    /// `identity.files.admission_result` that also carries the SEAM-13 §6.1 code the refusal maps to.
    #[cfg(feature = "bed-file-identity")]
    Admission {
        /// The rule the decision broke.
        rule: &'static str,
        /// The SEAM-13 `ID_*` code (`DecisionError::code`).
        id_code: &'static str,
    },
}

impl LbConfigError {
    /// The SEAM-19 §6 rule name.
    pub(crate) fn rule(&self) -> &'static str {
        match self {
            LbConfigError::Effective(e) => e.rule(),
            LbConfigError::Field { .. } => "DEP_CONFIG_INVALID",
            #[cfg(feature = "bed-file-identity")]
            LbConfigError::Admission { .. } => "DEP_CONFIG_INVALID",
        }
    }
}

impl core::fmt::Display for LbConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            LbConfigError::Effective(e) => write!(f, "{e}"),
            LbConfigError::Field { key, rule } => write!(f, "`{key}`: {rule}"),
            #[cfg(feature = "bed-file-identity")]
            LbConfigError::Admission { rule, id_code } => {
                write!(f, "`identity.files.admission_result`: {rule} ({id_code})")
            }
        }
    }
}

pub(crate) fn field(key: &'static str, rule: &'static str) -> LbConfigError {
    LbConfigError::Field { key, rule }
}

fn absolute(p: &str, key: &'static str) -> Result<PathBuf, LbConfigError> {
    let path = PathBuf::from(p);
    if path.is_absolute() {
        Ok(path)
    } else {
        Err(field(key, "must be an absolute path"))
    }
}

/// What [`check_key_facts`] judges about a private key file, read without following a symlink.
#[cfg(feature = "bed-file-identity")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct KeyFileFacts {
    /// A regular file (a symlink is not).
    pub(crate) regular: bool,
    /// The permission bits.
    pub(crate) mode: u32,
    /// The owner, as this process sees it.
    pub(crate) owner: u32,
}

/// The private-key rule, pure so that it holds in every environment: a regular file, mode 0600 or tighter (no group or
/// other bits), owned by this process's uid `me`. When `me` is the kernel overflow uid, this process runs in a user
/// namespace that does not map it, and every unmapped owner (root's included) reads as that same uid, so ownership
/// cannot be established and the key is refused (fail closed; the aarch64 ci leg's nested unmapped `unshare -U`).
#[cfg(feature = "bed-file-identity")]
pub(crate) fn check_key_facts(
    f: KeyFileFacts,
    me: u32,
    overflow: u32,
    key: &'static str,
) -> Result<(), LbConfigError> {
    if !f.regular {
        return Err(field(key, "must be a regular file (no symlink)"));
    }
    if f.mode & 0o077 != 0 {
        return Err(field(key, "must be mode 0600 or tighter"));
    }
    // SEAM-13 INV-ID-14: a key another user controls is never accepted, and one whose owner cannot be told apart from
    // ours is not either
    if me == overflow {
        return Err(field(
            key,
            "cannot establish file ownership (this process's uid is unmapped)",
        ));
    }
    if f.owner != me {
        return Err(field(key, "must be owned by the lb's uid"));
    }
    Ok(())
}

/// Where the key-file check reads this process's view of uids: `(me, overflow)` for the key it reports against.
/// [`process_uids`] in the product; a test may pass another view of the same process (`config/tests.rs`).
pub(crate) type UidView = fn(&'static str) -> Result<(u32, u32), LbConfigError>;

/// This process's view: its effective uid, from the `Uid:` line of `/proc/self/status` (the owner of `/proc/self` would
/// read as root for a non-dumpable process, which would let a root-owned key pass as ours), and the kernel overflow uid
/// (`/proc/sys/kernel/overflowuid`), what an unmapped uid reads as. Either unreadable fails closed.
pub(crate) fn process_uids(key: &'static str) -> Result<(u32, u32), LbConfigError> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|_| field(key, "cannot read this process's uid"))?;
    let me = status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|ids| ids.split_whitespace().nth(1))
        .and_then(|euid| euid.parse::<u32>().ok())
        .ok_or_else(|| field(key, "cannot read this process's uid"))?;
    let overflow = std::fs::read_to_string("/proc/sys/kernel/overflowuid")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .ok_or_else(|| {
            field(
                key,
                "cannot establish file ownership (the kernel overflow uid is unreadable)",
            )
        })?;
    Ok((me, overflow))
}

/// A private key file on disk, judged by [`check_key_facts`] against `uids`.
#[cfg(feature = "bed-file-identity")]
fn private_key_file(p: &Path, key: &'static str, uids: UidView) -> Result<(), LbConfigError> {
    use std::os::unix::fs::MetadataExt;
    let md = std::fs::symlink_metadata(p).map_err(|_| field(key, "cannot be read"))?;
    let (me, overflow) = uids(key)?;
    let facts = KeyFileFacts {
        regular: md.file_type().is_file(),
        mode: md.mode(),
        owner: md.uid(),
    };
    check_key_facts(facts, me, overflow, key)
}

/// Reads and validates the lb's effective configuration (SEAM-19 §3.10, `nv-stx.lb-config.v1`), with this process's
/// own view of uids for the key files.
pub(crate) fn parse(bytes: &[u8]) -> Result<LbConfig, LbConfigError> {
    parse_with(bytes, process_uids)
}

/// [`parse`], with the key files judged against `uids`.
pub(crate) fn parse_with(bytes: &[u8], uids: UidView) -> Result<LbConfig, LbConfigError> {
    // The view is read only by the bed build's key-file check.
    #[cfg(not(feature = "bed-file-identity"))]
    let _ = uids;
    let eff = EffectiveConfig::<Values>::parse(bytes, ROLE).map_err(LbConfigError::Effective)?;
    let v = eff.values;
    // SEAM-12 INV-NET-01: never `any` or `*`; the wildcard address refusal is plan_bind's (P5-3d)
    let interface = IfName::new(&v.net.frontend.interface)
        .map_err(|_| field("net.frontend.interface", "not a valid interface name"))?;
    let address: IpAddr = v
        .net
        .frontend
        .address
        .parse()
        .map_err(|_| field("net.frontend.address", "not an IP literal"))?;
    // The port is the override or the registry default, never 0: no kernel-chosen port (SEAM-12 §3.4 step 6)
    let port = match v.net.listeners.lb_s3.port {
        None => LB_S3_DEFAULT_PORT,
        Some(p) => u16::try_from(p)
            .ok()
            .filter(|p| *p != 0)
            .ok_or(field("net.listeners.lb_s3.port", "must be 1-65535"))?,
    };
    let runtime_dir = absolute(
        v.runtime_dir.as_deref().unwrap_or(DEFAULT_RUNTIME_DIR),
        "runtime_dir",
    )?;
    #[cfg(feature = "bed-file-identity")]
    let identity = {
        let f = v.identity.files;
        for (p, key) in [
            (&f.service_cert_chain, "identity.files.service_cert_chain"),
            (&f.service_key, "identity.files.service_key"),
            (&f.trust_bundle, "identity.files.trust_bundle"),
            (&f.s3_cert_chain, "identity.files.s3_cert_chain"),
            (&f.s3_key, "identity.files.s3_key"),
            (&f.admission_result, "identity.files.admission_result"),
            (&f.admission_signers, "identity.files.admission_signers"),
        ] {
            if !p.is_absolute() {
                return Err(field(key, "must be an absolute path"));
            }
        }
        // SEAM-08 INV-RPC-19: only paths in the config; private keys must not be readable by anyone else
        private_key_file(&f.service_key, "identity.files.service_key", uids)?;
        private_key_file(&f.s3_key, "identity.files.s3_key", uids)?;
        f
    };
    #[cfg(feature = "bed-file-identity")]
    let topology = {
        let t = v.topology;
        for (s, key) in [
            (&t.site, "topology.site"),
            (&t.rack, "topology.rack"),
            (&t.server, "topology.server"),
        ] {
            // SEAM-19 INV-DEP-30: a HELLO topology label is 1-63 bytes (SEAM-08 §3.6); a label storage would refuse is
            // a configuration error now (78), never a session that cannot form and restarts in a loop (75)
            if s.is_empty() || s.len() > nv_stx_rpc::hello::MAX_LABEL {
                return Err(field(key, "must be 1-63 bytes"));
            }
        }
        t
    };
    Ok(LbConfig {
        frontend: PlaneBinding {
            plane: NetworkPlane::Frontend,
            interface,
            addresses: vec![address],
            link_layer: None,
            expected_mtu: None,
        },
        lb_s3: ListenerOverride {
            listener: LB_S3,
            instance: 0,
            port: Some(port),
            address: None,
            disabled: false,
        },
        runtime_dir,
        #[cfg(feature = "bed-file-identity")]
        identity,
        #[cfg(feature = "bed-file-identity")]
        topology,
        generation: eff.generation,
    })
}

/// Reads the file at `path`, bounded (SEAM-19 §3.10), then [`parse`].
pub(crate) fn load(path: &Path) -> Result<LbConfig, LbConfigError> {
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
