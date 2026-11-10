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
#[cfg(feature = "bed-file-identity")]
use nv_stx_net::proc_ids::OwnerRefusal;
use nv_stx_net::proc_ids::{self, ProcIdsError, ProcessIds};
use nv_stx_net::registry::{ListenerId, ServiceKind};
use serde::Deserialize;

/// SEAM-12 §3.3 listener 0x0010 `lb.s3`.
pub(crate) const LB_S3: ListenerId = ListenerId(0x0010);
/// SEAM-12 §3.3: `lb.s3`'s default port.
pub(crate) const LB_S3_DEFAULT_PORT: u16 = 443;
/// SEAM-19 §3.9: the runtime directory.
pub(crate) const DEFAULT_RUNTIME_DIR: &str = "/run/nv-stx";
/// SEAM-12 §3.3 listener 0x0021 `storage.rpc.local`, the storage socket the lb dials for its sessions.
pub(crate) const STORAGE_RPC: ListenerId = ListenerId(0x0021);
/// SEAM-12 §3.3 listener 0x0022 `storage.payload.local`, the storage payload socket.
pub(crate) const STORAGE_PAYLOAD: ListenerId = ListenerId(0x0022);

/// The socket path of a storage local listener, relative to the runtime directory, from nv-stx-net's generated
/// `LISTENERS` table (SEAM-12 §3.3, WP-D0-16 P4a-2): the path nv-stx-storage binds. `None` unless the row exists, is
/// nv-stx-storage's and is a Unix socket; the lb then refuses its configuration rather than dial a guessed path.
pub(crate) fn storage_socket(id: ListenerId) -> Option<&'static str> {
    let l = nv_stx_net::registry::listener(id)?;
    if l.service == ServiceKind::Storage && l.transport.is_unix() {
        l.default_socket
    } else {
        None
    }
}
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
    /// P3a: a product build's `[identity]` holds only `[identity.store]` ([`StoreValues`]); absent, as before.
    #[cfg(not(feature = "bed-file-identity"))]
    #[serde(default)]
    identity: Option<Identity>,
    /// P5-3c-2: the SEAM-19 bootstrap `[topology]` keys `site`, `rack` and `server` (node.toml, SEAM-19 §3.10; SEAM-11
    /// owns their meaning), carried into the effective config for the lb's HELLO `topology` (SEAM-08 §3.6). No new key
    /// is defined here. Required in a bed build, whose HELLO needs them; absent elsewhere (a production build starts no
    /// client, XO D-R3), where the table is an unknown key.
    #[cfg(feature = "bed-file-identity")]
    topology: Topology,
    /// D9-4c PILOT (bed only): how many storage sessions the exec path holds, 1..=[`MAX_EXEC_SESSIONS`]; absent means
    /// [`MAX_EXEC_SESSIONS`].
    #[cfg(feature = "bed-file-identity")]
    #[serde(default)]
    exec_sessions: Option<u32>,
    /// WP-D0-17 task 1 (bed only, with CP-018 linked): which namespace authorization selection this lb's linked CP-018
    /// answers to. Absent: no provider is admitted, and a namespace that selects one is 503 (SEAM-14 INV-AUZ-62).
    #[cfg(all(feature = "bed-file-identity", feature = "provider-cp-018"))]
    #[serde(default)]
    authz: Option<Authz>,
    /// RDMA R2 (bed only, with the cuObject provider linked; DEVELOPMENT-ONLY): the RDMA device the lb answers a GET
    /// with an `x-amz-rdma-token` through. Absent: no provider is opened, and such a GET stays 501.
    #[cfg(all(feature = "bed-file-identity", feature = "provider-cuobject-rdma"))]
    #[serde(default)]
    cuobject: Option<CuObject>,
    /// S2.7 (bed only, `dev-worker` builds): the plugin worker the lb's supervisor runs PutObject's `put.admit` on.
    #[cfg(feature = "dev-worker")]
    #[serde(default)]
    dev_worker: Option<DevWorkerValues>,
}

/// `[dev_worker]` (bed only, `dev-worker` builds; S2.7, SEAM-16 OD-EXT-04 (a)): the plugin worker executable the lb's
/// worker supervisor starts under the local-development launch (SEAM-16 §3.21, never isolation evidence), and the
/// release digest its bytes must have. Absent: the zero-plugin gate. Present: every PutObject runs `put.admit` on that
/// worker before its Dispatch and its first body byte; a worker that cannot run refuses the PUT (INV-EXT-18). The
/// shape of nv-stx-storage's table, with the lb's own slots.
#[cfg(feature = "dev-worker")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DevWorkerValues {
    /// The worker executable (an SDK worker binary); absolute.
    exe: String,
    /// The worker's scratch directory; absolute.
    scratch: String,
    /// The SHA-256 of `exe`'s bytes: 64 lower-case hex digits.
    release_digest: String,
    /// An lb worker slot uid (OD-EXT-04 (a), [1065536, 1069631]). Present: the worker runs as
    /// `nvstx-lbworker@<slot_uid>.service`, started through systemd and the polkit rule `51-nv-stx-lbworker.rules`
    /// (SEAM-16 §12.2), not under the local-development launch, and `scratch` is not used. Absent: the
    /// local-development launch. A storage slot is refused.
    #[serde(default)]
    slot_uid: Option<u32>,
}

/// The validated `[dev_worker]` table.
#[cfg(feature = "dev-worker")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DevWorkerConfig {
    /// The worker executable.
    pub(crate) exe: PathBuf,
    /// The worker's scratch directory.
    pub(crate) scratch: PathBuf,
    /// The digest the executed bytes must have.
    pub(crate) release_digest: [u8; 32],
    /// The lb worker slot of the systemd unit route; `None` is the local-development launch.
    pub(crate) slot: Option<nv_stx_config::worker_slots::LbSlotUid>,
}

/// The validated `[dev_worker]` table: absolute paths, a 64-digit lower-case hex digest and, if any, an lb slot.
#[cfg(feature = "dev-worker")]
fn dev_worker(v: Option<DevWorkerValues>) -> Result<Option<DevWorkerConfig>, LbConfigError> {
    let Some(v) = v else { return Ok(None) };
    let (exe, scratch) = (PathBuf::from(v.exe), PathBuf::from(v.scratch));
    if !exe.is_absolute() || !scratch.is_absolute() {
        return Err(field(
            "dev_worker",
            "exe and scratch must be absolute paths",
        ));
    }
    let lower = v
        .release_digest
        .bytes()
        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    let release_digest = hex32(&v.release_digest).filter(|_| lower).ok_or(field(
        "dev_worker",
        "release_digest must be 64 lower-case hex digits",
    ))?;
    let slot = match v.slot_uid {
        None => None,
        Some(uid) => Some(
            nv_stx_config::worker_slots::LbSlotUid::new(uid).ok_or(field(
                "dev_worker",
                "slot_uid must be an lb worker slot uid (SEAM-16 OD-EXT-04 (a))",
            ))?,
        ),
    };
    Ok(Some(DevWorkerConfig {
        exe,
        scratch,
        release_digest,
        slot,
    }))
}

/// RDMA R2: `cuobject.device` (the RDMA device name, 1-64 bytes), `cuobject.port` (1-255) and `cuobject.gid_index`
/// (the local GID, the IPv4-mapped RoCEv2 GID of the interface clients reach).
#[cfg(all(feature = "bed-file-identity", feature = "provider-cuobject-rdma"))]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CuObject {
    device: String,
    port: u8,
    gid_index: u8,
}

/// WP-D0-17 task 1: `authz.cp018_provider`, the SEAM-02 `ProviderRef` (DM-CBE, 64 bytes as 128 lowercase hex digits,
/// as the bed source spells a namespace's `authz_selection`) that a namespace must select for CP-018 to decide. A
/// stand-in for SEAM-16 package admission, which replaces it.
#[cfg(all(feature = "bed-file-identity", feature = "provider-cp-018"))]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Authz {
    cp018_provider: String,
}

/// D9-4c PILOT: the most storage sessions the lb's exec path opens, and its default (T1-37's 32 concurrent requests;
/// storage accepts 40, `nv-stx-storage` `acceptor::MAX_SESSIONS`).
#[cfg(feature = "bed-file-identity")]
pub(crate) const MAX_EXEC_SESSIONS: u32 = 32;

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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    #[cfg(feature = "bed-file-identity")]
    files: IdentityFiles,
    /// P3a of the product data path: `[identity.store]`, the product identity source ([`IdentityStore`]), in every
    /// build. With `identity.files` it refuses (78).
    #[serde(default)]
    store: Option<StoreValues>,
}

/// `[identity.store]` as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreValues {
    root_spki_sha256: String,
    trust_bundle: String,
    service_cert_chain: String,
    key_store: String,
    admission_result: String,
}

/// P3a of the product data path (SEAM-13 §3.4; `nv_stx_identity::service_identity`): the lb's product identity source.
/// Keys `identity.store.*` (SEAM-19 rows owed in the docs PR); the key's name in the store is `service`. The bundle's
/// held generation is not persisted yet (floor 0, a named residual). A product start refuses (78, OD-LK-25) until
/// SEAM-06 trusted time exists (P8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdentityStore {
    /// `identity.store.root_spki_sha256` (64 lowercase hex digits): SHA-256 of the cluster root's DER SPKI.
    pub(crate) root_spki_sha256: [u8; 32],
    /// `identity.store.trust_bundle`: the signed §3.4 bundle.
    pub(crate) trust_bundle: PathBuf,
    /// `identity.store.service_cert_chain`: PEM, leaf first.
    pub(crate) service_cert_chain: PathBuf,
    /// `identity.store.key_store`: the role's `FileKeyStore` directory.
    pub(crate) key_store: PathBuf,
    /// `identity.store.admission_result`: the lb's signed admission decision.
    pub(crate) admission_result: PathBuf,
}

#[cfg_attr(
    feature = "bed-file-identity",
    allow(dead_code, reason = "a bed build refuses identity.store")
)]
fn identity_store(v: &StoreValues) -> Result<IdentityStore, LbConfigError> {
    let root_spki_sha256 = hex32(&v.root_spki_sha256).ok_or(field(
        "identity.store.root_spki_sha256",
        "must be 64 lowercase hex digits",
    ))?;
    let path = |p: &str, key: &'static str| -> Result<PathBuf, LbConfigError> {
        if p.split('/').any(|s| s == "." || s == "..") {
            return Err(field(key, "must not contain `.` or `..`"));
        }
        absolute(p, key)
    };
    Ok(IdentityStore {
        root_spki_sha256,
        trust_bundle: path(&v.trust_bundle, "identity.store.trust_bundle")?,
        service_cert_chain: path(&v.service_cert_chain, "identity.store.service_cert_chain")?,
        key_store: path(&v.key_store, "identity.store.key_store")?,
        admission_result: path(&v.admission_result, "identity.store.admission_result")?,
    })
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
    /// WP-D0-16 P5-3d-2 (XO ruling Q3, 5 November 2026): the bed's `lb.s3` endpoint directory
    /// (`nv-stx.lb-endpoints.v1`, `crate::pipeline::endpoint`), a stand-in for SEAM-12's endpoint subscription (SEAM-03
    /// OD-MD-29). Optional: without it the directory is empty and every `lb.s3` request is 421. Refused on a non-dev
    /// trust domain at load.
    #[serde(default)]
    pub(crate) endpoints: Option<PathBuf>,
    /// WP-D0-11 PR-2b (XO GO, 6 November 2026): the directory the lb's stage-meter lines go to
    /// (`crate::pipeline::stage`). Optional: without it the lb writes no stage lines. Refused on a non-dev trust
    /// domain at load.
    #[serde(default)]
    pub(crate) stage_spool: Option<PathBuf>,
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
    /// 0x0021's socket path relative to `runtime_dir`, from the registry ([`storage_socket`]).
    pub(crate) storage_rpc_rel: &'static str,
    /// 0x0022's socket path relative to `runtime_dir`, from the registry ([`storage_socket`]).
    pub(crate) storage_payload_rel: &'static str,
    /// The bed's identity files.
    #[cfg(feature = "bed-file-identity")]
    pub(crate) identity: IdentityFiles,
    /// P3a: the product identity source (`[identity.store]`); `None` when absent.
    pub(crate) identity_store: Option<IdentityStore>,
    /// The topology labels of the lb's HELLO (each 1-63 bytes, SEAM-08 §3.6).
    #[cfg(feature = "bed-file-identity")]
    pub(crate) topology: Topology,
    /// D9-4c PILOT: the exec path's storage sessions (`exec_sessions`, 1..=32, default 32).
    #[cfg(feature = "bed-file-identity")]
    pub(crate) exec_sessions: u32,
    /// WP-D0-17 task 1: the provider release the linked CP-018 answers to (`authz.cp018_provider`), if any.
    #[cfg(all(feature = "bed-file-identity", feature = "provider-cp-018"))]
    pub(crate) cp018_provider: Option<nv_stx_types::profile::ProviderRef>,
    /// RDMA R2: the cuObject provider's device (`cuobject`), if any.
    #[cfg(all(feature = "bed-file-identity", feature = "provider-cuobject-rdma"))]
    pub(crate) cuobject: Option<nv_stx_cuobject_rdma::Config>,
    /// S2.7: the supervised `put.admit` worker (`dev_worker`), if any.
    #[cfg(feature = "dev-worker")]
    pub(crate) dev_worker: Option<DevWorkerConfig>,
    /// The effective-config generation.
    pub(crate) generation: u64,
    /// The effective config's `release`: the SHA-256 of the role release whose schema validated it (SEAM-19 §3.10).
    /// (P5-3d-2) The S3 front end names CP-021's adapter by it until the lb's own build record is readable at run time.
    pub(crate) release: [u8; 32],
}

impl LbConfig {
    /// 0x0021's socket under `runtime_dir` (SEAM-12 §3.3, from the registry).
    pub(crate) fn storage_rpc_socket(&self) -> PathBuf {
        self.runtime_dir.join(self.storage_rpc_rel)
    }

    /// 0x0022's socket under `runtime_dir` (SEAM-12 §3.3, from the registry).
    pub(crate) fn storage_payload_socket(&self) -> PathBuf {
        self.runtime_dir.join(self.storage_payload_rel)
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
    /// P3a: the product identity (`identity.store`) was refused by SEAM-13's load check (`service_identity::load`).
    Store {
        /// The `identity.store.*` key of the refused input.
        key: &'static str,
        /// Why, in words (never key bytes).
        reason: String,
        /// The SEAM-13 `ID_*` code.
        id_code: &'static str,
    },
    /// SEAM-06 OD-LK-25 (P5-3d-2, XO conditions of 5 November 2026): the bed's system-clock `QualifiedNow` producer
    /// (`clock = "system-bed"`) is refused outside a `dev-<id>` trust domain. It carries SEAM-19 §6's name
    /// `DEP_CONFIG_INVALID` (not yet registered in SEAM-20's `dep.v1.toml`); no new code. Only the build with the
    /// producer (bed and CP-021) has it.
    #[cfg(all(feature = "bed-file-identity", feature = "provider-cp-021"))]
    BedClock {
        /// The refused trust domain (a name, never a secret).
        trust_domain: String,
    },
}

impl LbConfigError {
    /// The SEAM-19 §6 rule name.
    pub(crate) fn rule(&self) -> &'static str {
        match self {
            LbConfigError::Effective(e) => e.rule(),
            LbConfigError::Field { .. } | LbConfigError::Store { .. } => "DEP_CONFIG_INVALID",
            #[cfg(feature = "bed-file-identity")]
            LbConfigError::Admission { .. } => "DEP_CONFIG_INVALID",
            // SEAM-06 OD-LK-25: the bed clock's refusal reuses SEAM-19 §6's name (unregistered), never a new code
            #[cfg(all(feature = "bed-file-identity", feature = "provider-cp-021"))]
            LbConfigError::BedClock { .. } => "DEP_CONFIG_INVALID",
        }
    }
}

impl core::fmt::Display for LbConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            LbConfigError::Effective(e) => write!(f, "{e}"),
            LbConfigError::Field { key, rule } => write!(f, "`{key}`: {rule}"),
            LbConfigError::Store {
                key,
                reason,
                id_code,
            } => write!(f, "`{key}`: {reason} ({id_code})"),
            #[cfg(feature = "bed-file-identity")]
            LbConfigError::Admission { rule, id_code } => {
                write!(f, "`identity.files.admission_result`: {rule} ({id_code})")
            }
            #[cfg(all(feature = "bed-file-identity", feature = "provider-cp-021"))]
            LbConfigError::BedClock { trust_domain } => write!(
                f,
                "the bed clock (OD-LK-25) is refused outside a dev trust domain: `{trust_domain}`"
            ),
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
/// other bits), owned by this process's effective uid under `ids`, through SEAM-13's one rule
/// ([`proc_ids::owner_rule`], INV-ID-58). When the effective uid is the kernel overflow uid, this process runs in a
/// user namespace that does not map it, and every unmapped owner (root's included) reads as that same uid, so ownership
/// cannot be established and the key is refused (fail closed; the aarch64 ci leg's nested unmapped `unshare -U`).
#[cfg(feature = "bed-file-identity")]
pub(crate) fn check_key_facts(
    f: KeyFileFacts,
    ids: ProcessIds,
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
    // SEAM-13 INV-ID-58: the one owner rule, the unmapped refusal first
    match proc_ids::owner_rule(f.owner, ids) {
        Ok(()) => Ok(()),
        Err(OwnerRefusal::NotOwner) => Err(field(key, "must be owned by the lb's uid")),
        Err(_) => Err(field(
            key,
            "cannot establish file ownership (this process's uid is unmapped)",
        )),
    }
}

/// Where the key-file check reads this process's view of uids, for the key it reports against: [`process_uids`] in the
/// product; a test may pass another view of the same process (`config/tests.rs`). Crate-private, so no caller outside
/// the lb chooses the view (SEAM-13 §3.5 item 1: no public bypass).
pub(crate) type UidView = fn(&'static str) -> Result<ProcessIds, LbConfigError>;

/// This process's view, from SEAM-13's one reader ([`proc_ids::current`], INV-ID-58): its effective uid and the
/// kernel overflow uid, what an unmapped uid reads as. Either source unreadable or malformed fails closed.
pub(crate) fn process_uids(key: &'static str) -> Result<ProcessIds, LbConfigError> {
    proc_ids::current().map_err(|e| match e {
        ProcIdsError::OverflowUnreadable | ProcIdsError::OverflowMalformed => field(
            key,
            "cannot establish file ownership (the kernel overflow uid is unreadable)",
        ),
        _ => field(key, "cannot read this process's uid"),
    })
}

/// A private key file on disk, judged by [`check_key_facts`] against `uids`.
#[cfg(feature = "bed-file-identity")]
fn private_key_file(p: &Path, key: &'static str, uids: UidView) -> Result<(), LbConfigError> {
    use std::os::unix::fs::MetadataExt;
    let md = std::fs::symlink_metadata(p).map_err(|_| field(key, "cannot be read"))?;
    let ids = uids(key)?;
    let facts = KeyFileFacts {
        regular: md.file_type().is_file(),
        mode: md.mode(),
        owner: md.uid(),
    };
    check_key_facts(facts, ids, key)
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
    // the storage sockets are the registry's rows, the paths nv-stx-storage binds (SEAM-12 §3.3)
    let storage_rpc_rel = storage_socket(STORAGE_RPC).ok_or(field(
        "runtime_dir",
        "the SEAM-12 listener registry has no storage socket 0x0021",
    ))?;
    let storage_payload_rel = storage_socket(STORAGE_PAYLOAD).ok_or(field(
        "runtime_dir",
        "the SEAM-12 listener registry has no storage socket 0x0022",
    ))?;
    // P3a: one identity source; a bed build's `identity.files` is required, so a store beside it is two
    #[cfg(feature = "bed-file-identity")]
    let identity_store = match &v.identity.store {
        Some(_) => {
            return Err(field(
                "identity.store",
                "identity.store and identity.files together: name one identity source",
            ));
        }
        None => None,
    };
    #[cfg(not(feature = "bed-file-identity"))]
    let identity_store = v
        .identity
        .as_ref()
        .and_then(|i| i.store.as_ref())
        .map(identity_store)
        .transpose()?;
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
        if f.endpoints.as_ref().is_some_and(|p| !p.is_absolute()) {
            return Err(field(
                "identity.files.endpoints",
                "must be an absolute path",
            ));
        }
        if f.stage_spool.as_ref().is_some_and(|p| !p.is_absolute()) {
            return Err(field(
                "identity.files.stage_spool",
                "must be an absolute path",
            ));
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
    #[cfg(feature = "bed-file-identity")]
    let exec_sessions = match v.exec_sessions {
        None => MAX_EXEC_SESSIONS,
        Some(n) if (1..=MAX_EXEC_SESSIONS).contains(&n) => n,
        Some(_) => return Err(field("exec_sessions", "must be 1-32")),
    };
    #[cfg(all(feature = "bed-file-identity", feature = "provider-cp-018"))]
    let cp018_provider = match v.authz {
        None => None,
        Some(a) => Some(provider_ref(&a.cp018_provider).ok_or(field(
            "authz.cp018_provider",
            "must be a ProviderRef: 128 lowercase hex digits, no all-zero ID",
        ))?),
    };
    #[cfg(all(feature = "bed-file-identity", feature = "provider-cuobject-rdma"))]
    let cuobject = match v.cuobject {
        None => None,
        Some(c) if c.device.is_empty() || c.device.len() > 64 => {
            return Err(field("cuobject.device", "must be 1-64 bytes"));
        }
        Some(c) if c.port == 0 => return Err(field("cuobject.port", "must be 1-255")),
        Some(c) => Some(nv_stx_cuobject_rdma::Config::new(
            c.device,
            c.port,
            c.gid_index,
        )),
    };
    #[cfg(feature = "dev-worker")]
    let dev_worker = dev_worker(v.dev_worker)?;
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
        storage_rpc_rel,
        storage_payload_rel,
        #[cfg(feature = "bed-file-identity")]
        identity,
        identity_store,
        #[cfg(feature = "bed-file-identity")]
        topology,
        #[cfg(feature = "bed-file-identity")]
        exec_sessions,
        #[cfg(all(feature = "bed-file-identity", feature = "provider-cp-018"))]
        cp018_provider,
        #[cfg(all(feature = "bed-file-identity", feature = "provider-cuobject-rdma"))]
        cuobject,
        #[cfg(feature = "dev-worker")]
        dev_worker,
        generation: eff.generation,
        release: hex32(&eff.release)
            .ok_or(LbConfigError::Effective(ConfigError::Envelope("release")))?,
    })
}

/// 64 lowercase hex digits as 32 bytes (the envelope's `release`, already checked by nv-stx-config).
fn hex32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let (pairs, _) = b.as_chunks::<2>();
    for (o, pair) in out.iter_mut().zip(pairs) {
        if !pair.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        *o = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// 128 lowercase hex digits as a DM-CBE `ProviderRef` (two 16-byte IDs, never all-zero, then a 32-byte digest).
#[cfg(all(feature = "bed-file-identity", feature = "provider-cp-018"))]
fn provider_ref(s: &str) -> Option<nv_stx_types::profile::ProviderRef> {
    use nv_stx_types::canon::{Cbe as _, Reader};
    let (a, b) = (s.get(..64)?, s.get(64..)?);
    let mut bytes = Vec::with_capacity(64);
    bytes.extend_from_slice(&hex32(a)?);
    bytes.extend_from_slice(&hex32(b)?);
    let mut r = Reader::new(&bytes);
    let p = nv_stx_types::profile::ProviderRef::decode(&mut r).ok()?;
    r.finish().ok()?;
    Some(p)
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
