//! `nv-stx-kms serve` (WP-D3-14 slice 1 PR-B): the colocated development KMS answering `AcquireLease` on `kms.local`
//! (SEAM-12 0x0032).
//!
//! ```text
//! nv-stx-kms serve --config FILE
//! nv-stx-kms serve --state-dir D --ausk-public P [--share-fd F ...] --separation dpu|host
//!                  --cert-chain F --key-file F --client-ca F
//!                  --client-uid U [--client-uid U ...] [--client-group G] [--socket S]
//!                  [--admission-signers F --admission-trust-domain T --admission-cluster-id HEX]
//!                  [--agent-uid U [--agent-group G] [--supervisor-socket S]
//!                   [--svc-ca F] [--trust-domain T] [--cluster-id HEX] [--node-id HEX] [--feed-file F]
//!                   [--verifier-members F]
//!                   [--verifier-api ADDR --verifier-node HEX --svc-cert-chain F --svc-key-dir D]]
//!                  [--member-id HEX --peer-cert-chain F --peer-key-file F --peer-ca F
//!                   --peer-admission-result F --peer-members F
//!                   [--peer-listen ADDR:PORT --peer-interface IF] [--peer-unseal true|false]
//!                   [--peer-unseal-from ADDR:PORT --peer-unseal-from-uri URI]]
//! ```
//!
//! - **`kms.peer` and U1 peer unseal** (S5.7 slice 4b, [`crate::peer`]): the listener 7461 (SEAM-12 0x0031) and the
//!   sealed member's dial to its giver, every session admitted on both ends (SEAM-22 §3.13, INV-KMS-09). Under
//!   `--peer-unseal true` (default false, SEAM-22 OD-KMS-05) ARR is kept after unseal, at start or by the ceremony, and
//!   given only in an `UNSEAL_TRANSFER` to an admitted, committed member; under false nothing is held.
//!
//! - **Supervisor channel** (with `--agent-uid`): the launch's `NVSTX_INSTANCE_TOKEN` (64 lowercase hex digits, not
//!   all zero) is read once at start; missing, malformed or all zero refuses the start (exit 78, one stderr line naming
//!   the kind, never the value). `KmsAdmin` over the channel ([`crate::admin`]) needs the signer-check inputs (the last
//!   six flags, or `values.admin`); without them it is refused and the start is not.
//!
//! - **`--config`** (the unit's form, SEAM-19 §3.5/§3.10) is exclusive with every other option: the role's effective
//!   config ([`crate::config`]) holds the same non-secret settings and never a share. A `--config` start is always
//!   sealed. The flag form starts unsealed with k `--share-fd` descriptors, or sealed without any, which needs
//!   `--agent-uid`.
//! - **Sealed start** (no shares at start): the same pre-unseal checks run before anything listens (the manifest's
//!   release floor and AuSK signature, its authority, and `Store::verify_sealed`: Meta authenticated by the pinned
//!   AuSK, format and floor, an applied entry), then `kms.local` and the supervisor socket are bound and `READY=1` is
//!   sent. **`READY=1` never means unsealed**: it means bound and checked; the `STATUS=` line says `sealed` until the
//!   officer ceremony ([`crate::ceremony`], over [`crate::supervisor`]) has unsealed the member. While sealed every
//!   key operation on `kms.local` (`HELLO`, `AcquireLease`) is refused with `KEY_UNAVAILABLE` and a log line that says
//!   sealed ([`crate::session::run_sealed`]); the switch to unsealed is one `OnceLock` store after the store opened.
//!   With `--share-fd` and `--agent-uid` both, the member starts unsealed and the supervisor socket answers its state.
//!
//! - **The state** (SEAM-22 §3.12, §3.14): the SEAM-22 state store under `<state-dir>/state`, which only
//!   `kms-feasibility genesis` creates (`Store::genesis`), and the unseal manifest `<state-dir>/unseal/manifest.v1`.
//!   `--ausk-public` is the operator's pinned AuSK public key (SEC1 P-384); `--share-fd` names an inherited descriptor
//!   holding one officer share (`x ‖ y`, 33 bytes), once per share, k in all; a share is never an argument. Each
//!   descriptor is read as it is, before the runtime starts, straight into a locked arena slot (kms-core
//!   `read_share_fds`, which owns the exec protocol; never a reopen of `/dev/fd/N`). Before
//!   anything listens, `nv_stx_kms_core::seal::unseal::open_store` runs: the store's Meta is authenticated by the
//!   pinned AuSK and its release floor checked (pre-unseal), the manifest's signature verified (its release floor was
//!   checked first, as below), the shares combined into ARR, the SEK unwrapped from its escrow, the sealed AuSK
//!   opened into a locked arena slot, then the store opened and every value checked. An absent or empty store is
//!   refused (`KMS_STATE_CORRUPT`, exit 78) and never created; so are fewer than k shares, a foreign AuSK key, a
//!   tampered Meta or manifest, and a floor above this binary. ARR, the SEK and the AuSK live only in locked,
//!   non-dumpable arena slots (SEAM-22 INV-KMS-31): when an arena cannot be created or locked (`RLIMIT_MEMLOCK` too
//!   low for the unit, `ENOMEM`, `MADV_DONTDUMP` refused) unseal refuses with exit 78 and the arena error in the log,
//!   and no secret is ever held in pageable memory instead.
//! - **The socket** (SEAM-19 §3.9; SEAM-12 0x0032): `--socket` (default `/run/nv-stx/kms/local.sock`) must be
//!   `<runtime>/kms/local.sock`. The runtime directory must be a real directory (`lstat`); `kms/` is created there with
//!   mode 0750 and group `--client-group` (default `nvstx-kmsclient`, resolved from `/etc/group` by
//!   `nv_stx_net::bind::read_group_gid`), or must already be exactly that. `bind_unix` starts at the runtime directory
//!   with `kms/local.sock` relative, so every directory from it down is checked and no symlink is followed, and makes
//!   the socket 0660 with the same group before `listen`.
//! - **Peer admission**: after `accept`, the sealed `PeerCred` uid must be one of `--client-uid` (the admitted lb and
//!   storage accounts), judged by `nv_stx_net::proc_ids::peer_uid_allowed` before any byte is read; a refused peer's
//!   connection is closed unread.
//! - **TLS**: `kms_server_config` over the PEM chain, key and client CA (no KMS certificate profile exists yet; the
//!   product profile is owed). The key file is refused unless it is a regular file owned by this process
//!   (`keystore::check_owned_by_process`) with no group or other permission bits. The development root's `kms` leaf
//!   cannot replace these inputs yet: it carries only a URI SAN, and `kms_client_config` verifies the server by the
//!   DNS name `kms.local`.
//! - **Client admission** ([`crate::client_admission`]): `--admission-signers`, `--admission-trust-domain` and
//!   `--admission-cluster-id` (`values.admission`) are given together or not at all; a partial set is a usage error
//!   (64; in `--config`, 78), a malformed or inconsistent one refuses the start (78). Without them the start goes on,
//!   one error line says so, and every `HELLO` is refused `DENIED_ADMISSION` (fail closed).
//! - **The session** is [`crate::session`]: decisions over the store's view, grants recorded in the store.
//!
//! Exits (`nv_stx_runtime::exit`): 64 usage (`--config` beside another option among them), 78 an invalid
//! configuration, an input, the state store (unseal included, an unlockable secret arena among them) or a bind
//! refused (the log names the SEAM-22 code or the arena error), 70 a local failure, 0 after a stop signal
//! (SIGTERM/SIGINT). `READY=1` follows the binds (sealed or not; never read it as unsealed); `STOPPING=1` the stop
//! signal.

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use nv_stx_identity::cert;
use nv_stx_identity::keystore;
use nv_stx_identity::tls::kms_server_config;
use nv_stx_kms_core::backup::export::{read_share_fds, share_arena};
use nv_stx_kms_core::seal::manifest::{PinnedKey, ReleaseFloor, SecretKind, UnsealManifest};
use nv_stx_kms_core::seal::shamir::{SHARE_LEN, Share};
use nv_stx_kms_core::seal::unseal::{
    HeldArr, PeerArr, UnsealError, open_store, open_store_from_peer, open_store_keep_arr,
};
use nv_stx_kms_core::secret_memory::SecretSlot;
use nv_stx_kms_core::state::{OpenOptions, Store, StoreError};
use nv_stx_kms_proto::lease_types::Separation;
use nv_stx_kms_proto::registry::SigAlg;
use nv_stx_net::bind::{BindPlan, PeerCred, UnixListenerHandle, bind_unix, read_group_gid};
use nv_stx_net::plane::NetworkPlane;
use nv_stx_net::proc_ids::{self, ProcessIds};
use nv_stx_net::registry::{
    EnableCondition, ListenerId, ListenerSpec, ListenerTransport, PreAuthClass, ServiceKind,
};
use nv_stx_runtime::exit;
use nv_stx_runtime::notify::Notifier;
use nv_stx_types::id::KeyAuthorityId;
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject;
use rustls::{RootCertStore, ServerConfig};
use zeroize::Zeroizing;

use nv_stx_config::instance_token::{INSTANCE_TOKEN_ENV, InstanceToken};

use crate::admin::{AdminArgs, AdminState, Signer, load_signer};
use crate::ceremony::{self, Ceremony, Unsealer};
use crate::client_admission::{self, Admission, AdmissionArgs};
use crate::peer::{PeerArgs, PeerState};
use crate::refusal_line;
use crate::session::{self, Authority, CUSTODY_DEV, Ended};
use crate::supervisor::{
    self, AGENT_GROUP_DEFAULT, SUPERVISOR_DEFAULT, SccLaunch, SupervisorListener, bind_supervisor,
};

/// Who a startup refusal line names ([`refusal_line`]).
const WHO: &str = "nv-stx-kms serve";

/// The socket's file name and directory (SEAM-12 0x0032 `kms/local.sock`, SEAM-19 §3.9).
const KMS_LOCAL_FILE: &str = "local.sock";
const KMS_LOCAL_DIR: &str = "kms";
const KMS_LOCAL_REL: &str = "kms/local.sock";
/// The default `--socket` (SEAM-19 §3.9).
pub(crate) const KMS_LOCAL_DEFAULT: &str = "/run/nv-stx/kms/local.sock";
/// The default `--client-group` (SEAM-19 §3.3, §3.9).
pub(crate) const CLIENT_GROUP_DEFAULT: &str = "nvstx-kmsclient";
/// The socket directory's mode (SEAM-19 §3.9 `nvstx-kms:nvstx-kmsclient 0750`).
const DIR_MODE: u32 = 0o750;
/// The socket's mode: owner and the client group read and write (SEAM-12 §3.3.1 has no 0x0032 row yet).
const SOCKET_MODE: u32 = 0o660;
/// Sessions served at once; a connection over the bound is closed at accept (SEAM-12 INV-NET-18: never queued
/// without bound).
const MAX_SESSIONS: usize = 16;
/// Largest PEM input read (chain, client CA, key).
const PEM_MAX: u64 = 64 * 1024;
/// The AuSK public key file: a SEC1 P-384 point.
const AUSK_PUBLIC_MAX: u64 = 1024;
/// The development KMS state never lives on the card's shared data disk (plan WP-D3-14 task 0).
const FORBIDDEN_STATE_ROOT: &str = "/mnt/kingston1tb";
/// Largest manifest read.
const MANIFEST_MAX: u64 = 1 << 20;
/// This binary's SEAM-19 artifact name: the state store's release floor names it.
const ARTIFACT: &str = "nv-stx-kms";
/// The manifest release-floor artifacts this binary accepts: its own, and the development genesis tool that writes the
/// manifest (`kms-feasibility`, #1429).
const FLOOR_ARTIFACTS: [&str; 2] = [ARTIFACT, "kms-feasibility"];
/// This build's SEAM-19 `security_version`; a manifest or store whose floor is higher is refused (INV-KMS-29).
pub(crate) const SECURITY_VERSION: u32 = 1;

/// The unseal manifest under the state directory.
pub(crate) fn manifest_path(state_dir: &Path) -> PathBuf {
    state_dir.join("unseal").join("manifest.v1")
}

/// The state store's directory under the state directory (`kms-feasibility genesis` creates it).
pub(crate) fn store_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("state")
}

/// The `kms.local` registry row (SEAM-12 §3.3 0x0032) as this service binds it. The generated `LISTENERS` table does
/// not exist yet, and §3.3.1 states no mode for 0x0032: the mode is SEAM-19 §3.9's (`nvstx-kmsclient` clients).
fn kms_local_spec() -> ListenerSpec {
    ListenerSpec {
        id: ListenerId(0x0032),
        name: "kms.local",
        service: ServiceKind::Kms,
        plane: NetworkPlane::Local,
        transport: ListenerTransport::UnixStream,
        default_port: None,
        default_socket: Some(KMS_LOCAL_REL),
        // SEAM-12 INV-NET-40: owner and the client group only, never other
        socket_mode: Some(SOCKET_MODE),
        // SEAM-15 OD-KEY-05: (a), the kms-mtls-v1 session runs inside the socket; SEAM-12 §3.6 lists tls.kms for the
        // TCP rows only, so the row names no policy
        tls_policy: None,
        preauth: PreAuthClass::Local,
        enabled_when: EnableCondition::ProfileSelected(CUSTODY_DEV),
    }
}

/// The parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServeArgs {
    pub(crate) state_dir: PathBuf,
    pub(crate) ausk_public: PathBuf,
    /// Inherited descriptors, one officer share each.
    pub(crate) share_fds: Vec<u32>,
    pub(crate) socket: PathBuf,
    pub(crate) client_uids: Vec<u32>,
    pub(crate) client_group: String,
    pub(crate) separation: Separation,
    pub(crate) cert_chain: PathBuf,
    pub(crate) key_file: PathBuf,
    pub(crate) client_ca: PathBuf,
    /// The role's supervisor socket (SEAM-19 §3.7), bound only with `agent_uid`.
    pub(crate) supervisor_socket: PathBuf,
    /// The agent account the supervisor socket admits; `None` binds no supervisor socket (an unsealed flag start).
    pub(crate) agent_uid: Option<u32>,
    /// The supervisor socket's group (SEAM-19 §3.7 `nvstx-agent`).
    pub(crate) agent_group: String,
    /// The `KmsAdmin` signer-check inputs ([`crate::admin`]), each optional; only with `agent_uid`.
    pub(crate) admin: AdminArgs,
    /// The `kms.local` client admission inputs ([`crate::client_admission`]): all three or none.
    pub(crate) admission: AdmissionArgs,
    /// The `kms.peer` and U1 peer unseal inputs ([`crate::peer`]): whole sets or none.
    pub(crate) peer: PeerArgs,
}

/// What `serve`'s command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Command {
    /// `--config FILE` alone.
    Config(PathBuf),
    /// The flag form.
    Flags(Box<ServeArgs>),
}

/// Parses `serve`'s command line: exactly `--config FILE`, or the flag form ([`parse_args`]). `--config` beside any
/// other option is a usage error (exit 64).
pub(crate) fn parse_command(args: &[String]) -> Result<Command, String> {
    if !args.iter().any(|a| a == "--config") {
        return parse_args(args).map(|a| Command::Flags(Box::new(a)));
    }
    match args {
        [flag, path] if flag == "--config" && !path.starts_with("--") => {
            Ok(Command::Config(PathBuf::from(path)))
        }
        _ => Err("--config takes one file and no other option".to_owned()),
    }
}

/// The account rules both forms share: no client uid and no agent uid is root.
pub(crate) fn check_uids(client_uids: &[u32], agent_uid: Option<u32>) -> Result<(), String> {
    // root is never an admitted lb or storage account (SEAM-19 §3.3)
    if client_uids.contains(&0) {
        return Err("client uid 0 is refused: root is not a key client account".to_owned());
    }
    // the agent runs as nvstx-agent, never root (SEAM-19 §3.3, §3.7)
    if agent_uid == Some(0) {
        return Err("agent uid 0 is refused: the agent runs as nvstx-agent".to_owned());
    }
    Ok(())
}

/// Parses `serve`'s arguments: `--name value` pairs, `--client-uid` repeatable and at least once, `--share-fd`
/// repeatable (none: a sealed start, which needs `--agent-uid`), every other option at most once.
pub(crate) fn parse_args(args: &[String]) -> Result<ServeArgs, String> {
    let mut opts: Vec<(&str, &str)> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let name = a
            .strip_prefix("--")
            .ok_or_else(|| format!("unexpected argument `{a}`"))?;
        let value = it.next().ok_or_else(|| format!("--{name} needs a value"))?;
        opts.push((name, value));
    }
    const KNOWN: [&str; 37] = [
        "member-id",
        "peer-cert-chain",
        "peer-key-file",
        "peer-ca",
        "peer-admission-result",
        "peer-members",
        "peer-listen",
        "peer-interface",
        "peer-unseal",
        "peer-unseal-from",
        "peer-unseal-from-uri",
        "admission-signers",
        "admission-trust-domain",
        "admission-cluster-id",
        "verifier-api",
        "verifier-node",
        "svc-cert-chain",
        "svc-key-dir",
        "svc-ca",
        "trust-domain",
        "cluster-id",
        "node-id",
        "feed-file",
        "verifier-members",
        "state-dir",
        "ausk-public",
        "share-fd",
        "socket",
        "client-uid",
        "client-group",
        "separation",
        "cert-chain",
        "key-file",
        "client-ca",
        "agent-uid",
        "agent-group",
        "supervisor-socket",
    ];
    for (n, _) in &opts {
        if !KNOWN.contains(n) {
            return Err(format!("unknown option --{n}"));
        }
    }
    let one = |name: &str| -> Result<Option<&str>, String> {
        let mut v = opts.iter().filter(|(n, _)| *n == name).map(|(_, v)| *v);
        let first = v.next();
        if v.next().is_some() {
            return Err(format!("--{name} given twice"));
        }
        Ok(first)
    };
    let need = |name: &str| -> Result<PathBuf, String> {
        one(name)?
            .map(PathBuf::from)
            .ok_or_else(|| format!("--{name} is required"))
    };
    let decimal = |v: &str| -> Option<u32> {
        let canonical = !v.is_empty()
            && v.bytes().all(|b| b.is_ascii_digit())
            && (v == "0" || !v.starts_with('0'));
        canonical.then(|| v.parse().ok()).flatten()
    };
    let mut share_fds = Vec::new();
    for (_, v) in opts.iter().filter(|(n, _)| *n == "share-fd") {
        let fd = decimal(v).ok_or_else(|| format!("--share-fd {v}: not a descriptor number"))?;
        // SEAM-22 INV-KMS-13: a share is read from a descriptor only, never from the terminal's standard streams
        if fd <= 2 {
            return Err(format!(
                "--share-fd {fd}: a share is never read from stdin, stdout or stderr"
            ));
        }
        if share_fds.contains(&fd) {
            return Err(format!("--share-fd {fd} given twice"));
        }
        share_fds.push(fd);
    }
    let agent_uid = match one("agent-uid")? {
        None => None,
        Some(v) => Some(decimal(v).ok_or_else(|| format!("--agent-uid {v}: not a decimal uid"))?),
    };
    if agent_uid.is_none() && (one("agent-group")?.is_some() || one("supervisor-socket")?.is_some())
    {
        return Err("--agent-group and --supervisor-socket need --agent-uid".to_owned());
    }
    let admin = AdminArgs {
        svc_ca: one("svc-ca")?.map(PathBuf::from),
        trust_domain: one("trust-domain")?.map(str::to_owned),
        cluster_id: one("cluster-id")?.map(str::to_owned),
        node_id: one("node-id")?.map(str::to_owned),
        feed_file: one("feed-file")?.map(PathBuf::from),
        verifier_members: one("verifier-members")?.map(PathBuf::from),
        verifier_api: one("verifier-api")?.map(str::to_owned),
        verifier_node: one("verifier-node")?.map(str::to_owned),
        svc_cert_chain: one("svc-cert-chain")?.map(PathBuf::from),
        svc_key_dir: one("svc-key-dir")?.map(PathBuf::from),
    };
    // the KmsAdmin inputs serve only the supervisor channel: never silently ignored without it
    if agent_uid.is_none() && admin != AdminArgs::default() {
        return Err(
            "--svc-ca, --trust-domain, --cluster-id, --node-id, --feed-file, --verifier-members, --verifier-api, \
             --verifier-node, --svc-cert-chain and --svc-key-dir need --agent-uid"
                .to_owned(),
        );
    }
    let admission = AdmissionArgs {
        signers: one("admission-signers")?.map(PathBuf::from),
        trust_domain: one("admission-trust-domain")?.map(str::to_owned),
        cluster_id: one("admission-cluster-id")?.map(str::to_owned),
    };
    // SEAM-22 INV-KMS-39: a partial set would leave the check half configured; refused, never defaulted
    let given = [
        admission.signers.is_some(),
        admission.trust_domain.is_some(),
        admission.cluster_id.is_some(),
    ];
    if given.contains(&true) && given.contains(&false) {
        return Err(
            "--admission-signers, --admission-trust-domain and --admission-cluster-id are given together or not at all"
                .to_owned(),
        );
    }
    let peer = PeerArgs {
        member_id: one("member-id")?.map(str::to_owned),
        cert_chain: one("peer-cert-chain")?.map(PathBuf::from),
        key_file: one("peer-key-file")?.map(PathBuf::from),
        ca: one("peer-ca")?.map(PathBuf::from),
        admission_result: one("peer-admission-result")?.map(PathBuf::from),
        members: one("peer-members")?.map(PathBuf::from),
        listen: one("peer-listen")?.map(str::to_owned),
        interface: one("peer-interface")?.map(str::to_owned),
        peer_unseal: match one("peer-unseal")? {
            None | Some("false") => false,
            Some("true") => true,
            Some(other) => return Err(format!("--peer-unseal {other}: expected true or false")),
        },
        unseal_from: one("peer-unseal-from")?.map(str::to_owned),
        unseal_from_uri: one("peer-unseal-from-uri")?.map(str::to_owned),
    };
    // SEAM-22 INV-KMS-09: a partial peer set would leave peer admission half configured; refused, never defaulted
    peer.check(share_fds.is_empty())?;
    // SEAM-22 INV-KMS-13: without shares at start the member starts sealed, and only the agent's supervisor socket
    // can bring the ceremony's shares (SEAM-22 §3.14), never an argument
    if share_fds.is_empty() && agent_uid.is_none() {
        return Err(
            "--share-fd (one per officer share, k in all) or --agent-uid (a sealed start) is required".to_owned(),
        );
    }
    let mut client_uids = Vec::new();
    for (_, v) in opts.iter().filter(|(n, _)| *n == "client-uid") {
        let uid = decimal(v).ok_or_else(|| format!("--client-uid {v}: not a decimal uid"))?;
        // root is never an admitted lb or storage account (SEAM-19 §3.3)
        if uid == 0 {
            return Err("--client-uid 0 is refused: root is not a key client account".to_owned());
        }
        if !client_uids.contains(&uid) {
            client_uids.push(uid);
        }
    }
    if client_uids.is_empty() {
        return Err("--client-uid is required (the admitted lb and storage accounts)".to_owned());
    }
    // D35: no BlueField fact is assumed; the operator states where the colocated boundary sits
    let separation = match one("separation")?.ok_or("--separation is required")? {
        "dpu" => Separation::Dpu,
        "host" => Separation::Host,
        other => return Err(format!("--separation {other}: expected dpu or host")),
    };
    check_uids(&client_uids, agent_uid)?;
    Ok(ServeArgs {
        state_dir: need("state-dir")?,
        ausk_public: need("ausk-public")?,
        share_fds,
        socket: PathBuf::from(one("socket")?.unwrap_or(KMS_LOCAL_DEFAULT)),
        client_uids,
        client_group: one("client-group")?
            .unwrap_or(CLIENT_GROUP_DEFAULT)
            .to_owned(),
        separation,
        cert_chain: need("cert-chain")?,
        key_file: need("key-file")?,
        client_ca: need("client-ca")?,
        supervisor_socket: PathBuf::from(one("supervisor-socket")?.unwrap_or(SUPERVISOR_DEFAULT)),
        agent_uid,
        agent_group: one("agent-group")?
            .unwrap_or(AGENT_GROUP_DEFAULT)
            .to_owned(),
        admin,
        admission,
        peer,
    })
}

/// Reads at most `max` bytes of `path`, refusing anything but a regular file reached without a symlink. With
/// `private`, the file must also be owned by this process (SEAM-13's one owner rule, through the key store's name)
/// and carry no group or other permission bits.
pub(crate) fn read_input(
    path: &Path,
    max: u64,
    private: bool,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let shown = path.display();
    let l = fs::symlink_metadata(path).map_err(|e| format!("{shown}: {e}"))?;
    if !l.file_type().is_file() {
        return Err(format!(
            "{shown}: not a regular file (a symlink is refused)"
        ));
    }
    let f = File::open(path).map_err(|e| format!("{shown}: {e}"))?;
    let m = f.metadata().map_err(|e| format!("{shown}: {e}"))?;
    if m.dev() != l.dev() || m.ino() != l.ino() {
        return Err(format!("{shown}: replaced while it was opened"));
    }
    if private {
        // SEAM-13 INV-ID-58: the process uid from the one reader, the unmapped view refused first
        keystore::check_owned_by_process(&m).map_err(|e| format!("{shown}: {e}"))?;
        // SEAM-13 INV-ID-14: a private key readable by another account is refused, never repaired
        if m.permissions().mode() & 0o077 != 0 {
            return Err(format!("{shown}: has group or other permission bits"));
        }
    }
    let mut out = Zeroizing::new(Vec::new());
    f.take(max + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("{shown}: {e}"))?;
    if out.len() as u64 > max {
        return Err(format!("{shown}: larger than {max} bytes"));
    }
    Ok(out)
}

/// The `kms-mtls-v1` server configuration from the PEM inputs.
pub(crate) fn load_tls(
    cert_chain: &Path,
    key_file: &Path,
    client_ca: &Path,
) -> Result<ServerConfig, String> {
    let chain = cert::pem_certificates(&read_input(cert_chain, PEM_MAX, false)?)
        .map_err(|e| format!("--cert-chain: {e:?}"))?;
    if chain.is_empty() {
        return Err("--cert-chain holds no certificate".to_owned());
    }
    let mut roots = RootCertStore::empty();
    for ca in cert::pem_certificates(&read_input(client_ca, PEM_MAX, false)?)
        .map_err(|e| format!("--client-ca: {e:?}"))?
    {
        roots.add(ca).map_err(|e| format!("--client-ca: {e:?}"))?;
    }
    if roots.is_empty() {
        return Err("--client-ca holds no certificate".to_owned());
    }
    let pem = read_input(key_file, PEM_MAX, true)?;
    let key = PrivateKeyDer::from_pem_slice(&pem).map_err(|_| "--key-file: no PEM private key")?;
    drop(pem);
    kms_server_config(chain, key, Arc::new(roots)).map_err(|e| format!("TLS: {e:?}"))
}

/// Reads the officer shares from the inherited descriptors `fds` through kms-core `read_share_fds`, each exactly
/// [`SHARE_LEN`] bytes straight into a locked arena slot (SEAM-22 INV-KMS-13: never an argument, never logged; each
/// descriptor is read as it is, never reopened through `/dev/fd/N`, so a share file or pipe of an officer's uid, or a
/// socket, reads). `read_share_fds` owns the exec protocol: [`serve_main`] calls this before it builds the runtime,
/// starts a thread or holds a descriptor of its own. Descriptors 0-2, a repeated number and a share of another length
/// are refused.
pub(crate) fn read_shares(fds: &[u32]) -> Result<Vec<SecretSlot>, String> {
    let fds = fds
        .iter()
        .map(|&fd| {
            i32::try_from(fd).map_err(|_| format!("descriptor {fd}: not a descriptor number"))
        })
        .collect::<Result<Vec<i32>, String>>()?;
    let arena = share_arena().map_err(|e| format!("share arena: {e}"))?;
    read_share_fds(&arena, &fds).map_err(|e| format!("shares: {e}"))
}

/// Decodes the shares [`read_shares`] holds into kms-core [`Share`]s for unseal, as the ceremony does with its slots.
fn decode_shares(fds: &[u32], slots: &[SecretSlot]) -> Result<Vec<Share>, String> {
    fds.iter()
        .zip(slots)
        .map(|(fd, slot)| {
            slot.expose(|b| b.get(..SHARE_LEN).map(Share::decode))
                .flatten()
                .ok_or_else(|| format!("share on descriptor {fd}: slot unavailable"))?
                .map_err(|e| format!("share on descriptor {fd}: {e:?}"))
        })
        .collect()
}

/// What a sealed member knows of its manifest after the pre-unseal checks ([`check_sealed`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SealedFacts {
    /// The threshold k.
    pub(crate) k: u8,
    /// Every officer's share `x`.
    pub(crate) officers: Vec<u8>,
    /// The manifest's authority (the store's, checked).
    pub(crate) authority_id: KeyAuthorityId,
    /// The manifest's `AuthorityEpoch`.
    pub(crate) epoch: u32,
    /// The manifest's `RecoveryGeneration` (what a U1 `UNSEAL_REQUEST` names).
    pub(crate) recovery_generation: u64,
    /// The highest SEK generation the manifest escrows (what a U1 `UNSEAL_REQUEST` names).
    pub(crate) sek_generation_known: u32,
}

/// The pre-unseal checks of a sealed start, with no share and no secret (module docs "Sealed start"): the manifest
/// decodes, its release floor admits this binary, its AuSK signature verifies against the pinned key, it names the
/// store's authority, and `Store::verify_sealed` authenticates Meta (format, floor) and finds an applied entry. `Err`
/// is a refusal (exit 78); it names the SEAM-22 code where one applies.
pub(crate) fn check_sealed(state_dir: &Path, ausk_public: &[u8]) -> Result<SealedFacts, String> {
    let m = load_manifest(state_dir)?;
    let signer = manifest_signer(&m)?;
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: signer,
        public_key: ausk_public,
    }];
    let opts = open_options(&m)?;
    // SEAM-22 INV-KMS-29: Meta is authenticated by the pinned AuSK and its floor checked before anything listens
    let meta = Store::verify_sealed(&store_dir(state_dir), &opts, &pinned).map_err(|e| {
        let e = match e {
            // SEAM-22 INV-KMS-06: an absent or emptied store is refused, never created
            StoreError::NotFound("store") => StoreError::Uninitialized,
            e => e,
        };
        format!("state store refused: {}", UnsealError::Store(e))
    })?;
    if meta.applied.is_none() {
        return Err(format!(
            "state store refused: {}",
            UnsealError::Store(StoreError::Uninitialized)
        ));
    }
    // SEAM-22 INV-KMS-29: a manifest whose signature does not verify against the pinned AuSK is never used
    m.verify_signatures(&pinned)
        .map_err(|e| format!("manifest refused: {}", UnsealError::Manifest(e)))?;
    let sek_generation_known = m
        .sek_escrows
        .iter()
        .filter(|e| e.secret_kind == SecretKind::Sek)
        .filter_map(|e| e.secret_generation)
        .map(std::num::NonZeroU32::get)
        .max()
        .unwrap_or(0);
    Ok(SealedFacts {
        k: m.threshold,
        officers: m.officers.iter().map(|o| o.share_x).collect(),
        authority_id: opts.authority_id,
        epoch: m.epoch,
        recovery_generation: m.recovery_generation,
        sek_generation_known,
    })
}

/// Why opening the state with shares was refused: the shares themselves (they reconstruct no committed ARR), or
/// anything else. Neither carries a secret byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OpenRefusal {
    /// `UnsealError::Shares`: fewer than k, conflicting, or a set that fails `arr_commitment`.
    Shares(String),
    /// Every other refusal (inputs, manifest, store, escrow, arena).
    Other(String),
}

impl OpenRefusal {
    fn into_text(self) -> String {
        match self {
            OpenRefusal::Shares(t) | OpenRefusal::Other(t) => t,
        }
    }
}

/// The unseal manifest, decoded, with its release floor checked against this binary.
fn load_manifest(state_dir: &Path) -> Result<UnsealManifest, String> {
    let raw = read_input(&manifest_path(state_dir), MANIFEST_MAX, false)?;
    // SEAM-22 INV-KMS-29: an unknown struct code, schema version or malformed manifest is refused
    let m = UnsealManifest::from_cbe_bytes(&raw).map_err(|e| format!("manifest refused: {e}"))?;
    // SEAM-22 INV-KMS-29: a floor above this binary refuses (it can only refuse: the signature is checked next)
    if !FLOOR_ARTIFACTS.contains(&m.min_software.artifact_name.as_str())
        || m.min_software.security_version > SECURITY_VERSION
    {
        return Err(format!(
            "release floor {}@{} is above this binary ({ARTIFACT}@{SECURITY_VERSION})",
            m.min_software.artifact_name, m.min_software.security_version
        ));
    }
    Ok(m)
}

fn manifest_signer(m: &UnsealManifest) -> Result<nv_stx_kms_core::hierarchy::Id16, String> {
    m.signatures
        .iter()
        .find(|s| s.sig_alg == SigAlg::EcdsaP384Sha384)
        .map(|s| s.signer_key_id)
        .ok_or_else(|| "manifest has no ecdsa-p384-sha384 signature".to_owned())
}

fn open_options(m: &UnsealManifest) -> Result<OpenOptions, String> {
    let authority = KeyAuthorityId::from_bytes(m.authority_id.0)
        .map_err(|e| format!("manifest authority: {e:?}"))?;
    Ok(OpenOptions::new(
        authority,
        ReleaseFloor {
            artifact_name: ARTIFACT.to_owned(),
            security_version: SECURITY_VERSION,
        },
    ))
}

/// Opens the authority's state (module docs "The state") under `peer_unseal = false`: [`open_authority_keep`] with
/// nothing kept. The in-crate tests' path; `serve` and the ceremony call [`open_authority_keep`] with the policy.
#[cfg(test)]
pub(crate) fn open_authority(
    state_dir: &Path,
    ausk_public: &[u8],
    shares: &[Share],
    separation: Separation,
) -> Result<Authority, String> {
    open_authority_keep(state_dir, ausk_public, shares, separation, false)
        .map(|(a, _held)| a)
        .map_err(OpenRefusal::into_text)
}

/// Opens the authority's state (module docs "The state"): the manifest's release floor, then
/// `nv_stx_kms_core::seal::unseal::open_store` over `<state-dir>/state` with `shares`. `Err` is a refusal; it names the
/// SEAM-22 code where one applies, telling a share refusal from the others (the ceremony reports which).
///
/// Under policy `peer_unseal` (SEAM-22 OD-KMS-05 (a)), with `keep_arr`, the store opens through
/// `open_store_keep_arr` instead and ARR stays in its locked slot as the returned [`HeldArr`], so this member can
/// answer a U1 `UNSEAL_TRANSFER`; without it the store opens through `open_store`, unchanged, and nothing is held.
pub(crate) fn open_authority_keep(
    state_dir: &Path,
    ausk_public: &[u8],
    shares: &[Share],
    separation: Separation,
    keep_arr: bool,
) -> Result<(Authority, Option<HeldArr>), OpenRefusal> {
    let m = load_manifest(state_dir).map_err(OpenRefusal::Other)?;
    let signer = manifest_signer(&m).map_err(OpenRefusal::Other)?;
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: signer,
        public_key: ausk_public,
    }];
    let opts = open_options(&m).map_err(OpenRefusal::Other)?;
    let refusal = |e: UnsealError| {
        let text = format!("state store refused: {e}");
        match e {
            UnsealError::Shares(_) => OpenRefusal::Shares(text),
            _ => OpenRefusal::Other(text),
        }
    };
    let dir = store_dir(state_dir);
    // SEAM-22 INV-KMS-06: serve opens only a store genesis created; an absent or empty one is refused, never created
    // SEAM-22 INV-KMS-31: an arena that cannot be locked refuses unseal here (exit 78), never a pageable fallback
    let (opened, held) = if keep_arr {
        // SEAM-22 OD-KMS-05: ARR is kept (in its locked slot) only under peer_unseal = true
        let (o, h) = open_store_keep_arr(&dir, &opts, &pinned, &m, shares).map_err(refusal)?;
        (o, Some(h))
    } else {
        (
            open_store(&dir, &opts, &pinned, &m, shares).map_err(refusal)?,
            None,
        )
    };
    if !opened.rejected.is_empty() {
        tracing::warn!(rejected_x = ?opened.rejected, "unseal: shares that took part in no passing subset");
    }
    Ok((Authority::new(opened, separation), held))
}

/// U1 peer unseal, the receiving side's open (SEAM-22 §3.13-§3.14): the same manifest and pre-unseal steps as
/// [`open_authority_keep`], then `open_store_from_peer` with the ARR and SEKs an admitted giver sent (checked there
/// against this member's own `arr_commitment`, canary and escrows). `keep_arr` is policy `peer_unseal`. `Err` names the
/// refusal, never a key byte.
pub(crate) fn open_authority_from_peer(
    state_dir: &Path,
    ausk_public: &[u8],
    transfer: PeerArr,
    separation: Separation,
    keep_arr: bool,
) -> Result<(Authority, Option<HeldArr>), String> {
    let m = load_manifest(state_dir)?;
    let signer = manifest_signer(&m)?;
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: signer,
        public_key: ausk_public,
    }];
    let opts = open_options(&m)?;
    // SEAM-22 INV-KMS-14: a peer's keys open the store only when they are the authority's (commitment, canary, escrows)
    let (opened, held) = open_store_from_peer(
        &store_dir(state_dir),
        &opts,
        &pinned,
        &m,
        transfer,
        keep_arr,
    )
    .map_err(|e| format!("state store refused: {e}"))?;
    Ok((Authority::new(opened, separation), held))
}

/// Prepares the socket's directory (module docs) and returns the runtime directory `bind_unix` starts from.
pub(crate) fn prepare_socket_dir(
    socket: &Path,
    gid: u32,
    ids: ProcessIds,
) -> Result<PathBuf, String> {
    if socket.file_name().and_then(|n| n.to_str()) != Some(KMS_LOCAL_FILE) {
        return Err(format!("the socket must be named {KMS_LOCAL_FILE}"));
    }
    let dir = socket.parent().ok_or("the socket path has no directory")?;
    if dir.file_name().and_then(|n| n.to_str()) != Some(KMS_LOCAL_DIR) {
        return Err(format!("the socket must be <runtime>/{KMS_LOCAL_REL}"));
    }
    let plain = dir.is_absolute()
        && dir
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
        && dir.components().collect::<PathBuf>().as_os_str() == dir.as_os_str();
    if !plain {
        return Err(format!(
            "{}: the socket directory must be absolute and in plain form",
            dir.display()
        ));
    }
    let runtime = dir.parent().ok_or("the socket directory has no parent")?;
    let rmeta = fs::symlink_metadata(runtime).map_err(|e| format!("{}: {e}", runtime.display()))?;
    if !rmeta.file_type().is_dir() {
        return Err(format!(
            "{}: the runtime directory must be a directory, not a symlink",
            runtime.display()
        ));
    }
    // mkdir(2) never follows a final symlink and fails on any existing path
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {
            // nvstx-kms:<client group> 0750 (SEAM-19 §3.9); the group first, then the mode, on a directory only this
            // process can reach (created 0700 under a runtime directory bind_unix requires closed to others)
            std::os::unix::fs::lchown(dir, None, Some(gid))
                .map_err(|e| format!("{}: group {gid}: {e}", dir.display()))?;
            fs::set_permissions(dir, fs::Permissions::from_mode(DIR_MODE))
                .map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    }
    let meta = fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // SEAM-13 INV-ID-58: ours by the one owner rule (unmapped view refused first)
    let ours = proc_ids::owner_rule(meta.uid(), ids).is_ok();
    if !meta.file_type().is_dir()
        || !ours
        || meta.permissions().mode() & 0o7777 != DIR_MODE
        || meta.gid() != gid
    {
        return Err(format!(
            "{}: the socket directory must be this process's, mode 0750, group {gid}",
            dir.display()
        ));
    }
    Ok(runtime.to_path_buf())
}

/// Binds `kms.local` at `socket` with group `gid` (module docs).
pub(crate) fn bind_listener(
    socket: &Path,
    gid: u32,
    ids: ProcessIds,
) -> Result<UnixListenerHandle, String> {
    let runtime = prepare_socket_dir(socket, gid, ids)?;
    // SEAM-12 INV-NET-05: the registry row, bound through the Binder from the runtime directory down
    bind_unix(
        &kms_local_spec(),
        &BindPlan::Unix {
            path: KMS_LOCAL_REL,
        },
        &runtime,
        Some(gid),
    )
    .map_err(|e| format!("bind {}: {e:?}", socket.display()))
}

/// Everything a connection needs.
pub(crate) struct Service {
    pub(crate) tls: Arc<ServerConfig>,
    /// The unsealed authority. Empty while sealed: set exactly once, after the store opened and verified (at start
    /// with `--share-fd`, or by the ceremony), which is the switch from SEALED to UNSEALED.
    pub(crate) authority: OnceLock<Authority>,
    pub(crate) client_uids: Vec<u32>,
    pub(crate) ids: ProcessIds,
    pub(crate) active: AtomicUsize,
    /// The officer ceremony ([`crate::ceremony`]).
    pub(crate) ceremony: Mutex<Ceremony>,
    /// The agent account the supervisor socket admits.
    pub(crate) agent_uid: Option<u32>,
    /// Where `READY=1` and `STATUS=` go.
    pub(crate) notifier: Notifier,
    /// What `HelloAck` says on the supervisor channel ([`crate::supervisor`]); `None` without a supervisor socket.
    pub(crate) scc: Option<SccLaunch>,
    /// The `KmsAdmin` signer-check inputs ([`crate::admin`]).
    pub(crate) signer: Signer,
    /// The `KmsAdmin` path's feed view and replay cache, one request at a time ([`crate::admin`]).
    pub(crate) admin: Mutex<AdminState>,
    /// What every `HELLO`'s admission decision is verified against ([`crate::client_admission`]); the `kms.peer`
    /// sessions verify each member's decision against the same inputs ([`crate::peer`]).
    pub(crate) admission: Admission,
    /// ARR in its locked slot, set (once, beside the authority) only when the member unsealed under policy
    /// `peer_unseal = true` (SEAM-22 OD-KMS-05 (a)); never set under false. Only a U1 `UNSEAL_TRANSFER` reads it.
    pub(crate) held_arr: OnceLock<HeldArr>,
    /// The `kms.peer` inputs ([`crate::peer`]); `None` when the member takes no part in peer unseal.
    pub(crate) peer: Option<Arc<PeerState>>,
    /// `kms.peer` sessions being served.
    pub(crate) peer_active: AtomicUsize,
}

impl std::fmt::Debug for Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // SEAM-22 INV-KMS-13: the authority's and the ceremony's own redacted forms and the accounts; no TLS key, share
        // or SEK byte. The ceremony is shown only when its lock is free (never waited for)
        f.debug_struct("Service")
            .field("authority", &self.authority.get())
            .field("ceremony", &self.ceremony.try_lock().ok())
            .field("client_uids", &self.client_uids)
            .field("agent_uid", &self.agent_uid)
            .field("active", &self.active.load(Ordering::Relaxed))
            .field("arr_held", &self.held_arr.get().is_some())
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: holds the TLS private key, the unsealed authority and the ceremony's shares (S5)
impl nv_stx_telemetry::scope::NeverEmit for Service {}

impl Service {
    /// A service unsealed at start (`--share-fd`): `k` is the manifest's threshold.
    pub(crate) fn unsealed(
        tls: Arc<ServerConfig>,
        authority: Authority,
        k: u8,
        client_uids: Vec<u32>,
        ids: ProcessIds,
    ) -> Service {
        Service {
            tls,
            authority: OnceLock::from(authority),
            client_uids,
            ids,
            active: AtomicUsize::new(0),
            ceremony: Mutex::new(Ceremony::unsealed(k)),
            agent_uid: None,
            notifier: Notifier::NotSupervised,
            scc: None,
            signer: Signer::Missing(Vec::new()),
            admin: Mutex::new(AdminState::default()),
            // fail closed until [`start`] loads the configured inputs: every HELLO is refused
            admission: Admission::NotConfigured,
            held_arr: OnceLock::new(),
            peer: None,
            peer_active: AtomicUsize::new(0),
        }
    }

    /// A sealed service (module docs "Sealed start"): no authority until the ceremony opens it.
    pub(crate) fn sealed(
        tls: Arc<ServerConfig>,
        ceremony: Ceremony,
        client_uids: Vec<u32>,
        agent_uid: u32,
        ids: ProcessIds,
    ) -> Service {
        Service {
            tls,
            authority: OnceLock::new(),
            client_uids,
            ids,
            active: AtomicUsize::new(0),
            ceremony: Mutex::new(ceremony),
            agent_uid: Some(agent_uid),
            notifier: Notifier::NotSupervised,
            scc: None,
            signer: Signer::Missing(Vec::new()),
            admin: Mutex::new(AdminState::default()),
            admission: Admission::NotConfigured,
            held_arr: OnceLock::new(),
            peer: None,
            peer_active: AtomicUsize::new(0),
        }
    }
}

/// How one connection ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Served {
    /// The peer's uid was refused before any of its bytes was read.
    PeerRefused(proc_ids::PeerRefusal),
    /// The session ended in the frame protocol.
    Session(Ended),
    /// The session failed outside it (handshake, negotiated security, I/O).
    Failed(String),
}

/// One accepted connection: the uid allow-list first, then the session.
pub(crate) fn serve_connection(svc: &Service, sock: UnixStream, cred: &PeerCred) -> Served {
    // SEAM-13 INV-ID-58: the sealed SO_PEERCRED uid is judged before any byte of the peer is read; a refused peer's
    // connection is closed unread
    if let Err(why) = proc_ids::peer_uid_allowed(cred.uid(), &svc.client_uids, svc.ids) {
        drop(sock);
        tracing::warn!(peer_uid = cred.uid(), refusal = %why, "kms.local peer refused");
        return Served::PeerRefused(why);
    }
    // SEAM-22 INV-KMS-14: while sealed (no authority published) every key operation is refused; the authority is
    // read once per connection, so a session runs wholly sealed or wholly over the opened store
    let ran = match svc.authority.get() {
        Some(authority) => session::run(authority, &svc.admission, Arc::clone(&svc.tls), sock),
        None => session::run_sealed(Arc::clone(&svc.tls), sock),
    };
    match ran {
        Ok(e) => Served::Session(e),
        Err(e) => Served::Failed(e),
    }
}

/// Accepts connections forever, each served on its own thread, at most [`MAX_SESSIONS`] at once.
pub(crate) fn accept_loop(listener: &UnixListenerHandle, svc: &Arc<Service>) {
    loop {
        let (sock, cred) = match listener.accept() {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = ?e, "kms.local accept failed");
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        if svc.active.fetch_add(1, Ordering::AcqRel) >= MAX_SESSIONS {
            svc.active.fetch_sub(1, Ordering::AcqRel);
            drop(sock);
            tracing::warn!(
                peer_uid = cred.uid(),
                "kms.local busy: connection closed unread"
            );
            continue;
        }
        let svc = Arc::clone(svc);
        let spawned = std::thread::Builder::new()
            .name("kms-session".to_owned())
            .spawn(move || {
                let served = serve_connection(&svc, sock, &cred);
                svc.active.fetch_sub(1, Ordering::AcqRel);
                match served {
                    Served::Failed(e) => tracing::warn!(error = %e, "kms.local session failed"),
                    other => tracing::debug!(outcome = ?other, "kms.local session ended"),
                }
            });
        if let Err(e) = spawned {
            tracing::error!(error = %e, "kms.local session thread could not start");
        }
    }
}

/// A started service: its state checked (and opened, with shares), its sockets bound.
pub(crate) struct Started {
    pub(crate) svc: Arc<Service>,
    pub(crate) listener: UnixListenerHandle,
    pub(crate) supervisor: Option<Arc<SupervisorListener>>,
    /// `kms.peer` (SEAM-12 0x0031), bound only with `--peer-listen` ([`crate::peer`]).
    pub(crate) peer_listener: Option<std::net::TcpListener>,
}

impl std::fmt::Debug for Started {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // the service's and the supervisor listener's own redacted forms
        f.debug_struct("Started")
            .field("svc", &self.svc)
            .field("supervisor", &self.supervisor)
            .finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: holds the service (TLS key, authority, shares; S5)
impl nv_stx_telemetry::scope::NeverEmit for Started {}

/// The `STATUS=` line sent with `READY=1`: it says sealed or unsealed, so `READY=1` is never read as unsealed.
pub(crate) fn status_line(svc: &Service) -> &'static str {
    if svc.authority.get().is_some() {
        ceremony::UNSEALED_STATUS
    } else {
        "sealed: READY=1 means bound and checked, not unsealed; key operations are refused until k officer shares arrive on the supervisor socket"
    }
}

/// Sends `READY=1`, then the `STATUS=` line ([`status_line`]).
///
/// # Errors
/// A notification that could not be sent.
pub(crate) fn notify_ready(svc: &Service) -> Result<(), String> {
    svc.notifier.ready().map_err(|e| format!("READY=1: {e}"))?;
    svc.notifier
        .status(status_line(svc))
        .map_err(|e| format!("STATUS: {e}"))?;
    Ok(())
}

/// Resolves a SEAM-19 group name to its gid (the product reads `/etc/group`; a test injects its own group).
pub(crate) type GidOf<'a> = &'a dyn Fn(&str) -> Result<u32, String>;

/// `/etc/group` through `nv_stx_net::bind::read_group_gid`.
fn etc_group_gid(name: &str) -> Result<u32, String> {
    read_group_gid(name).map_err(|e| format!("group {name}: {e:?}"))
}

/// What [`load_inputs`] read before the runtime exists: the pinned AuSK public key, the pre-unseal facts and the
/// officer shares in locked slots (none for a sealed start).
pub(crate) struct Inputs {
    ausk_public: Vec<u8>,
    facts: SealedFacts,
    shares: Vec<SecretSlot>,
}

impl std::fmt::Debug for Inputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // SEAM-22 INV-KMS-13: the share count only, never a share byte
        f.debug_struct("Inputs")
            .field("facts", &self.facts)
            .field("shares", &self.shares.len())
            .finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: holds the officer shares (S5)
impl nv_stx_telemetry::scope::NeverEmit for Inputs {}

/// The inputs `serve` reads before it builds its runtime, in this order: the state directory's place, the pinned AuSK
/// public key, the pre-unseal checks ([`check_sealed`]), then the `--share-fd` descriptors ([`read_shares`], whose
/// exec protocol needs a single-threaded process holding no descriptor of its own). `Err` is a refusal (exit 78).
pub(crate) fn load_inputs(args: &ServeArgs) -> Result<Inputs, String> {
    // SEAM-19 INV-DEP-35: the development KMS state never lives on the shared data disk
    if args.state_dir.starts_with(FORBIDDEN_STATE_ROOT) {
        return Err(format!(
            "--state-dir under {FORBIDDEN_STATE_ROOT} is refused"
        ));
    }
    let ausk_public = read_input(&args.ausk_public, AUSK_PUBLIC_MAX, false)?.to_vec();
    // the store must verify (and, with shares, unseal and open) before anything listens
    let facts = check_sealed(&args.state_dir, &ausk_public)?;
    let shares = if args.share_fds.is_empty() {
        Vec::new()
    } else {
        read_shares(&args.share_fds)?
    };
    Ok(Inputs {
        ausk_public,
        facts,
        shares,
    })
}

/// Binds the sockets over the [`load_inputs`] result; `Err` is a refusal (exit 78). With shares the store is unsealed
/// and opened before anything listens; without, the member starts sealed. `token` is the launch's
/// `NVSTX_INSTANCE_TOKEN` (read once by [`serve_main`]); a supervisor socket needs it.
pub(crate) fn start(
    args: &ServeArgs,
    inputs: Inputs,
    ids: ProcessIds,
    gid_of: GidOf<'_>,
    notifier: Notifier,
    token: Option<InstanceToken>,
) -> Result<Started, String> {
    let Inputs {
        ausk_public,
        facts,
        shares,
    } = inputs;
    // SEAM-17 OD-MGT-14: (SEAM-19 §3.7) the supervisor channel answers Hello with this launch's token (and the
    // interim artifact digest)
    let scc = match (args.agent_uid, token) {
        (Some(_), Some(t)) => Some(SccLaunch::new(t)?),
        (Some(_), None) => {
            return Err(format!(
                "{INSTANCE_TOKEN_ENV} is required with a supervisor socket"
            ));
        }
        (None, _) => None,
    };
    // SEAM-22 INV-KMS-39: absent admission inputs refuse every HELLO, never the start; partial or malformed ones do
    // (checked before the feed client below is started)
    let admission = client_admission::load(&args.admission, &args.admin)?;
    // WP-D3-14 task 6 slice 3b: absent signer-check inputs refuse every KmsAdmin, never the start; malformed ones do
    let signer = if args.agent_uid.is_some() {
        load_signer(&args.admin)?
    } else {
        Signer::Missing(Vec::new())
    };
    if shares.len() != args.share_fds.len() {
        return Err("one share per --share-fd descriptor".to_owned());
    }
    // SEAM-22 INV-KMS-09: the kms.peer inputs (identity, own decision, the development membership stand-in) are
    // checked before anything is opened or bound; a product build refuses the membership file (exit 78)
    let peer = crate::peer::load(
        &args.peer,
        &admission,
        &facts,
        crate::peer::OpenInputs {
            state_dir: args.state_dir.clone(),
            ausk_public: ausk_public.clone(),
            separation: args.separation,
        },
    )?
    .map(Arc::new);
    // SEAM-22 OD-KMS-05: ARR is kept after unseal only under peer_unseal = true
    let keep_arr = args.peer.peer_unseal;
    let authority = if args.share_fds.is_empty() {
        None
    } else {
        let decoded = decode_shares(&args.share_fds, &shares)?;
        let a = open_authority_keep(
            &args.state_dir,
            &ausk_public,
            &decoded,
            args.separation,
            keep_arr,
        )
        .map_err(OpenRefusal::into_text)?;
        drop(decoded);
        drop(shares);
        Some(a)
    };
    let tls = Arc::new(load_tls(&args.cert_chain, &args.key_file, &args.client_ca)?);
    let svc = match (authority, args.agent_uid) {
        (Some((a, held)), agent_uid) => {
            let mut s = Service::unsealed(tls, a, facts.k, args.client_uids.clone(), ids);
            s.agent_uid = agent_uid;
            if let Some(h) = held {
                // a fresh OnceLock: this set cannot fail
                let _ = s.held_arr.set(h);
            }
            s
        }
        (None, Some(agent_uid)) => {
            let ceremony = Ceremony::sealed(
                facts.k,
                Unsealer {
                    state_dir: args.state_dir.clone(),
                    ausk_public,
                    separation: args.separation,
                    officers: facts.officers.clone(),
                    peer_unseal: keep_arr,
                },
            )?;
            Service::sealed(tls, ceremony, args.client_uids.clone(), agent_uid, ids)
        }
        (None, None) => {
            return Err("a sealed start needs the supervisor socket's agent uid".to_owned());
        }
    };
    let gid = gid_of(&args.client_group)?;
    let listener = bind_listener(&args.socket, gid, ids)?;
    let supervisor = match svc.agent_uid {
        Some(_) => {
            let agent_gid = gid_of(&args.agent_group)?;
            match bind_supervisor(&args.supervisor_socket, agent_gid, ids) {
                Ok(s) => Some(Arc::new(s)),
                Err(e) => {
                    let _ = fs::remove_file(listener.path());
                    return Err(e);
                }
            }
        }
        None => None,
    };
    // the kms.peer listener (SEAM-12 row 0x0031), bound last (after the local sockets), only with --peer-listen
    let peer_listener = match peer.as_ref().and_then(|p| p.listen()) {
        Some((addr, interface)) => match crate::peer::bind_peer(addr, interface) {
            Ok(l) => Some(l),
            Err(e) => {
                let _ = fs::remove_file(listener.path());
                if let Some(s) = &supervisor {
                    let _ = fs::remove_file(s.path());
                }
                return Err(e);
            }
        },
        None => None,
    };
    let svc = Arc::new(Service {
        notifier,
        scc,
        signer,
        admission,
        peer,
        ..svc
    });
    if let Some(p) = &svc.peer {
        tracing::info!(
            member = %p.member_id(),
            listen = ?peer_listener.as_ref().and_then(|l| l.local_addr().ok()),
            peer_unseal = keep_arr,
            arr_held = svc.held_arr.get().is_some(),
            unseal_from = ?p.unseal_from(),
            "kms.peer configured (U1 peer unseal; engine-harness evidence only, never HA)"
        );
    }
    match svc.authority.get() {
        Some(authority) => {
            let applied = authority.applied.lock().map_or(0, |a| *a);
            tracing::info!(
                authority = %authority.authority_id(),
                epoch = authority.term,
                applied,
                socket = %listener.path().display(),
                client_uids = ?args.client_uids,
                "kms.local bound, unsealed (colocated development KMS over the state store, decision only)"
            );
        }
        None => tracing::info!(
            socket = %listener.path().display(),
            supervisor = ?supervisor.as_ref().map(|s| s.path().display().to_string()),
            k = facts.k,
            n = facts.officers.len(),
            client_uids = ?args.client_uids,
            "kms.local bound, sealed: key operations are refused until the officer ceremony unseals the store"
        ),
    }
    Ok(Started {
        svc,
        listener,
        supervisor,
        peer_listener,
    })
}

/// How often the expiry thread checks the ceremony window.
const EXPIRY_TICK: Duration = Duration::from_secs(10);

/// `serve` (module docs).
pub(crate) fn serve_main(raw: &[String]) -> ExitCode {
    let args = match parse_command(raw) {
        Ok(Command::Flags(a)) => *a,
        Ok(Command::Config(path)) => match crate::config::load(&path) {
            Ok(a) => a,
            Err(e) => {
                tracing::error!(rule = "DEP_CONFIG_INVALID", reason = %e, "nv-stx-kms serve: the configuration is refused");
                // the reason names a key, never a value (crate::config module docs)
                refusal_line(WHO, "config", &format!("the configuration is refused: {e}"));
                return ExitCode::from(exit::CONFIG);
            }
        },
        Err(e) => {
            tracing::error!(reason = %e, "nv-stx-kms serve: usage");
            refusal_line(WHO, "usage", &e);
            return ExitCode::from(exit::USAGE);
        }
    };
    // SEAM-17 INV-MGT-13: (SEAM-19 §3.7) the per-launch token, read once; missing, malformed or all zero refuses
    // the start (exit 78). The refusal names the kind only, never a byte of the value
    let token = match args.agent_uid {
        None => None,
        Some(_) => match InstanceToken::from_env(std::env::var_os(INSTANCE_TOKEN_ENV).as_deref()) {
            Ok(t) => Some(t),
            Err(e) => {
                tracing::error!(rule = "DEP_CONFIG_INVALID", reason = %e, "nv-stx-kms serve: the instance token is refused");
                refusal_line(
                    WHO,
                    "config",
                    &format!("the instance token is refused: {e}"),
                );
                return ExitCode::from(exit::CONFIG);
            }
        },
    };
    let ids = match proc_ids::current() {
        Ok(ids) => ids,
        Err(e) => {
            tracing::error!(error = %e, "this process's uids cannot be read");
            refusal_line(
                WHO,
                "config",
                &format!("this process's uids cannot be read: {e}"),
            );
            return ExitCode::from(exit::CONFIG);
        }
    };
    let notifier = match nv_stx_runtime::notify::Notifier::from_env() {
        Ok(n) => n,
        Err(e) => {
            tracing::error!(rule = "NOTIFY_SOCKET", error = %e, "the notification socket is unusable");
            refusal_line(WHO, "config", &format!("NOTIFY_SOCKET is unusable: {e}"));
            return ExitCode::from(exit::CONFIG);
        }
    };
    // SEAM-22 INV-KMS-13: the inputs, the share descriptors last, are read before the runtime exists, under kms-core's
    // exec protocol: single-threaded and holding no descriptor of this process's own, so no number named on argv can
    // be one of ours
    let inputs = match load_inputs(&args) {
        Ok(i) => i,
        Err(e) => {
            tracing::error!(reason = %e, "nv-stx-kms serve refused to start");
            refusal_line(WHO, "config", &format!("refused to start: {e}"));
            return ExitCode::from(exit::CONFIG);
        }
    };
    let rt = match nv_stx_runtime::service::build_runtime(
        &nv_stx_runtime::service::RuntimeSpec::new("nv-stx-kms"),
    ) {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!(error = %e, "the service runtime cannot be built");
            refusal_line(
                WHO,
                "internal",
                &format!("the service runtime cannot be built: {e}"),
            );
            return ExitCode::from(exit::INTERNAL);
        }
    };
    rt.block_on(async {
        let mut signals = match nv_stx_runtime::service::ShutdownSignals::install() {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(error = %e, "the stop signals cannot be installed");
                refusal_line(
                    WHO,
                    "internal",
                    &format!("the stop signals cannot be installed: {e}"),
                );
                return ExitCode::from(exit::INTERNAL);
            }
        };
        let Started {
            svc,
            listener,
            supervisor,
            peer_listener,
        } = match start(&args, inputs, ids, &etc_group_gid, notifier.clone(), token) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(reason = %e, "nv-stx-kms serve refused to start");
                refusal_line(WHO, "config", &format!("refused to start: {e}"));
                return ExitCode::from(exit::CONFIG);
            }
        };
        let path = listener.path().to_path_buf();
        let supervisor_path = supervisor.as_ref().map(|s| s.path().to_path_buf());
        let remove_sockets = || {
            let _ = fs::remove_file(&path);
            if let Some(p) = &supervisor_path {
                let _ = fs::remove_file(p);
            }
        };
        let kms_svc = Arc::clone(&svc);
        let acceptor = std::thread::Builder::new()
            .name("kms-accept".to_owned())
            .spawn(move || accept_loop(&listener, &kms_svc));
        if let Err(e) = acceptor {
            tracing::error!(error = %e, "the accept thread could not start");
            refusal_line(
                WHO,
                "internal",
                &format!("the accept thread could not start: {e}"),
            );
            remove_sockets();
            return ExitCode::from(exit::INTERNAL);
        }
        if let Some(sup) = supervisor {
            let sup_svc = Arc::clone(&svc);
            let spawned = std::thread::Builder::new()
                .name("kms-supervisor-accept".to_owned())
                .spawn(move || supervisor::accept_loop(&sup, &sup_svc));
            if let Err(e) = spawned {
                tracing::error!(error = %e, "the supervisor accept thread could not start");
                refusal_line(
                    WHO,
                    "internal",
                    &format!("the supervisor accept thread could not start: {e}"),
                );
                remove_sockets();
                return ExitCode::from(exit::INTERNAL);
            }
        }
        if svc.authority.get().is_none() {
            // SEAM-22 INV-KMS-13: held shares expire with the ceremony window even when no request arrives
            let exp_svc = Arc::clone(&svc);
            let spawned = std::thread::Builder::new()
                .name("kms-ceremony-expiry".to_owned())
                .spawn(move || {
                    while exp_svc.authority.get().is_none() {
                        std::thread::sleep(EXPIRY_TICK);
                        ceremony::expire(&exp_svc);
                    }
                });
            if let Err(e) = spawned {
                tracing::error!(error = %e, "the ceremony expiry thread could not start");
                refusal_line(
                    WHO,
                    "internal",
                    &format!("the ceremony expiry thread could not start: {e}"),
                );
                remove_sockets();
                return ExitCode::from(exit::INTERNAL);
            }
        }
        if let Some(pl) = peer_listener {
            let peer_svc = Arc::clone(&svc);
            let spawned = std::thread::Builder::new()
                .name("kms-peer-accept".to_owned())
                .spawn(move || crate::peer::accept_loop(&pl, &peer_svc));
            if let Err(e) = spawned {
                tracing::error!(error = %e, "the kms.peer accept thread could not start");
                refusal_line(
                    WHO,
                    "internal",
                    &format!("the kms.peer accept thread could not start: {e}"),
                );
                remove_sockets();
                return ExitCode::from(exit::INTERNAL);
            }
        }
        // READY=1 means bound and checked, never unsealed: the STATUS= line says which
        if let Err(e) = notify_ready(&svc) {
            tracing::warn!(error = %e, "READY=1 cannot be sent");
        }
        // U1 peer unseal (SEAM-22 §3.14): a sealed member with --peer-unseal-from dials its giver after READY=1 (bound
        // and checked); a refusal leaves it sealed and the officer ceremony stays possible
        if svc.authority.get().is_none()
            && svc.peer.as_ref().is_some_and(|p| p.unseal_from().is_some())
        {
            let recv_svc = Arc::clone(&svc);
            let spawned = std::thread::Builder::new()
                .name("kms-peer-unseal".to_owned())
                .spawn(move || crate::peer::unseal_from_giver(&recv_svc));
            if let Err(e) = spawned {
                // the member stays sealed; the officer ceremony is still possible
                tracing::error!(error = %e, "the peer unseal thread could not start; still sealed");
            }
        }
        loop {
            match signals.next().await {
                Some(nv_stx_runtime::service::SignalEvent::Stop(_)) | None => break,
                Some(nv_stx_runtime::service::SignalEvent::Reload) => {}
            }
        }
        if let Err(e) = notifier.stopping() {
            tracing::warn!(error = %e, "STOPPING=1 cannot be sent");
        }
        // the sockets go first, so no new client connects while the process exits
        remove_sockets();
        // SEAM-22 INV-KMS-13: held shares are zeroized on process exit
        ceremony::zeroize_held(&svc);
        tracing::info!("nv-stx-kms serve stopped");
        ExitCode::from(exit::OK)
    })
}
