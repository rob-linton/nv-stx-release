//! `nv-stx-kms serve` (WP-D3-14 slice 1 PR-B): the colocated development KMS answering `AcquireLease` on `kms.local`
//! (SEAM-12 0x0032).
//!
//! ```text
//! nv-stx-kms serve --state-dir D --ausk-public P --share-fd F [--share-fd F ...] --separation dpu|host
//!                  --cert-chain F --key-file F --client-ca F
//!                  --client-uid U [--client-uid U ...] [--client-group G] [--socket S]
//! ```
//!
//! - **The state** (SEAM-22 §3.12, §3.14): the SEAM-22 state store under `<state-dir>/state`, which only
//!   `kms-feasibility genesis` creates (`Store::genesis`), and the unseal manifest `<state-dir>/unseal/manifest.v1`.
//!   `--ausk-public` is the operator's pinned AuSK public key (SEC1 P-384); `--share-fd` names an inherited descriptor
//!   holding one officer share (`x ‖ y`, 33 bytes), once per share, k in all; a share is never an argument. Before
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
//! - **The session** is [`crate::session`]: decisions over the store's view, grants recorded in the store.
//!
//! Exits (`nv_stx_runtime::exit`): 64 usage, 78 an input, the state store (unseal included, an unlockable secret
//! arena among them) or the bind refused (the log names the SEAM-22 code or the arena error), 70 a local failure, 0 after a stop signal (SIGTERM/SIGINT). `READY=1` follows the bind;
//! `STOPPING=1` the stop signal.

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use nv_stx_identity::cert;
use nv_stx_identity::keystore;
use nv_stx_identity::tls::kms_server_config;
use nv_stx_kms_core::seal::manifest::{PinnedKey, ReleaseFloor, UnsealManifest};
use nv_stx_kms_core::seal::shamir::{SHARE_LEN, Share};
use nv_stx_kms_core::seal::unseal::open_store;
use nv_stx_kms_core::state::OpenOptions;
use nv_stx_kms_proto::lease_types::Separation;
use nv_stx_kms_proto::registry::SigAlg;
use nv_stx_net::bind::{BindPlan, PeerCred, UnixListenerHandle, bind_unix, read_group_gid};
use nv_stx_net::plane::NetworkPlane;
use nv_stx_net::proc_ids::{self, ProcessIds};
use nv_stx_net::registry::{
    EnableCondition, ListenerId, ListenerSpec, ListenerTransport, PreAuthClass, ServiceKind,
};
use nv_stx_runtime::exit;
use nv_stx_types::id::KeyAuthorityId;
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject;
use rustls::{RootCertStore, ServerConfig};
use zeroize::Zeroizing;

use crate::refusal_line;
use crate::session::{self, Authority, CUSTODY_DEV, Ended};

/// Who a startup refusal line names ([`refusal_line`]).
const WHO: &str = "nv-stx-kms serve";

/// The socket's file name and directory (SEAM-12 0x0032 `kms/local.sock`, SEAM-19 §3.9).
const KMS_LOCAL_FILE: &str = "local.sock";
const KMS_LOCAL_DIR: &str = "kms";
const KMS_LOCAL_REL: &str = "kms/local.sock";
/// The default `--socket` (SEAM-19 §3.9).
const KMS_LOCAL_DEFAULT: &str = "/run/nv-stx/kms/local.sock";
/// The default `--client-group` (SEAM-19 §3.3, §3.9).
const CLIENT_GROUP_DEFAULT: &str = "nvstx-kmsclient";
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
}

/// Parses `serve`'s arguments: `--name value` pairs, `--client-uid` repeatable and at least once, every other option
/// at most once.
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
    const KNOWN: [&str; 10] = [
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
    if share_fds.is_empty() {
        return Err("--share-fd is required (one per officer share, k in all)".to_owned());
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
    })
}

/// Reads at most `max` bytes of `path`, refusing anything but a regular file reached without a symlink. With
/// `private`, the file must also be owned by this process (SEAM-13's one owner rule, through the key store's name)
/// and carry no group or other permission bits.
fn read_input(path: &Path, max: u64, private: bool) -> Result<Zeroizing<Vec<u8>>, String> {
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

/// Reads one officer share from inherited descriptor `fd` through `/dev/fd/N`: exactly [`SHARE_LEN`] bytes into a
/// zeroizing buffer that never reallocates (SEAM-22 INV-KMS-13: never an argument, never logged).
pub(crate) fn read_share(fd: u32) -> Result<Share, String> {
    let mut f = File::open(format!("/dev/fd/{fd}")).map_err(|e| format!("descriptor {fd}: {e}"))?;
    let mut buf = Zeroizing::new(Vec::with_capacity(SHARE_LEN + 1));
    (&mut f)
        .take(SHARE_LEN as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("descriptor {fd}: {e}"))?;
    if buf.len() != SHARE_LEN {
        return Err(format!(
            "descriptor {fd}: a share is {SHARE_LEN} bytes, not {}",
            buf.len()
        ));
    }
    Share::decode(&buf).map_err(|e| format!("share on descriptor {fd}: {e:?}"))
}

/// Opens the authority's state (module docs "The state"): the manifest's release floor, then
/// `nv_stx_kms_core::seal::unseal::open_store` over `<state-dir>/state` with `shares`. `Err` is a refusal; it names the
/// SEAM-22 code where one applies.
pub(crate) fn open_authority(
    state_dir: &Path,
    ausk_public: &[u8],
    shares: &[Share],
    separation: Separation,
) -> Result<Authority, String> {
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
    let signer = m
        .signatures
        .iter()
        .find(|s| s.sig_alg == SigAlg::EcdsaP384Sha384)
        .map(|s| s.signer_key_id)
        .ok_or("manifest has no ecdsa-p384-sha384 signature")?;
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: signer,
        public_key: ausk_public,
    }];
    let authority = KeyAuthorityId::from_bytes(m.authority_id.0)
        .map_err(|e| format!("manifest authority: {e:?}"))?;
    let opts = OpenOptions::new(
        authority,
        ReleaseFloor {
            artifact_name: ARTIFACT.to_owned(),
            security_version: SECURITY_VERSION,
        },
    );
    // SEAM-22 INV-KMS-06: serve opens only a store genesis created; an absent or empty one is refused, never created
    // SEAM-22 INV-KMS-31: an arena that cannot be locked refuses unseal here (exit 78), never a pageable fallback
    let opened = open_store(&store_dir(state_dir), &opts, &pinned, &m, shares)
        .map_err(|e| format!("state store refused: {e}"))?;
    if !opened.rejected.is_empty() {
        tracing::warn!(rejected_x = ?opened.rejected, "unseal: shares that took part in no passing subset");
    }
    Ok(Authority::new(opened, separation))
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
    pub(crate) authority: Authority,
    pub(crate) client_uids: Vec<u32>,
    pub(crate) ids: ProcessIds,
    pub(crate) active: AtomicUsize,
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
    match session::run(&svc.authority, Arc::clone(&svc.tls), sock) {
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

/// Loads every input and binds the listener; `Err` is a refusal (exit 78).
fn start(args: &ServeArgs, ids: ProcessIds) -> Result<(Arc<Service>, UnixListenerHandle), String> {
    // SEAM-19 INV-DEP-35: the development KMS state never lives on the shared data disk
    if args.state_dir.starts_with(FORBIDDEN_STATE_ROOT) {
        return Err(format!(
            "--state-dir under {FORBIDDEN_STATE_ROOT} is refused"
        ));
    }
    let ausk_public = read_input(&args.ausk_public, AUSK_PUBLIC_MAX, false)?.to_vec();
    let shares = args
        .share_fds
        .iter()
        .map(|&fd| read_share(fd))
        .collect::<Result<Vec<_>, _>>()?;
    // the store must unseal, open and verify before anything listens
    let authority = open_authority(&args.state_dir, &ausk_public, &shares, args.separation)?;
    drop(shares);
    let tls = load_tls(&args.cert_chain, &args.key_file, &args.client_ca)?;
    let gid = read_group_gid(&args.client_group)
        .map_err(|e| format!("--client-group {}: {e:?}", args.client_group))?;
    let listener = bind_listener(&args.socket, gid, ids)?;
    let applied = authority.applied.lock().map_or(0, |a| *a);
    tracing::info!(
        authority = %authority.authority_id(),
        epoch = authority.term,
        applied,
        socket = %listener.path().display(),
        client_uids = ?args.client_uids,
        "kms.local bound (colocated development KMS over the state store, decision only)"
    );
    let svc = Arc::new(Service {
        tls: Arc::new(tls),
        authority,
        client_uids: args.client_uids.clone(),
        ids,
        active: AtomicUsize::new(0),
    });
    Ok((svc, listener))
}

/// `serve` (module docs).
pub(crate) fn serve_main(raw: &[String]) -> ExitCode {
    let args = match parse_args(raw) {
        Ok(a) => a,
        Err(e) => {
            tracing::error!(reason = %e, "nv-stx-kms serve: usage");
            refusal_line(WHO, "usage", &e);
            return ExitCode::from(exit::USAGE);
        }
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
        let (svc, listener) = match start(&args, ids) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(reason = %e, "nv-stx-kms serve refused to start");
                refusal_line(WHO, "config", &format!("refused to start: {e}"));
                return ExitCode::from(exit::CONFIG);
            }
        };
        let path = listener.path().to_path_buf();
        let acceptor = std::thread::Builder::new()
            .name("kms-accept".to_owned())
            .spawn(move || accept_loop(&listener, &svc));
        if let Err(e) = acceptor {
            tracing::error!(error = %e, "the accept thread could not start");
            refusal_line(
                WHO,
                "internal",
                &format!("the accept thread could not start: {e}"),
            );
            let _ = fs::remove_file(&path);
            return ExitCode::from(exit::INTERNAL);
        }
        if let Err(e) = notifier.ready() {
            tracing::warn!(error = %e, "READY=1 cannot be sent");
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
        // the socket goes first, so no new client connects while the process exits
        let _ = fs::remove_file(&path);
        tracing::info!("nv-stx-kms serve stopped");
        ExitCode::from(exit::OK)
    })
}
