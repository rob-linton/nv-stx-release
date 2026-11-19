//! The node identity `agent.mgmt` serves (WP-D0-05 PR-1; SEAM-13 §3.5 steps 1-4, §3.12, §3.13).
//!
//! At start, under the agent's state root (`/var/lib/nv-stx/agent`, SEAM-19 §3.9; a test-only flag moves it):
//! - the role key store `keys/` (`FileKeyStore`, 0700, owned by the agent's uid, OD-ID-14);
//! - the host journal (`journal/`, `audit/`), opened for the `NodeId` its headers record;
//! - the identity floors `0x8013` over that journal (`JournalFloorStore`).
//!
//! The matrix, decided before anything is written:
//! - no `MK` (and no floors): first enable. The `NodeId` is drawn (`node::draw_node_id`), or taken from a journal an
//!   earlier attempt opened before `MK` existed; the journal is opened for it, the floors fold must find nothing, and
//!   only then is `MK` created (`node::activate_as`) and the first floors written (one batch, one `fdatasync`);
//! - an `MK` and a journal: a restart. The `NodeId` is the one the journal records, and the floors must name it and the
//!   current `MK` (the fold checks the MAC and the fingerprint), so it never changes (SEAM-13 INV-ID-13);
//! - anything else (an `MK` without a journal, floors without an `MK`, floors that fail their checks): damage. The
//!   agent refuses to start and never reads it as a fresh node (INV-ID-12, ADMIN §1.1 L36). An `MK` without floors is
//!   also the §3.5 step-3 crash window, which recovery resolves (SEAM-19 §3.22, not in this slice).
//!
//! Then a fresh `MTK` is issued for the configured management addresses (`cert::issue_mgmt_chain`) and the `MK`
//! certificate is written, public, to `mgmt-ca.pem`: the trust anchor an operator copies for `curl --cacert` or
//! `nv-stxctl --ca-file`, which names the same `(NodeId, fingerprint)` pin the agent logs.

use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use nv_stx_identity::cert::{CertError, IssueTime, MgmtSan, issue_mgmt_chain};
use nv_stx_identity::floors::{FloorError, FloorStore};
use nv_stx_identity::keystore::{FileKeyStore, KeyStoreError, ServiceKeyStore};
use nv_stx_identity::node::{
    ActivationError, MK_KEY_NAME, NodeFingerprint, activate_as, draw_node_id,
};
use nv_stx_identity::tls::TlsConfigError;
use nv_stx_identity::tls::mgmt::mgmt_certified_key;
use nv_stx_runtime::exit;
use nv_stx_types::id::NodeId;
use rustls::pki_types::CertificateDer;
use rustls::sign::CertifiedKey;

use crate::bootstrap_store::Journal;
use crate::identity_floors::{JournalFloorStore, Keys, Settled};
use crate::journal::store::{PersistError, Store};
use crate::mgmt::core_audit::{self, CoreAuditError};
use crate::mgmt::leaf_renew::MgmtLeaf;

/// The agent's state root in production (SEAM-19 §3.9: `nvstx-agent` owns `/var/lib/nv-stx/agent`).
pub(crate) const PRODUCTION_STATE_ROOT: &str = "/var/lib/nv-stx/agent";
/// The role key store, below the state root.
const KEYS_DIR: &str = "keys";
/// The public `MK` certificate, below the state root.
pub(crate) const MGMT_CA_FILE: &str = "mgmt-ca.pem";
/// How many fresh `MTK` names one start tries before giving up (each issuance has its own key, INV-ID-14).
const MTK_NAME_TRIES: u32 = 16;

/// The identity `agent.mgmt` presents.
pub(crate) struct NodeIdentity {
    /// The node's immutable `NodeId`.
    pub(crate) node_id: NodeId,
    /// `nvfp1:` fingerprint over `node_id` and `MK`.
    pub(crate) fingerprint: NodeFingerprint,
    /// `[MTK leaf, MK certificate]` with the key store's `MTK` as signer, as issued at start.
    pub(crate) certified: Arc<CertifiedKey>,
    /// The chain `agent.mgmt` serves: `certified` until [`super::leaf_renew::Renewer`] re-mints it.
    pub(crate) leaf: Arc<MgmtLeaf>,
    /// When `certified` was issued (Unix s, the clock the start read).
    pub(crate) issued_at_s: u64,
    /// The key store name of `certified`'s `MTK`.
    pub(crate) mtk_name: String,
    /// Where the public `MK` certificate was written.
    pub(crate) ca_file: PathBuf,
    /// Whether this start activated the node.
    pub(crate) first_enable: bool,
    /// The host journal, held for the process's life (its `flock` is the one-writer rule); shared with the node
    /// realm's claim and account store (`bootstrap_store`).
    pub(crate) journal: Arc<Mutex<Store>>,
    /// The identity floors over that journal (the one handle: its latch is the node's), for the development-mode
    /// state machine's transitions.
    pub(crate) floors: JournalFloorStore,
    /// The role key store (`MK` and the `MTK`s): the console contact's CSR signer and claim-seal key source (SEAM-23
    /// §3.4.2, ruling R-S1). Private keys never leave it (SEAM-13 INV-ID-14).
    pub(crate) keys: Keys,
}

impl fmt::Debug for NodeIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // public material only (SEAM-13 INV-ID-14)
        f.debug_struct("NodeIdentity")
            .field("node_id", &self.node_id.to_text())
            .field("fingerprint", &self.fingerprint.display())
            .finish_non_exhaustive()
    }
}

impl NodeIdentity {
    /// SHA-256 of the `MK` certificate's SubjectPublicKeyInfo (the chain's second certificate): the pin `claim-info`
    /// returns (SEAM-17 §3.10.5). `MK` never changes (SEAM-13 INV-ID-13), unlike the per-start `MTK` leaf. `None` when
    /// the chain has no second certificate or it does not parse.
    pub(crate) fn mk_spki_sha256(&self) -> Option<[u8; 32]> {
        let mk = self.certified.cert.get(1)?;
        nv_stx_identity::peer_binding::leaf_spki_sha256(mk.as_ref())
    }
}

/// Why the node identity could not be established. No variant carries key material.
#[derive(Debug)]
pub(crate) enum IdentityError {
    /// The key store refused or failed.
    KeyStore(KeyStoreError),
    /// Activation failed.
    Activation(ActivationError),
    /// The host journal could not be read or opened.
    Journal(String),
    /// The identity floors refused (rollback, damage, an unwritable journal).
    Floors(FloorError),
    /// The stored identity is inconsistent: never a fresh node.
    Damaged(&'static str),
    /// The management chain could not be issued.
    Cert(CertError),
    /// The chain and key do not form a TLS identity.
    Tls(TlsConfigError),
    /// The public certificate file could not be written.
    CaFile(io::Error),
    /// The system clock is before 1970 or out of range.
    Clock,
    /// The first enable's `dep.core.enabled` record could not be built: nothing was activated or written.
    Audit(CoreAuditError),
}

impl IdentityError {
    /// The exit status: damage, rollback and refused floors are never restarted (69: a restart cannot repair them and
    /// must not loop, SEAM-19 INV-DEP-30); I/O and the clock are transient (70).
    pub(crate) fn exit_code(&self) -> u8 {
        match self {
            Self::Damaged(_)
            | Self::Activation(ActivationError::AlreadyActivated)
            | Self::Floors(
                FloorError::Rollback { .. }
                | FloorError::Immutable { .. }
                | FloorError::Damaged(_)
                | FloorError::NotActivated
                | FloorError::Unsupported(_),
            )
            | Self::KeyStore(KeyStoreError::Insecure(_) | KeyStoreError::Malformed) => {
                exit::UNAVAILABLE
            }
            _ => exit::INTERNAL,
        }
    }
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyStore(e) => write!(f, "node key store: {e}"),
            Self::Activation(e) => write!(f, "node activation: {e}"),
            Self::Journal(e) => write!(f, "host journal: {e}"),
            Self::Floors(e) => write!(f, "identity floors: {e}"),
            Self::Damaged(why) => write!(f, "node identity damaged: {why}"),
            Self::Cert(e) => write!(f, "management certificate: {e}"),
            Self::Tls(e) => write!(f, "management TLS identity: {e}"),
            Self::CaFile(e) => write!(f, "cannot write {MGMT_CA_FILE}: {e}"),
            Self::Clock => f.write_str("the system clock is out of range"),
            Self::Audit(e) => write!(f, "core enable audit: {e}"),
        }
    }
}

impl std::error::Error for IdentityError {}

fn journal_err(e: &PersistError) -> IdentityError {
    IdentityError::Journal(e.to_string())
}

/// The `agent.mgmt` SANs: each configured address once (SEAM-12: the leaf names the binding's addresses).
pub(crate) fn sans(binds: &[SocketAddr]) -> Vec<MgmtSan> {
    let mut out: Vec<MgmtSan> = Vec::new();
    for b in binds {
        let san = MgmtSan::Ip(b.ip());
        if !out.contains(&san) {
            out.push(san);
        }
    }
    out
}

/// Opens the key store at `dir`, creating it (0700) only when the path is absent.
fn key_store(dir: &Path) -> Result<FileKeyStore, IdentityError> {
    match fs::symlink_metadata(dir) {
        Ok(_) => FileKeyStore::open(dir).map_err(IdentityError::KeyStore),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            FileKeyStore::create(dir).map_err(IdentityError::KeyStore)
        }
        Err(e) => Err(IdentityError::KeyStore(KeyStoreError::Io(e))),
    }
}

/// Establishes the node identity under `root` and issues the management chain for `sans` at `now` (Unix seconds).
///
/// # Errors
/// [`IdentityError`]; nothing is served on any failure.
pub(crate) fn start(
    root: &Path,
    sans: &[MgmtSan],
    now: u64,
) -> Result<NodeIdentity, IdentityError> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(root)
        .map_err(|e| IdentityError::KeyStore(KeyStoreError::Io(e)))?;
    let store = Arc::new(key_store(&root.join(KEYS_DIR))?);
    let keys: Arc<dyn ServiceKeyStore + Send + Sync> = store.clone();
    let has_mk = match keys.public_key_spki(MK_KEY_NAME) {
        Ok(_) => true,
        Err(KeyStoreError::NotFound) => false,
        Err(e) => return Err(IdentityError::KeyStore(e)),
    };
    let recorded =
        crate::journal::recorded_node(root).map_err(|e| IdentityError::Journal(e.to_string()))?;
    let (node_bytes, journal, floor_store, floors, first_enable) = match (has_mk, recorded) {
        (false, recorded) => {
            // SEAM-13 INV-ID-13: first enable: the journal is opened for the NodeId (a fresh draw, or the one a journal
            // opened by an activation that stopped before MK existed), the floors fold sees no MK and no floors, and
            // only then is MK created (the no-replace create) and the first floors written. Floors without an MK are
            // damage: the fold latches them and create_initial refuses
            let node = match recorded {
                Some(n) => n,
                None => draw_node_id().map_err(IdentityError::Activation)?,
            };
            let journal = Arc::new(Mutex::new(
                Store::open_agent(root, node).map_err(|e| journal_err(&e))?,
            ));
            let dyn_journal: Arc<Mutex<dyn Journal>> = journal.clone();
            let fs_ = JournalFloorStore::open(dyn_journal, keys.clone())
                .map_err(IdentityError::Floors)?;
            if let Err(e) = fs_.load() {
                if e != FloorError::NotActivated {
                    return Err(IdentityError::Floors(e));
                }
            } else {
                return Err(IdentityError::Damaged(
                    "identity floors exist but the key store holds no MK",
                ));
            }
            // SEAM-18 INV-TEL-02: the first enable's J1 `dep.core.enabled` record is built before MK exists and is
            // committed in the first floors' batch (WP-D0-11 (d)): the activation and its audit record are written
            // together or not at all, before READY=1. `now` is the leaf's clock, at second precision
            let at = i64::try_from(now)
                .ok()
                .and_then(|s| s.checked_mul(1_000_000_000))
                .ok_or(IdentityError::Clock)?;
            let audit = core_audit::record(node, at).map_err(IdentityError::Audit)?;
            let act = activate_as(store.as_ref(), node).map_err(IdentityError::Activation)?;
            let floors = fs_
                .create_initial_with(&act, &[audit])
                .map_err(IdentityError::Floors)?;
            (node, journal, fs_, floors, true)
        }
        (true, Some(node)) => {
            let journal = Arc::new(Mutex::new(
                Store::open_agent(root, node).map_err(|e| journal_err(&e))?,
            ));
            let dyn_journal: Arc<Mutex<dyn Journal>> = journal.clone();
            // (SEAM-13 §3.5, the co-owner's Q3 ruling) An MK recovery rotation a crash interrupted is settled before the
            // floors are folded: its durable batch promotes the staged key, otherwise the orphan is destroyed
            let settled = {
                let j = journal
                    .lock()
                    .map_err(|_| IdentityError::Floors(FloorError::Unavailable))?;
                crate::identity_floors::settle_staged_mk(j.frames(), &keys)
                    .map_err(IdentityError::Floors)?
            };
            match settled {
                Settled::Nothing => {}
                Settled::Promoted => tracing::warn!(
                    "identity: an MK recovery rotation interrupted after its batch was durable: the new MK replaced \
                     the old one at start"
                ),
                Settled::Discarded => tracing::warn!(
                    "identity: an MK recovery rotation interrupted before its batch was durable: the orphan new key \
                     was destroyed; the old MK and floors stand"
                ),
            }
            let fs_ = JournalFloorStore::open(dyn_journal, keys.clone())
                .map_err(IdentityError::Floors)?;
            let floors = fs_.load().map_err(IdentityError::Floors)?;
            (node, journal, fs_, floors, false)
        }
        // SEAM-13 INV-ID-12: lost or rewritten host state never resets the node to unclaimed
        (true, None) => {
            return Err(IdentityError::Damaged(
                "an MK exists but the host journal records no node (the activation crash window or a lost journal)",
            ));
        }
    };
    if floors.node_id.as_bytes() != &node_bytes {
        return Err(IdentityError::Damaged(
            "the identity floors name another NodeId than the journal",
        ));
    }
    let node_id = floors.node_id;
    let fingerprint = floors.mk_fingerprint;
    let (chain, mtk_name) = issue(keys.as_ref(), &node_id, sans, now)?;
    let mk_cert = chain
        .get(1)
        .cloned()
        .ok_or(IdentityError::Tls(TlsConfigError::ChainShape))?;
    let certified =
        Arc::new(mgmt_certified_key(chain, keys.clone(), &mtk_name).map_err(IdentityError::Tls)?);
    let leaf = MgmtLeaf::new(Arc::clone(&certified));
    let ca_file = root.join(MGMT_CA_FILE);
    write_public(&ca_file, pem_certificate(&mk_cert).as_bytes()).map_err(IdentityError::CaFile)?;
    Ok(NodeIdentity {
        node_id,
        fingerprint,
        certified,
        leaf,
        issued_at_s: now,
        mtk_name,
        ca_file,
        first_enable,
        journal,
        floors: floor_store,
        keys,
    })
}

/// Issues the chain under the first free `mtk-<now>-<n>` name (at start, and by [`super::leaf_renew::Renewer`]).
pub(crate) fn issue(
    keys: &(dyn ServiceKeyStore + Send + Sync),
    node_id: &NodeId,
    sans: &[MgmtSan],
    now: u64,
) -> Result<(Vec<CertificateDer<'static>>, String), IdentityError> {
    for n in 0..MTK_NAME_TRIES {
        let name = format!("mtk-{now}-{n}");
        match issue_mgmt_chain(keys, MK_KEY_NAME, &name, node_id, sans, IssueTime(now)) {
            Ok(c) => return Ok((c.chain, name)),
            Err(CertError::KeyStore(KeyStoreError::Exists)) => {}
            Err(e) => return Err(IdentityError::Cert(e)),
        }
    }
    Err(IdentityError::Cert(CertError::KeyStore(
        KeyStoreError::Exists,
    )))
}

/// RFC 7468 `CERTIFICATE` PEM of `der` (RFC 4648 base64, 64-character lines).
pub(crate) fn pem_certificate(der: &CertificateDer<'_>) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3).saturating_mul(4));
    for chunk in der.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                b64.push(char::from(ALPHABET[((n >> shift) & 0x3f) as usize]));
            } else {
                b64.push('=');
            }
        }
    }
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// Writes `bytes` to `path` as a world-readable file (public material only): temp file, `fsync`, rename.
pub(crate) fn write_public(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("pem.tmp");
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests;
