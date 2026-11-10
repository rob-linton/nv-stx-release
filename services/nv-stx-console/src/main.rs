//! `nv-stx-console`: the nv-stx console service (SEAM-23; WP-D0-10 slice 1, the PDK console role).
//!
//! ```text
//! nv-stx-console init  --state-dir <dir> --admin <login> [--role production|pdk]   # the password is stdin's first line
//! nv-stx-console serve --state-dir <dir> --listen <addr:port> [--name <host>] [--core-upgrade-reconnect-timeout-s <s>]
//! nv-stx-console pin --state-dir <dir>                       # prints `ca_sha256 <hex>`, the pin a card registers
//!                                                            # (and `role <production|pdk>` on stderr)
//! nv-stx-console keys show --state-dir <dir>                 # the console keys' algorithm, SPKI hash and custody
//! nv-stx-console --version
//! ```
//!
//! `--core-upgrade-reconnect-timeout-s` sets SEAM-23 §3.26 `core_upgrade.reconnect_timeout_s` (default 600, 60-3 600;
//! a value outside the range is refused, exit 64, never clamped): how long a core-upgrade job's card may stay away
//! after its restart before its rollout carries `ERR_OUTCOME_UNKNOWN` (WP-D1-02 task 6).
//!
//! `--name` is the host cards reach the console by (their `console_url` host, a DNS name or an IP address; default
//! `localhost`): a SAN of the certificate, the `console_identity` and the origin of `verification_uri` (SEAM-23 §3.1,
//! §3.4.2).
//!
//! - `init` (interim local bootstrap of the first console administrator): creates the state directory (0700), the
//!   console's key store with its `console.api` TLS key, and the console store ([`store`]) with a new `ConsoleId`,
//!   the console realm and the first administrator, whose password (SEAM-14 §3.4 policy, never on argv) is read from
//!   stdin and kept only as its Argon2id verifier. An existing store is never overwritten.
//! - `serve`: opens the store and serves `console.api` over TLS 1.3 ([`api`]) with `[leaf, anchor]` (SEAM-13
//!   `console-tls-v1`; nv-stx3's SEAM-23 ruling of 8 November 2026). The anchor is a 10-year CA over its own stored key
//!   ([`ANCHOR_KEY`], created once), kept as DER in `<state-dir>/console-tls.der` for cards to pin and presented again
//!   while it is that key's. The leaf is a 30-day certificate over the `console.api` key, signed by the anchor
//!   ([`nv_stx_identity::cert::issue_console_tls_leaf`]) and kept in `console-tls-leaf.der`: served again at start
//!   while valid for [`REUSE_MARGIN_S`] more and naming every SAN, and renewed in process under the same anchor once
//!   less than [`RENEW_MARGIN_S`] is left ([`ConsoleLeaf`]), so the pin never changes on a renewal, a restart or a new
//!   `--name`. The anchor's notAfter, as its issuer returned it, is kept in `console-tls-anchor.meta` bound to the
//!   anchor's hash; an anchor with less than a leaf lifetime left, or no such record, is replaced at start (a pin
//!   change). A console that served the earlier self-signed leaf issues its anchor once on upgrade and logs that
//!   pinned cards must register again.
//! - `pin`: prints `ca_sha256 <hex>`, the SHA-256 of the anchor, which a card registers as `expected_trust.ca_sha256`,
//!   and the console's role as `role <production|pdk>` on stderr (stdout stays the one `ca_sha256` line scripts read).
//! - The role (WP-D3-29 task 1a, D329a-R1): `init --role` writes it once into the store identity (absent: `pdk`, as
//!   before); `serve` and `pin` read it from the store, so one store has one role for life. A production console
//!   serves no `/dev/v1` and delegates no `dev` group ([`api::role`]).
//! - `keys show` (offline, as the console user; [`custody::show`]): one line per console key, `<name> <alg>
//!   spki_sha256 <hex> custody ok`, `<name> absent` or `<name> custody refused: <why>`, then `distinct: yes`,
//!   `distinct: no (<a> = <b>)` or `distinct: unknown (custody refused)`. Read-only through the key store's custody
//!   checks; it creates no key and prints no private bytes or paths. Exit 78 on a refusal or a duplicate.
//!   `serve` refuses to start (78) when any two of the four console keys are the same key (SEAM-23 INV-CON-48).
//!
//! `init` and `serve` log one `nvstx.log.v1` line per event to stderr ([`log_sink`]); stdout carries only results.
//!
//! Exit codes (sysexits): 0 done, 64 usage, 65 the password refused by policy, 70 internal, 73 the store exists,
//! 74 I/O, 78 the store or key store is missing or damaged, a key's custody is refused, or two console keys are the
//! same key.
#![forbid(unsafe_code)]

mod api;
mod custody;
mod log_sink;
mod metrics;
mod release_keys;
mod store;

use std::io::{BufRead, Write};
use std::net::SocketAddr;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nv_stx_auth::local::{CredentialState, LoginName, PasswordPolicy, SecretBytes};
use nv_stx_identity::cert::{
    IssueTime, MGMT_LEAF_LIFETIME_S, MgmtSan, issue_console_tls_anchor, issue_console_tls_leaf,
};
use nv_stx_identity::keystore::{FileKeyStore, KeyStoreError, ServiceKeyStore};
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_identity::tls::console::console_chain_reusable;
use nv_stx_identity::tls::mgmt::KeyStoreTlsKey;
use nv_stx_net::tls::{NodeCertSource, ServerIdentity, console_server_config};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{ConsoleId, CredentialId, PrincipalId, RealmId};
use rustls::pki_types::CertificateDer;
use rustls::sign::CertifiedKey;

use crate::store::{
    Admin, ConsoleRole, ConsoleStore, ConsoleStoreError, Identity, ROLE_PDK, ROLE_PRODUCTION,
    role_name,
};

const EX_USAGE: u8 = 64;
const EX_DATAERR: u8 = 65;
const EX_SOFTWARE: u8 = 70;
const EX_CANTCREAT: u8 = 73;
const EX_IOERR: u8 = 74;
const EX_CONFIG: u8 = 78;

/// The key store's directory in the state directory.
const KEYS_DIR: &str = "keys";
/// The `console.api` TLS key's name in the key store.
const TLS_KEY: &str = "console-tls";
/// The console TLS anchor's key name (nv-stx3's SEAM-23 ruling of 8 November 2026): created once, a 0600 file beside
/// [`TLS_KEY`]. It only signs leaves.
pub(crate) const ANCHOR_KEY: &str = "console-tls-anchor";
/// The anchor certificate (DER) `serve` writes for clients to pin: `pin` prints its SHA-256, and `serve` presents it
/// after every leaf.
pub(crate) const TLS_CERT_FILE: &str = "console-tls.der";
/// The anchor's notAfter as its issuer returned it, bound to [`TLS_CERT_FILE`]: one line `<not_after_s> <sha256 hex of
/// the anchor DER>` (nv-stx7's ruling: the number comes from the code that signed the certificate, never a parser). A
/// line whose hash is not the stored anchor's is no record: `serve` then issues a new anchor.
pub(crate) const ANCHOR_META_FILE: &str = "console-tls-anchor.meta";
/// The served `console.api` leaf (DER), signed by the anchor over [`TLS_KEY`].
pub(crate) const LEAF_CERT_FILE: &str = "console-tls-leaf.der";
/// How long a stored leaf must still be valid for `serve` to present it again at start (one day).
pub(crate) const REUSE_MARGIN_S: u64 = 86_400;
/// The leaf is renewed in process, at start and while serving, once less than a third of its 30-day lifetime is left
/// (10 days), so a long-running console never serves an expired leaf (nv-stx3's ruling).
pub(crate) const RENEW_MARGIN_S: u64 = MGMT_LEAF_LIFETIME_S / 3;
/// How often `serve` checks whether the leaf is due for renewal.
const RENEW_CHECK_S: u64 = 3_600;

const USAGE: &str = "usage: nv-stx-console init --state-dir <dir> --admin <login> [--role production|pdk]  \
                     (password on stdin)\n       \
                     nv-stx-console serve --state-dir <dir> --listen <addr:port> [--name <host>] \
                     [--core-upgrade-reconnect-timeout-s <60-3600>]\n       \
                     nv-stx-console pin --state-dir <dir>\n       \
                     nv-stx-console keys show --state-dir <dir>\n       \
                     nv-stx-console --version";

/// A parsed command line.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    Init {
        state_dir: PathBuf,
        admin: String,
        /// The role byte (`--role`; absent: [`ROLE_PDK`]).
        role: u8,
    },
    Serve {
        state_dir: PathBuf,
        listen: SocketAddr,
        name: Option<String>,
        /// `core_upgrade.reconnect_timeout_s`, in 60-3 600.
        reconnect_timeout_s: u64,
    },
    Pin {
        state_dir: PathBuf,
    },
    KeysShow {
        state_dir: PathBuf,
    },
    Version,
}

fn parse(args: &[String]) -> Option<Command> {
    let flags = |rest: &[String]| -> Option<Vec<(String, String)>> {
        let mut out = Vec::new();
        let mut it = rest.iter();
        while let Some(k) = it.next() {
            let v = it.next()?;
            // each flag once
            if out.iter().any(|(n, _)| n == k) {
                return None;
            }
            out.push((k.clone(), v.clone()));
        }
        Some(out)
    };
    let get =
        |f: &[(String, String)], k: &str| f.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    match args.split_first() {
        Some((v, [])) if v == "--version" => Some(Command::Version),
        Some((c, rest)) if c == "init" => {
            let f = flags(rest)?;
            // D329a-R1: --role once, production or pdk; absent is pdk. Any other value is a usage error
            let role = match get(&f, "--role").as_deref() {
                None => ROLE_PDK,
                Some("production") => ROLE_PRODUCTION,
                Some("pdk") => ROLE_PDK,
                Some(_) => return None,
            };
            (f.len() == 2 + usize::from(get(&f, "--role").is_some())).then_some(())?;
            Some(Command::Init {
                state_dir: PathBuf::from(get(&f, "--state-dir")?),
                admin: get(&f, "--admin")?,
                role,
            })
        }
        Some((c, rest)) if c == "pin" => {
            let f = flags(rest)?;
            (f.len() == 1).then_some(())?;
            Some(Command::Pin {
                state_dir: PathBuf::from(get(&f, "--state-dir")?),
            })
        }
        Some((c, rest)) if c == "keys" => {
            let (sub, rest) = rest.split_first()?;
            (sub == "show").then_some(())?;
            let f = flags(rest)?;
            (f.len() == 1).then_some(())?;
            Some(Command::KeysShow {
                state_dir: PathBuf::from(get(&f, "--state-dir")?),
            })
        }
        Some((c, rest)) if c == "serve" => {
            let f = flags(rest)?;
            let name = get(&f, "--name");
            let timeout = get(&f, "--core-upgrade-reconnect-timeout-s");
            (f.len() == 2 + usize::from(name.is_some()) + usize::from(timeout.is_some()))
                .then_some(())?;
            // core_upgrade.reconnect_timeout_s (SEAM-23 §3.26): refused outside 60-3 600, never clamped; canonical
            // decimal only
            let reconnect_timeout_s = match timeout {
                None => api::rollout::upgrade::RECONNECT_TIMEOUT_DEFAULT_S,
                Some(t) => {
                    let canonical = !t.starts_with('0') && t.bytes().all(|b| b.is_ascii_digit());
                    canonical.then_some(())?;
                    api::rollout::upgrade::reconnect_timeout_s(t.parse().ok()?)?
                }
            };
            Some(Command::Serve {
                reconnect_timeout_s,
                state_dir: PathBuf::from(get(&f, "--state-dir")?),
                // the port is the origin's (`verification_uri`), so it is never 0
                listen: get(&f, "--listen")?
                    .parse()
                    .ok()
                    .filter(|a: &SocketAddr| a.port() != 0)?,
                name,
            })
        }
        _ => None,
    }
}

/// Why `init` or `serve` failed, with its exit code.
#[derive(Debug)]
pub(crate) struct Failure(u8, String);

fn store_failure(e: &ConsoleStoreError) -> Failure {
    let code = match e {
        ConsoleStoreError::Exists => EX_CANTCREAT,
        ConsoleStoreError::Io(io) if io.kind() == std::io::ErrorKind::NotFound => EX_CONFIG,
        ConsoleStoreError::Io(_) => EX_IOERR,
        ConsoleStoreError::Damaged(_) => EX_CONFIG,
        ConsoleStoreError::Encode => EX_SOFTWARE,
    };
    Failure(code, e.to_string())
}

fn key_failure(e: &KeyStoreError) -> Failure {
    Failure(EX_CONFIG, format!("console key store: {e}"))
}

/// `init` of a PDK console (no `--role`): [`init_with_role`] with [`ROLE_PDK`]. The tests' fixture; the binary calls
/// [`init_with_role`] with the parsed role.
#[cfg(test)]
pub(crate) fn init(
    state_dir: &Path,
    admin: &str,
    password: &[u8],
    policy: PasswordPolicy,
) -> Result<(ConsoleId, PrincipalId), Failure> {
    init_with_role(state_dir, admin, password, policy, ROLE_PDK)
}

/// `init`: the state directory, the key store with the TLS key, and the store with the first administrator and the
/// console role `role` ([`ROLE_PRODUCTION`] or [`ROLE_PDK`]; anything else is a usage error and creates nothing).
pub(crate) fn init_with_role(
    state_dir: &Path,
    admin: &str,
    password: &[u8],
    policy: PasswordPolicy,
    role: u8,
) -> Result<(ConsoleId, PrincipalId), Failure> {
    if !matches!(role, ROLE_PRODUCTION | ROLE_PDK) {
        return Err(Failure(EX_USAGE, "invalid --role".into()));
    }
    let login = LoginName::new(admin)
        .map_err(|_| Failure(EX_USAGE, "invalid --admin login name".into()))?;
    // the SEAM-14 §3.4 policy's length bounds; the value is never echoed
    let secret = SecretBytes::new_password(password).map_err(|_| {
        Failure(
            EX_DATAERR,
            "the password must be 15-256 bytes of UTF-8".into(),
        )
    })?;
    let verifier = policy
        .hash(&secret)
        .map_err(|_| Failure(EX_SOFTWARE, "the password could not be hashed".into()))?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(state_dir)
        .map_err(|e| Failure(EX_IOERR, format!("state directory: {}", e.kind())))?;
    // never over an existing console: checked before the key store is created
    if state_dir.join(store::JOURNAL_FILE).exists() {
        return Err(store_failure(&ConsoleStoreError::Exists));
    }
    let keys = FileKeyStore::create(state_dir.join(KEYS_DIR)).map_err(|e| key_failure(&e))?;
    keys.generate(TLS_KEY).map_err(|e| key_failure(&e))?;
    // WP-D0-09 PR 3a: the device-management CA key and the separate desired-state key (SEAM-23 INV-CON-48)
    api::issuer::create_keys(&keys).map_err(|e| key_failure(&e))?;
    let mut e = api::entropy();
    let mint = || Failure(EX_SOFTWARE, "the CSPRNG failed".into());
    let console_id = ConsoleId::generate(&mut e).map_err(|_| mint())?;
    let realm = RealmId::generate(&mut e).map_err(|_| mint())?;
    let principal_id = PrincipalId::generate(&mut e).map_err(|_| mint())?;
    let credential_id = CredentialId::generate(&mut e).map_err(|_| mint())?;
    ConsoleStore::create(
        state_dir,
        Identity {
            role,
            console_id,
            realm,
        },
        Admin {
            principal_id,
            login,
            credential_id,
            verifier,
            generation: CredentialGeneration::FIRST,
            must_change: false,
            state: CredentialState::Active,
            role: ConsoleRole::Admin,
        },
    )
    .map_err(|e| store_failure(&e))?;
    tracing::info!(
        f.console_id = %console_id.to_text(),
        f.principal_id = %principal_id.to_text(),
        f.console_role = role_name(role),
        "console initialised with its first administrator"
    );
    Ok((console_id, principal_id))
}

/// What a `console.api` leaf is issued from: the key store, the leaf key, the console, the SANs and the anchor.
struct LeafSpec {
    keys: Arc<dyn ServiceKeyStore + Send + Sync>,
    key: Arc<dyn rustls::sign::SigningKey>,
    console_id: ConsoleId,
    sans: Vec<MgmtSan>,
    anchor: CertificateDer<'static>,
    /// The anchor's notAfter, Unix seconds.
    anchor_not_after: u64,
    leaf_file: PathBuf,
}

impl LeafSpec {
    /// `[leaf, anchor]` over the leaf key, when `leaf` is that key's.
    fn certified(&self, leaf: &[u8]) -> Option<Arc<CertifiedKey>> {
        let ck = CertifiedKey::new(
            vec![leaf.to_vec().into(), self.anchor.clone()],
            Arc::clone(&self.key),
        );
        ck.keys_match().ok().map(|()| Arc::new(ck))
    }

    /// A new leaf at `now_s` under the anchor, written to the leaf file, and its `[leaf, anchor]`.
    fn issue(&self, now_s: u64) -> Result<(Vec<u8>, Arc<CertifiedKey>), Failure> {
        let tls_err = |what: &str| Failure(EX_SOFTWARE, format!("console.api TLS: {what}"));
        let c = issue_console_tls_leaf(
            self.keys.as_ref(),
            ANCHOR_KEY,
            TLS_KEY,
            &self.console_id,
            &self.sans,
            IssueTime(now_s),
        )
        .map_err(|_| tls_err("the leaf could not be issued"))?;
        let der = c.cert.as_ref().to_vec();
        if !console_chain_reusable(
            &der,
            &self.anchor,
            self.anchor_not_after,
            &self.sans,
            now_s,
            0,
        ) {
            return Err(tls_err("the new leaf does not verify to the anchor"));
        }
        let ck = self
            .certified(&der)
            .ok_or_else(|| tls_err("the leaf is not the stored key's"))?;
        write_atomic(&self.leaf_file, &der)?;
        tracing::info!(
            f.not_after = c.not_after,
            "console.api issued a new leaf under its anchor (the pin is unchanged)"
        );
        Ok((der, ck))
    }
}

/// The `console.api` certificate `serve` presents: `[leaf, anchor]`, renewed in process under the anchor
/// ([`ConsoleLeaf::renew_if_due`]) and picked up by the next handshake through the cert resolver, with no restart.
pub(crate) struct ConsoleLeaf {
    spec: LeafSpec,
    current: RwLock<(Vec<u8>, Arc<CertifiedKey>)>,
}

impl std::fmt::Debug for ConsoleLeaf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsoleLeaf").finish_non_exhaustive()
    }
}

impl NodeCertSource for ConsoleLeaf {
    fn current(&self) -> Option<Arc<CertifiedKey>> {
        self.current.read().ok().map(|c| Arc::clone(&c.1))
    }
}

impl ConsoleLeaf {
    /// Serves the stored leaf `stored` again when it verifies to the anchor, names every SAN, is valid for
    /// [`REUSE_MARGIN_S`] more and is the leaf key's; otherwise issues one. Then renews it if it is already due.
    fn start(spec: LeafSpec, stored: Option<Vec<u8>>, now_s: u64) -> Result<Self, Failure> {
        let reused = stored.and_then(|der| {
            console_chain_reusable(
                &der,
                &spec.anchor,
                spec.anchor_not_after,
                &spec.sans,
                now_s,
                REUSE_MARGIN_S,
            )
            .then(|| spec.certified(&der).map(|ck| (der, ck)))
            .flatten()
        });
        let current = match reused {
            Some(c) => c,
            None => spec.issue(now_s)?,
        };
        let leaf = Self {
            spec,
            current: RwLock::new(current),
        };
        leaf.renew_if_due(now_s)?;
        Ok(leaf)
    }

    /// Renews the leaf when, at `now_s`, it has less than [`RENEW_MARGIN_S`] left (or no longer verifies to the
    /// anchor for every SAN): a new leaf under the same anchor and key, swapped in for the next handshake. Whether it
    /// renewed.
    pub(crate) fn renew_if_due(&self, now_s: u64) -> Result<bool, Failure> {
        let poisoned = || Failure(EX_SOFTWARE, "the console.api leaf lock is poisoned".into());
        let due = {
            let cur = self.current.read().map_err(|_| poisoned())?;
            !console_chain_reusable(
                &cur.0,
                &self.spec.anchor,
                self.spec.anchor_not_after,
                &self.spec.sans,
                now_s,
                RENEW_MARGIN_S,
            )
        };
        if !due {
            return Ok(false);
        }
        // the anchor itself ends within the margin: a new leaf under it would not help, and only a restart issues a
        // new anchor (a pin change; `serve` reuses an anchor only with a leaf lifetime left)
        if now_s.saturating_add(RENEW_MARGIN_S) > self.spec.anchor_not_after {
            return Err(Failure(
                EX_CONFIG,
                "the console.api TLS anchor ends within the renewal margin: restart serve to issue a new anchor \
                 (cards register again with the new pin)"
                    .into(),
            ));
        }
        let next = self.spec.issue(now_s)?;
        *self.current.write().map_err(|_| poisoned())? = next;
        Ok(true)
    }
}

/// Writes `bytes` to `path` through a temporary file and a rename: replaced atomically, never half-written.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), Failure> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    std::fs::write(&tmp, bytes)
        .and_then(|()| std::fs::rename(&tmp, path))
        .map_err(|e| Failure(EX_IOERR, format!("certificate file: {}", e.kind())))
}

/// The stored anchor `serve` presents again, with its notAfter: [`TLS_CERT_FILE`] when it is a certificate over the anchor
/// key's public key `anchor_spki` ([`is_anchor`]), [`ANCHOR_META_FILE`] names its hash, and it is valid for a whole leaf
/// lifetime more at `now_s`. `None` otherwise: `serve` issues a new anchor (the pin changes).
fn stored_anchor(
    state_dir: &Path,
    anchor_spki: &[u8],
    now_s: u64,
) -> Result<Option<(Vec<u8>, u64)>, Failure> {
    let (Some(der), Some(meta)) = (
        read_optional(&state_dir.join(TLS_CERT_FILE))?,
        read_optional(&state_dir.join(ANCHOR_META_FILE))?,
    ) else {
        return Ok(None);
    };
    let not_after = std::str::from_utf8(&meta)
        .ok()
        .and_then(|m| {
            let (n, h) = m.trim_end().split_once(' ')?;
            (h == hex_sha256(&der)).then_some(n.parse::<u64>().ok()?)
        })
        .filter(|n| now_s.saturating_add(MGMT_LEAF_LIFETIME_S) <= *n);
    Ok(not_after
        .filter(|_| is_anchor(&der, anchor_spki))
        .map(|n| (der, n)))
}

/// SHA-256 of `b`, 64 lowercase hex characters.
fn hex_sha256(b: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b)
        .as_ref()
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// Whether `der` is a certificate over the anchor key's public key `anchor_spki`: the stored anchor `serve` presents
/// again. An earlier console's self-signed leaf (over [`TLS_KEY`]) is not, so it is replaced once (the migration:
/// cards pinned to it register again).
fn is_anchor(der: &[u8], anchor_spki: &[u8]) -> bool {
    let want = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, anchor_spki);
    leaf_spki_sha256(der).is_some_and(|got| got.as_slice() == want.as_ref())
}

/// The system clock as (seconds, milliseconds): the leaf's validity and the sessions' displayed times only. The console
/// has no SEAM-06 trusted time yet; a wrong clock can only make clients refuse the leaf, never accept a wrong one, and
/// session expiry runs on the monotonic clock.
fn now_unix() -> (u64, u64) {
    #[allow(
        clippy::disallowed_methods,
        reason = "WP-D0-10 slice 1: the console.api leaf's notBefore and display times; no SEAM-06 trusted time in the console yet"
    )]
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (
        d.as_secs(),
        u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
    )
}

/// `--name` as a certificate SAN and the console's public name (SEAM-23 §3.1): an IP address, or a DNS name of
/// lowercase LDH labels (1-63 bytes each, at most 253 in all, no leading or trailing `-`). `None` otherwise.
pub(crate) fn public_name(name: &str, port: u16) -> Option<(MgmtSan, api::PublicName)> {
    let (san, host) = if let Ok(ip) = name.parse::<std::net::IpAddr>() {
        let host = if ip.is_ipv6() {
            format!("[{ip}]")
        } else {
            ip.to_string()
        };
        (MgmtSan::Ip(ip), host)
    } else {
        let label = |l: &str| {
            (1..=63).contains(&l.len())
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        };
        if name.len() > 253 || !name.split('.').all(label) {
            return None;
        }
        (MgmtSan::Dns(name.to_owned()), name.to_owned())
    };
    let identity = match &san {
        MgmtSan::Ip(ip) => ip.to_string(),
        MgmtSan::Dns(d) => d.clone(),
    };
    let origin = format!("https://{host}:{port}");
    Some((san, api::PublicName { identity, origin }))
}

/// Everything `serve` needs before it binds: the console and the TLS configuration. Writes the anchor to pin. The
/// tests' entry; `serve` uses [`prepare_serving`], which also returns the leaf it renews.
#[cfg(test)]
pub(crate) fn prepare(
    state_dir: &Path,
    listen: SocketAddr,
    name: Option<&str>,
    policy: PasswordPolicy,
) -> Result<(Arc<api::Console>, Arc<rustls::ServerConfig>), Failure> {
    prepare_serving(state_dir, listen, name, policy).map(|(console, cfg, _)| (console, cfg))
}

/// What `serve` runs: the console, the TLS configuration and the leaf it renews.
pub(crate) type Serving = (
    Arc<api::Console>,
    Arc<rustls::ServerConfig>,
    Arc<ConsoleLeaf>,
);

/// [`prepare`], and the served leaf, which `serve` renews in process ([`ConsoleLeaf::renew_if_due`]).
pub(crate) fn prepare_serving(
    state_dir: &Path,
    listen: SocketAddr,
    name: Option<&str>,
    policy: PasswordPolicy,
) -> Result<Serving, Failure> {
    let (name_san, public) = public_name(name.unwrap_or("localhost"), listen.port())
        .ok_or_else(|| Failure(EX_USAGE, "--name is not a DNS name or an IP address".into()))?;
    let store = ConsoleStore::open(state_dir).map_err(|e| store_failure(&e))?;
    let keys: Arc<dyn ServiceKeyStore + Send + Sync> =
        Arc::new(FileKeyStore::open(state_dir.join(KEYS_DIR)).map_err(|e| key_failure(&e))?);
    let (now_s, now_ms) = now_unix();
    let mut sans = vec![MgmtSan::Dns("localhost".to_owned())];
    if !listen.ip().is_unspecified() {
        sans.push(MgmtSan::Ip(listen.ip()));
    }
    if !sans.contains(&name_san) {
        sans.push(name_san);
    }
    let tls_err = |what: &str| Failure(EX_SOFTWARE, format!("console.api TLS: {what}"));
    let key = KeyStoreTlsKey::new(Arc::clone(&keys), TLS_KEY).map_err(|e| key_failure(&e))?;
    let key: Arc<dyn rustls::sign::SigningKey> = Arc::new(key);
    let console_id = store.identity().console_id;
    // nv-stx3's SEAM-23 ruling of 8 November 2026: cards pin the anchor, a CA over its own key created once; the
    // stored anchor is presented again while it is that key's, so leaf renewals never change the pin
    let anchor_spki = match keys.public_key_spki(ANCHOR_KEY) {
        Ok(spki) => spki,
        Err(KeyStoreError::NotFound) => keys.generate(ANCHOR_KEY).map_err(|e| key_failure(&e))?,
        Err(e) => return Err(key_failure(&e)),
    };
    // WP-D0-09 PR 3a: the device-management CA certificate over its stored key. A missing key is created only while
    // no registered device holds a credential chain; with one, serve refuses (exit 78) and never re-creates it
    // a store refused by its poison marker replayed nothing, so it cannot say no device is bound: count it as bound,
    // which never re-creates a missing key
    let bound = store.refused()
        || store
            .read(|e| {
                e.devices
                    .iter()
                    .any(|d| !d.credential_chain_der_hex.is_empty())
            })
            .map_err(|_| Failure(EX_SOFTWARE, "the console store's lock is poisoned".into()))?;
    let issuer = api::issuer::Issuer::open(
        Arc::clone(&keys),
        store.identity().console_id,
        now_s,
        bound,
    )
    .map_err(|e| match e {
        api::issuer::OpenError::Missing(key) => {
            let dir = state_dir.join(KEYS_DIR);
            tracing::error!(
                f.key = key,
                f.path = %dir.display(),
                "console: a key is missing while registered devices hold credentials under it; refusing to serve \
                 (re-creating it would break every bound card)"
            );
            Failure(
                EX_CONFIG,
                format!(
                    "console key store: the {key} key is missing from {} while registered devices hold credentials \
                     under it; refusing to serve (it is never re-created over bound devices)",
                    dir.display()
                ),
            )
        }
        api::issuer::OpenError::Other(why) => {
            tracing::error!(f.reason = %why, "console: the device-management issuer refused; refusing to serve");
            Failure(EX_CONFIG, format!("console key store: {why}"))
        }
    })?;
    // D329k-K1: every console key now exists; refuse an equal pair before any certificate is issued or written
    custody::require_distinct(keys.as_ref())?;
    let (anchor, anchor_not_after) = match stored_anchor(state_dir, &anchor_spki, now_s)? {
        Some(a) => a,
        None => {
            let a =
                issue_console_tls_anchor(keys.as_ref(), ANCHOR_KEY, &console_id, IssueTime(now_s))
                    .map_err(|_| tls_err("the anchor could not be issued"))?;
            // the certificate first, then the record naming its hash: a crash between them leaves no record of the
            // new anchor, so the next start issues another rather than trust a stale date
            write_atomic(&state_dir.join(TLS_CERT_FILE), a.cert.as_ref())?;
            write_atomic(
                &state_dir.join(ANCHOR_META_FILE),
                format!("{} {}\n", a.not_after, hex_sha256(a.cert.as_ref())).as_bytes(),
            )?;
            tracing::warn!(
                f.not_after = a.not_after,
                "console.api issued a new TLS anchor: cards pinned to an earlier certificate must register again \
                 with the new pin (nv-stx-console pin)"
            );
            (a.cert.as_ref().to_vec(), a.not_after)
        }
    };
    let leaf_file = state_dir.join(LEAF_CERT_FILE);
    let stored_leaf = read_optional(&leaf_file)?;
    let leaf = Arc::new(ConsoleLeaf::start(
        LeafSpec {
            keys: Arc::clone(&keys),
            key,
            console_id,
            sans,
            anchor: anchor.into(),
            anchor_not_after,
            leaf_file,
        },
        stored_leaf,
        now_s,
    )?);
    // SEAM-23 INV-CON-48: no console key may be a release key; their points are taken once, here, for this check and
    // every PUT /v1/system/trust (K9, K10)
    let mut points: release_keys::ConsolePoints = [("", [0; 65]); 4];
    let names = [
        TLS_KEY,
        ANCHOR_KEY,
        api::issuer::DEVICE_CA_KEY,
        api::issuer::DESIRED_STATE_KEY,
    ];
    for (slot, name) in points.iter_mut().zip(names) {
        let spki = keys.public_key_spki(name).map_err(|e| key_failure(&e))?;
        let point = release_keys::p256_point(&spki).ok_or_else(|| {
            Failure(
                EX_CONFIG,
                format!("console key store: the {name} key is not an uncompressed ECDSA P-256 key"),
            )
        })?;
        *slot = (name, point);
    }
    // a store refused by its poison marker replayed no policy and serves no trust route (503), so there is nothing to
    // check until a reboot replays it; the process stays up
    let stored = if store.refused() {
        None
    } else {
        store
            .trust()
            .map_err(|_| Failure(EX_SOFTWARE, "the console store's lock is poisoned".into()))?
    };
    if let Some((name, key_id)) = stored
        .as_ref()
        .and_then(|t| release_keys::first_release_collision(&points, &t.policy))
    {
        tracing::error!(
            f.key = name,
            f.key_id = %key_id,
            "console: the stored trust policy lists a console key as a release-signing key; refusing to serve"
        );
        return Err(Failure(
            EX_CONFIG,
            format!(
                "console trust policy: trust key {key_id} is the console's own {name} key, which can never sign \
                 releases (SEAM-23 INV-CON-48); refusing to serve"
            ),
        ));
    }
    // S1.9 C1b-1 (SEAM-23 §3.8, owner ruling R-C4): ALPN h2 (the card channel) and http/1.1 (everything else), and an
    // OPTIONAL client certificate verified under the device-management CA's subject and key
    let clients = api::channel::client_verifier(issuer.ca_cert()).map_err(|why| tls_err(&why))?;
    let source: Arc<dyn NodeCertSource> = leaf.clone();
    let cfg = console_server_config(ServerIdentity::Node(source), clients)
        .map_err(|_| tls_err("the tls.console configuration was refused"))?;
    let packages = api::packages::Packages::open(state_dir, &store)
        .map_err(|e| Failure(EX_CONFIG, format!("console package cache: {e}")))?;
    let console = api::Console::new(
        store,
        policy,
        now_ms,
        public,
        issuer,
        packages,
        state_dir.to_path_buf(),
        points,
    )
    .ok_or_else(|| {
        Failure(
            EX_SOFTWARE,
            "the CSPRNG or the login verifier failed".into(),
        )
    })?;
    Ok((Arc::new(console), Arc::new(cfg), leaf))
}

/// The bytes of `path`, or `None` when it does not exist.
fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, Failure> {
    match std::fs::read(path) {
        Ok(der) => Ok(Some(der)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Failure(EX_IOERR, format!("certificate file: {}", e.kind()))),
    }
}

/// `pin`: the `ca_sha256` a card registers with (`expected_trust.ca_sha256`, SEAM-23 §3.4.1): the SHA-256 of the
/// console's TLS anchor `serve` wrote to `<state-dir>/console-tls.der`, as 64 lowercase hex characters. Leaf renewals
/// and `--name` or `--listen` changes keep it (nv-stx3's SEAM-23 ruling of 8 November 2026).
///
/// Also whether the next `serve` presents that anchor again ([`stored_anchor`]): `false` when the file is not a
/// certificate over the anchor key (an earlier console's self-signed leaf, or no anchor key yet), has no record of its
/// notAfter, or ends within a leaf lifetime, so `serve` would issue a new anchor and the pin would change (main warns
/// on stderr).
pub(crate) fn pin(state_dir: &Path) -> Result<(String, bool), Failure> {
    let der = std::fs::read(state_dir.join(TLS_CERT_FILE)).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Failure(
            EX_CONFIG,
            "no console.api certificate yet: run serve once first".into(),
        ),
        k => Failure(EX_IOERR, format!("certificate file: {k}")),
    })?;
    let keys = FileKeyStore::open(state_dir.join(KEYS_DIR)).map_err(|e| key_failure(&e))?;
    let reused = match keys.public_key_spki(ANCHOR_KEY) {
        Ok(spki) => stored_anchor(state_dir, &spki, now_unix().0)?.is_some_and(|(a, _)| a == der),
        Err(KeyStoreError::NotFound) => false,
        Err(e) => return Err(key_failure(&e)),
    };
    Ok((hex_sha256(&der), reused))
}

/// The console's role as `pin` shows it (D329a-R7): the store identity's `console_role` name, `production` or `pdk`.
pub(crate) fn pin_role(state_dir: &Path) -> Result<&'static str, Failure> {
    let store = ConsoleStore::open(state_dir).map_err(|e| store_failure(&e))?;
    Ok(role_name(store.identity().role))
}

fn serve(
    state_dir: &Path,
    listen: SocketAddr,
    name: Option<&str>,
    reconnect_timeout_s: u64,
) -> Result<(), Failure> {
    log_sink::install();
    let (console, cfg, leaf) = prepare_serving(state_dir, listen, name, PasswordPolicy::DEFAULT)?;
    if !console.set_reconnect_timeout_s(reconnect_timeout_s) {
        return Err(Failure(
            EX_USAGE,
            "core_upgrade.reconnect_timeout_s must be 60-3600".into(),
        ));
    }
    let rt = nv_stx_runtime::service::build_runtime(&nv_stx_runtime::service::RuntimeSpec::new(
        "nv-stx-console",
    ))
    .map_err(|_| Failure(EX_SOFTWARE, "the runtime could not be built".into()))?;
    // console.pdk.local (SEAM-12 0x0051, WP-D1-01 T7): a pdk console refuses to start without it
    if console.role() == ROLE_PDK {
        let local = api::local::bind(state_dir)
            .map_err(|e| Failure(EX_IOERR, format!("console.pdk.local not bound: {e}")))?;
        let (c, handle) = (Arc::clone(&console), rt.handle().clone());
        std::thread::Builder::new()
            .name("console.pdk.local".into())
            .spawn(move || api::local::serve(&local, &c, &handle))
            .map_err(|_| {
                Failure(
                    EX_SOFTWARE,
                    "the local listener thread could not start".into(),
                )
            })?;
        tracing::info!(f.socket = api::local::SOCKET, "console.pdk.local serving");
    }
    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind(listen)
            .await
            .map_err(|e| Failure(EX_IOERR, format!("console.api bind {listen}: {}", e.kind())))?;
        tracing::info!(f.listen = %listen, "console.api serving (tls.console)");
        // nv-stx3's ruling: the leaf renews in process before a third of its lifetime is left
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(RENEW_CHECK_S));
            loop {
                tick.tick().await;
                if let Err(Failure(_, why)) = leaf.renew_if_due(now_unix().0) {
                    tracing::error!(f.reason = %why, "console.api leaf renewal failed; retrying at the next check");
                }
            }
        });
        api::serve(listener, tokio_rustls::TlsAcceptor::from(cfg), console).await;
        Ok(())
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    let Some(cmd) = parse(&args) else {
        let _ = writeln!(stderr, "{USAGE}");
        return ExitCode::from(EX_USAGE);
    };
    let result = match cmd {
        Command::Version => {
            let _ = writeln!(stdout, "nv-stx-console {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::Init {
            state_dir,
            admin,
            role,
        } => {
            // here rather than in `init`, which the tests call
            log_sink::install();
            let mut line = String::new();
            match std::io::stdin().lock().read_line(&mut line) {
                Ok(_) => {
                    let password = line.strip_suffix('\n').unwrap_or(&line);
                    let password = password.strip_suffix('\r').unwrap_or(password);
                    init_with_role(
                        &state_dir,
                        &admin,
                        password.as_bytes(),
                        PasswordPolicy::DEFAULT,
                        role,
                    )
                    .map(|(console, principal)| {
                        let _ = writeln!(stdout, "console_id {}", console.to_text());
                        let _ = writeln!(stdout, "admin {}", principal.to_text());
                    })
                }
                Err(e) => Err(Failure(EX_IOERR, format!("stdin: {}", e.kind()))),
            }
        }
        Command::Serve {
            state_dir,
            listen,
            name,
            reconnect_timeout_s,
        } => serve(&state_dir, listen, name.as_deref(), reconnect_timeout_s),
        Command::Pin { state_dir } => pin(&state_dir)
            .and_then(|(p, reused)| Ok((p, reused, pin_role(&state_dir)?)))
            .map(|(p, reused, role)| {
            let _ = writeln!(stdout, "ca_sha256 {p}");
            let _ = writeln!(stderr, "role {role}");
            if !reused {
                let _ = writeln!(
                    stderr,
                    "nv-stx-console: warning: the next serve issues a new certificate (this one expires within a \
                     day, is not valid now or is not the console's key), so this pin will change: run serve, then \
                     pin again"
                );
            }
        }),
        Command::KeysShow { state_dir } => {
            let (report, verdict) = custody::show(&state_dir);
            let _ = write!(stdout, "{report}");
            verdict
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure(code, msg)) => {
            let _ = writeln!(stderr, "nv-stx-console: {msg}");
            ExitCode::from(code)
        }
    }
}

#[cfg(test)]
mod tests;
