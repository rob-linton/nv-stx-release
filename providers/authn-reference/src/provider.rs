//! The process's side of `nvpv/1` (SEAM-16 §3.19.5) for the family `nv-stx.authn.v1` (SEAM-14 §3.6): its environment,
//! its key file, and the accept loop over [`nv_stx_provider_sdk::nvpv::serve`]. CP-023's provider is the pattern.
//!
//! The mechanism's state outlives each session, so a transaction begun on one session cannot be answered twice on the
//! next. Every refusal of the configuration is exit 78 naming the variable, never its value.

use std::collections::BTreeMap;
use std::fmt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nv_stx_auth::provider::AUTHN_FAMILY;
use nv_stx_provider_sdk::nvpv::{self, ProviderHello, ServeEnd};

use crate::mechanism::Mechanism;

/// The admitted release digest, 64 lowercase hex characters, which the agent writes through the unit.
pub const ENV_RELEASE_DIGEST: &str = "NVSTX_PROVIDER_RELEASE_DIGEST";
/// The agent's uid, decimal: the only account whose sessions are served (`SO_PEERCRED`).
pub const ENV_HOST_UID: &str = "NVSTX_PROVIDER_HOST_UID";
/// The issuer this provider answers as (1-1024 visible ASCII bytes).
pub const ENV_ISSUER: &str = "NVSTX_AUTHN_REF_ISSUER";
/// The path of the subjects' Ed25519 public keys ([`parse_keys`]).
pub const ENV_KEYS: &str = "NVSTX_AUTHN_REF_KEYS";
/// The `FileDescriptorName=` of the provider's `nvpv/1` socket.
pub const FD_NAME: &str = "nvpv";
/// sysexits(3) `EX_CONFIG`: every configuration refusal (SEAM-19 §3.5: 78 is never restarted).
pub const EX_CONFIG: u8 = 78;
/// The largest key file.
pub const MAX_KEYS_FILE: u64 = 256 * 1024;
/// The most subjects.
pub const MAX_SUBJECTS: usize = 1024;

/// A refused configuration: the variable and what is wrong. It never carries the value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvError {
    /// The variable's name.
    pub variable: &'static str,
    /// What is wrong.
    pub reason: &'static str,
}

impl fmt::Display for EnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.variable, self.reason)
    }
}

impl std::error::Error for EnvError {}

const fn env_err(variable: &'static str, reason: &'static str) -> EnvError {
    EnvError { variable, reason }
}

/// What the provider serves with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderConfig {
    /// The admitted release digest it announces in `HELLO`.
    pub release_digest: [u8; 32],
    /// The agent's uid.
    pub host_uid: u32,
    /// The issuer.
    pub issuer: Vec<u8>,
    /// Each subject's Ed25519 public key.
    pub keys: BTreeMap<Vec<u8>, [u8; 32]>,
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (o, &[h, l]) in out.iter_mut().zip(b.as_chunks::<2>().0) {
        *o = (hex_nibble(h)? << 4) | hex_nibble(l)?;
    }
    Some(out)
}

/// The key file: one `<subject> <64 lowercase hex Ed25519 public key>` per line; empty lines and lines starting with
/// `#` are skipped. A subject is 1-255 bytes of `[A-Za-z0-9._@-]`. At most [`MAX_SUBJECTS`]; a repeated subject, any
/// other shape, or an empty file is refused.
///
/// # Errors
/// [`EnvError`] naming [`ENV_KEYS`].
pub fn parse_keys(text: &str) -> Result<BTreeMap<Vec<u8>, [u8; 32]>, EnvError> {
    let mut keys = BTreeMap::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (subject, key) = line
            .split_once(' ')
            .ok_or_else(|| env_err(ENV_KEYS, "a line is not `<subject> <key>`"))?;
        let subject_ok = !subject.is_empty()
            && subject.len() <= 255
            && subject
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'@' | b'-'));
        if !subject_ok {
            return Err(env_err(
                ENV_KEYS,
                "a subject is not 1-255 of [A-Za-z0-9._@-]",
            ));
        }
        let key = hex32(key)
            .ok_or_else(|| env_err(ENV_KEYS, "a key is not 64 lowercase hex characters"))?;
        if keys.insert(subject.as_bytes().to_vec(), key).is_some() {
            return Err(env_err(ENV_KEYS, "a subject is listed twice"));
        }
        if keys.len() > MAX_SUBJECTS {
            return Err(env_err(ENV_KEYS, "more than 1024 subjects"));
        }
    }
    if keys.is_empty() {
        return Err(env_err(ENV_KEYS, "lists no subject"));
    }
    Ok(keys)
}

impl ProviderConfig {
    /// Reads the environment through `get` and the key file through `read` (the process's in `main`).
    ///
    /// # Errors
    /// [`EnvError`] naming the variable.
    pub fn from_env(
        get: impl Fn(&str) -> Option<String>,
        read: impl Fn(&Path) -> Option<String>,
    ) -> Result<Self, EnvError> {
        let digest =
            get(ENV_RELEASE_DIGEST).ok_or_else(|| env_err(ENV_RELEASE_DIGEST, "is not set"))?;
        let release_digest = hex32(&digest)
            .filter(|d| *d != [0u8; 32])
            .ok_or_else(|| env_err(ENV_RELEASE_DIGEST, "must be 64 lowercase hex, not all zero"))?;
        let uid = get(ENV_HOST_UID).ok_or_else(|| env_err(ENV_HOST_UID, "is not set"))?;
        let host_uid = Some(uid.as_str())
            .filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or_else(|| env_err(ENV_HOST_UID, "must be a decimal u32"))?;
        let issuer = get(ENV_ISSUER).ok_or_else(|| env_err(ENV_ISSUER, "is not set"))?;
        if issuer.is_empty() || issuer.len() > 1024 || !issuer.bytes().all(|c| c.is_ascii_graphic())
        {
            return Err(env_err(ENV_ISSUER, "must be 1-1024 visible ASCII bytes"));
        }
        let path = get(ENV_KEYS).ok_or_else(|| env_err(ENV_KEYS, "is not set"))?;
        let text = read(Path::new(&path)).ok_or_else(|| env_err(ENV_KEYS, "cannot be read"))?;
        Ok(Self {
            release_digest,
            host_uid,
            issuer: issuer.into_bytes(),
            keys: parse_keys(&text)?,
        })
    }

    /// The `HELLO` this configuration announces: the one family and the release digest.
    #[must_use]
    pub fn hello(&self) -> ProviderHello {
        ProviderHello {
            release_digest: self.release_digest,
            families: vec![(AUTHN_FAMILY.0.to_owned(), AUTHN_FAMILY.1, AUTHN_FAMILY.2)],
            service_identity_ref: String::new(),
        }
    }

    /// The mechanism this configuration answers with.
    #[must_use]
    pub fn mechanism(&self) -> Mechanism {
        Mechanism::new(self.issuer.clone(), self.keys.clone())
    }
}

/// Reads the key file: a regular file of at most [`MAX_KEYS_FILE`] bytes, UTF-8.
#[must_use]
pub fn read_keys_file(path: &Path) -> Option<String> {
    use std::io::Read as _;
    let m = std::fs::symlink_metadata(path).ok()?;
    if !m.file_type().is_file() || m.len() > MAX_KEYS_FILE {
        return None;
    }
    let mut s = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_KEYS_FILE + 1)
        .read_to_string(&mut s)
        .ok()?;
    (s.len() as u64 <= MAX_KEYS_FILE).then_some(s)
}

/// Serves `nvpv/1` sessions on `listener`, one at a time, until `stop` is set, over one [`Mechanism`].
pub fn serve_listener(listener: &UnixListener, cfg: &ProviderConfig, stop: &AtomicBool) -> u64 {
    let mut mech = cfg.mechanism();
    let mut sessions = 0u64;
    while !stop.load(Ordering::SeqCst) {
        let mut stream = match listener.accept() {
            Ok((s, _)) => s,
            Err(e) => {
                tracing::warn!(provider = "authn-reference", error = %e, "nvpv/1: accept failed");
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if stop.load(Ordering::SeqCst) {
            break;
        }
        sessions = sessions.saturating_add(1);
        serve_one(&mut stream, cfg, &mut mech);
    }
    sessions
}

/// Serves one session on `stream` with `mech`.
pub fn serve_one(stream: &mut UnixStream, cfg: &ProviderConfig, mech: &mut Mechanism) {
    // SEAM-16 INV-EXT-85: serve reads SO_PEERCRED only in the initial pid namespace and refuses another account
    match nvpv::serve(stream, &cfg.hello(), Some(cfg.host_uid), |f, m, b| {
        mech.handle(f, m, b)
    }) {
        Ok(end) => {
            let end = match end {
                ServeEnd::Shutdown => "shutdown",
                ServeEnd::HostClosed => "host_closed",
                ServeEnd::HostError(_) => "host_error",
            };
            tracing::info!(provider = "authn-reference", end, "nvpv/1 session ended");
        }
        Err(e) => {
            tracing::warn!(provider = "authn-reference", error = ?e, "nvpv/1 session refused");
        }
    }
}
