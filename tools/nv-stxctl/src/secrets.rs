//! Secret sources and the secret-output channel (S2.19 slice 2; plan `PLANS/implementation/notes/S2.19-agent-cli.md`
//! §2 rule 6, D3: SEAM-17 wins, INV-MGT-37).
//!
//! - **`--<secret>-ssm <parameter-name>`** ([`SsmRef`], [`fetch`]): on the operator host only. The name is not a
//!   secret, so it may be on argv. nv-stxctl runs the profile's `ssm_helper` (an absolute path; the operator host's
//!   `ssm-secrets.py`) as `<helper> get <name> --out -`, the helper's piping form, with stdin closed and its stderr
//!   discarded. The value comes back only over the child's stdout pipe, into a wiped buffer; it is never on argv and
//!   never in any environment, nv-stxctl's or the child's. A helper failure is exit 2 with nothing sent, and the
//!   message names the parameter, never a value. A card-side profile has no `ssm_helper`, and the local verbs refuse
//!   the flag always, so it is refused on the card before anything is sent.
//! - **The flags** ([`SecretSource`], [`source`]): each takes exactly one of its two sources, and both given is a usage
//!   error. `--password-ssm` (`login --username`, `accounts create`), `--token-ssm` (the session token of every node,
//!   cluster and console verb but `login` and `logout`, which write and remove the token file), `--key-ssm` (`login
//!   --subject`'s PEM PKCS#8 Ed25519 key, the text the key file holds), and the S3 verbs' `--credentials-ssm` (the
//!   `access_key_id=`/`secret_access_key=` lines the credentials file holds) and `--lock-token-ssm` (the writer lock
//!   token). The S3 verbs take no profile, so their helper is the `default_profile`'s `ssm_helper`.
//! - **`--secret-out <path>`** ([`SecretOut`]): a command that would print a secret (`node claim-info`) writes it to a
//!   new file instead, never to stdout and never into the agent envelope. The file is created mode 0600 with
//!   `O_CREAT|O_EXCL` before anything is sent, so an existing path (a symlink included) is refused with
//!   nothing sent, and the secret is never lost to a write that fails after the server renewed it.
//! - No secret is ever read from the environment.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::remote::login::Wiped;

/// The longest secret the helper may print (4 KiB, a trailing newline included), as the password file's bound.
const MAX_SECRET: u64 = 4096;
/// How long the helper may take.
const HELPER_TIMEOUT: Duration = Duration::from_secs(30);
/// The longest parameter name (SSM's own bound).
const MAX_NAME: usize = 2048;

/// An SSM parameter and the helper that reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SsmRef {
    /// The profile's `ssm_helper`, absolute.
    pub(crate) helper: PathBuf,
    /// The parameter name.
    pub(crate) name: String,
}

/// Where one secret input comes from (S2.19 slice 2, plan §2 rule 6): exactly one of its `--<secret>-file <path>` and
/// `--<secret>-ssm <name>` flags ([`source`]). Each reader keeps its file's own rules for [`SecretSource::File`] and runs
/// the same content check on the bytes [`fetch`] returns for [`SecretSource::Ssm`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SecretSource {
    /// `--<secret>-file <path>`: a regular 0600 file the caller owns (`remote::read_secret_file`'s rules).
    File(PathBuf),
    /// `--<secret>-ssm <name>`: the operator host's SSM helper, over a pipe ([`fetch`]).
    Ssm(SsmRef),
}

impl From<PathBuf> for SecretSource {
    fn from(p: PathBuf) -> Self {
        Self::File(p)
    }
}

impl From<&str> for SecretSource {
    fn from(p: &str) -> Self {
        Self::File(PathBuf::from(p))
    }
}

impl SecretSource {
    /// What a message calls the source: the file's path, or the SSM parameter's name (never a value).
    pub(crate) fn shown(&self) -> String {
        match self {
            Self::File(p) => p.display().to_string(),
            Self::Ssm(r) => format!("SSM parameter {}", r.name),
        }
    }
}

/// The one source a secret input names: `file` (given as `file_flag`) or `ssm` (given as `ssm_flag`), `helper` the
/// profile's `ssm_helper`; `None` when neither flag was given (the caller decides whether the input is required).
///
/// # Errors
/// A usage message, never echoing an argument: both flags, `ssm_flag` without a helper (a card-side profile, or none),
/// or a malformed parameter name.
pub(crate) fn source(
    file_flag: &str,
    file: Option<&str>,
    ssm_flag: &str,
    ssm: Option<&str>,
    helper: Option<&Path>,
) -> Result<Option<SecretSource>, String> {
    match (file, ssm) {
        (Some(_), Some(_)) => Err(format!(
            "{file_flag} and {ssm_flag} are two sources of one secret: give exactly one"
        )),
        (Some(f), None) => Ok(Some(SecretSource::File(PathBuf::from(f)))),
        // SEAM-17 INV-MGT-37: the SSM source runs on the operator host only (S2.19 D3); no helper, no source
        (None, Some(name)) => {
            let helper = helper.ok_or_else(|| no_helper(ssm_flag))?;
            Ok(Some(SecretSource::Ssm(SsmRef {
                helper: helper.to_owned(),
                name: ssm_name(ssm_flag, name)?,
            })))
        }
        (None, None) => Ok(None),
    }
}

/// Whether `flag` is a `--<secret>-ssm` flag: the local verbs, which run on the card, refuse every one ([`no_helper`]).
pub(crate) fn is_ssm_flag(flag: &str) -> bool {
    flag.starts_with("--") && flag.ends_with("-ssm")
}

/// The refusal of `--<secret>-ssm` where no helper exists (a card-side profile, no profile, or a local verb).
pub(crate) fn no_helper(flag: &str) -> String {
    format!(
        "{flag} needs the profile's ssm_helper (an absolute path to the operator host's ssm-secrets.py): it runs on \
         the operator host only and is refused on the card; give a 0600 file instead"
    )
}

/// A parameter name as `--<secret>-ssm` takes it: 1-2048 characters of `[A-Za-z0-9_.-/]`, not starting with `-` (so
/// the helper never reads it as an option), and not shaped like a token (a secret is never an argument).
///
/// # Errors
/// A usage message that never echoes the argument.
pub(crate) fn ssm_name(flag: &str, s: &str) -> Result<String, String> {
    let ok = (1..=MAX_NAME).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'/'))
        && !crate::remote::login::looks_secret(s);
    if ok {
        Ok(s.to_owned())
    } else {
        Err(format!(
            "{flag} takes an SSM parameter name (1-2048 of [A-Za-z0-9_.-/], not starting with -); the argument is \
             not shown"
        ))
    }
}

/// The secret `r` names, read from the helper's stdout pipe into a wiped buffer: one trailing newline stripped, the
/// rest non-empty UTF-8 of at most 4 KiB. The child gets no secret on argv or in its environment, a closed stdin and a
/// discarded stderr, and is killed after 30 s.
///
/// # Errors
/// A message naming the parameter, never a value.
pub(crate) fn fetch(r: &SsmRef) -> Result<Wiped, String> {
    fetch_within(r, HELPER_TIMEOUT)
}

/// [`fetch`] with its time limit.
pub(crate) fn fetch_within(r: &SsmRef, limit: Duration) -> Result<Wiped, String> {
    let name = &r.name;
    if !r.helper.is_absolute() {
        return Err(no_helper("--<secret>-ssm"));
    }
    let spawn = || {
        Command::new(&r.helper)
            .args(["get", name.as_str(), "--out", "-"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
    };
    // ETXTBSY (26): the helper was just replaced and a write descriptor to it is still open somewhere; it clears
    let mut tries = 0_u32;
    let mut child = loop {
        match spawn() {
            Err(e) if e.raw_os_error() == Some(26) && tries < 5 => {
                tries = tries.saturating_add(1);
                std::thread::sleep(Duration::from_millis(50));
            }
            other => {
                break other.map_err(|e| {
                    format!("SSM parameter {name}: cannot run the ssm_helper: {e}")
                })?;
            }
        }
    };
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("SSM parameter {name}: no pipe from the ssm_helper"));
    };
    // the read runs beside the wait, so a helper that never closes its stdout is still killed at the limit
    let reader = std::thread::spawn(move || {
        let mut buf = Wiped(Vec::with_capacity(
            usize::try_from(MAX_SECRET).unwrap_or(4096) + 1,
        ));
        let read = stdout.take(MAX_SECRET + 1).read_to_end(&mut buf.0);
        (read.is_ok(), buf)
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if start.elapsed() < limit => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) | Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    // killed at the limit: the reader is left to end when the pipe's last writer (a grandchild, perhaps) closes it
    let Some(status) = status else {
        return Err(format!(
            "SSM parameter {name}: the ssm_helper did not finish within {} ms; nothing was sent",
            limit.as_millis()
        ));
    };
    let (read_ok, mut buf) = reader
        .join()
        .map_err(|_| format!("SSM parameter {name}: the read from the ssm_helper failed"))?;
    if !status.success() {
        return Err(format!(
            "SSM parameter {name}: the ssm_helper failed ({status}); nothing was sent"
        ));
    }
    if !read_ok || buf.0.len() as u64 > MAX_SECRET {
        return Err(format!(
            "SSM parameter {name}: the value is unreadable or larger than {MAX_SECRET} bytes"
        ));
    }
    if buf.0.last() == Some(&b'\n') {
        buf.0.pop();
    }
    if buf.0.is_empty() || std::str::from_utf8(&buf.0).is_err() {
        return Err(format!(
            "SSM parameter {name}: the value is empty or not UTF-8"
        ));
    }
    Ok(buf)
}

/// A file reserved for a secret before the request that returns it is sent: created mode 0600 with
/// `O_CREAT|O_EXCL`, removed again unless [`SecretOut::write`] filled it.
#[derive(Debug)]
pub(crate) struct SecretOut {
    path: PathBuf,
    file: Option<File>,
}

impl SecretOut {
    /// Reserves `path`: a new regular file, mode 0600 from its creation.
    ///
    /// # Errors
    /// A message naming the path when it exists (a symlink included) or cannot be created.
    pub(crate) fn create(path: &Path) -> Result<Self, String> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            // O_EXCL with O_CREAT never follows a symlink: an existing one, dangling or not, is EEXIST
            .mode(0o600)
            .open(path)
            .map_err(|e| {
                format!(
                    "--secret-out {}: cannot create a new file (an existing path is refused): {e}",
                    path.display()
                )
            })?;
        Ok(Self {
            path: path.to_owned(),
            file: Some(file),
        })
    }

    /// The path.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Writes `secret` and a newline, then syncs the file.
    ///
    /// # Errors
    /// A message naming the path; the file is removed.
    pub(crate) fn write(mut self, secret: &[u8]) -> Result<(), String> {
        let Some(mut f) = self.file.take() else {
            return Err(format!("{}: already written", self.path.display()));
        };
        let done = f
            .write_all(secret)
            .and_then(|()| f.write_all(b"\n"))
            .and_then(|()| f.sync_all());
        match done {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = std::fs::remove_file(&self.path);
                Err(format!("cannot write {}: {e}", self.path.display()))
            }
        }
    }
}

impl Drop for SecretOut {
    fn drop(&mut self) {
        // never written: nothing secret is in it, and a stale empty file would block the next run
        if self.file.take().is_some() {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests;

/// S2.19 slice 2, the deferred families: `--token-ssm`, `--key-ssm`, `--credentials-ssm` and `--lock-token-ssm`.
#[cfg(test)]
mod ssm_more_tests;
