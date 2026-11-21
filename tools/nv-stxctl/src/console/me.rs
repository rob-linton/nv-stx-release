//! `nv-stxctl console me …` (S2.19 plan slice 14): the console administrator's own account, through the console client
//! of [`super`].
//!
//! - `console me show`: `GET /v1/me`, the administrator the token belongs to: its principal, login, the session's
//!   audience, its console role and the session (`MeView`). Any administrator may read its own (the console's
//!   `OwnAccount` rule) once it has no password change pending: a `must_change` session reaches only the change below
//!   and `logout`, so it gets `AUZ_DENIED` (4) here.
//! - `console me login-credentials set --current-password-file <path> --new-password-file <path>`:
//!   `POST /v1/me/login-credentials` `{current_password, new_password}` (SEAM-17 §3.10.1 `LoginCredentialChange`); the
//!   console answers 204 and ends every session of that administrator, this token's included, so the next verb needs
//!   a new `login`. It is the one write a `must_change` session may make (a new administrator's first login). The
//!   route has no target: it changes only the bearer's own credential, never another administrator's.
//!
//! **The passwords** come only from the two files, each read by the token file's rules
//! ([`crate::remote::open_secret_file`]: a regular file the caller owns, mode 0600, never a link), less one trailing
//! newline. Neither is ever on argv (no `--password`, `--current-password` or `--new-password`), in the environment,
//! printed, or in an error message, and [`MeCommand`] holds only the paths. Each is read into one [`Zeroizing`] buffer
//! allocated once at its final capacity ([`read_password`]), and the request body is serialised into another one,
//! sized up front so it never reallocates ([`change_body`]); all three are wiped when [`run`] returns, after the
//! exchange. The body is written to the pinned TLS connection only, and the envelope records only the request head
//! (`crate::agent::seen_request` takes the first part). The console's answers never carry a password.
//!
//! Before any connection (exit 2, nothing sent): a missing flag, an unreadable or group/other-readable file, a file
//! over [`MAX_PASSWORD_FILE`] bytes, an empty password, invalid UTF-8, or the same password twice (the console would
//! refuse it as no change). The console decides the rest: a wrong current password is `AUZ_LOGIN_FAILED` (3, the
//! sign-in's answer, counted by its throttle), a new password outside SEAM-14's 15-256 bytes `MGT_FIELD_INVALID` (2),
//! no or a dead token 401 (3). A lost answer is `outcome_unknown` (12): the old password may or may not still work.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::Serialize;
use zeroize::Zeroizing;

use super::{ConsoleRemote, answer, failed, groups::head, send};
use crate::remote::{EXIT_USAGE, OwnerCheck, open_secret_file};

/// The caller's own view (SEAM-17 §3.10.1).
pub(crate) const ME_PATH: &str = "/v1/me";
/// The caller's own credential change (SEAM-17 §3.10.1).
pub(crate) const LOGIN_CREDENTIALS_PATH: &str = "/v1/me/login-credentials";
/// The largest password file read: SEAM-14's new-password bound is 256 bytes, so anything past this is not a password.
pub(crate) const MAX_PASSWORD_FILE: usize = 1024;

/// A `console me` command. Holds paths only, never a password, so its `Debug` can show nothing secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MeCommand {
    /// `show`.
    Show,
    /// `login-credentials set --current-password-file <path> --new-password-file <path>`.
    LoginCredentialsSet {
        /// The file holding the current password; read only by [`run`].
        current: PathBuf,
        /// The file holding the new password; read only by [`run`].
        new: PathBuf,
    },
}

pub(super) const USAGE: &str = "console me serves `show` and `login-credentials set --current-password-file <path> \
                     --new-password-file <path>`";

/// Parses the words after `console me`, with the two password-file flags if given.
///
/// # Errors
/// A usage message, never a password (none is ever on argv).
pub(crate) fn parse(
    words: &[&str],
    current: Option<&str>,
    new: Option<&str>,
) -> Result<MeCommand, String> {
    match words {
        ["show"] if current.is_none() && new.is_none() => Ok(MeCommand::Show),
        ["login-credentials", "set"] => {
            let current = current.ok_or(
                "me login-credentials set needs --current-password-file <path> (a 0600 file you own)",
            )?;
            let new = new.ok_or(
                "me login-credentials set needs --new-password-file <path> (a 0600 file you own)",
            )?;
            Ok(MeCommand::LoginCredentialsSet {
                current: PathBuf::from(current),
                new: PathBuf::from(new),
            })
        }
        ["show"] => Err(
            "--current-password-file and --new-password-file belong to `console me login-credentials set` only"
                .to_owned(),
        ),
        _ => Err(USAGE.to_owned()),
    }
}

/// The password in `path` (module docs): opened by the token file's rules, read into one zeroizing buffer of
/// [`MAX_PASSWORD_FILE`] + 1 bytes (allocated once, so no copy is left behind by a reallocation; at most one byte past
/// the bound is read), less one trailing newline; it must be non-empty UTF-8.
///
/// # Errors
/// A message naming the file and the rule, never a byte of what was read.
pub(crate) fn read_password(path: &Path, owned: &OwnerCheck) -> Result<Zeroizing<Vec<u8>>, String> {
    let shown = path.display();
    let mut f = open_secret_file(path, owned)?;
    let mut buf = Zeroizing::new(vec![0u8; MAX_PASSWORD_FILE.saturating_add(1)]);
    let mut at = 0usize;
    while let Some(rest) = buf.get_mut(at..).filter(|r| !r.is_empty()) {
        match f.read(rest) {
            Ok(0) => break,
            Ok(n) => at = at.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            // the OS's error kind, never the file's bytes
            Err(e) => return Err(format!("cannot read {shown}: {}", e.kind())),
        }
    }
    if at > MAX_PASSWORD_FILE {
        return Err(format!(
            "{shown} is longer than {MAX_PASSWORD_FILE} bytes: not a password file"
        ));
    }
    // truncate never reallocates; the zeroizing drop wipes the whole capacity
    buf.truncate(at);
    if buf.last() == Some(&b'\n') {
        buf.truncate(at.saturating_sub(1));
    }
    if buf.is_empty() {
        return Err(format!("{shown} holds no password"));
    }
    if std::str::from_utf8(&buf).is_err() {
        return Err(format!("{shown} is not UTF-8 text"));
    }
    Ok(buf)
}

/// `LoginCredentialChange` as sent. No `Debug`: it borrows both passwords.
#[derive(Serialize)]
struct Change<'a> {
    current_password: &'a str,
    new_password: &'a str,
}

/// The change's JSON body, serialised into one zeroizing buffer sized for the worst case (every byte escaped as the
/// six bytes of `\u00XX`, plus the members' names), so it never reallocates and leaves no copy behind.
///
/// # Errors
/// A message without either password: a password that is not UTF-8, or a serialiser failure.
pub(crate) fn change_body(current: &[u8], new: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let (Ok(current), Ok(new)) = (std::str::from_utf8(current), std::str::from_utf8(new)) else {
        return Err("a password is not UTF-8 text".to_owned());
    };
    let cap = current
        .len()
        .saturating_add(new.len())
        .saturating_mul(6)
        .saturating_add(64);
    let mut body = Zeroizing::new(Vec::with_capacity(cap));
    serde_json::to_writer(
        &mut *body,
        &Change {
            current_password: current,
            new_password: new,
        },
    )
    .map_err(|_| "the credential change could not be encoded".to_owned())?;
    Ok(body)
}

/// Runs `m` against the console of `c` (`host` its `host:port`), the password files' owner checked by `owned`.
pub(crate) fn run(
    c: &ConsoleRemote,
    m: &MeCommand,
    host: &str,
    token: Option<&str>,
    owned: &OwnerCheck,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let (current, new) = match m {
        MeCommand::Show => {
            let Some(h) = head("GET", ME_PATH, host, token, None, None) else {
                let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
                return EXIT_USAGE;
            };
            return match send(c, &[h.as_bytes()]) {
                Ok((status, b)) => answer(c, host, status, &b, out, err),
                // a read: nothing changed whether or not it arrived
                Err(f) => failed(host, &f, false, err),
            };
        }
        MeCommand::LoginCredentialsSet { current, new } => (current, new),
    };
    // read before any connection; a refusal names the file, never its content
    let (current, new) = match (read_password(current, owned), read_password(new, owned)) {
        (Ok(cur), Ok(new)) => (cur, new),
        (Err(e), _) | (_, Err(e)) => {
            let _ = writeln!(err, "nv-stxctl: {e}; nothing sent");
            return EXIT_USAGE;
        }
    };
    if *current == *new {
        let _ = writeln!(
            err,
            "nv-stxctl: the new password is the current one (no change); nothing sent"
        );
        return EXIT_USAGE;
    }
    let body = match change_body(&current, &new) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}; nothing sent");
            return EXIT_USAGE;
        }
    };
    let Some(h) = head(
        "POST",
        LOGIN_CREDENTIALS_PATH,
        host,
        token,
        None,
        Some(body.len()),
    ) else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    match send(c, &[h.as_bytes(), body.as_slice()]) {
        Ok((status, b)) => {
            let code = answer(c, host, status, &b, out, err);
            if code == 0 {
                let _ = writeln!(
                    err,
                    "password changed; the console ended every session of this administrator: log in again with \
                     the new password"
                );
            }
            code
        }
        // a write: a lost answer may have changed the credential
        Err(f) => failed(host, &f, true, err),
    }
    // `current`, `new` and `body` are wiped here, after the exchange
}
