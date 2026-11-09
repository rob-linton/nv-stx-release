//! `nv-stxctl node claim` and `node claim-info` over `agent.mgmt.local` (WP-D0-05 S1.5 PR-2; SEAM-17 §3.10.3, §3.10.5).
//!
//! `sudo nv-stxctl node claim --admin <username> [--password-fd N] [--socket <path>]`
//! `sudo nv-stxctl node claim-info [--socket <path>]`
//!
//! - `claim-info` renews the claim secret and prints `claim_id`, `secret`, `secret_generation` and `spki_sha256` on
//!   stdout, once: the agent never shows that secret again, and every earlier secret stops verifying.
//!
//! - The password is read from the TTY, typed twice with echo off, or from `--password-fd N`; never from an argument
//!   (SEAM-17 INV-MGT-37). It travels only in the request body.
//! - One `Idempotency-Key` per invocation: `ik_` + 26 Crockford base32 characters of 16 random bytes (SEAM-20 §3.16).
//! - The agent decides who may claim from the socket's peer uid; the CLI asserts nothing about itself.
//! - The response's tokens are not stored or printed: the token store arrives with `login` (S1.5 PR-3). The CLI prints
//!   the administrator's account ID and the restricted session's ID and expiry.
//! - Exit codes (SEAM-20 §3.26): 0 for 201; a problem exits by its kind and effect; no connection is 13; usage and an
//!   unreadable password are 2.
//!
//! `sudo nv-stxctl console unregister <binding_id> [--socket <path>]` (WP-D1-01 S2.1; SEAM-17 §3.24.2 `console`
//! `unregister`, §3.17.2; SEAM-23 §3.7.3): `DELETE /v1/system/console-bindings/{binding_id}` on `agent.mgmt.local`,
//! which only node-root (uid 0) may call. It removes the card's management relationship with its console (the binding
//! goes `removed`, its channel ends) so the card can register again; it erases no data. The ID is the canonical
//! `cb_…` text only, checked before any connection. 204 (removed, or already removed) is exit 0; a problem exits by its
//! kind and effect; no connection is 13.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use nv_stx_mgmt_api::auth::{
    ClaimInfoResponse, ClaimRequest, ClaimResponse, LOCAL_CLAIM_INFO_PATH, LOCAL_CLAIM_PATH, Secret,
};
use nv_stx_mgmt_api::console::CONSOLE_BINDINGS_PATH;
use nv_stx_types::id::ConsoleBindingId;

use crate::remote::{EXIT_USAGE, problem_exit};

/// The usage line.
pub(crate) const USAGE: &str = "usage: nv-stxctl node claim --admin <username> [--password-fd N] [--socket <path>]\n       \
     nv-stxctl node claim-info [--socket <path>]\n       \
     nv-stxctl console unregister <binding_id> [--socket <path>]";
/// The production socket (SEAM-19 §3.9).
pub(crate) const DEFAULT_SOCKET: &str = "/run/nv-stx/agent/mgmt.sock";
pub(crate) const EXIT_INTERNAL: u8 = 1;
pub(crate) const EXIT_TRANSPORT: u8 = 13;
/// The agent hashes the password (Argon2id); allow for it.
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RESPONSE: usize = 1 << 20;
/// The password bound the agent enforces (SEAM-14 §3.4), plus a newline.
const MAX_PASSWORD_READ: u64 = 257;

/// `node claim`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Claim {
    pub(crate) admin: String,
    pub(crate) password_fd: Option<u32>,
    pub(crate) socket: PathBuf,
}

/// `node claim-info`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClaimInfo {
    pub(crate) socket: PathBuf,
}

/// `console unregister`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unregister {
    /// The canonical `cb_…` text.
    pub(crate) binding_id: String,
    pub(crate) socket: PathBuf,
}

/// A local command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Local {
    Claim(Claim),
    ClaimInfo(ClaimInfo),
    Unregister(Unregister),
}

/// Whether `argv` is a local command this module serves.
pub(crate) fn is_local(argv: &[&str]) -> bool {
    matches!(
        argv,
        ["node", "claim" | "claim-info", ..] | ["console", "unregister", ..]
    )
}

/// Parses a local command.
///
/// # Errors
/// A usage message.
pub(crate) fn parse_local(argv: &[&str]) -> Result<Local, String> {
    match argv {
        ["node", "claim-info", rest @ ..] => {
            let socket = match rest {
                [] => PathBuf::from(DEFAULT_SOCKET),
                ["--socket", path] if !path.is_empty() => PathBuf::from(path),
                // SEAM-17 INV-MGT-37: no flag carries a secret, and claim-info takes no other
                [other, ..] => return Err(format!("unexpected argument {other:?}")),
            };
            Ok(Local::ClaimInfo(ClaimInfo { socket }))
        }
        ["console", "unregister", id, rest @ ..] => {
            // the canonical ID only, so it can never reshape the path
            ConsoleBindingId::parse_text(id)
                .map_err(|_| format!("{id} is not a console-binding ID (cb_…)"))?;
            let socket = match rest {
                [] => PathBuf::from(DEFAULT_SOCKET),
                ["--socket", path] if !path.is_empty() => PathBuf::from(path),
                [other, ..] => return Err(format!("unexpected argument {other:?}")),
            };
            Ok(Local::Unregister(Unregister {
                binding_id: (*id).to_owned(),
                socket,
            }))
        }
        ["console", "unregister"] => Err("console unregister needs a <binding_id>".to_owned()),
        _ => parse_argv(argv).map(Local::Claim),
    }
}

/// Runs a local command.
pub(crate) fn run_local(l: &Local, out: &mut impl Write, err: &mut impl Write) -> u8 {
    match l {
        Local::Claim(c) => run(c, out, err),
        Local::ClaimInfo(c) => run_claim_info(c, out, err),
        Local::Unregister(u) => run_unregister(u, out, err),
    }
}

/// The `console unregister` request bytes: no body, no `Idempotency-Key` (the row's rule is `not_applicable`; a
/// repeat is the same 204).
pub(crate) fn unregister_request(binding_id: &str) -> Vec<u8> {
    format!(
        "DELETE {CONSOLE_BINDINGS_PATH}/{binding_id} HTTP/1.1\r\nhost: localhost\r\ncontent-length: 0\r\n\
         connection: close\r\n\r\n"
    )
    .into_bytes()
}

/// Runs `console unregister`.
pub(crate) fn run_unregister(u: &Unregister, out: &mut impl Write, err: &mut impl Write) -> u8 {
    match exchange(&u.socket, &unregister_request(&u.binding_id)) {
        Ok((204, _)) => {
            let _ = writeln!(
                err,
                "console binding {} removed: the card can register with a console again",
                u.binding_id
            );
            0
        }
        Ok((status, body)) => {
            let _ = out.write_all(&body);
            let _ = writeln!(out);
            let _ = writeln!(err, "HTTP {status}");
            problem_exit(&body)
        }
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}: {e}", u.socket.display());
            EXIT_TRANSPORT
        }
    }
}

/// Parses `node claim ...`.
///
/// # Errors
/// A usage message.
pub(crate) fn parse_argv(argv: &[&str]) -> Result<Claim, String> {
    let rest = match argv {
        ["node", "claim", rest @ ..] => rest,
        _ => return Err("expected `node claim`".to_owned()),
    };
    let (mut admin, mut fd, mut socket) = (None, None, None);
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        let value = it
            .next()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("{flag} needs a value"))?;
        let dup = match *flag {
            "--admin" => admin.replace((*value).to_owned()).is_some(),
            "--password-fd" => fd
                .replace(
                    value
                        .parse::<u32>()
                        .map_err(|_| "--password-fd takes a file descriptor number".to_owned())?,
                )
                .is_some(),
            "--socket" => socket.replace(PathBuf::from(value)).is_some(),
            // SEAM-17 INV-MGT-37: no flag carries a secret
            other => return Err(format!("unexpected argument {other:?}")),
        };
        if dup {
            return Err(format!("{flag} given twice"));
        }
    }
    Ok(Claim {
        admin: admin.ok_or_else(|| "--admin <username> is required".to_owned())?,
        password_fd: fd,
        socket: socket.unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET)),
    })
}

/// Reads one line from `r`, at most [`MAX_PASSWORD_READ`] bytes, without its newline.
fn read_line(r: impl Read) -> Result<String, String> {
    let mut line = String::new();
    BufReader::new(r.take(MAX_PASSWORD_READ))
        .read_line(&mut line)
        .map_err(|_| "the password is not readable UTF-8".to_owned())?;
    if line.ends_with('\n') {
        line.pop();
        if line.ends_with('\r') {
            line.pop();
        }
    }
    Ok(line)
}

/// The password from `--password-fd N` (through `/proc/self/fd`, so no unsafe descriptor adoption).
fn password_from_fd(fd: u32) -> Result<String, String> {
    let f = File::open(format!("/proc/self/fd/{fd}"))
        .map_err(|e| format!("--password-fd {fd}: {e}"))?;
    read_line(f)
}

fn stty(tty: &File, arg: &str) -> bool {
    tty.try_clone().is_ok_and(|t| {
        Command::new("stty")
            .arg(arg)
            .stdin(Stdio::from(t))
            .status()
            .is_ok_and(|s| s.success())
    })
}

/// The password typed twice on the controlling terminal with echo off.
fn password_from_tty() -> Result<String, String> {
    let tty = File::options()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| "no terminal: give the password with --password-fd N".to_owned())?;
    if !stty(&tty, "-echo") {
        return Err(
            "cannot turn terminal echo off: give the password with --password-fd N".to_owned(),
        );
    }
    let ask = |prompt: &str| -> Result<String, String> {
        let mut w = &tty;
        let _ = w.write_all(prompt.as_bytes());
        let _ = w.flush();
        let line = read_line(&tty);
        let _ = w.write_all(b"\n");
        line
    };
    let first = ask("New administrator password: ");
    let second = ask("Repeat the password: ");
    let restored = stty(&tty, "echo");
    let (first, second) = (first?, second?);
    if !restored {
        return Err("cannot restore terminal echo".to_owned());
    }
    if first != second {
        return Err("the two passwords differ".to_owned());
    }
    Ok(first)
}

/// `ik_` + 26 Crockford base32 characters of 16 random bytes (SEAM-20 §3.16).
pub(crate) fn idempotency_key() -> Result<String, String> {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut raw = [0u8; 16];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut raw))
        .map_err(|e| format!("no random source for the Idempotency-Key: {e}"))?;
    let n = u128::from_be_bytes(raw);
    let key: String = (0..26u32)
        .rev()
        .map(|i| {
            let shift = i.saturating_mul(5);
            let digit = n.checked_shr(shift).unwrap_or(0) & 31;
            ALPHABET
                .get(usize::try_from(digit).unwrap_or(0))
                .copied()
                .map_or('0', char::from)
        })
        .collect();
    Ok(format!("ik_{key}"))
}

/// The request bytes.
pub(crate) fn request(body: &[u8], key: &str) -> Vec<u8> {
    let mut out = format!(
        "POST {LOCAL_CLAIM_PATH} HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\n\
         idempotency-key: {key}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

/// The `claim-info` request bytes: no body.
pub(crate) fn claim_info_request(key: &str) -> Vec<u8> {
    format!(
        "POST {LOCAL_CLAIM_INFO_PATH} HTTP/1.1\r\nhost: localhost\r\nidempotency-key: {key}\r\n\
         content-length: 0\r\nconnection: close\r\n\r\n"
    )
    .into_bytes()
}

/// Runs `node claim-info`.
pub(crate) fn run_claim_info(c: &ClaimInfo, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let key = match idempotency_key() {
        Ok(k) => k,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_USAGE;
        }
    };
    match exchange(&c.socket, &claim_info_request(&key)) {
        Ok((200, body)) => match serde_json::from_slice::<ClaimInfoResponse>(&body) {
            Ok(r) => {
                let _ = writeln!(out, "claim_id {}", r.claim_id);
                let _ = writeln!(out, "secret {}", r.secret.expose());
                let _ = writeln!(out, "secret_generation {}", r.secret_generation);
                let _ = writeln!(out, "spki_sha256 {}", r.spki_sha256);
                let _ = writeln!(
                    err,
                    "claim secret renewed: it is shown only now, and every earlier secret no longer verifies"
                );
                0
            }
            Err(_) => EXIT_INTERNAL,
        },
        Ok((status, body)) => {
            let _ = out.write_all(&body);
            let _ = writeln!(out);
            let _ = writeln!(err, "HTTP {status}");
            problem_exit(&body)
        }
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}: {e}", c.socket.display());
            EXIT_TRANSPORT
        }
    }
}

/// One request on the local socket at `socket`: the status and the body.
pub(crate) fn exchange(socket: &Path, req: &[u8]) -> io::Result<(u16, Vec<u8>)> {
    let mut s = UnixStream::connect(socket)?;
    s.set_read_timeout(Some(IO_TIMEOUT))?;
    s.set_write_timeout(Some(IO_TIMEOUT))?;
    s.write_all(req)?;
    let mut resp = Vec::new();
    s.take(u64::try_from(MAX_RESPONSE).unwrap_or(u64::MAX))
        .read_to_end(&mut resp)?;
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "not an HTTP response");
    let at = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(bad)?;
    let status = resp
        .get(9..12)
        .and_then(|b| std::str::from_utf8(b).ok())
        .and_then(|t| t.parse::<u16>().ok())
        .ok_or_else(bad)?;
    Ok((
        status,
        resp.get(at.saturating_add(4)..)
            .unwrap_or_default()
            .to_vec(),
    ))
}

/// Runs `node claim`.
pub(crate) fn run(c: &Claim, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let password = match c.password_fd {
        Some(fd) => password_from_fd(fd),
        None => password_from_tty(),
    };
    let (password, key) = match (password, idempotency_key()) {
        (Ok(p), Ok(k)) => (p, k),
        (Err(e), _) | (_, Err(e)) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_USAGE;
        }
    };
    let body = match serde_json::to_vec(&ClaimRequest {
        admin: c.admin.clone(),
        password: Secret::new(password),
    }) {
        Ok(b) => b,
        Err(_) => return EXIT_INTERNAL,
    };
    match exchange(&c.socket, &request(&body, &key)) {
        Ok((201, body)) => match serde_json::from_slice::<ClaimResponse>(&body) {
            Ok(r) => {
                let _ = writeln!(out, "account_id {}", r.account_id);
                match r.session {
                    Some(l) => {
                        let _ = writeln!(
                            out,
                            "session {} restricted_host_maintenance {} access_expires_at {}",
                            l.session.session_id,
                            l.session.restricted_host_maintenance,
                            l.session.access_expires_at.as_str()
                        );
                        let _ = writeln!(
                            err,
                            "node claimed: administrator {} created (the session's tokens are not stored by this \
                             nv-stxctl; log in with the password)",
                            c.admin
                        );
                    }
                    None => {
                        for w in &r.warnings {
                            let _ = writeln!(err, "warning {}: {}", w.code, w.text);
                        }
                    }
                }
                0
            }
            Err(_) => EXIT_INTERNAL,
        },
        Ok((status, body)) => {
            let _ = out.write_all(&body);
            let _ = writeln!(out);
            let _ = writeln!(err, "HTTP {status}");
            problem_exit(&body)
        }
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}: {e}", c.socket.display());
            EXIT_TRANSPORT
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn node_claim_parses_and_takes_no_secret_argument() {
        let c = parse_argv(&["node", "claim", "--admin", "root-admin"]).unwrap();
        assert_eq!(c.admin, "root-admin");
        assert_eq!(c.socket, PathBuf::from(DEFAULT_SOCKET));
        let c = parse_argv(&[
            "node",
            "claim",
            "--admin",
            "a",
            "--password-fd",
            "3",
            "--socket",
            "/tmp/s",
        ])
        .unwrap();
        assert_eq!(
            (c.password_fd, c.socket),
            (Some(3), PathBuf::from("/tmp/s"))
        );
        for bad in [
            &["node", "claim"][..],
            &["node", "claim", "--admin", "a", "--password", "x"],
            &["node", "claim", "--admin", "a", "--admin", "b"],
            &["node", "claim", "--admin", "a", "--password-fd", "x"],
        ] {
            assert!(parse_argv(bad).is_err(), "{bad:?}");
        }
        assert!(is_local(&["node", "claim"]) && !is_local(&["health", "show"]));
    }

    #[test]
    fn node_claim_info_parses_and_takes_no_other_argument() {
        assert!(is_local(&["node", "claim-info"]));
        assert_eq!(
            parse_local(&["node", "claim-info"]).unwrap(),
            Local::ClaimInfo(ClaimInfo {
                socket: PathBuf::from(DEFAULT_SOCKET)
            })
        );
        assert_eq!(
            parse_local(&["node", "claim-info", "--socket", "/tmp/s"]).unwrap(),
            Local::ClaimInfo(ClaimInfo {
                socket: PathBuf::from("/tmp/s")
            })
        );
        for bad in [
            &["node", "claim-info", "--secret", "x"][..],
            &["node", "claim-info", "--socket"],
            &["node", "claim-info", "--socket", "/a", "--socket", "/b"],
        ] {
            assert!(parse_local(bad).is_err(), "{bad:?}");
        }
        let r = String::from_utf8(claim_info_request("ik_X")).unwrap();
        assert!(r.starts_with("POST /local/v1/node/claim-info HTTP/1.1\r\n"));
        assert!(
            r.contains("idempotency-key: ik_X\r\n")
                && r.ends_with("content-length: 0\r\nconnection: close\r\n\r\n")
        );
    }

    /// WP-D1-01 S2.1. ALLOW: `console unregister <cb_…>` is a local verb on the default socket (or `--socket`), and its
    /// request is exactly `DELETE /v1/system/console-bindings/<id>` with no body and no key. DENY (usage, nothing sent):
    /// no ID, a non-canonical ID or one that would reshape the path, an unknown flag, a repeated or empty `--socket`.
    #[test]
    fn console_unregister_parses_to_the_local_delete() {
        const CB: &str = "cb_00000000000000000000000001";
        assert!(is_local(&["console", "unregister", CB]));
        assert!(!is_local(&["console", "devices", "list"]));
        assert_eq!(
            parse_local(&["console", "unregister", CB]).unwrap(),
            Local::Unregister(Unregister {
                binding_id: CB.to_owned(),
                socket: PathBuf::from(DEFAULT_SOCKET)
            })
        );
        assert_eq!(
            parse_local(&["console", "unregister", CB, "--socket", "/tmp/s"]).unwrap(),
            Local::Unregister(Unregister {
                binding_id: CB.to_owned(),
                socket: PathBuf::from("/tmp/s")
            })
        );
        for bad in [
            &["console", "unregister"][..],
            &["console", "unregister", "cb_x"],
            &["console", "unregister", "../uploads"],
            &["console", "unregister", "nd_00000000000000000000000001"],
            &["console", "unregister", CB, "--force"],
            &["console", "unregister", CB, "--socket"],
            &["console", "unregister", CB, "--socket", ""],
            &[
                "console",
                "unregister",
                CB,
                "--socket",
                "/a",
                "--socket",
                "/b",
            ],
        ] {
            assert!(parse_local(bad).is_err(), "{bad:?}");
        }
        let r = String::from_utf8(unregister_request(CB)).unwrap();
        assert_eq!(
            r,
            format!(
                "DELETE /v1/system/console-bindings/{CB} HTTP/1.1\r\nhost: localhost\r\ncontent-length: 0\r\n\
                 connection: close\r\n\r\n"
            )
        );
        assert!(!r.contains("idempotency-key"));
    }

    #[test]
    fn the_idempotency_key_has_the_seam_20_form() {
        let k = idempotency_key().unwrap();
        assert_eq!(k.len(), 29, "{k}");
        assert!(k.starts_with("ik_"));
        assert!(
            k[3..]
                .bytes()
                .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
        );
        assert_ne!(k, idempotency_key().unwrap(), "one key per invocation");
    }

    #[test]
    fn the_request_carries_the_key_and_the_length_and_the_password_only_in_the_body() {
        let r = String::from_utf8(request(br#"{"admin":"a","password":"p"}"#, "ik_X")).unwrap();
        assert!(r.starts_with("POST /local/v1/node/claim HTTP/1.1\r\n"));
        assert!(r.contains("idempotency-key: ik_X\r\n") && r.contains("content-length: 28\r\n"));
        let (head, _) = r.split_once("\r\n\r\n").unwrap();
        assert!(!head.contains("password"));
    }
}
