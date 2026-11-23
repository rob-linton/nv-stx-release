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
//! - One `Idempotency-Key` per invocation, from the CLI's one generator ([`idempotency_key`], `remote::idem`): per
//!   SEAM-17 §3.24.1, `ik_` + 26 lowercase Crockford base32 digits of 16 bytes from the OS CSPRNG (SEAM-20 §3.16).
//! - The agent decides who may claim from the socket's peer uid; the CLI asserts nothing about itself.
//! - The response's tokens are not stored or printed: `nv-stxctl login` (WP-D1-14 task 2) stores a session's token.
//!   The CLI prints the administrator's account ID and the restricted session's ID and expiry.
//! - Exit codes (SEAM-20 §3.26): 0 for 201; a problem exits by its kind and effect; no connection is 13; usage and an
//!   unreadable password are 2.
//!
//! `sudo nv-stxctl console unregister <binding_id> [--socket <path>]` (WP-D1-01 S2.1; SEAM-17 §3.24.2 `console`
//! `unregister`, §3.17.2; SEAM-23 §3.7.3): `DELETE /v1/system/console-bindings/{binding_id}` on `agent.mgmt.local`,
//! which only node-root (uid 0) may call. It removes the card's management relationship with its console (the binding
//! goes `removed`, its channel ends) so the card can register again; it erases no data. The ID is the canonical
//! `cb_…` text only, checked before any connection. 204 (removed, or already removed) is exit 0; a problem exits by its
//! kind and effect; no connection is 13.
//!
//! `sudo nv-stxctl console revoke <binding_id> [--socket <path>]` (S5.16 task 5; SEAM-17 §3.17.2 "Revoke credential";
//! SEAM-23 §3.6.2): `POST /v1/system/console-bindings/{binding_id}/credentials/revoke` on `agent.mgmt.local`, node-root
//! only, no body. It revokes the binding's console credential locally, with the console offline too: the binding goes
//! `revoked` with its revoked floor at the current credential generation, its channel ends and is not dialled again
//! until `console renew` re-authorizes it. 200 (the binding's view) is exit 0; a problem exits by its kind and effect;
//! no connection is 13.
//!
//! `sudo nv-stxctl console renew <binding_id> [--recovery] [--socket <path>]` (S5.5 slice 2; SEAM-23 §3.6.3, §3.6.4;
//! SEAM-17 §3.17.2 "Renew credential"): `POST /v1/system/console-bindings/{binding_id}/credentials/renew` on
//! `agent.mgmt.local`, node-root only. It re-authorizes the binding at its console with a fresh device-authorization
//! ceremony (same `binding_generation`, `credential_generation` + 1). `--recovery` is required exactly after an MK
//! recovery rotation (the agent refuses it otherwise, and refuses its absence then). 202 prints the user code and the
//! card's fingerprint for the console administrator, exit 0; a problem exits by its kind and effect.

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
pub(crate) const USAGE: &str = "usage: nv-stxctl node claim --admin <username> --password-fd N|--password-prompt [--socket <path>]\n       \
     nv-stxctl node claim-info [--secret-out <new 0600 file>] [--socket <path>]   (the file is required unless the output is table)\n       \
     nv-stxctl console unregister <binding_id> [--socket <path>]\n       \
     nv-stxctl console renew <binding_id> [--recovery] [--socket <path>]\n       \
     nv-stxctl console revoke <binding_id> [--socket <path>]";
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
    /// `--password-fd N`; `None` only with `--password-prompt` (S2.19 slice 2, D2: the TTY prompt is opt-in).
    pub(crate) password_fd: Option<u32>,
    pub(crate) socket: PathBuf,
}

/// `node claim-info`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClaimInfo {
    pub(crate) socket: PathBuf,
    /// `--secret-out <path>` (S2.19 slice 2): the new 0600 file the renewed secret goes to. Required unless the
    /// output is `table` (a human on a terminal), so the secret never lands in the agent envelope or a JSON stdout.
    pub(crate) secret_out: Option<PathBuf>,
}

/// `console unregister`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unregister {
    /// The canonical `cb_…` text.
    pub(crate) binding_id: String,
    pub(crate) socket: PathBuf,
}

/// `console revoke` (S5.16 task 5; SEAM-23 §3.6.2): the same shape as [`Unregister`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Revoke {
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
    Renew(Renew),
    Revoke(Revoke),
}

/// `console renew` (S5.5 slice 2; SEAM-23 §3.6.3, §3.6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Renew {
    /// The canonical `cb_…` text.
    pub(crate) binding_id: String,
    /// `--recovery`: after an MK recovery rotation.
    pub(crate) recovery: bool,
    pub(crate) socket: PathBuf,
}

/// Whether `argv` is a local command this module serves.
pub(crate) fn is_local(argv: &[&str]) -> bool {
    matches!(
        argv,
        ["node", "claim" | "claim-info", ..] | ["console", "unregister" | "renew" | "revoke", ..]
    )
}

/// Parses a local command.
///
/// # Errors
/// A usage message.
pub(crate) fn parse_local(argv: &[&str]) -> Result<Local, String> {
    match argv {
        ["node", "claim-info", rest @ ..] => {
            let (mut socket, mut secret_out) = (None, None);
            let mut it = rest.iter();
            while let Some(&flag) = it.next() {
                let slot = match flag {
                    "--socket" => &mut socket,
                    // S2.19 slice 2: the renewed secret goes to a new 0600 file, never to stdout or the envelope
                    "--secret-out" => &mut secret_out,
                    // SEAM-17 INV-MGT-37: no flag carries a secret, and claim-info takes no other
                    other => return Err(format!("unexpected argument {other:?}")),
                };
                let value = it
                    .next()
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| format!("{flag} needs a value"))?;
                if slot.replace(PathBuf::from(value)).is_some() {
                    return Err(format!("{flag} given twice"));
                }
            }
            Ok(Local::ClaimInfo(ClaimInfo {
                socket: socket.unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET)),
                secret_out,
            }))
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
        ["console", "renew", id, rest @ ..] => {
            // the canonical ID only, so it can never reshape the path
            ConsoleBindingId::parse_text(id)
                .map_err(|_| format!("{id} is not a console-binding ID (cb_…)"))?;
            let (mut recovery, mut socket) = (false, None);
            let mut it = rest.iter();
            while let Some(flag) = it.next() {
                match *flag {
                    "--recovery" if !recovery => recovery = true,
                    "--socket" if socket.is_none() => {
                        let path = it
                            .next()
                            .filter(|p| !p.is_empty())
                            .ok_or_else(|| "--socket needs a value".to_owned())?;
                        socket = Some(PathBuf::from(path));
                    }
                    other => return Err(format!("unexpected argument {other:?}")),
                }
            }
            Ok(Local::Renew(Renew {
                binding_id: (*id).to_owned(),
                recovery,
                socket: socket.unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET)),
            }))
        }
        ["console", "renew"] => Err("console renew needs a <binding_id>".to_owned()),
        ["console", "revoke", id, rest @ ..] => {
            // the canonical ID only, so it can never reshape the path
            ConsoleBindingId::parse_text(id)
                .map_err(|_| format!("{id} is not a console-binding ID (cb_…)"))?;
            let socket = match rest {
                [] => PathBuf::from(DEFAULT_SOCKET),
                ["--socket", path] if !path.is_empty() => PathBuf::from(path),
                [other, ..] => return Err(format!("unexpected argument {other:?}")),
            };
            Ok(Local::Revoke(Revoke {
                binding_id: (*id).to_owned(),
                socket,
            }))
        }
        ["console", "revoke"] => Err("console revoke needs a <binding_id>".to_owned()),
        _ => parse_argv(argv).map(Local::Claim),
    }
}

/// Runs a local command.
pub(crate) fn run_local(l: &Local, out: &mut impl Write, err: &mut impl Write) -> u8 {
    match l {
        Local::Claim(c) => run(c, out, err),
        Local::ClaimInfo(c) => run_claim_info(c, out, err),
        Local::Unregister(u) => run_unregister(u, out, err),
        Local::Renew(r) => run_renew(r, out, err),
        Local::Revoke(r) => run_revoke(r, out, err),
    }
}

/// The `console revoke` request bytes: no body, no `Idempotency-Key` (the row's rule is `not_applicable`; a repeat is
/// the same `200` with nothing journalled).
pub(crate) fn revoke_request(binding_id: &str) -> Vec<u8> {
    format!(
        "POST {CONSOLE_BINDINGS_PATH}/{binding_id}/credentials/revoke HTTP/1.1\r\nhost: localhost\r\n\
         content-length: 0\r\nconnection: close\r\n\r\n"
    )
    .into_bytes()
}

/// Runs `console revoke`: on `200` prints the binding's view (state `revoked`).
pub(crate) fn run_revoke(r: &Revoke, out: &mut impl Write, err: &mut impl Write) -> u8 {
    match exchange(&r.socket, &revoke_request(&r.binding_id)) {
        Ok((200, body)) => {
            let _ = out.write_all(&body);
            let _ = writeln!(out);
            let _ = writeln!(
                err,
                "console binding {}: credential revoked; the card stops dialling its console until `console renew` \
                 re-authorizes it",
                r.binding_id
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
            let _ = writeln!(err, "nv-stxctl: {}: {e}", r.socket.display());
            EXIT_TRANSPORT
        }
    }
}

/// The `console renew` request bytes: `{"recovery":true}` or `{}`, no `Idempotency-Key` (the row's rule is
/// `not_applicable`; a repeat starts a new ceremony that supersedes the last).
pub(crate) fn renew_request(binding_id: &str, recovery: bool) -> Vec<u8> {
    let body = if recovery {
        r#"{"recovery":true}"#
    } else {
        "{}"
    };
    format!(
        "POST {CONSOLE_BINDINGS_PATH}/{binding_id}/credentials/renew HTTP/1.1\r\nhost: localhost\r\n\
         content-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Runs `console renew`: on `202` prints the answer (the user code, the verification URI and the card's `nvfp1:`
/// fingerprint the console administrator approves with; never the device code, which the agent keeps sealed).
pub(crate) fn run_renew(r: &Renew, out: &mut impl Write, err: &mut impl Write) -> u8 {
    match exchange(&r.socket, &renew_request(&r.binding_id, r.recovery)) {
        Ok((202, body)) => {
            let _ = out.write_all(&body);
            let _ = writeln!(out);
            let _ = writeln!(
                err,
                "console binding {}: waiting for the console administrator to approve the user code; confirm the \
                 fingerprint out of band",
                r.binding_id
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
            let _ = writeln!(err, "nv-stxctl: {}: {e}", r.socket.display());
            EXIT_TRANSPORT
        }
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
    let mut prompt = false;
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        // S2.19 slice 2 (D2): the TTY prompt only when asked for, a bare flag
        if *flag == "--password-prompt" {
            if prompt {
                return Err("--password-prompt given twice".to_owned());
            }
            prompt = true;
            continue;
        }
        // S2.19 D3: the SSM source runs on the operator host only; this verb runs on the card, so every
        // `--<secret>-ssm` is refused
        if crate::secrets::is_ssm_flag(flag) {
            return Err(crate::secrets::no_helper(flag));
        }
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
    let admin = admin.ok_or_else(|| "--admin <username> is required".to_owned())?;
    match (fd, prompt) {
        (None, false) => {
            return Err(
                "node claim needs its password from --password-fd N, or --password-prompt to type it twice on the \
                 terminal; nothing is prompted for by default"
                    .to_owned(),
            );
        }
        (Some(_), true) => {
            return Err("node claim takes --password-fd or --password-prompt, not both".to_owned());
        }
        _ => {}
    }
    Ok(Claim {
        admin,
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

/// The key for the local claim, `development` and `reprovision`: per SEAM-17 §3.24.1, the same generator `trust
/// update` uses, `ik_` + 26 lowercase Crockford base32 digits of 16 bytes from the OS CSPRNG (SEAM-20 §3.16). A
/// failed source is an `Err`, and the caller sends nothing.
pub(crate) use crate::remote::idem::generate as idempotency_key;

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
    // S2.19 slice 2 (plan §2 rule 6): the secret is never printed into a machine output; it goes to --secret-out,
    // reserved before the renewal is sent, so neither an existing path nor a failed write can lose a renewed secret
    let table = crate::agent::local_output() == crate::remote::Output::Table;
    let reserved = match &c.secret_out {
        Some(p) => match crate::secrets::SecretOut::create(p) {
            Ok(r) => Some(r),
            Err(e) => {
                let _ = writeln!(err, "nv-stxctl: {e}; nothing was sent");
                return EXIT_USAGE;
            }
        },
        None if table => None,
        None => {
            let _ = writeln!(
                err,
                "nv-stxctl: node claim-info renews and returns a secret: give --secret-out <path> (a new file, mode \
                 0600), or the table output to print it on a terminal; nothing was sent"
            );
            return EXIT_USAGE;
        }
    };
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
                let file = match reserved {
                    Some(f) => {
                        let path = f.path().display().to_string();
                        if let Err(e) = f.write(r.secret.expose().as_bytes()) {
                            let _ = writeln!(
                                err,
                                "nv-stxctl: {e}: the claim secret was renewed but not saved; run claim-info again"
                            );
                            return EXIT_INTERNAL;
                        }
                        Some(path)
                    }
                    None => None,
                };
                match (&file, table) {
                    (Some(path), false) => {
                        let v = serde_json::json!({
                            "claim_id": r.claim_id,
                            "secret_file": path,
                            "secret_generation": r.secret_generation,
                            "spki_sha256": r.spki_sha256,
                        });
                        let _ = writeln!(out, "{v}");
                    }
                    _ => {
                        let _ = writeln!(out, "claim_id {}", r.claim_id);
                        match &file {
                            Some(path) => {
                                let _ = writeln!(out, "secret_file {path}");
                            }
                            None => {
                                let _ = writeln!(out, "secret {}", r.secret.expose());
                            }
                        }
                        let _ = writeln!(out, "secret_generation {}", r.secret_generation);
                        let _ = writeln!(out, "spki_sha256 {}", r.spki_sha256);
                    }
                }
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
    // S2.19 slice 2: the envelope's endpoint and key (recorded only while an envelope is being built)
    crate::agent::seen_request(|| format!("unix:{}", socket.display()), Some(req));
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
    crate::agent::seen_response(status, resp.get(..at).unwrap_or_default());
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
            // S2.19 slice 2: a machine output gets the same members as JSON, the session's tokens never included
            Ok(r) if crate::agent::local_output() != crate::remote::Output::Table => {
                let session = r.session.as_ref().map(|l| {
                    serde_json::json!({
                        "session_id": l.session.session_id,
                        "restricted_host_maintenance": l.session.restricted_host_maintenance,
                        "access_expires_at": l.session.access_expires_at.as_str(),
                    })
                });
                let warnings: Vec<_> = r
                    .warnings
                    .iter()
                    .map(|w| serde_json::json!({"code": w.code, "text": w.text}))
                    .collect();
                let v = serde_json::json!({
                    "account_id": r.account_id,
                    "session": session,
                    "warnings": warnings,
                });
                let _ = writeln!(out, "{v}");
                0
            }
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
        // S2.19 slice 2 (D2): the terminal prompt only with --password-prompt
        let c = parse_argv(&[
            "node",
            "claim",
            "--admin",
            "root-admin",
            "--password-prompt",
        ])
        .unwrap();
        assert_eq!(c.admin, "root-admin");
        assert_eq!(c.password_fd, None);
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
            // S2.19 slice 2: no source (never a default prompt), two sources, and the operator host's SSM source on
            // the card
            &["node", "claim", "--admin", "a"],
            &[
                "node",
                "claim",
                "--admin",
                "a",
                "--password-fd",
                "3",
                "--password-prompt",
            ],
            &["node", "claim", "--admin", "a", "--password-ssm", "/p"],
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
                socket: PathBuf::from(DEFAULT_SOCKET),
                secret_out: None,
            })
        );
        assert_eq!(
            parse_local(&["node", "claim-info", "--socket", "/tmp/s"]).unwrap(),
            Local::ClaimInfo(ClaimInfo {
                socket: PathBuf::from("/tmp/s"),
                secret_out: None,
            })
        );
        // S2.19 slice 2: the secret's own channel
        assert_eq!(
            parse_local(&["node", "claim-info", "--secret-out", "/tmp/c"]).unwrap(),
            Local::ClaimInfo(ClaimInfo {
                socket: PathBuf::from(DEFAULT_SOCKET),
                secret_out: Some(PathBuf::from("/tmp/c")),
            })
        );
        for bad in [
            &["node", "claim-info", "--secret", "x"][..],
            &["node", "claim-info", "--socket"],
            &["node", "claim-info", "--socket", "/a", "--socket", "/b"],
            &[
                "node",
                "claim-info",
                "--secret-out",
                "/a",
                "--secret-out",
                "/b",
            ],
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

    /// S5.5 slice 2. ALLOW: `console renew <cb_…> [--recovery]` is a local verb on the default socket (or `--socket`), and
    /// its request is exactly `POST …/credentials/renew` with `{"recovery":true}` or `{}` and no key. DENY (usage,
    /// nothing sent): no ID, a non-canonical ID, an unknown flag, a repeated flag, an empty `--socket`.
    #[test]
    fn console_renew_parses_to_the_local_post() {
        const CB: &str = "cb_00000000000000000000000001";
        assert!(is_local(&["console", "renew", CB]));
        assert_eq!(
            parse_local(&["console", "renew", CB]).unwrap(),
            Local::Renew(Renew {
                binding_id: CB.to_owned(),
                recovery: false,
                socket: PathBuf::from(DEFAULT_SOCKET)
            })
        );
        assert_eq!(
            parse_local(&["console", "renew", CB, "--recovery", "--socket", "/tmp/s"]).unwrap(),
            Local::Renew(Renew {
                binding_id: CB.to_owned(),
                recovery: true,
                socket: PathBuf::from("/tmp/s")
            })
        );
        for bad in [
            &["console", "renew"][..],
            &["console", "renew", "cb_x"],
            &["console", "renew", "../uploads"],
            &["console", "renew", CB, "--force"],
            &["console", "renew", CB, "--recovery", "--recovery"],
            &["console", "renew", CB, "--socket"],
            &["console", "renew", CB, "--socket", ""],
        ] {
            assert!(parse_local(bad).is_err(), "{bad:?}");
        }
        let r = String::from_utf8(renew_request(CB, true)).unwrap();
        assert_eq!(
            r,
            format!(
                "POST /v1/system/console-bindings/{CB}/credentials/renew HTTP/1.1\r\nhost: localhost\r\n\
                 content-type: application/json\r\ncontent-length: 17\r\nconnection: close\r\n\r\n\
                 {{\"recovery\":true}}"
            )
        );
        let r = String::from_utf8(renew_request(CB, false)).unwrap();
        assert!(
            r.ends_with("content-length: 2\r\nconnection: close\r\n\r\n{}"),
            "{r}"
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

    /// S5.16 task 5. ALLOW: `console revoke <cb_…>` is a local verb on the default socket (or `--socket`), and its
    /// request is exactly `POST /v1/system/console-bindings/<id>/credentials/revoke` with no body and no key; the
    /// registry row it names is that route. DENY (usage, nothing sent): no ID, a non-canonical ID or one that would
    /// reshape the path, an unknown flag, a repeated or empty `--socket`.
    #[test]
    fn console_revoke_parses_to_the_local_post() {
        const CB: &str = "cb_00000000000000000000000001";
        assert!(is_local(&["console", "revoke", CB]));
        assert!(!is_local(&["console", "devices", "revoke"]));
        assert_eq!(
            parse_local(&["console", "revoke", CB]).unwrap(),
            Local::Revoke(Revoke {
                binding_id: CB.to_owned(),
                socket: PathBuf::from(DEFAULT_SOCKET)
            })
        );
        assert_eq!(
            parse_local(&["console", "revoke", CB, "--socket", "/tmp/s"]).unwrap(),
            Local::Revoke(Revoke {
                binding_id: CB.to_owned(),
                socket: PathBuf::from("/tmp/s")
            })
        );
        for bad in [
            &["console", "revoke"][..],
            &["console", "revoke", "cb_x"],
            &["console", "revoke", "../uploads"],
            &["console", "revoke", "nd_00000000000000000000000001"],
            &["console", "revoke", CB, "--force"],
            &["console", "revoke", CB, "--socket"],
            &["console", "revoke", CB, "--socket", ""],
            &["console", "revoke", CB, "--socket", "/a", "--socket", "/b"],
        ] {
            assert!(parse_local(bad).is_err(), "{bad:?}");
        }
        let r = String::from_utf8(revoke_request(CB)).unwrap();
        assert_eq!(
            r,
            format!(
                "POST /v1/system/console-bindings/{CB}/credentials/revoke HTTP/1.1\r\nhost: localhost\r\n\
                 content-length: 0\r\nconnection: close\r\n\r\n"
            )
        );
        assert!(!r.contains("idempotency-key"));
        let row = nv_stx_mgmt_api::route::ROUTES
            .iter()
            .find(|r| r.operation.0 == "system.console_bindings.revoke");
        assert!(
            row.is_some_and(|s| s.path_template
                == "/v1/system/console-bindings/{binding_id}/credentials/revoke"
                && s.method == nv_stx_mgmt_api::route::Method::Post),
            "{row:?}"
        );
    }

    /// Per SEAM-17 §3.24.1 and SEAM-20 §3.16, the shape every generated key has: `ik_`, then 26 digits of lowercase
    /// Crockford base32 (no `i`, `l`, `o`, `u`) whose first is `0`-`7`, 29 bytes in all, accepted by the §3.14
    /// validator. Written out here rather than read from `idem`, so a change to idem's alphabet fails it.
    fn has_the_ik_shape(k: &str) -> bool {
        const LOWER_CROCKFORD: &[u8] = b"0123456789abcdefghjkmnpqrstvwxyz";
        k.len() == 29
            && k.strip_prefix("ik_").is_some_and(|d| {
                d.len() == 26
                    && d.bytes().all(|b| LOWER_CROCKFORD.contains(&b))
                    && d.bytes().next().is_some_and(|b| (b'0'..=b'7').contains(&b))
            })
            && nv_stx_mgmt_api::package::idempotency(k) == Ok(k)
    }

    /// WP-D1-14 (one generator): the key `node claim`, `node claim-info`, `development` and `reprovision` send
    /// (`local::idempotency_key`) and the key `trust update` sends (`remote::idem::generate`) have the identical
    /// format, and `local::idempotency_key` is that very function, not a second encoder.
    #[test]
    fn every_call_site_key_has_the_one_ik_format() {
        for _ in 0..64 {
            let (local, remote) = (
                idempotency_key().unwrap(),
                crate::remote::idem::generate().unwrap(),
            );
            assert!(has_the_ik_shape(&local), "local: {local}");
            assert!(has_the_ik_shape(&remote), "remote: {remote}");
        }
        // the re-export names the generator's own item, so both paths are one function
        let (local, remote) = (
            std::any::type_name_of_val(&idempotency_key),
            std::any::type_name_of_val(&crate::remote::idem::generate),
        );
        assert_eq!(local, remote);
        assert!(local.ends_with("remote::idem::generate"), "{local}");
        // DENY: the retired uppercase form fails the shape, so the check is not vacuous
        assert!(!has_the_ik_shape("ik_0123456789ABCDEFGHJKMNPQRS"));
        assert!(!has_the_ik_shape(&format!("ik_8{}", "0".repeat(25))));
    }

    /// One key per invocation: two calls differ (16 fresh CSPRNG bytes each).
    #[test]
    fn the_idempotency_key_is_one_per_invocation() {
        assert_ne!(idempotency_key().unwrap(), idempotency_key().unwrap());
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
