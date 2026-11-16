//! `nv-stxctl login` and `logout` (WP-D1-14 task 2; per SEAM-17 §3.10.1 the routes, per SEAM-17 §3.24.1 the token store
//! and the secret rule).
//!
//! `nv-stxctl [--profile <name>] [--endpoint ... --ca-file ...] [--token-file <path>] login --username <name>
//! --password-file <path>|--password-ssm <name>|--password-prompt` and `nv-stxctl [...] logout`, at node authority on
//! the same verified connection the other
//! remote verbs use ([`super::exchange`]), and at console authority (`--authority console --endpoint … --pin
//! sha256:…`) on the console's pinned `console-tls-v1` connection ([`crate::console`]). Both authorities speak the same
//! two routes, so everything below holds for each; only the connection differs ([`Wire`]).
//!
//! At cluster authority (S2.14 slice 2, `--authority cluster`), `login --username` is the same password login on
//! `agent.mgmt.cluster`, over the same `MK`-pinned connection as the node's ([`NodeWire`] with `Remote::cluster`): the
//! listener presents the node's own `mgmt` chain. Its 201 holds an access token only (no refresh token), written as
//! below. That listener serves no logout, so `logout` is refused there before any connection
//! (`super::parse_argv_at`), and a token that could not be written after a cluster login is not ended either: the
//! session stays live until it expires, and stderr says so.
//!
//! - **The token file** is the profile's `$XDG_STATE_HOME/nv-stxctl/<name>.token` ([`crate::profile::token_path`]),
//!   or the path `--token-file` names; with neither, `login` and `logout` are usage errors before any connection.
//!   Per SEAM-17 §3.24.1 this is the one place the CLI writes a token (`login`) or removes one (`logout`); every
//!   other verb only reads it, through [`super::load_token`]'s rules.
//! - **The password** is read from `--password-file` when it is given: opened with `O_NOFOLLOW` and `O_NONBLOCK`,
//!   then the descriptor's own `fstat` must show a regular file the caller owns, of mode 0600 or stricter and at most
//!   4 KiB. One trailing `\n` is stripped, and the rest must be non-empty UTF-8. With `--password-ssm <name>` (S2.19
//!   slice 2) it comes from the profile's `ssm_helper` over a pipe ([`crate::secrets`]). With `--password-prompt` (S2.19
//!   D2: only when asked for), per SEAM-17 §3.24.1 it is typed at a `Password: ` prompt on stdin with the terminal's
//!   echo off ([`prompt`], rustix's safe termios), and only when stdin is a terminal: otherwise `login` is a usage
//!   error (exit 2) before any connection. With none of the three, `login` is a usage error (exit 2).
//!   `--password`, `--password=…` and any argument shaped like a token (`nvx1?_…`) are usage errors (per SEAM-17
//!   §3.24.1, INV-MGT-37). The password is never in argv, the environment, an output or a log; its buffers are zeroed
//!   after use, best effort ([`Wiped`]).
//! - **`login`** sends `POST /v1/auth/sessions` with the JSON `LoginRequest {mechanism: "local", username, password}`
//!   and no `Authorization`. On a 2xx `LoginResponse` whose access token starts `nvx1a_`, it writes exactly that token
//!   and a newline to the token file: the directory is created 0700 when absent and refused when it is a symlink, not
//!   the caller's, or group- or other-writable; a destination that is a symlink or not a regular file is refused;
//!   the token goes to a fresh 0600 temporary file in that directory (`O_CREAT|O_EXCL`), is fsynced and renamed over
//!   the destination, so an existing token is replaced only by a complete new one, and the temporary file is removed
//!   on every failure. The refresh token is neither stored nor printed. stdout is the session (SESSION, EXPIRES and
//!   AUDIENCE rows, or the `session` object for `--output json`); stderr says where the token went. No output, in
//!   any mode, carries a token.
//! - **`logout`** sends `DELETE /v1/auth/sessions/current` with the file's bearer, then always removes the token
//!   file, whatever the answer. 2xx exits 0 (the session ended), and so does 401 (it was already gone). Any other
//!   answer exits by its problem, a lost answer 12 and no connection 13, each with a stderr line saying the session
//!   may still be live until it expires.
//! - Exits as the other remote verbs (SEAM-20 §3.26): usage 2, an unrecognisable answer or a token that could not be
//!   written 1, a lost answer 12 (both verbs are mutations), no connection 13, a problem by its kind and effect (401
//!   is 3 for `login`).

use std::fs::{DirBuilder, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::BorrowedFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use crate::secrets::SsmRef;

use nv_stx_identity::tls::mgmt::MgmtPin;
use nv_stx_mgmt_api::auth::{CURRENT_SESSION_PATH, LoginResponse, MECHANISM_LOCAL, SESSIONS_PATH};
use serde::Serialize;

use super::{
    EXIT_INTERNAL, EXIT_USAGE, Failure, Output, OwnerCheck, Remote, USER_AGENT, exchange,
    host_header, load_token, print_identity, problem_exit, report_failure, transport_exit,
};

mod keypair;
mod prompt;

pub(crate) use keypair::{KEY_FILE_ARGUMENT, NODE_AUDIENCE_PREFIX, run_key_login, subject};

/// Where a password comes from (S2.19 slice 2; plan §2 rules 5-6, D2, D3): exactly one source, named by its flag.
/// There is no default source, so a missing password is a usage error (2) before anything is read or sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PasswordSource {
    /// `--password-file <path>`: a regular 0600 file the caller owns ([`read_password`]).
    File(PathBuf),
    /// `--password-ssm <name>`: the operator host's SSM helper, over a pipe ([`crate::secrets::fetch`]).
    Ssm(SsmRef),
    /// `--password-prompt`: typed on the terminal with echo off, only when asked for (D2).
    Prompt,
}

/// The usage error for a command that needs a password and was given no source.
pub(crate) fn no_password_source(verb: &str, prompt: bool) -> String {
    let prompt = if prompt {
        ", or --password-prompt to type it on a terminal"
    } else {
        ""
    };
    format!(
        "{verb} needs its password from --password-file <path> (a regular 0600 file you own) or --password-ssm \
         <parameter> (the operator host's SSM helper){prompt}; nothing is prompted for by default"
    )
}

/// The one source `file`, `ssm` and `prompt` name (`prompt` only where `prompt_allowed`); `helper` is the profile's
/// `ssm_helper`, which `--password-ssm` needs.
///
/// # Errors
/// A usage message: no source, two sources, or `--password-ssm` with no helper or a malformed name.
pub(crate) fn password_source(
    verb: &str,
    file: Option<&str>,
    ssm: Option<&str>,
    prompt: bool,
    prompt_allowed: bool,
    helper: Option<&Path>,
) -> Result<PasswordSource, String> {
    if prompt && !prompt_allowed {
        return Err(format!("--password-prompt does not apply to `{verb}`"));
    }
    match (file, ssm, prompt) {
        (Some(f), None, false) => Ok(PasswordSource::File(PathBuf::from(f))),
        (None, Some(name), false) => {
            // SEAM-17 INV-MGT-37: the SSM source runs on the operator host only (S2.19 D3); no helper, no source
            let helper = helper.ok_or_else(|| crate::secrets::no_helper("--password-ssm"))?;
            Ok(PasswordSource::Ssm(SsmRef {
                helper: helper.to_owned(),
                name: crate::secrets::ssm_name("--password-ssm", name)?,
            }))
        }
        (None, None, true) => Ok(PasswordSource::Prompt),
        (None, None, false) => Err(no_password_source(verb, prompt_allowed)),
        _ => Err(format!(
            "{verb} takes one password source: --password-file, --password-ssm or --password-prompt"
        )),
    }
}

/// The password `source` names; a prompt reads `terminal`.
///
/// # Errors
/// A message that never holds the password.
pub(crate) fn read_source(
    source: &PasswordSource,
    terminal: BorrowedFd<'_>,
    owned: &OwnerCheck,
    err: &mut impl Write,
) -> Result<Wiped, String> {
    match source {
        PasswordSource::File(path) => read_password(path, owned),
        PasswordSource::Ssm(r) => crate::secrets::fetch(r),
        PasswordSource::Prompt => prompt::prompt_password(terminal, err),
    }
}

/// The verified connection `login` and `logout` use: a node's `agent.mgmt` pinned by its `MK` ([`NodeWire`]), or a
/// console pinned by its TLS anchor (`crate::console`).
pub(crate) trait Wire {
    /// The `Host` header value.
    fn host_header(&self) -> String;
    /// The token file `login` writes and `logout` removes.
    fn token_file(&self) -> Option<&Path>;
    /// `--output`.
    fn output(&self) -> Output;
    /// What the server is called in messages: `node` or `console`.
    fn peer(&self) -> &'static str;
    /// One request on a new verified connection.
    ///
    /// # Errors
    /// The [`Failure`] of a connection that was refused or lost.
    fn send(&self, parts: &[&[u8]]) -> Result<(u16, Vec<u8>), Failure>;
    /// The verified identity line on stderr, once an answer arrived.
    fn identity(&self, err: &mut dyn Write);
    /// The stderr line for a request that got no answer.
    fn failure(&self, f: &Failure, err: &mut dyn Write);
    /// Whether the server serves `DELETE /v1/auth/sessions/current` (the cluster endpoint does not).
    fn ends_sessions(&self) -> bool {
        true
    }
}

/// A node's `agent.mgmt`, pinned by `pin`; at cluster authority (`Remote::cluster`) the same node's
/// `agent.mgmt.cluster`, under the same pin.
pub(crate) struct NodeWire<'a> {
    /// The invocation.
    pub(crate) r: &'a Remote,
    /// The node's `MK` pin.
    pub(crate) pin: MgmtPin,
}

impl Wire for NodeWire<'_> {
    fn host_header(&self) -> String {
        host_header(self.r)
    }
    fn token_file(&self) -> Option<&Path> {
        self.r.token_file.as_deref()
    }
    fn output(&self) -> Output {
        self.r.output
    }
    fn peer(&self) -> &'static str {
        if self.r.cluster {
            "cluster endpoint"
        } else {
            "node"
        }
    }
    fn send(&self, parts: &[&[u8]]) -> Result<(u16, Vec<u8>), Failure> {
        exchange(self.r, self.pin, parts)
    }
    fn ends_sessions(&self) -> bool {
        !self.r.cluster
    }
    fn identity(&self, mut err: &mut dyn Write) {
        print_identity(self.r, self.pin, &mut err);
    }
    fn failure(&self, f: &Failure, mut err: &mut dyn Write) {
        report_failure(self.r, f, &mut err);
    }
}

/// A problem body on stdout, as every remote verb prints one (a newline after it for `table`).
fn print_body(w: &impl Wire, body: &[u8], out: &mut impl Write) {
    if body.is_empty() {
        return;
    }
    let _ = out.write_all(body);
    if w.output() == Output::Table {
        let _ = writeln!(out);
    }
}

/// `O_NOFOLLOW` from the Linux UAPI: `asm-generic/fcntl.h` defines 0o400000, and arm64 overrides it to 0o100000. std
/// has no such constant and nv-stxctl's rustix edge is the prompt's termios only, so the value is per architecture;
/// the test `the_password_file_open_refuses_a_symlink_itself` checks it (ELOOP) on each target the crate is built for.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0o100000;
#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
compile_error!("nv-stxctl login needs this target's O_NOFOLLOW value");
/// `O_NONBLOCK` (0o4000 on both targets): opening a FIFO planted as the password file never blocks.
const O_NONBLOCK: i32 = 0o4000;

/// The largest password file (4 KiB, the newline included).
pub(crate) const MAX_PASSWORD_FILE: u64 = 4096;
/// The longest `--username`.
const MAX_USERNAME: usize = 256;
/// The access-token prefix (SEAM-14 §3.7).
const ACCESS_PREFIX: &str = "nvx1a_";
/// Temporary-file names tried before giving up.
const TMP_TRIES: u32 = 16;

static TMP_SEQ: AtomicU32 = AtomicU32::new(0);

/// A byte buffer that holds a secret, zeroed when dropped (best effort: no `unsafe`, so a copy an allocator or a
/// library made is out of reach).
pub(crate) struct Wiped(pub(crate) Vec<u8>);

impl Drop for Wiped {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

/// Whether `s` is shaped like an nv-stx token (`nvx1` + one lowercase letter + `_`): per SEAM-17 §3.24.1 such an
/// argument is refused, never sent, never echoed.
pub(crate) fn looks_secret(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() > 6 && b.starts_with(b"nvx1") && b[4].is_ascii_lowercase() && b[5] == b'_'
}

/// A `--username` value: non-empty, at most 256 bytes, no control character, not token-shaped.
///
/// # Errors
/// A usage message that never echoes the value.
pub(crate) fn username(s: &str) -> Result<String, String> {
    if s.is_empty() || s.len() > MAX_USERNAME || s.chars().any(char::is_control) {
        return Err(format!(
            "--username must be 1-{MAX_USERNAME} bytes without control characters"
        ));
    }
    if looks_secret(s) {
        return Err("--username looks like a token: a secret is never an argument".to_owned());
    }
    Ok(s.to_owned())
}

/// The usage error for a password given as an argument (per SEAM-17 §3.24.1, INV-MGT-37).
pub(crate) const PASSWORD_ARGUMENT: &str = "a password is never an argument (SEAM-17 §3.24.1): give --password-file \
     <path>, a regular 0600 file you own (one line; one trailing newline is stripped), --password-ssm <parameter> on \
     the operator host, or --password-prompt to type it on a terminal with echo off";

/// `POST /v1/auth/sessions`'s head for a JSON body of `len` bytes: no `Authorization`, as the login route is the one
/// route served without a session (SEAM-17 OD-MGT-27).
///
/// # Errors
/// A message when the host header could end a header line.
pub(crate) fn login_head(host: &str, len: usize) -> Result<String, String> {
    visible(host, "the Host header")?;
    Ok(format!(
        "POST {SESSIONS_PATH} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nUser-Agent: {USER_AGENT}\r\n\
         Content-Type: application/json\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
    ))
}

/// `DELETE /v1/auth/sessions/current`'s head under `bearer`, with an empty body.
///
/// # Errors
/// A message when the host or the token could end a header line (never the token itself).
pub(crate) fn logout_head(host: &str, bearer: &str) -> Result<String, String> {
    visible(host, "the Host header")?;
    visible(bearer, "the token file")?;
    Ok(format!(
        "DELETE {CURRENT_SESSION_PATH} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nAuthorization: Bearer \
         {bearer}\r\nUser-Agent: {USER_AGENT}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    ))
}

fn visible(s: &str, what: &str) -> Result<(), String> {
    if s.is_empty() || !s.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(format!("{what} holds a byte that is not visible ASCII"));
    }
    Ok(())
}

/// The login body, borrowed so the password is in no `String` of ours (the decoded form is `LoginRequest`, which
/// `the_login_body_is_a_login_request` checks).
#[derive(Serialize)]
struct LoginBody<'a> {
    mechanism: &'a str,
    username: &'a str,
    password: &'a str,
}

/// The password in `path` (per SEAM-17 §3.24.1, INV-MGT-37): opened `O_NOFOLLOW|O_NONBLOCK`, then the descriptor's
/// `fstat` must be a regular file `owned` accepts, of mode 0600 or stricter and at most [`MAX_PASSWORD_FILE`] bytes;
/// one trailing `\n` is stripped and the rest must be non-empty UTF-8. Nothing is checked by path before the open.
///
/// # Errors
/// A message naming the file, never its content.
pub(crate) fn read_password(path: &Path, owned: &OwnerCheck) -> Result<Wiped, String> {
    let shown = path.display();
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("cannot open {shown} (a symbolic link is refused): {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot read {shown}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{shown} is not a regular file"));
    }
    // SEAM-17 INV-MGT-37: a secret comes from a TTY, a descriptor or a 0600 file, never one others can read
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "{shown} must have mode 0600 (no group or other access)"
        ));
    }
    // SEAM-17 INV-MGT-37: the caller's own file only, never one another user could have placed
    if !owned(&meta) {
        return Err(format!("{shown} is not owned by the caller"));
    }
    if meta.len() > MAX_PASSWORD_FILE {
        return Err(format!("{shown} is larger than {MAX_PASSWORD_FILE} bytes"));
    }
    // the capacity covers the bound, so the buffer never reallocates and leaves no unzeroed copy behind
    let mut buf = Wiped(Vec::with_capacity(
        usize::try_from(MAX_PASSWORD_FILE).unwrap_or(4096) + 1,
    ));
    (&mut file)
        .take(MAX_PASSWORD_FILE + 1)
        .read_to_end(&mut buf.0)
        .map_err(|e| format!("cannot read {shown}: {e}"))?;
    if buf.0.len() as u64 > MAX_PASSWORD_FILE {
        return Err(format!("{shown} is larger than {MAX_PASSWORD_FILE} bytes"));
    }
    if buf.0.last() == Some(&b'\n') {
        buf.0.pop();
    }
    if buf.0.is_empty() {
        return Err(format!("{shown} holds no password"));
    }
    if std::str::from_utf8(&buf.0).is_err() {
        return Err(format!("{shown} is not UTF-8 text"));
    }
    Ok(buf)
}

/// The token file's directory (`.` for a bare file name).
fn parent(dest: &Path) -> &Path {
    match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// The directory a token goes into, by its own `lstat` (never followed): a directory, not a symlink, the caller's,
/// and not group- or other-writable.
fn check_dir(dir: &Path, meta: &Metadata, owned: &OwnerCheck) -> Result<(), String> {
    let shown = dir.display();
    if meta.file_type().is_symlink() {
        return Err(format!(
            "{shown} is a symbolic link: the token directory must be a real directory"
        ));
    }
    if !meta.is_dir() {
        return Err(format!("{shown} is not a directory"));
    }
    if !owned(meta) {
        return Err(format!("{shown} is not owned by the caller"));
    }
    if meta.permissions().mode() & 0o022 != 0 {
        return Err(format!(
            "{shown} is group- or other-writable: the token directory must not be (chmod 700)"
        ));
    }
    Ok(())
}

/// Readies `dest` for a token (per SEAM-17 §3.24.1): creates its directory 0700 when absent, then checks the
/// directory ([`check_dir`]) and that `dest`, if present, is a regular file and not a symlink. Called before the
/// login is sent and again before the write.
///
/// # Errors
/// A message naming the path.
pub(crate) fn prepare_destination(dest: &Path, owned: &OwnerCheck) -> Result<(), String> {
    if dest.file_name().is_none() {
        return Err(format!("{} names no token file", dest.display()));
    }
    let dir = parent(dest);
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
            std::fs::symlink_metadata(dir)
                .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
        }
        Err(e) => return Err(format!("cannot read {}: {e}", dir.display())),
    };
    check_dir(dir, &meta, owned)?;
    match std::fs::symlink_metadata(dest) {
        Ok(m) if m.file_type().is_symlink() => Err(format!(
            "{} is a symbolic link: the token file must be a regular file",
            dest.display()
        )),
        Ok(m) if !m.is_file() => Err(format!("{} is not a regular file", dest.display())),
        // per the XO's amendment 2 (pilot review H1): an existing token file is the caller's own and writable by no one
        // else, as its directory is; a foreign or loose file is refused, never renamed over
        Ok(m) if !owned(&m) => Err(format!("{} is not owned by the caller", dest.display())),
        Ok(m) if m.permissions().mode() & 0o022 != 0 => Err(format!(
            "{} is group- or other-writable: the token file must not be (chmod 600)",
            dest.display()
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot read {}: {e}", dest.display())),
    }
}

/// Writes `line` to a fresh 0600 temporary file in `dest`'s directory (`O_CREAT|O_EXCL|O_NOFOLLOW`), fsyncs it and
/// renames it over `dest`, then fsyncs the directory (best effort). A temporary file this call created is removed on
/// every failure; one it did not create is never touched.
///
/// # Errors
/// A message naming the path.
pub(crate) fn install_token(dest: &Path, line: &[u8]) -> Result<(), String> {
    let dir = parent(dest);
    let name = dest
        .file_name()
        .ok_or_else(|| format!("{} names no token file", dest.display()))?
        .to_string_lossy()
        .into_owned();
    let mut created = None;
    for _ in 0..TMP_TRIES {
        let tmp = dir.join(format!(
            ".{name}.{}.{}.tmp",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW)
            .open(&tmp)
        {
            Ok(f) => {
                created = Some((tmp, f));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("cannot create a file in {}: {e}", dir.display())),
        }
    }
    let Some((tmp, mut f)) = created else {
        return Err(format!(
            "cannot create a temporary file in {}",
            dir.display()
        ));
    };
    let written = f
        .write_all(line)
        .and_then(|()| f.sync_all())
        .and_then(|()| {
            drop(f);
            std::fs::rename(&tmp, dest)
        });
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot write {}: {e}", dest.display()));
    }
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// The session as stdout shows it: SESSION, EXPIRES and AUDIENCE rows, or the `session` object for `--output json`.
fn session_text(resp: &LoginResponse, output: Output) -> String {
    match output {
        Output::Json | Output::Agent | Output::Raw => {
            let mut s = serde_json::to_string(&resp.session).unwrap_or_default();
            s.push('\n');
            s
        }
        Output::Table => {
            let s = &resp.session;
            let rows = [
                ("SESSION", s.session_id.as_str()),
                ("EXPIRES", s.access_expires_at.as_str()),
                ("AUDIENCE", s.audience.as_str()),
            ];
            let mut t = String::new();
            for (k, v) in rows {
                t.push_str(format!("{k:<8}  {v}").trim_end());
                t.push('\n');
            }
            t
        }
    }
}

/// The token file `login` and `logout` act on.
fn token_destination<'a>(w: &'a impl Wire, verb: &str, err: &mut impl Write) -> Option<&'a Path> {
    let d = w.token_file();
    if d.is_none() {
        let _ = writeln!(
            err,
            "nv-stxctl: {verb} needs a token file: a profile (its state-directory token) or --token-file <path>"
        );
    }
    d
}

/// `login --username <u> --password-file <p>|--password-ssm <name>|--password-prompt`: everything that can be refused
/// is refused before the connection. With `--password-prompt` (S2.19 D2: opt-in) the password is typed on `terminal`
/// (stdin in the CLI) with echo off, and a `terminal` that is not a terminal is refused ([`prompt::prompt_password`]).
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_login(
    w: &impl Wire,
    username: &str,
    password: &PasswordSource,
    terminal: BorrowedFd<'_>,
    owned: &OwnerCheck,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let Some(dest) = token_destination(w, "login", err) else {
        return EXIT_USAGE;
    };
    // per SEAM-17 §3.24.1, a 0600 file, the operator host's SSM helper, or a terminal with echo off; never a pipe
    let read = read_source(password, terminal, owned, err);
    let password = match read {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_USAGE;
        }
    };
    if let Err(e) = prepare_destination(dest, owned) {
        let _ = writeln!(err, "nv-stxctl: {e}");
        return EXIT_USAGE;
    }
    let Ok(password_text) = std::str::from_utf8(&password.0) else {
        return EXIT_USAGE;
    };
    let mut body = Wiped(Vec::with_capacity(
        64 + 6 * (username.len() + password_text.len()),
    ));
    let encoded = serde_json::to_writer(
        &mut body.0,
        &LoginBody {
            mechanism: MECHANISM_LOCAL,
            username,
            password: password_text,
        },
    );
    if encoded.is_err() {
        return EXIT_INTERNAL;
    }
    let host = w.host_header();
    let head = match login_head(&host, body.0.len()) {
        Ok(h) => h,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_USAGE;
        }
    };
    let (status, answer) = match w.send(&[head.as_bytes(), body.0.as_slice()]) {
        Ok((status, answer)) => (status, Wiped(answer)),
        Err(f) => {
            w.failure(&f, err);
            if f.sent {
                let _ = writeln!(
                    err,
                    "nv-stxctl: the login's outcome is unknown: a session may exist; no token was written"
                );
            }
            return transport_exit(&f, true);
        }
    };
    drop(body);
    drop(password);
    finish_login(w, &host, dest, status, &answer, owned, out, err)
}

/// A login's answer (`POST /v1/auth/sessions`, or a provider mechanism's `complete`): a refusal writes nothing and
/// exits by its problem; a `LoginResponse` whose access token is an `nvx1a_` token is written to `dest` and the
/// session printed.
#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_login(
    w: &impl Wire,
    host: &str,
    dest: &Path,
    status: u16,
    answer: &Wiped,
    owned: &OwnerCheck,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    w.identity(err);
    if !(200..300).contains(&status) {
        // a refusal writes nothing, and an existing token file stays as it was
        print_body(w, &answer.0, out);
        let _ = writeln!(err, "HTTP {status}");
        return problem_exit(&answer.0);
    }
    // the answer holds tokens: it is never printed, only decoded
    let Ok(resp) = serde_json::from_slice::<LoginResponse>(&answer.0) else {
        let _ = writeln!(
            err,
            "nv-stxctl: HTTP {status}: the answer is not a login response; no token was written"
        );
        return EXIT_INTERNAL;
    };
    let access = resp.access_token.expose();
    if !access.starts_with(ACCESS_PREFIX)
        || access.len() == ACCESS_PREFIX.len()
        || visible(access, "the access token").is_err()
    {
        let _ = writeln!(
            err,
            "nv-stxctl: HTTP {status}: the answer's access token is not an {ACCESS_PREFIX} token; no token was written"
        );
        return EXIT_INTERNAL;
    }
    let mut line = Wiped(Vec::with_capacity(access.len() + 1));
    line.0.extend_from_slice(access.as_bytes());
    line.0.push(b'\n');
    // the directory may have changed during the exchange: checked again, right before the write
    if let Err(e) = prepare_destination(dest, owned).and_then(|()| install_token(dest, &line.0)) {
        // S2.14 slice 2: the cluster endpoint serves no logout, so its session is never reported as ended
        if !w.ends_sessions() {
            let _ = writeln!(
                err,
                "nv-stxctl: logged in, but the token was not written ({e}); the {} serves no logout: the session stays \
                 live until it expires",
                w.peer()
            );
            return EXIT_INTERNAL;
        }
        // XO follow-up on #1500 (review L3): a session nobody holds is ended, best effort, with the token just issued;
        // the exit stays non-zero either way, and only a 2xx (or the 401 of a session already gone) says it ended
        let ended = logout_head(host, access)
            .ok()
            .map(|h| Wiped(h.into_bytes()))
            .and_then(|h| w.send(&[h.0.as_slice()]).ok())
            .is_some_and(|(s, _)| (200..300).contains(&s) || s == 401);
        let _ = writeln!(
            err,
            "nv-stxctl: logged in, but the token was not written ({e}); {}",
            if ended {
                "the session was ended again (logout sent)"
            } else {
                "ending the session failed: it stays live until it expires"
            }
        );
        return EXIT_INTERNAL;
    }
    let _ = out.write_all(session_text(&resp, w.output()).as_bytes());
    let _ = writeln!(err, "logged in; token written to {}", dest.display());
    0
}

/// Removes the token file `logout` presented; a file already gone counts as removed.
fn remove_token(dest: &Path) -> Result<(), String> {
    match std::fs::remove_file(dest) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot remove {}: {e}", dest.display())),
    }
}

/// A token file `logout` could not use (refused by `load_token`, or not a usable bearer): per the XO's amendment 4
/// (pilot review H2) the local copy still goes, since a loose or foreign file may hold a live token. `remove_file`
/// unlinks a symlink itself, never its target. Nothing was sent, so the session may still be live, and the caller
/// exits non-zero. An absent file is left as it is, with no line.
fn refused_token_removed(dest: &Path, err: &mut impl Write) {
    if std::fs::symlink_metadata(dest).is_err() {
        return;
    }
    match remove_token(dest) {
        Ok(()) => {
            let _ = writeln!(
                err,
                "nv-stxctl: {} removed; nothing was sent, so the session may still be live until it expires",
                dest.display()
            );
        }
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
        }
    }
}

/// `logout`: `DELETE /v1/auth/sessions/current` with the file's bearer, then the token file is removed whatever the
/// answer; a session that may still be live is never reported as ended.
pub(crate) fn run_logout(
    w: &impl Wire,
    owned: &OwnerCheck,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let Some(dest) = token_destination(w, "logout", err) else {
        return EXIT_USAGE;
    };
    let token = match load_token(dest, owned) {
        Ok(t) => Wiped(t.into_bytes()),
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            refused_token_removed(dest, err);
            return EXIT_USAGE;
        }
    };
    let host = w.host_header();
    let head = match std::str::from_utf8(&token.0)
        .map_err(|_| "the token file is not text".to_owned())
        .and_then(|t| logout_head(&host, t))
    {
        Ok(h) => Wiped(h.into_bytes()),
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            drop(token);
            refused_token_removed(dest, err);
            return EXIT_USAGE;
        }
    };
    let answer = w.send(&[head.0.as_slice()]);
    drop(head);
    drop(token);
    // per the XO's amendment: the local token goes whatever the answer
    let removed = remove_token(dest);
    let shown = dest.display();
    let peer = w.peer();
    let code = match answer {
        Ok((status, body)) => {
            w.identity(err);
            if (200..300).contains(&status) {
                if removed.is_ok() {
                    let _ = writeln!(err, "logged out; session ended; {shown} removed");
                }
                0
            } else if status == 401 {
                if removed.is_ok() {
                    let _ = writeln!(
                        err,
                        "HTTP 401: the session was already gone; {shown} removed"
                    );
                }
                0
            } else {
                print_body(w, &body, out);
                let _ = writeln!(err, "HTTP {status}");
                let _ = writeln!(
                    err,
                    "nv-stxctl: the {peer} did not end the session: it may still be live until it expires; {shown} {}",
                    if removed.is_ok() { "removed" } else { "kept" }
                );
                problem_exit(&body)
            }
        }
        Err(f) => {
            w.failure(&f, err);
            let what = if f.sent {
                "the logout's outcome is unknown: the session may still be live until it expires"
                    .to_owned()
            } else {
                format!(
                    "the logout never reached the {peer}: the session may still be live until it expires"
                )
            };
            let _ = writeln!(
                err,
                "nv-stxctl: {what}; {shown} {}",
                if removed.is_ok() { "removed" } else { "kept" }
            );
            transport_exit(&f, true)
        }
    };
    match removed {
        Ok(()) => code,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            if code == 0 { EXIT_INTERNAL } else { code }
        }
    }
}

#[cfg(test)]
mod tests;
