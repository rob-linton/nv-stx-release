//! `nv-stx-plugin core recover --inspect|--restart` (S2.12, WP-D1-12 tasks 1-4; SEAM-19 §3.22, SEAM-17 §3.18.5,
//! SEAM-23 §3.20.4): SSH/OS inspection, or a restart, of a development card's core when its console channel is gone.
//!
//! 1. The target comes only from the session (task 1). The session is read from the PDK console through `nv-stxctl
//!    console dev sessions show <ds> --output json` (the body unchanged, the same verb the PDK MCP adapter runs). It
//!    must be `active` and unexpired, pin `--card`, and carry an `ssh_recovery` scope that names exactly `--card` and
//!    allows the action asked for (`inspect` or `restart`); anything else is refused before any connection. A dead console is never permission to pick
//!    another card: there is no fallback target.
//! 2. The host key is pinned. `ssh-keyscan` collects what the host offers; each key is fingerprinted with `ssh-keygen
//!    -l -E sha256 -f -` and only a key whose fingerprint equals the scope's `host_key_sha256` goes into a temporary
//!    known_hosts file (0600, in a 0700 directory removed afterwards). No match: refused, and ssh never runs. ssh
//!    then runs with `StrictHostKeyChecking=yes` against that file alone, so its own check enforces the pin too.
//! 3. ssh runs only as the scope's account, with the caller's key file (a regular file owned by the caller with no
//!    group or other access; only its path goes on argv, after `-i`), no agent, no config file, no control socket and
//!    no password or keyboard-interactive fallback.
//! 4. Read-only commands only (tasks 2-3): `cat` of the supervision state file. Its `node_id` must equal `--card`,
//!    its `mode` must be `development`, its `management_key_fingerprint` must equal the one the console pinned from
//!    the card's registration, and its `development_epoch` must equal the session's pin for the card when it has one.
//!    A mismatch stops before the inspection (`permission_denied`). The file is the agent's persistent one in its
//!    state directory (written at READY and after every mode transition, so it outlives a crashed agent), read with
//!    `sudo -n cat` because that directory is 0700. When it is absent or unreadable (an agent that never reached
//!    READY) `systemctl list-units 'nv-stx-*' --all --no-pager` runs instead, reported as `source: static-profile`
//!    with `node_verified: false`; then `systemctl status` and a bounded `journalctl` of `nv-stx-agent.service`.
//! 5. `--restart` (task 4) runs the static supervision profile's `restart` command and nothing else: `sudo -n
//!    systemctl restart nv-stx-agent.service` (non-interactive, so a sudo that wants a password fails instead of
//!    waiting), between a `systemctl status` before and a `systemctl is-active` after. It never kills a process,
//!    copies or installs a package or edits `/var/lib/nv-stx` (INV-CON-40). It runs only on a card whose
//!    supervision state verified above: with no state file the card's identity is unproven and the restart is
//!    refused (`permission_denied`; `--inspect` still works there). A restart is a new process: the report says the
//!    agent's volatile context is lost and that operations awaiting reconciliation are reconciled before any retry.
//! 6. The action is recorded as an `OsActionRecord` through `nv-stxctl console dev os-actions report` (SEAM-23
//!    §3.20.4) whenever it reached the card, a failed restart included; a failed record is reported and the command
//!    exits non-zero.
//!
//! The report is JSON on stdout: each step's command, exit and bounded output, `source` and `node_verified`.

use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use nv_stx_errors::ErrorKind;
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use serde_json::{Value, json};

use crate::failure::Failure;

/// The agent's runtime state file (SEAM-19 §3.22).
pub(crate) const STATE_FILE: &str = "/var/lib/nv-stx/agent/supervision-state.json";
/// The core unit the static supervision profile names (`packaging/core/share/supervision-profile.json`).
const AGENT_UNIT: &str = "nv-stx-agent.service";
/// The remote commands, fixed strings: none takes a value from the session or the caller.
const CAT_STATE: &str = "sudo -n cat /var/lib/nv-stx/agent/supervision-state.json";
const LIST_UNITS: &str = "systemctl list-units 'nv-stx-*' --all --no-pager";
const STATUS: &str = "systemctl status nv-stx-agent.service --no-pager";
const JOURNAL: &str = "journalctl -u nv-stx-agent.service -n 200 --no-pager";
/// The static supervision profile's `restart` (`["systemctl", "restart", "nv-stx-agent.service"]`), through a
/// non-interactive sudo because the scope's account is a login account.
const RESTART: &str = "sudo -n systemctl restart nv-stx-agent.service";
const IS_ACTIVE: &str = "systemctl is-active nv-stx-agent.service";
/// Bytes of each stream kept in the report.
const MAX_OUTPUT: usize = 64 * 1024;
/// Host keys considered from one scan.
const MAX_KEYS: usize = 16;
/// ssh's own exit for a connection or authentication failure.
const SSH_FAILED: i32 = 255;
/// nv-stxctl's exit for a concealed 404 (SEAM-20 §3.26 `not_found`).
const CTL_NOT_FOUND: i32 = 5;

/// The OS action `core recover` takes (the console's `OsActionKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OsAction {
    /// Read-only inspection.
    Inspect,
    /// The profile's restart of the agent unit.
    Restart,
}

impl OsAction {
    /// The console's name.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Inspect => "inspect",
            Self::Restart => "restart",
        }
    }
}

/// Parsed `core recover` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecoverArgs {
    pub(crate) action: OsAction,
    pub(crate) session: String,
    pub(crate) card: String,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) key_file: PathBuf,
    pub(crate) profile: Option<String>,
    pub(crate) nv_stxctl: Option<String>,
}

/// `<prefix>` and 26 of `[0-9a-z]`: the text form of a SEAM-02 ID, so it can never reshape an argv.
fn id_shape(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix).is_some_and(|r| {
        r.len() == 26
            && r.bytes()
                .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
    })
}

/// `host`, `host:port` or `[v6]:port`: a DNS name or address, never starting with `-`.
fn host_port(s: &str) -> Option<(String, u16)> {
    let (host, port) = match s.strip_prefix('[') {
        Some(r) => {
            let (h, rest) = r.split_once(']')?;
            let port = if rest.is_empty() {
                "22"
            } else {
                rest.strip_prefix(':')?
            };
            if h.is_empty()
                || !h
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
            {
                return None;
            }
            (h, port)
        }
        None => s.split_once(':').unwrap_or((s, "22")),
    };
    let name_ok = |h: &str| {
        (1..=253).contains(&h.len())
            && !h.starts_with(['-', '.'])
            && h.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':')
    };
    let port = port.parse::<u16>().ok().filter(|p| *p != 0)?;
    name_ok(host).then(|| (host.to_owned(), port))
}

/// A profile name for `nv-stxctl --profile`: 1-64 of `[A-Za-z0-9._-]`, not starting with `-`.
fn profile_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Parses the words after `core recover`.
///
/// # Errors
/// A usage message.
pub(crate) fn parse_recover(args: &[String]) -> Result<RecoverArgs, String> {
    let (mut session, mut card, mut host, mut key, mut profile, mut ctl) =
        (None, None, None, None, None, None);
    let mut action = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let slot = match a.as_str() {
            "--inspect" | "--restart" => {
                let x = if a == "--inspect" {
                    OsAction::Inspect
                } else {
                    OsAction::Restart
                };
                if action.replace(x).is_some() {
                    return Err("give one of --inspect and --restart, once".into());
                }
                continue;
            }
            // the report is JSON whether or not this is given
            "--json" => continue,
            "--session" => &mut session,
            "--card" => &mut card,
            "--ssh-host" => &mut host,
            "--ssh-key-file" => &mut key,
            "--profile" => &mut profile,
            "--nv-stxctl" => &mut ctl,
            other => return Err(format!("unknown argument {other:?}")),
        };
        let v = it.next().ok_or_else(|| format!("{a} needs a value"))?;
        if slot.replace(v.clone()).is_some() {
            return Err(format!("{a} given twice"));
        }
    }
    let action = action.ok_or("core recover needs --inspect or --restart")?;
    let session = session.ok_or("--session ds_… is required")?;
    if !id_shape(&session, "ds_") {
        return Err(format!(
            "--session {session} is not a development session ID (ds_…)"
        ));
    }
    let card = card.ok_or("--card nd_… is required")?;
    if !id_shape(&card, "nd_") {
        return Err(format!("--card {card} is not a node ID (nd_…)"));
    }
    let (host, port) = host
        .as_deref()
        .ok_or("--ssh-host <host[:port]> is required")
        .map(host_port)?
        .ok_or("--ssh-host is a host name or address, with an optional :port")?;
    let key = key.ok_or("--ssh-key-file <path> is required")?;
    if key.is_empty() || key.starts_with('-') {
        return Err("--ssh-key-file is a path that does not start with -".into());
    }
    if let Some(p) = profile.as_deref().filter(|p| !profile_name(p)) {
        return Err(format!("--profile {p}: 1-64 of [A-Za-z0-9._-]"));
    }
    Ok(RecoverArgs {
        action,
        session,
        card,
        host,
        port,
        key_file: PathBuf::from(key),
        profile,
        nv_stxctl: ctl,
    })
}

/// One finished child.
#[derive(Debug, Clone, Default)]
pub(crate) struct Ran {
    /// `None` when a signal ended it.
    pub(crate) code: Option<i32>,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

/// How children run: [`System`] for real, a recording fake in tests.
pub(crate) trait Runner {
    /// Runs `program` with `args` (never through a shell), `stdin` written whole and closed.
    fn run(&mut self, program: &str, args: &[String], stdin: Option<&[u8]>)
    -> std::io::Result<Ran>;
}

/// The real runner.
pub(crate) struct System;

impl Runner for System {
    fn run(
        &mut self,
        program: &str,
        args: &[String],
        stdin: Option<&[u8]>,
    ) -> std::io::Result<Ran> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(input)?;
        }
        let out = child.wait_with_output()?;
        Ok(Ran {
            code: out.status.code(),
            stdout: out.stdout,
            stderr: out.stderr,
        })
    }
}

/// At most [`MAX_OUTPUT`] bytes of `b` as text, and whether it was cut.
fn bounded(b: &[u8]) -> (String, bool) {
    let cut = b.len() > MAX_OUTPUT;
    (
        String::from_utf8_lossy(b.get(..MAX_OUTPUT).unwrap_or(b)).into_owned(),
        cut,
    )
}

/// What the session grants for one card: whom SSH may reach and what the card must say about itself.
struct Grant {
    /// The pinned SSH host key fingerprint (`SHA256:…`).
    pin: String,
    /// The login account.
    account: String,
    /// The card's registered management-key fingerprint (`nvfp1:…`).
    management_key: String,
    /// The session's development epoch pin for the card, if it has one yet.
    epoch: Option<String>,
}

/// The unexpired, active session's SSH scope for `card`, allowing `action`.
///
/// # Errors
/// A refusal: the session is not active or has expired (`state_conflict`); the card is not the session's, the session
/// grants no SSH recovery, its scope names another card or does not allow `action` (`permission_denied`); the scope
/// is not in the console's forms (`validation_failed`).
fn gate(session: &Value, card: &str, action: OsAction, now: &str) -> Result<Grant, Failure> {
    let state = session["state"].as_str().unwrap_or("unknown");
    if state != "active" {
        return Err(Failure::new(
            ErrorKind::StateConflict,
            format!("the session is {state}, not active"),
        ));
    }
    if session["expires_at"].as_str().is_none_or(|e| e <= now) {
        return Err(Failure::new(
            ErrorKind::StateConflict,
            "the session has expired",
        ));
    }
    let deny = |d: String| Failure::new(ErrorKind::PermissionDenied, d);
    let cards = session["cards"].as_array().cloned().unwrap_or_default();
    if !cards.iter().any(|c| c.as_str() == Some(card)) {
        return Err(deny(format!("{card} is not one of the session's cards")));
    }
    let scope = &session["ssh_recovery"];
    if !scope.is_object() {
        return Err(deny(
            "the session grants no SSH recovery (no ssh_recovery scope)".into(),
        ));
    }
    if scope["card"].as_str() != Some(card) {
        return Err(deny(format!(
            "the session's SSH recovery scope names {}, not {card}; recovery never reaches another card",
            scope["card"].as_str().unwrap_or("no card")
        )));
    }
    if !scope["actions"]
        .as_array()
        .is_some_and(|a| a.iter().any(|x| x == action.as_str()))
    {
        return Err(deny(format!(
            "the session's SSH recovery scope does not allow {}",
            action.as_str()
        )));
    }
    let pin = scope["host_key_sha256"].as_str().unwrap_or_default();
    let pin_ok = pin.strip_prefix("SHA256:").is_some_and(|b| {
        b.len() == 43
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    });
    let account = scope["account"].as_str().unwrap_or_default();
    let account_ok = (1..=32).contains(&account.len())
        && account
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && account
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    let management_key = scope["management_key_fingerprint"]
        .as_str()
        .unwrap_or_default();
    let key_ok = management_key
        .strip_prefix("nvfp1:")
        .is_some_and(|k| !k.is_empty());
    if !pin_ok || !account_ok || !key_ok {
        return Err(Failure::invalid(
            "the session's SSH recovery scope is not in the console's forms",
        ));
    }
    let epoch = session["development_epochs"].as_array().and_then(|pins| {
        pins.iter()
            .find(|p| p["node_id"].as_str() == Some(card))
            .and_then(|p| p["development_epoch"].as_str())
            .map(str::to_owned)
    });
    Ok(Grant {
        pin: pin.to_owned(),
        account: account.to_owned(),
        management_key: management_key.to_owned(),
        epoch,
    })
}

/// Why the card's own supervision state does not match the session (SEAM-19 §3.22 recovery rule: the card's
/// `node_id`, management-key fingerprint and mode must match the assigned session), or `None` when it does. The
/// epoch is compared only once the session has pinned one for the card.
fn state_mismatch(v: &Value, card: &str, g: &Grant) -> Option<String> {
    if v["node_id"].as_str() != Some(card) {
        return Some(format!("names node {}, not {card}", v["node_id"]));
    }
    if v["mode"].as_str() != Some("development") {
        return Some(format!("names mode {}, not development", v["mode"]));
    }
    if v["management_key_fingerprint"].as_str() != Some(g.management_key.as_str()) {
        return Some(format!(
            "names management key {}, not the registered {}",
            v["management_key_fingerprint"], g.management_key
        ));
    }
    if let Some(pin) = &g.epoch {
        let on_card = match &v["development_epoch"] {
            Value::String(e) => Some(e.clone()),
            Value::Number(e) => Some(e.to_string()),
            _ => None,
        };
        if on_card.as_deref() != Some(pin.as_str()) {
            return Some(format!(
                "names development epoch {}, not the session's {pin}",
                v["development_epoch"]
            ));
        }
    }
    None
}

/// The key file is a regular file (not a symlink) owned by `uid` with no group or other access.
fn check_key_file(p: &Path, uid: u32) -> Result<(), Failure> {
    let m = std::fs::symlink_metadata(p).map_err(|e| Failure::io(p, &e))?;
    if !m.file_type().is_file() || m.uid() != uid || m.mode() & 0o077 != 0 {
        return Err(Failure::invalid(format!(
            "{}: the SSH key file must be a regular file you own with mode 0600 (it is {:o}, uid {})",
            p.display(),
            m.mode() & 0o7777,
            m.uid()
        )));
    }
    Ok(())
}

/// A 0700 scratch directory, removed on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch() -> Result<Scratch, Failure> {
    let base = std::env::temp_dir();
    for n in 0..64u32 {
        let p = base.join(format!("nv-stx-recover-{}-{n}", std::process::id()));
        // create_dir never follows or reuses an existing entry, so the directory is this process's own
        match std::fs::DirBuilder::new().mode(0o700).create(&p) {
            Ok(()) => return Ok(Scratch(p)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(Failure::io(&p, &e)),
        }
    }
    Err(Failure::internal("no free scratch directory name"))
}

/// One `nv-stxctl [--profile P] <words> --output json` call; the body on success.
fn ctl(r: &mut dyn Runner, a: &RecoverArgs, words: &[&str]) -> Result<Value, Failure> {
    let program = a
        .nv_stxctl
        .clone()
        .unwrap_or_else(|| "nv-stxctl".to_owned());
    let mut argv: Vec<String> = a
        .profile
        .iter()
        .flat_map(|p| ["--profile".to_owned(), p.clone()])
        .collect();
    argv.extend(words.iter().map(|w| (*w).to_owned()));
    argv.extend(["--output".to_owned(), "json".to_owned()]);
    let ran = r
        .run(&program, &argv, None)
        .map_err(|e| Failure::new(ErrorKind::DependencyUnavailable, format!("{program}: {e}")))?;
    let (stderr, _) = bounded(&ran.stderr);
    match ran.code {
        Some(0) => serde_json::from_slice(&ran.stdout).map_err(|e| {
            Failure::new(
                ErrorKind::DependencyUnavailable,
                format!("{program}: not JSON: {e}"),
            )
        }),
        Some(CTL_NOT_FOUND) => Err(Failure::new(
            ErrorKind::NotFound,
            format!("{program}: not found: {}", stderr.trim()),
        )),
        c => Err(Failure::new(
            ErrorKind::DependencyUnavailable,
            format!("{program} exited {c:?}: {}", stderr.trim()),
        )),
    }
}

/// The known_hosts lines of the host keys `host` offers whose SHA-256 fingerprint equals `pin`.
///
/// # Errors
/// No key offered (`dependency_unavailable`), or none matches the pin (`permission_denied`, the offered fingerprints
/// named).
fn pinned_keys(r: &mut dyn Runner, host: &str, port: u16, pin: &str) -> Result<String, Failure> {
    let unavailable = |d: String| Failure::new(ErrorKind::DependencyUnavailable, d);
    let args = ["-T", "10", "-p", &port.to_string(), "--", host].map(str::to_owned);
    let scan = r
        .run("ssh-keyscan", &args, None)
        .map_err(|e| unavailable(format!("ssh-keyscan: {e}")))?;
    let text = String::from_utf8_lossy(&scan.stdout).into_owned();
    let field = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic());
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .filter(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            f.len() == 3 && f.iter().all(|x| field(x))
        })
        .take(MAX_KEYS)
        .collect();
    if lines.is_empty() {
        return Err(unavailable(format!(
            "{host}:{port} offered no SSH host key to ssh-keyscan"
        )));
    }
    let (mut matched, mut offered) = (String::new(), Vec::new());
    let args = ["-l", "-E", "sha256", "-f", "-"].map(str::to_owned);
    for line in lines {
        let fp = r
            .run("ssh-keygen", &args, Some(format!("{line}\n").as_bytes()))
            .map_err(|e| unavailable(format!("ssh-keygen: {e}")))?;
        let out = String::from_utf8_lossy(&fp.stdout).into_owned();
        let got = out.split_whitespace().nth(1).unwrap_or_default().to_owned();
        if fp.code == Some(0) && got == pin {
            matched.push_str(line);
            matched.push('\n');
        } else {
            offered.push(got);
        }
    }
    if matched.is_empty() {
        return Err(Failure::new(
            ErrorKind::PermissionDenied,
            format!(
                "{host}:{port} offered host keys {offered:?}, none is the session's pin {pin}: refused, ssh not run"
            ),
        ));
    }
    Ok(matched)
}

/// ssh's argv for one remote `command`: the hardened options, the key path only after `-i`, `--` before the host.
fn ssh_argv(
    known_hosts: &Path,
    key: &Path,
    account: &str,
    host: &str,
    port: u16,
    command: &str,
) -> Vec<String> {
    let mut v: Vec<String> = ["-F", "/dev/null"].map(str::to_owned).to_vec();
    let known = format!("UserKnownHostsFile={}", known_hosts.display());
    for o in [
        "BatchMode=yes",
        "IdentitiesOnly=yes",
        "IdentityAgent=none",
        "ControlMaster=no",
        "ControlPath=none",
        "PasswordAuthentication=no",
        "KbdInteractiveAuthentication=no",
        "StrictHostKeyChecking=yes",
        known.as_str(),
        "GlobalKnownHostsFile=/dev/null",
        "UpdateHostKeys=no",
        "ConnectTimeout=10",
        "ServerAliveInterval=5",
        "ServerAliveCountMax=3",
    ] {
        v.extend(["-o".to_owned(), o.to_owned()]);
    }
    v.extend(["-T", "-i"].map(str::to_owned));
    v.push(key.display().to_string());
    v.extend([
        "-p".to_owned(),
        port.to_string(),
        "-l".to_owned(),
        account.to_owned(),
    ]);
    v.extend(["--", host, command].map(str::to_owned));
    v
}

/// What `core recover` produced: the report, and the failure to exit with after printing it, if any.
#[derive(Debug)]
pub(crate) struct Outcome {
    pub(crate) report: Value,
    pub(crate) failure: Option<Failure>,
}

/// Runs `core recover --inspect|--restart`. `uid` is the caller's (the key file's owner must match); `now_ms` is the
/// workstation's clock, a pre-check only: the console decides liveness itself when the action is recorded.
///
/// # Errors
/// Every refusal before ssh runs, with nothing reached on the card.
pub(crate) fn run_recover(
    a: &RecoverArgs,
    r: &mut dyn Runner,
    now_ms: u64,
) -> Result<Outcome, Failure> {
    let dir = scratch()?;
    let uid = std::fs::metadata(&dir.0)
        .map_err(|e| Failure::io(&dir.0, &e))?
        .uid();
    check_key_file(&a.key_file, uid)?;
    let now = Rfc3339Millis::from_unix_millis(now_ms)
        .ok_or_else(|| Failure::internal("the clock is out of range"))?;
    let session = ctl(r, a, &["console", "dev", "sessions", "show", &a.session])?;
    let grant = gate(&session, &a.card, a.action, now.as_str())?;
    let account = grant.account.clone();
    let known = pinned_keys(r, &a.host, a.port, &grant.pin)?;
    let kh = dir.0.join("known_hosts");
    if kh.display().to_string().contains(char::is_whitespace) {
        return Err(Failure::internal(format!(
            "{}: a scratch path with whitespace",
            kh.display()
        )));
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&kh)
        .and_then(|mut f| f.write_all(known.as_bytes()))
        .map_err(|e| Failure::io(&kh, &e))?;

    let mut steps = Vec::new();
    let mut ssh = |command: &str| -> Ran {
        let argv = ssh_argv(&kh, &a.key_file, &account, &a.host, a.port, command);
        let ran = r.run("ssh", &argv, None).unwrap_or_else(|e| Ran {
            code: None,
            stdout: Vec::new(),
            stderr: format!("ssh: {e}").into_bytes(),
        });
        let ((stdout, so), (stderr, se)) = (bounded(&ran.stdout), bounded(&ran.stderr));
        steps.push(json!({"command": command, "exit": ran.code, "stdout": stdout, "stderr": stderr, "truncated": so || se}));
        ran
    };
    let state = ssh(CAT_STATE);
    let (mut source, mut node, mut node_verified, mut failure) =
        ("supervision-state", Value::Null, false, None);
    match state.code {
        Some(0) => match serde_json::from_slice::<Value>(&state.stdout) {
            Ok(v) => {
                node = json!({
                    "node_id": v["node_id"],
                    "mode": v["mode"],
                    "development_epoch": v["development_epoch"],
                    "management_key_fingerprint": v["management_key_fingerprint"],
                });
                match state_mismatch(&v, &a.card, &grant) {
                    None => node_verified = true,
                    Some(why) => {
                        failure = Some(Failure::new(
                            ErrorKind::PermissionDenied,
                            format!("{STATE_FILE} {why}: stopped before any action"),
                        ));
                    }
                }
            }
            Err(e) => {
                failure = Some(Failure::invalid(format!(
                    "{STATE_FILE} is not JSON ({e}): stopped before any action"
                )))
            }
        },
        Some(SSH_FAILED) | None => {
            failure = Some(Failure::new(
                ErrorKind::DependencyUnavailable,
                format!(
                    "ssh to {}@{}:{} failed: stopped before any action",
                    account, a.host, a.port
                ),
            ));
        }
        Some(_) => {
            source = "static-profile";
            ssh(LIST_UNITS);
        }
    }
    if a.action == OsAction::Restart && failure.is_none() && !node_verified {
        failure = Some(Failure::new(
            ErrorKind::PermissionDenied,
            format!(
                "{STATE_FILE} is absent or unreadable, so the card's node, mode and management key are unproven: \
                 restart refused (--inspect still runs)"
            ),
        ));
    }
    let acted = failure.is_none();
    let mut after = Value::Null;
    if acted {
        ssh(STATUS);
        match a.action {
            OsAction::Inspect => {
                ssh(JOURNAL);
            }
            OsAction::Restart => {
                let restarted = ssh(RESTART);
                let active = ssh(IS_ACTIVE);
                let state = String::from_utf8_lossy(&active.stdout).trim().to_owned();
                after = json!({"active_state": state});
                if restarted.code != Some(0) {
                    failure = Some(Failure::new(
                        ErrorKind::DependencyUnavailable,
                        format!(
                            "`{RESTART}` exited {}: see the step's stderr (sudo may need a password, or the unit \
                             failed to start)",
                            restarted
                                .code
                                .map_or("on a signal".to_owned(), |c| c.to_string())
                        ),
                    ));
                } else if state != "active" {
                    failure = Some(Failure::new(
                        ErrorKind::DependencyUnavailable,
                        format!("{AGENT_UNIT} restarted but is {state:?}, not active"),
                    ));
                }
            }
        }
    }
    let os_action = if acted {
        let words = [
            "console",
            "dev",
            "os-actions",
            "report",
            &a.session,
            "--card",
            &a.card,
            "--action",
            a.action.as_str(),
            "--unit",
            AGENT_UNIT,
        ];
        match ctl(r, a, &words) {
            Ok(v) => json!({"recorded": true, "seq": v["seq"]}),
            Err(f) => {
                let detail = format!(
                    "the {} ran but its OS action record failed ({f}); run `nv-stxctl console dev os-actions list {}` before reporting it again",
                    a.action.as_str(),
                    a.session
                );
                // a failed restart stays the reported failure; the record's failure is in the detail
                failure.get_or_insert(Failure::new(
                    ErrorKind::DependencyUnavailable,
                    detail.clone(),
                ));
                json!({"recorded": false, "detail": detail})
            }
        }
    } else {
        json!({"recorded": false, "detail": "nothing reached the card"})
    };
    let mut report = json!({
        "session_id": a.session,
        "card": a.card,
        "action": a.action.as_str(),
        "target": {"host": a.host, "port": a.port, "account": account, "host_key_sha256": grant.pin, "host_key_verified": true, "management_key_fingerprint": grant.management_key},
        "unit": AGENT_UNIT,
        "source": source,
        "node_verified": node_verified,
        "node": node,
        "steps": steps,
        "os_action": os_action,
    });
    if let (OsAction::Restart, true, Some(m)) = (a.action, acted, report.as_object_mut()) {
        m.insert("after".to_owned(), after);
        // A restart is a new process (SEAM-19 §3.22)
        m.insert(
            "volatile_context".to_owned(),
            json!("lost: the restarted agent is a new process; reconcile the operations it lists as awaiting \
                   reconciliation (GET /v1/operations?state=awaiting_reconciliation) before retrying any"),
        );
    }
    Ok(Outcome { report, failure })
}

#[cfg(test)]
mod tests;
