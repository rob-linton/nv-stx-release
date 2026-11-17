//! `nv-stxctl console grants create|revoke` (WP-D1-14; per SEAM-23 §3.4.5 and its §11 `S/enrollment-grants` row, the
//! grant's content per SEAM-13 §3.6 rule 7): the administrator mints and revokes the console's unattended enrollment
//! grants, through the console client of [`super`].
//!
//! - `console grants create --fingerprint nvfp1:… [--fingerprint …] [--actions a,b,…] --ttl <seconds> --out <path>`:
//!   `POST /v1/system/enrollment-grants` `{allowed_fingerprints, delegated_actions, ttl_s}`. Without `--actions` the
//!   grant delegates [`super::DEFAULT_ACTIONS`]; the set sent is printed on stderr.
//! - `console grants revoke <eg_id> [--reason <text>]`: `POST /v1/system/enrollment-grants/{eg}/revoke` `{reason}`;
//!   an unknown grant is the console's concealed 404 (exit 5).
//!
//! Every argument is checked as the console checks it, before any connection (exit 2, nothing sent): 1-16 exact
//! fingerprints (never a wildcard, per OD-CON-15), each in its canonical display form; 1 to all action groups, each a
//! known name; `--ttl` 1..=86400 (per SEAM-13 §3.6 rule 7); an `eg_…` ID, so it cannot reshape the path; a reason of
//! at most 256 bytes. Grant flags on another verb are refused.
//!
//! The signed grant is a credential, and per SEAM-23 §3.4.5 the 201 is the only place its bytes ever appear:
//! - they go only to `--out`, a NEW file created with mode 0600 (`create_new`, so an existing path or a symlink is
//!   refused) before the request is sent, so a bad `--out` sends nothing;
//! - the file holds exactly the base64 text and one newline, synced before success is reported;
//! - on any failure after the file was made, it is removed (only while the path is still the file this run made);
//! - they never reach stdout, stderr or an error message: the printed view is the 201 without `enrollment_grant`.
//!
//! A lost answer to either POST is `outcome_unknown` (exit 12): a create may then have minted a grant whose ID the CLI
//! cannot know, and stderr says so.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use nv_stx_identity::node::NodeFingerprint;
use nv_stx_types::id::EnrollmentGrantId;

use super::{ConsoleRemote, DEFAULT_ACTIONS, answer, failed, head_for, send};
use crate::remote::{EXIT_INTERNAL, EXIT_USAGE};

/// The enrollment grants (per SEAM-23 §3.4.5).
const ENROLLMENT_GRANTS_PATH: &str = "/v1/system/enrollment-grants";
/// Fingerprints one grant may name (the console's bound).
const MAX_FINGERPRINTS: usize = 16;
/// `not_after ≤ issued_at + 24 h` (per SEAM-13 §3.6 rule 7).
const MAX_TTL_S: u64 = 86_400;
/// The bound on the grant's base64 text (per SEAM-23 §3.4.2: an `enrollment_grant` is at most 4 KiB).
const MAX_GRANT_B64: usize = 4096;
/// Group 8, the one action group outside [`DEFAULT_ACTIONS`] (per SEAM-23 §3.5.3; never a default, per OD-CON-14).
const TRANSFER: &str = "transfer";
/// The revoke `reason` when `--reason` is absent.
const DEFAULT_REVOKE_REASON: &str = "revoked with nv-stxctl";
/// The bound on a revoke `reason` (the console's).
const MAX_REASON: usize = 256;

/// A `console grants` write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GrantsCommand {
    /// `create --fingerprint … --ttl <s> --out <path> [--actions …]`.
    Create {
        /// The allowed fingerprints, canonical display form, in the order given.
        fingerprints: Vec<String>,
        /// The delegated action groups, in the order given.
        actions: Vec<String>,
        /// Whether `actions` is the default set (no `--actions`).
        default_actions: bool,
        /// `ttl_s`.
        ttl_s: u64,
        /// The new file the grant bytes go to.
        out: PathBuf,
    },
    /// `revoke <eg_id> [--reason …]`.
    Revoke {
        /// The grant's `eg_…` ID.
        eg: String,
        /// The revocation's reason.
        reason: String,
    },
}

/// The flags a `console grants` verb may take, as given on the command line.
#[derive(Debug, Default)]
pub(crate) struct GrantFlags<'a> {
    /// Every `--fingerprint`, in order.
    pub(crate) fingerprints: Vec<&'a str>,
    /// `--actions`.
    pub(crate) actions: Option<&'a str>,
    /// `--ttl`.
    pub(crate) ttl: Option<&'a str>,
    /// `--out`.
    pub(crate) out: Option<&'a str>,
    /// `--reason`.
    pub(crate) reason: Option<&'a str>,
}

pub(super) const USAGE: &str = "console grants serves `create --fingerprint nvfp1:… [--fingerprint …] [--actions <a,b>] \
                     --ttl <seconds> --out <path>` and `revoke <eg_id> [--reason <text>]`";

/// Whether `a` names an action group (per SEAM-23 §3.5.3).
fn known_action(a: &str) -> bool {
    a == TRANSFER || DEFAULT_ACTIONS.contains(&a)
}

fn create(f: GrantFlags<'_>) -> Result<GrantsCommand, String> {
    if f.reason.is_some() {
        return Err("--reason belongs to `console grants revoke`".to_owned());
    }
    if !(1..=MAX_FINGERPRINTS).contains(&f.fingerprints.len()) {
        return Err(format!(
            "grants create needs 1-{MAX_FINGERPRINTS} --fingerprint nvfp1:… (one exact card each)"
        ));
    }
    let fingerprints = f
        .fingerprints
        .iter()
        .map(|fp| {
            NodeFingerprint::parse_display(fp)
                .map(|n| n.display())
                .map_err(|_| "--fingerprint is not a card fingerprint (nvfp1:…)".to_owned())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let (actions, default_actions) = match f.actions {
        None => (
            DEFAULT_ACTIONS.iter().map(|a| (*a).to_owned()).collect(),
            true,
        ),
        Some(list) => {
            let actions: Vec<String> = list.split(',').map(str::to_owned).collect();
            if let Some(bad) = actions.iter().find(|a| !known_action(a)) {
                return Err(format!(
                    "--actions: `{bad}` is not an action group ({},{TRANSFER})",
                    DEFAULT_ACTIONS.join(",")
                ));
            }
            if actions.len() > DEFAULT_ACTIONS.len().saturating_add(1) {
                return Err("--actions names each action group at most once".to_owned());
            }
            (actions, false)
        }
    };
    let ttl = f
        .ttl
        .ok_or("grants create needs --ttl <seconds> (1-86400)")?;
    let ttl_s = ttl
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| ttl.parse::<u64>().ok())
        .flatten()
        .filter(|t| (1..=MAX_TTL_S).contains(t))
        .ok_or_else(|| format!("--ttl is a number of seconds, 1-{MAX_TTL_S}"))?;
    let out = f
        .out
        .ok_or("grants create needs --out <path>, a new file for the grant (a credential)")?;
    Ok(GrantsCommand::Create {
        fingerprints,
        actions,
        default_actions,
        ttl_s,
        out: PathBuf::from(out),
    })
}

fn revoke(eg: &str, f: GrantFlags<'_>) -> Result<GrantsCommand, String> {
    if !f.fingerprints.is_empty() || f.actions.is_some() || f.ttl.is_some() || f.out.is_some() {
        return Err(
            "--fingerprint, --actions, --ttl and --out belong to `console grants create`"
                .to_owned(),
        );
    }
    EnrollmentGrantId::parse_text(eg)
        .map_err(|_| format!("{eg} is not an enrollment grant ID (eg_…)"))?;
    let reason = f.reason.unwrap_or(DEFAULT_REVOKE_REASON);
    if reason.len() > MAX_REASON {
        return Err(format!("--reason is at most {MAX_REASON} bytes"));
    }
    Ok(GrantsCommand::Revoke {
        eg: eg.to_owned(),
        reason: reason.to_owned(),
    })
}

/// Parses the words after `console grants` with the grant flags given.
///
/// # Errors
/// A usage message, never a flag's value beyond a bad action name or grant ID.
pub(crate) fn parse(words: &[&str], f: GrantFlags<'_>) -> Result<GrantsCommand, String> {
    match words {
        ["create"] => create(f),
        ["revoke", eg] => revoke(eg, f),
        _ => Err(USAGE.to_owned()),
    }
}

/// The `--out` file this run created: removed again on any failure, but only while the path still names it.
struct NewFile<'a> {
    path: &'a Path,
    file: File,
}

impl<'a> NewFile<'a> {
    /// Creates `path` as a new 0600 file: an existing path, a symlink (dangling or not) or a missing directory fails.
    fn create(path: &'a Path) -> std::io::Result<Self> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        // the umask can only narrow `mode`; set it exactly, on the descriptor
        let made = Self { path, file };
        if let Err(e) = made
            .file
            .set_permissions(std::fs::Permissions::from_mode(0o600))
        {
            made.discard();
            return Err(e);
        }
        Ok(made)
    }

    /// Writes the grant's base64 text and one newline, then syncs it.
    fn write_grant(&mut self, b64: &str) -> std::io::Result<()> {
        self.file.write_all(b64.as_bytes())?;
        self.file.write_all(b"\n")?;
        self.file.sync_all()
    }

    /// Removes the file, if the path is still the inode this run created (never what another process put there).
    fn discard(self) {
        let ours = self.file.metadata().ok().map(|m| (m.dev(), m.ino()));
        let there = std::fs::symlink_metadata(self.path)
            .ok()
            .map(|m| (m.dev(), m.ino()));
        if ours.is_some() && ours == there {
            let _ = std::fs::remove_file(self.path);
        }
    }
}

/// Whether `s` is standard base64 text within the grant bound (so nothing else is ever written as a grant).
fn grant_text(s: &str) -> bool {
    let body = s.trim_end_matches('=');
    !s.is_empty()
        && s.len() <= MAX_GRANT_B64
        && s.len().is_multiple_of(4)
        && s.len().saturating_sub(body.len()) <= 2
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

/// The view the CLI prints and the grant's base64 text, split out of a 2xx body; the ID when the body names a valid one.
fn split_created(body: &[u8]) -> (Option<String>, Option<(Vec<u8>, String)>) {
    let Ok(serde_json::Value::Object(mut view)) = serde_json::from_slice(body) else {
        return (None, None);
    };
    let id = view
        .get("enrollment_grant_id")
        .and_then(|v| v.as_str())
        .filter(|id| EnrollmentGrantId::parse_text(id).is_ok())
        .map(str::to_owned);
    let grant = match view.remove("enrollment_grant") {
        Some(serde_json::Value::String(g)) if grant_text(&g) => g,
        _ => return (id, None),
    };
    let Ok(printed) = serde_json::to_vec(&serde_json::Value::Object(view)) else {
        return (id, None);
    };
    (id, Some((printed, grant)))
}

/// A refusal's body as printed: a JSON object loses any `enrollment_grant` member, so no answer prints grant bytes.
fn without_grant(body: &[u8]) -> Vec<u8> {
    match serde_json::from_slice(body) {
        Ok(serde_json::Value::Object(o)) if o.contains_key("enrollment_grant") => {
            let mut o = o;
            o.remove("enrollment_grant");
            serde_json::to_vec(&serde_json::Value::Object(o)).unwrap_or_default()
        }
        _ => body.to_vec(),
    }
}

/// What to do about a grant that was minted but did not reach `--out`.
fn revoke_hint(id: Option<&str>) -> String {
    match id {
        Some(id) => {
            format!("grant {id} may be active: revoke it with `console grants revoke {id}`")
        }
        None => {
            "a grant may be active: find it among the console's enrollment grants and revoke it"
                .to_owned()
        }
    }
}

/// One POST of `payload` to `path`; the answer, or the exit code of a failure already reported (`mints` for the create,
/// whose lost answer may have minted a grant).
fn post(
    c: &ConsoleRemote,
    (path, payload): (&str, &str),
    mints: bool,
    host: &str,
    token: Option<&str>,
    err: &mut impl Write,
) -> Result<(u16, Vec<u8>), u8> {
    let Some(head) = head_for("POST", path, host, token, Some(payload.len())) else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return Err(EXIT_USAGE);
    };
    send(c, &[head.as_bytes(), payload.as_bytes()]).map_err(|f| {
        if f.sent && mints {
            let _ = writeln!(
                err,
                "nv-stxctl: the create's answer was lost: an enrollment grant may have been minted, and its ID is \
                 unknown (no answer named one); list the console's enrollment grants and revoke any you did not expect"
            );
        }
        // a write whose answer was lost may have changed the console
        failed(host, &f, true, err)
    })
}

/// Runs `g` against the console of `c` (`host` its `host:port`).
pub(crate) fn run(
    c: &ConsoleRemote,
    g: &GrantsCommand,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    match g {
        GrantsCommand::Revoke { eg, reason } => {
            let payload = serde_json::json!({ "reason": reason }).to_string();
            let path = format!("{ENROLLMENT_GRANTS_PATH}/{eg}/revoke");
            match post(c, (&path, &payload), false, host, token, err) {
                Ok((status, body)) => answer(c, host, status, &body, out, err),
                Err(code) => code,
            }
        }
        GrantsCommand::Create {
            fingerprints,
            actions,
            default_actions,
            ttl_s,
            out: path,
        } => {
            let which = if *default_actions {
                "the default actions"
            } else {
                "the actions"
            };
            let _ = writeln!(err, "delegating {which}: {}", actions.join(","));
            let payload = serde_json::json!({
                "allowed_fingerprints": fingerprints,
                "delegated_actions": actions,
                "ttl_s": ttl_s,
            })
            .to_string();
            // the file first: a path that cannot be a new file sends nothing
            let mut file = match NewFile::create(path) {
                Ok(f) => f,
                Err(e) => {
                    let _ = writeln!(
                        err,
                        "nv-stxctl: --out {}: {e} (it must be a new file); nothing sent",
                        path.display()
                    );
                    return EXIT_USAGE;
                }
            };
            let (status, body) = match post(
                c,
                (ENROLLMENT_GRANTS_PATH, &payload),
                true,
                host,
                token,
                err,
            ) {
                Ok(r) => r,
                Err(code) => {
                    file.discard();
                    return code;
                }
            };
            if !(200..300).contains(&status) {
                file.discard();
                return answer(c, host, status, &without_grant(&body), out, err);
            }
            let (id, created) = split_created(&body);
            let Some((view, grant)) = created else {
                file.discard();
                let _ = writeln!(
                    err,
                    "nv-stxctl: HTTP {status}: the answer carries no usable enrollment grant; nothing written; {}",
                    revoke_hint(id.as_deref())
                );
                return EXIT_INTERNAL;
            };
            if let Err(e) = file.write_grant(&grant) {
                file.discard();
                let _ = writeln!(
                    err,
                    "nv-stxctl: --out {}: {e}; the grant's bytes are lost; {}",
                    path.display(),
                    revoke_hint(id.as_deref())
                );
                return EXIT_INTERNAL;
            }
            let code = answer(c, host, status, &view, out, err);
            let _ = writeln!(
                err,
                "the enrollment grant (a single-use credential) is in {} (mode 0600); it is shown nowhere else",
                path.display()
            );
            code
        }
    }
}
