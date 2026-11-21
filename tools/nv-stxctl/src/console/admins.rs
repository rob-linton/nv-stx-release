//! `nv-stxctl console administrators …` (WP-D1-14, MASTER_PLAN S2.14): the console's administrators
//! (`/v1/system/console-administrators`, WP-D1-01 T3), through the console client of [`super`].
//!
//! - `console administrators create <login> --role <role> --password-file <path>`:
//!   `POST /v1/system/console-administrators` `{login, password, role}`; the console answers 201
//!   `{principal_id, login, role, must_change}`, and the new administrator must change the password at first login.
//! - `console administrators set-role <principal_id> <role>`:
//!   `PATCH /v1/system/console-administrators/{principal_id}` `{role}`; the console answers 200
//!   `{principal_id, login, role}`.
//!
//! A role is `console.admin` or `console.read-only`, the console's two presets, and a `principal_id` must parse as a
//! principal ID (`pr_…`), so it cannot reshape the path; each is checked before any connection (exit 2). The route has
//! no read: there is no list or show verb.
//!
//! The password comes only from `--password-file`, read by the token file's rules ([`read_secret_file`]: a regular
//! file the caller owns, mode 0600, never a link), less one trailing newline, or (S2.19 slice C19) from
//! `--password-ssm <parameter>`, the profile's `ssm_helper` over a pipe into a wiped buffer ([`crate::secrets::fetch`]:
//! never on argv or in any environment; no helper, or a helper failure, is exit 2 with nothing sent). The two are
//! mutually exclusive. It is never on argv (there is no `--password`), never printed and never in an error message;
//! it travels only in the request body over the pinned connection. The console's answers never carry it. The console decides who may write: only a `console.admin` holds
//! `console:administrators.admin`, so a read-only administrator's `AUZ_DENIED` (4) and the last admin's
//! `CON_LAST_ADMIN` (6) exit by their problem kind. A lost answer to either write is `outcome_unknown` (12).

use std::io::Write;
use std::path::Path;

use nv_stx_types::id::PrincipalId;

use super::{ConsoleRemote, answer, failed, groups::head, send};
use crate::remote::login::PasswordSource;
use crate::remote::{EXIT_USAGE, OwnerCheck, read_secret_file};

/// The console's administrators (WP-D1-01 T3).
const ADMINISTRATORS_PATH: &str = "/v1/system/console-administrators";

/// The roles a request may set: the console's two presets (per SEAM-23 §11), nothing else.
const ROLES: [&str; 2] = ["console.admin", "console.read-only"];

/// A `console administrators` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AdministratorsCommand {
    /// `create <login> --role <role> --password-file <path>|--password-ssm <parameter>`.
    Create {
        login: String,
        role: &'static str,
        /// Where the new administrator's first password comes from (a file or the SSM helper, never a prompt); read
        /// only by [`run`].
        password: PasswordSource,
    },
    /// `set-role <principal_id> <role>`.
    SetRole {
        principal_id: String,
        role: &'static str,
    },
}

pub(super) const USAGE: &str = "console administrators serves `create <login> --role <console.admin|console.read-only> \
                     --password-file <path>|--password-ssm <parameter>` and `set-role <principal_id> <console.admin|console.read-only>`";

fn role(s: &str) -> Result<&'static str, String> {
    ROLES
        .into_iter()
        .find(|r| *r == s)
        .ok_or_else(|| format!("{s} is not a console role: use console.admin or console.read-only"))
}

fn principal(s: &str) -> Result<String, String> {
    PrincipalId::parse_text(s)
        .map(|_| s.to_owned())
        .map_err(|_| format!("{s} is not a principal ID (pr_…)"))
}

/// Parses the words after `console administrators`, with the `--role`, `--password-file` and `--password-ssm` values
/// if given; `helper` is the profile's `ssm_helper`.
///
/// # Errors
/// A usage message, never a password (none is ever on argv).
pub(crate) fn parse(
    words: &[&str],
    role_flag: Option<&str>,
    password_file: Option<&str>,
    password_ssm: Option<&str>,
    helper: Option<&Path>,
) -> Result<AdministratorsCommand, String> {
    match words {
        ["create", login] => {
            Ok(AdministratorsCommand::Create {
                login: (*login).to_owned(),
                role: role(role_flag.ok_or(
                    "administrators create needs --role <console.admin|console.read-only>",
                )?)?,
                password: super::me::file_or_ssm(
                    "administrators create",
                    ("--password-file", password_file),
                    ("--password-ssm", password_ssm),
                    helper,
                )?,
            })
        }
        ["set-role", id, r] => {
            if role_flag.is_some() || password_file.is_some() || password_ssm.is_some() {
                return Err(
                    "--role, --password-file and --password-ssm belong to `console administrators create` only"
                        .to_owned(),
                );
            }
            Ok(AdministratorsCommand::SetRole {
                principal_id: principal(id)?,
                role: role(r)?,
            })
        }
        _ => Err(USAGE.to_owned()),
    }
}

/// Runs `a` against the console of `c` (`host` its `host:port`), the password file's owner checked by `owned`.
pub(crate) fn run(
    c: &ConsoleRemote,
    a: &AdministratorsCommand,
    host: &str,
    token: Option<&str>,
    owned: &OwnerCheck,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let (method, path, body) = match a {
        AdministratorsCommand::Create {
            login,
            role,
            password,
        } => {
            // read before any connection; a refusal names the file or the parameter, never the content
            let (text, wiped) = match password {
                PasswordSource::File(password_file) => {
                    let text = match read_secret_file(password_file, owned) {
                        Ok(t) => t,
                        Err(e) => {
                            let _ = writeln!(err, "nv-stxctl: {e}; nothing sent");
                            return EXIT_USAGE;
                        }
                    };
                    if text.strip_suffix('\n').unwrap_or(&text).is_empty() {
                        let _ = writeln!(
                            err,
                            "nv-stxctl: {} holds no password; nothing sent",
                            password_file.display()
                        );
                        return EXIT_USAGE;
                    }
                    (text, None)
                }
                // S2.19 slice C19: the helper's stdout pipe into a wiped buffer (one trailing newline already
                // stripped, non-empty UTF-8: `secrets::fetch`'s rules)
                PasswordSource::Ssm(r) => match crate::secrets::fetch(r) {
                    Ok(w) => (String::new(), Some(w)),
                    Err(e) => {
                        let _ = writeln!(err, "nv-stxctl: {e}");
                        return EXIT_USAGE;
                    }
                },
                PasswordSource::Prompt => return EXIT_USAGE,
            };
            let password = match &wiped {
                Some(w) => std::str::from_utf8(&w.0).unwrap_or_default(),
                None => text.strip_suffix('\n').unwrap_or(&text),
            };
            let body = serde_json::json!({ "login": login, "password": password, "role": role });
            ("POST", ADMINISTRATORS_PATH.to_owned(), body.to_string())
        }
        AdministratorsCommand::SetRole { principal_id, role } => (
            "PATCH",
            format!("{ADMINISTRATORS_PATH}/{principal_id}"),
            serde_json::json!({ "role": role }).to_string(),
        ),
    };
    let Some(h) = head(method, &path, host, token, None, Some(body.len())) else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    match send(c, &[h.as_bytes(), body.as_bytes()]) {
        Ok((status, b)) => answer(c, host, status, &b, out, err),
        // both are writes: a lost answer may have changed the console
        Err(f) => failed(host, &f, true, err),
    }
}
