//! `nv-stxctl console profile …` (WP-D1-02 task 8): the console's profile deployments, a pinned set of provider
//! digests installed on one card in dependency order, nothing auto-installed, through the console client of
//! [`super`].
//!
//! - `console profile deploy --device <nd_…> --install <sha256:…>[=<instance>] [--install …] [--idempotency-key <key>]`:
//!   `POST /v1/system/profile-deployments` `{targets: {devices: [nd_…]}, installs: [{artifact, target_instance}, …]}`
//!   with an `Idempotency-Key`: the one given, else one the CLI generates (SEAM-17 §3.24.1), printed on stderr with the
//!   replay line. The installs go in the order given; the console orders them by the manifests' dependencies and
//!   refuses a set that does not pin every dependency (`DEP_DEPENDENCY_MISSING`), with nothing recorded. A lost answer
//!   is `outcome_unknown` (12): replay with the printed key. No `--wait`: read the profile with `show`.
//! - `console profile show <dj_…>`: `GET /v1/system/profile-deployments/{dj}`, the profile with each step's job and
//!   that job's state.
//! - `console profile list` (S2.19 plan slice 14): `GET /v1/system/profile-deployments`, every profile deployment
//!   (`console:jobs.run`, like the create and the detail: `console.admin` only).
//!
//! The device, each digest and instance, and the ID are checked before any connection (exit 2, nothing sent), so none
//! can reshape the path or the body.

use std::io::Write;

use nv_stx_types::id::NodeId;

use super::groups::head;
use super::jobs::{dj, instance, keyed_post_head};
use super::{ConsoleRemote, answer, failed, send};
use crate::remote::{EXIT_INTERNAL, EXIT_USAGE, idem};

/// The profile deployments (WP-D1-02 task 8).
pub(crate) const PROFILE_DEPLOYMENTS_PATH: &str = "/v1/system/profile-deployments";

/// A profile-deployment command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProfileCommand {
    /// `profile deploy --device <nd_…> --install <digest>[=<instance>]… [--idempotency-key <key>]`.
    Deploy {
        node_id: String,
        /// (artifact, target instance; `None` for a plugin), in the order given.
        installs: Vec<(String, Option<String>)>,
        /// `None`: generated at run time.
        key: Option<String>,
    },
    /// `profile show <dj>`.
    Show(String),
    /// `profile list`.
    List,
}

pub(super) const USAGE: &str = "console profile serves `deploy --device <nd_…> --install <sha256:…>[=<instance>] [--install …] \
                     [--idempotency-key <key>]`, `show <dj_…>` and `list`";

/// One `--install <sha256:…>[=<instance>]`: a provider names its hosted instance; a plugin names none (the card's
/// plugin form, S2.7 3e B1; S2.6), and its member then carries no `target_instance`.
fn install(v: &str) -> Result<(String, Option<String>), String> {
    let (d, i) = match v.split_once('=') {
        Some((d, i)) => (d, Some(i)),
        None => (v, None),
    };
    let digest_ok = d.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    if !digest_ok {
        return Err(format!(
            "--install {d}: not an artifact digest (sha256:<64 lowercase hex>)"
        ));
    }
    let i = i
        .map(|i| {
            instance(i).map_err(|_| {
                format!("--install …={i}: not an instance name ([a-z][a-z0-9-]{{0,63}})")
            })
        })
        .transpose()?;
    Ok((d.to_owned(), i))
}

/// Parses the words after `console profile`, with `deploy`'s flags.
///
/// # Errors
/// A usage message.
pub(crate) fn parse(
    words: &[&str],
    device: Option<&str>,
    installs: &[&str],
    key: Option<&str>,
) -> Result<ProfileCommand, String> {
    match words {
        ["deploy"] => {
            let d = device.ok_or("console profile deploy needs --device <nd_…>")?;
            let node_id = NodeId::parse_text(d)
                .ok()
                .filter(|n| n.to_text() == d)
                .map(|_| d.to_owned())
                .ok_or_else(|| format!("{d} is not a node ID (nd_…)"))?;
            if installs.is_empty() {
                return Err(
                    "console profile deploy needs at least one --install <sha256:…>[=<instance>]"
                        .to_owned(),
                );
            }
            let installs = installs
                .iter()
                .map(|v| install(v))
                .collect::<Result<Vec<_>, _>>()?;
            let key = key
                .map(|k| {
                    nv_stx_mgmt_api::package::idempotency(k)
                        .map(str::to_owned)
                        .map_err(|_| {
                            "--idempotency-key is not a valid Idempotency-Key (16-128 of [A-Za-z0-9._~-])"
                                .to_owned()
                        })
                })
                .transpose()?;
            Ok(ProfileCommand::Deploy {
                node_id,
                installs,
                key,
            })
        }
        ["show", d] if device.is_none() && installs.is_empty() && key.is_none() => {
            Ok(ProfileCommand::Show(dj(d)?))
        }
        ["list"] if device.is_none() && installs.is_empty() && key.is_none() => {
            Ok(ProfileCommand::List)
        }
        ["show", _] | ["list"] => Err(
            "--device, --install and --idempotency-key belong to `console profile deploy`"
                .to_owned(),
        ),
        _ => Err(USAGE.to_owned()),
    }
}

/// The create's body (module doc).
pub(crate) fn deploy_body(node_id: &str, installs: &[(String, Option<String>)]) -> String {
    let installs: Vec<serde_json::Value> = installs
        .iter()
        .map(|(a, t)| match t {
            Some(t) => serde_json::json!({"artifact": a, "target_instance": t}),
            None => serde_json::json!({"artifact": a}),
        })
        .collect();
    serde_json::json!({"targets": {"devices": [node_id]}, "installs": installs}).to_string()
}

/// Runs `p` against the console of `c` (`host` its `host:port`).
pub(crate) fn run(
    c: &ConsoleRemote,
    p: &ProfileCommand,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    match p {
        ProfileCommand::Show(_) | ProfileCommand::List => {
            let target = match p {
                ProfileCommand::Show(d) => format!("{PROFILE_DEPLOYMENTS_PATH}/{d}"),
                _ => PROFILE_DEPLOYMENTS_PATH.to_owned(),
            };
            let Some(h) = head("GET", &target, host, token, None, None) else {
                let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
                return EXIT_USAGE;
            };
            match send(c, &[h.as_bytes()]) {
                Ok((status, b)) => answer(c, host, status, &b, out, err),
                Err(f) => failed(host, &f, false, err),
            }
        }
        ProfileCommand::Deploy {
            node_id,
            installs,
            key,
        } => {
            let key = match key.clone().map_or_else(idem::generate, Ok) {
                Ok(k) => k,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_INTERNAL;
                }
            };
            let flags: String = installs
                .iter()
                .map(|(a, t)| match t {
                    Some(t) => format!(" --install {a}={t}"),
                    None => format!(" --install {a}"),
                })
                .collect();
            let _ = writeln!(
                err,
                "idempotency key: {key} (replay: nv-stxctl ... console profile deploy --device {node_id}{flags} \
                 --idempotency-key {key})"
            );
            let body = deploy_body(node_id, installs);
            let Some(h) = keyed_post_head(PROFILE_DEPLOYMENTS_PATH, host, token, &key, body.len())
            else {
                let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
                return EXIT_USAGE;
            };
            match send(c, &[h.as_bytes(), body.as_bytes()]) {
                Ok((status, b)) => answer(c, host, status, &b, out, err),
                // the profile may have been recorded: replay with the same key
                Err(f) => failed(host, &f, true, err),
            }
        }
    }
}
