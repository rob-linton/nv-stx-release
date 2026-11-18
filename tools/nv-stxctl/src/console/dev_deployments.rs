//! `nv-stxctl console dev deployments …` (S2.6, WP-D1-06 task 6 client slice): the core deployments of a PDK
//! development session (`/dev/v1/sessions/{ds}/deployments`, per SEAM-17 §3.18.5 `D/deployments`), through the
//! console client of [`super`].
//!
//! - `console dev deployments create <ds> <sha256:…> --target <nd_…> [--idempotency-key <key>]`:
//!   `POST /dev/v1/sessions/{ds}/deployments` `{artifact_digest, artifact_kind: "core", target}` with an
//!   `Idempotency-Key`: the one given, else one the CLI generates (SEAM-17 §3.24.1), printed on stderr with the replay
//!   line, as `console deploy` does. The console runs it as the ordinary `S/deployment-jobs` `core_upgrade` job on the
//!   one card, linked to the session; the 201 prints the deployment's view. A deployment the console recorded `failed`
//!   at create (the cached artifact is missing or not verified) is printed and exits by its code's kind: nothing was
//!   sent to the card. Activation is that job's upgrade plan and start on the card; this command changes no mode and
//!   no epoch.
//! - `console dev deployments list <ds>`: `GET /dev/v1/sessions/{ds}/deployments`, the session's deployments.
//! - `console dev deployments show <ds> <dj_…>`: `GET /dev/v1/sessions/{ds}/deployments/{dj}`.
//!
//! The kind is always `core`: the console serves no other yet (any other is its `ERR_UNSUPPORTED`), so this command has
//! no option that names one and never sends one. The body has exactly the three members above, which is all the
//! console takes (its `deny_unknown_fields` refuses any other, a `mode` or a `development_epoch` among them).
//!
//! Every argument is checked to the console's own rules (`nv-stx-console` `api/dev.rs` `create_deployment`) before any
//! connection (exit 2, nothing sent): `ds` is a `ds_…` ID and `dj` a `dj_…` ID, each in its canonical text form, so
//! neither can reshape the path; the artifact is the one canonical `ArtifactDigest` text form, `sha256:` and 64
//! lowercase hex (its `FromStr`); the target is one canonical `nd_…`; the key is 16-128 of `[A-Za-z0-9._~-]`. `--target`
//! belongs to `create` only, and so does `--idempotency-key` among the `console dev` verbs.
//!
//! What the console answers (exits per SEAM-20 §3.26 through `problem_exit`): only a `pdk` console serves `/dev/v1`,
//! and any other answers the concealed 404 (5); a session that is not the caller's, or none, or an expired or stopped
//! one, is the concealed 404 (5) on every verb, and so is a `dj` the session did not create on `show`; a session whose
//! `permitted_operations` lacks `deployments` refuses `create` with `CON_ACTION_NOT_DELEGATED` (4), and a card the
//! session did not pin with `CON_TARGET_MISMATCH` (4); the same key with another body is `ERR_IDEMPOTENCY_KEY_REUSED`.
//! A lost answer to `create` is `outcome_unknown` (12), with a stderr line saying the deployment may have been created,
//! how to check (`list`) and that a replay with the same key answers the same deployment; a lost `list` or `show` is a
//! read (13).

use std::io::Write;

use nv_stx_errors::map::cli::exit_code;
use nv_stx_errors::{Effect, registry};
use nv_stx_mgmt_api::health::get_request;
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{DeploymentJobId, DevSessionId, NodeId};

use super::jobs::{keyed_post_head, refused_at_create};
use super::{ConsoleRemote, USER_AGENT, answer, failed, send};
use crate::remote::{EXIT_INTERNAL, EXIT_USAGE, idem};

/// The session collection (`D/sessions`, per SEAM-17 §3.18.5).
const DEV_SESSIONS_PATH: &str = "/dev/v1/sessions";
/// The `D/deployments` suffix.
const DEPLOYMENTS_SUFFIX: &str = "/deployments";
/// The one `artifact_kind` the console deploys (SEAM-02 §3.7c `ArtifactKind::Core`'s text form).
const CORE: &str = "core";

/// The options of `create` that only the `console dev` verbs take; each takes a value, as `profile::parse`'s option
/// scan assumes. `--idempotency-key` is the console's shared option, filed by its own slot.
pub(crate) const FLAGS: [&str; 1] = ["--target"];

pub(super) const USAGE: &str = "console dev deployments serves `create <ds> <sha256:…> --target <nd_…> \
                     [--idempotency-key <key>]`, `list <ds>` and `show <ds> <dj_…>`";

/// A `console dev deployments` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DevDeploymentsCommand {
    /// `create <ds> <digest> --target <nd> [--idempotency-key <key>]`.
    Create(Create),
    /// `list <ds>`.
    List(String),
    /// `show <ds> <dj>`.
    Show(String, String),
}

/// A checked `create` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Create {
    /// The session, canonical `ds_…`.
    ds: String,
    /// The core artifact, canonical `sha256:…`.
    artifact_digest: String,
    /// The card, canonical `nd_…`.
    target: String,
    /// The `Idempotency-Key` given, checked; `None` to generate one when the command runs.
    key: Option<String>,
}

fn session_id(s: &str) -> Result<String, String> {
    DevSessionId::parse_text(s)
        .ok()
        .map(|d| d.to_text())
        .filter(|t| t == s)
        .ok_or_else(|| format!("{s} is not a development session ID (ds_…)"))
}

fn deployment_id(s: &str) -> Result<String, String> {
    DeploymentJobId::parse_text(s)
        .ok()
        .map(|d| d.to_text())
        .filter(|t| t == s)
        .ok_or_else(|| format!("{s} is not a deployment ID (dj_…)"))
}

fn create(
    ds: &str,
    digest: &str,
    flags: &[(&str, &str)],
    key: Option<&str>,
) -> Result<Create, String> {
    let mut target = None;
    for &(f, v) in flags {
        if f != "--target" {
            return Err(format!(
                "{f} does not apply to `console dev deployments create`"
            ));
        }
        if target.replace(v).is_some() {
            return Err("--target given twice".to_owned());
        }
    }
    let ds = session_id(ds)?;
    let artifact_digest = digest
        .parse::<ArtifactDigest>()
        .ok()
        .map(|a| a.to_string())
        .filter(|a| a == digest)
        .ok_or_else(|| format!("{digest} is not an artifact digest (sha256:<64 lowercase hex>)"))?;
    let target = target.ok_or("create needs --target <nd_…>")?;
    if !NodeId::parse_text(target).is_ok_and(|n| n.to_text() == target) {
        return Err(format!("--target {target} is not a node ID (nd_…)"));
    }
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
    Ok(Create {
        ds,
        artifact_digest,
        target: target.to_owned(),
        key,
    })
}

/// Parses the words after `console dev deployments`, with the `console dev` options in the order given and the
/// console's `--idempotency-key`.
///
/// # Errors
/// A usage message.
pub(crate) fn parse(
    words: &[&str],
    flags: &[(&str, &str)],
    key: Option<&str>,
) -> Result<DevDeploymentsCommand, String> {
    if !matches!(words, ["create", _, _]) {
        if let Some((f, _)) = flags.first() {
            return Err(format!(
                "{f} belongs to `console dev deployments create` only"
            ));
        }
        if key.is_some() {
            return Err(
                "--idempotency-key belongs to `console dev deployments create` among the dev verbs"
                    .to_owned(),
            );
        }
    }
    Ok(match words {
        ["create", ds, digest] => DevDeploymentsCommand::Create(create(ds, digest, flags, key)?),
        ["list", ds] => DevDeploymentsCommand::List(session_id(ds)?),
        ["show", ds, dj] => DevDeploymentsCommand::Show(session_id(ds)?, deployment_id(dj)?),
        _ => return Err(USAGE.to_owned()),
    })
}

/// The `create` body: exactly the three members the console takes, the kind always `core`.
fn body(c: &Create) -> String {
    serde_json::json!({
        "artifact_digest": c.artifact_digest,
        "artifact_kind": CORE,
        "target": c.target,
    })
    .to_string()
}

/// Runs `d` against the console of `c` (`host` its `host:port`).
pub(crate) fn run(
    c: &ConsoleRemote,
    d: &DevDeploymentsCommand,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let path = match d {
        DevDeploymentsCommand::Create(r) => return run_create(c, r, host, token, out, err),
        DevDeploymentsCommand::List(ds) => format!("{DEV_SESSIONS_PATH}/{ds}{DEPLOYMENTS_SUFFIX}"),
        DevDeploymentsCommand::Show(ds, dj) => {
            format!("{DEV_SESSIONS_PATH}/{ds}{DEPLOYMENTS_SUFFIX}/{dj}")
        }
    };
    let Ok(head) = get_request(&path, host, token, USER_AGENT) else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    match send(c, &[head.as_bytes()]) {
        Ok((status, b)) => answer(c, host, status, &b, out, err),
        Err(f) => failed(host, &f, false, err),
    }
}

fn run_create(
    c: &ConsoleRemote,
    r: &Create,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let key = match r.key.clone().map_or_else(idem::generate, Ok) {
        Ok(k) => k,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_INTERNAL;
        }
    };
    let _ = writeln!(
        err,
        "idempotency key: {key} (replay: nv-stxctl ... console dev deployments create {} {} --target {} \
         --idempotency-key {key})",
        r.ds, r.artifact_digest, r.target
    );
    let path = format!("{DEV_SESSIONS_PATH}/{}{DEPLOYMENTS_SUFFIX}", r.ds);
    let payload = body(r);
    let Some(head) = keyed_post_head(&path, host, token, &key, payload.len()) else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    let (status, b) = match send(c, &[head.as_bytes(), payload.as_bytes()]) {
        Ok(a) => a,
        Err(f) => {
            // a lost answer to a write is never "nothing done" (per SEAM-20 INV-ERR-14)
            if f.sent {
                let _ = writeln!(
                    err,
                    "nv-stxctl: the console may have created the deployment: `console dev deployments list {}` \
                     tells; a replay with --idempotency-key {key} answers the same deployment",
                    r.ds
                );
            }
            return failed(host, &f, true, err);
        }
    };
    let rc = answer(c, host, status, &b, out, err);
    if rc != 0 {
        return rc;
    }
    match refused_at_create(&b) {
        None => 0,
        Some(code) => {
            let _ = writeln!(
                err,
                "nv-stxctl: the console refused the deployment ({code}) and recorded it failed; nothing was sent to \
                 the card"
            );
            registry::lookup_name(&code)
                .and_then(|e| exit_code(e.kind(), Effect::None))
                .unwrap_or(EXIT_INTERNAL)
        }
    }
}
