//! `nv-stxctl console dev deployments …` (S2.6, WP-D1-06 tasks 3 and 6 client slices): the deployments of a PDK
//! development session (`/dev/v1/sessions/{ds}/deployments`, per SEAM-17 §3.18.5 `D/deployments`), through the
//! console client of [`super`].
//!
//! - `console dev deployments create <ds> <sha256:…> --target <nd_…> [--kind core|plugin|provider] [--instance <name>]
//!   [--idempotency-key <key>]`:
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
//! `--kind core` is the default, and its body has exactly the three members above. `--kind plugin` and `--kind provider`
//! (S2.6 task 3, the console's `D/deployments` plugin-installation actions) send `action: "install"` and the card's v1
//! `InstallationCreate` as `create`: `{release: {artifact_digest}, expected_generation: "0", desired_state: "active"}`,
//! with `target_instance` for a provider only (`--instance <name>`, required for a provider and refused for a plugin,
//! which the card serves by its plugin form and never by an instance). The console takes no other member (its
//! `deny_unknown_fields` refuses any other, a `mode` or a `development_epoch` among them); a console without the
//! plugin actions answers `ERR_UNSUPPORTED` with nothing recorded.
//!
//! Every argument is checked to the console's own rules (`nv-stx-console` `api/dev.rs` `create_deployment`) before any
//! connection (exit 2, nothing sent): `ds` is a `ds_…` ID and `dj` a `dj_…` ID, each in its canonical text form, so
//! neither can reshape the path; the artifact is the one canonical `ArtifactDigest` text form, `sha256:` and 64
//! lowercase hex (its `FromStr`); the target is one canonical `nd_…`; the kind is one of the three; the instance is
//! `[a-z][a-z0-9-]{0,63}`; the key is 16-128 of `[A-Za-z0-9._~-]`. `--target`, `--kind` and `--instance` belong to
//! `create` only, and so does `--idempotency-key` among the `console dev` verbs.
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
/// The default `artifact_kind` (SEAM-02 §3.7c `ArtifactKind::Core`'s text form).
const CORE: &str = "core";
/// The kinds that install as a plugin installation (SEAM-02 §3.7c text forms).
const PLUGIN: &str = "plugin";
const PROVIDER: &str = "provider";

/// The options of `create` that only the `console dev` verbs take; each takes a value, as `profile::parse`'s option
/// scan assumes. `--idempotency-key` is the console's shared option, filed by its own slot, and `--instance`, also
/// `console deploy`'s, is handed over by the `console dev deployments` arm.
pub(crate) const FLAGS: [&str; 2] = ["--target", "--kind"];

pub(super) const USAGE: &str = "console dev deployments serves `create <ds> <sha256:…> --target <nd_…> \
                     [--kind core|plugin|provider] [--instance <name>] [--idempotency-key <key>]`, `list <ds>` and \
                     `show <ds> <dj_…>`";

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
    /// `core`, `plugin` or `provider`.
    kind: &'static str,
    /// A provider's hosted instance; `None` for a core or a plugin.
    instance: Option<String>,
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
    let (mut target, mut kind, mut instance) = (None, None, None);
    for &(f, v) in flags {
        let slot = match f {
            "--target" => &mut target,
            "--kind" => &mut kind,
            "--instance" => &mut instance,
            _ => {
                return Err(format!(
                    "{f} does not apply to `console dev deployments create`"
                ));
            }
        };
        if slot.replace(v).is_some() {
            return Err(format!("{f} given twice"));
        }
    }
    let kind = match kind.unwrap_or(CORE) {
        CORE => CORE,
        PLUGIN => PLUGIN,
        PROVIDER => PROVIDER,
        k => return Err(format!("--kind {k} is not core, plugin or provider")),
    };
    let instance = match (kind, instance) {
        (PROVIDER, Some(i)) => Some(super::jobs::instance(i)?),
        (PROVIDER, None) => {
            return Err("--kind provider needs --instance <name>".to_owned());
        }
        (_, Some(_)) => {
            return Err(format!(
                "--instance belongs to --kind provider only: a {kind} names no instance"
            ));
        }
        (_, None) => None,
    };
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
        kind,
        instance,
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

/// The `create` body: a core's three members, or a plugin or provider's `install` with its `InstallationCreate`.
fn body(c: &Create) -> String {
    let mut b = serde_json::json!({
        "artifact_digest": c.artifact_digest,
        "artifact_kind": c.kind,
        "target": c.target,
    });
    if c.kind != CORE {
        let mut create = serde_json::json!({
            "release": {"artifact_digest": c.artifact_digest},
            "expected_generation": "0",
            "desired_state": "active",
        });
        if let Some(i) = &c.instance {
            create["target_instance"] = i.clone().into();
        }
        b["action"] = "install".into();
        b["create"] = create;
    }
    b.to_string()
}

/// The `create` options as given, for the replay line.
fn replay_flags(c: &Create) -> String {
    let mut s = format!("--target {}", c.target);
    if c.kind != CORE {
        s.push_str(&format!(" --kind {}", c.kind));
    }
    if let Some(i) = &c.instance {
        s.push_str(&format!(" --instance {i}"));
    }
    s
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
        "idempotency key: {key} (replay: nv-stxctl ... console dev deployments create {} {} {} \
         --idempotency-key {key})",
        r.ds,
        r.artifact_digest,
        replay_flags(r)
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
