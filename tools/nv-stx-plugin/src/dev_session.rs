//! `nv-stx-plugin dev --session <ds_…> --target <nd_…> --deploy <package.nvx> [--instance <name>] [--wait <s>]
//! [--idempotency-key <key>] [--nv-stxctl <path>] [console flags]` (WP-D1-06 task 3, S2.6; MKT §11 L543): attach to an
//! existing PDK development session and install a plugin or provider package on one of its cards through the
//! session's `D/deployments` (SEAM-17 §3.18.5), the console's ordinary `S/deployment-jobs` install job.
//!
//! 1. The package is verified here as the node administrator would in development mode (the `pack` self-check's
//!    policy: its declared platform, the interim node ceilings). Its manifest names the kind: `plugin`, or `provider`,
//!    which needs `--instance` (the hosted instance it runs in); any other kind (a core goes through `core update`) is
//!    refused before anything leaves this host. The card verifies again under its own mode.
//! 2. Attach, never create (DEV-1 WP-D1-06 task 3): `nv-stxctl console dev sessions show <ds>` must answer a session
//!    that is `active`, pins the target card and permits `deployments`. This command never creates, starts or resets a
//!    session and never changes a mode or an epoch; a session that is not ready is refused with nothing done, naming
//!    what is missing (the console refuses the same create on its own).
//! 3. The package goes to the console cache (`nv-stxctl console packages upload`).
//! 4. The deployment is created (`nv-stxctl console dev deployments create <ds> <digest> --target <nd> --kind
//!    plugin|provider [--instance <name>] --idempotency-key <key>`) and read back until it is terminal or `--wait`
//!    has passed ([`core_cmd::session_job`], as `core update --session`). The key is generated unless
//!    `--idempotency-key` replays an earlier run; the summary and every outcome-unknown message carry the replay
//!    command.
//! 5. Success is only the target's rollout row `active` with the card's `installation_id`, or, for a plugin release,
//!    `installed` with it (the card's own state: its plugin create staged the release and activated nothing), reported
//!    as the row says; `failed` is a state conflict with nothing more done; anything else (still running at the limit,
//!    the row not read) is outcome unknown with the re-read command (SEAM-20 INV-ERR-14).
//!
//! Seeding fixtures and driving runs (the rest of task 3) are later slices. The console calls go through `nv-stxctl`
//! (its pinned console TLS and session token; the caller's console flags pass through, none of which carries a secret).

use crate::core_cmd::{
    self, CONSOLE_FLAGS, DEFAULT_WAIT_S, POLL, SessionJob, Tools, ctl, prefixed_id, problem_kind,
    read,
};
use crate::failure::Failure;
use nv_stx_errors::{Effect, ErrorKind};
use nv_stx_package::manifest::ArtifactKind;
use nv_stx_package::{
    AbiBasis, AdmissionMode, Ceilings, DiscardSink, InstallAuthority, PrecheckPolicy,
    VerificationPolicy, Verified, verify_slice, verify_target_independent,
};
use serde_json::{Value, json};
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::time::Duration;

/// Parsed `dev --session` arguments.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SessionArgs {
    pub(crate) session: String,
    pub(crate) target: String,
    pub(crate) package: PathBuf,
    /// A provider's hosted instance (`[a-z][a-z0-9-]{0,63}`); refused for a plugin.
    pub(crate) instance: Option<String>,
    pub(crate) wait_s: u32,
    pub(crate) key: Option<String>,
    pub(crate) poll: Duration,
    pub(crate) tools: Tools,
}

/// Whether `args` are the session form of `dev` (any `--session`): the local modes never take one.
pub(crate) fn is_session(args: &[String]) -> bool {
    args.iter().any(|a| a == "--session")
}

/// The card's `target_instance` shape (`InstallationCreate::check`), as `nv-stxctl` checks it.
fn valid_instance(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Parses `dev --session …`.
pub(crate) fn parse(args: &[String]) -> Result<SessionArgs, String> {
    const ALLOWED: [&str; 7] = [
        "--session",
        "--target",
        "--deploy",
        "--instance",
        "--wait",
        "--idempotency-key",
        "--nv-stxctl",
    ];
    let mut vals = std::collections::BTreeMap::new();
    let mut seen: Vec<&str> = Vec::new();
    let mut console = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let name = a.as_str();
        if !ALLOWED.contains(&name) && !CONSOLE_FLAGS.contains(&name) {
            return Err(format!(
                "dev --session: unexpected argument {a:?} (the session form deploys; --invoke, --callback and \
                 --serve are local and take no session)"
            ));
        }
        if seen.contains(&name) {
            return Err(format!("dev --session: {a} given twice"));
        }
        seen.push(name);
        let v = it
            .next()
            .ok_or_else(|| format!("dev --session: {a} needs a value"))?;
        if CONSOLE_FLAGS.contains(&name) {
            console.push(a.clone());
            console.push(v.clone());
        } else {
            vals.insert(name, v.clone());
        }
    }
    let need = |k: &str| {
        vals.get(k)
            .cloned()
            .ok_or_else(|| format!("dev --session: {k} is required"))
    };
    let (session, target, package) = (need("--session")?, need("--target")?, need("--deploy")?);
    if !prefixed_id(&session, "ds_") {
        return Err(format!(
            "dev --session: --session {session:?} is not a ds_… ID"
        ));
    }
    if !prefixed_id(&target, "nd_") {
        return Err(format!(
            "dev --session: --target {target:?} is not an nd_… ID"
        ));
    }
    let instance = vals.get("--instance").cloned();
    if let Some(i) = &instance
        && !valid_instance(i)
    {
        return Err(format!(
            "dev --session: --instance {i:?} is not an instance name ([a-z][a-z0-9-]{{0,63}})"
        ));
    }
    let wait_s = match vals.get("--wait") {
        None => DEFAULT_WAIT_S,
        Some(w) => w
            .parse::<u32>()
            .ok()
            .filter(|n| (1..=86_400).contains(n))
            .ok_or_else(|| format!("dev --session: --wait {w:?} is not 1-86400 seconds"))?,
    };
    let key = vals.get("--idempotency-key").cloned();
    if let Some(k) = &key
        && nv_stx_mgmt_api::package::idempotency(k).is_err()
    {
        return Err(format!(
            "dev --session: --idempotency-key {k:?} is not 16-128 of [A-Za-z0-9._~-]"
        ));
    }
    Ok(SessionArgs {
        session,
        target,
        package: package.into(),
        instance,
        wait_s,
        key,
        poll: POLL,
        tools: Tools {
            console,
            nv_stxctl: vals
                .get("--nv-stxctl")
                .cloned()
                .unwrap_or_else(|| "nv-stxctl".to_owned()),
            ssh: "ssh".to_owned(),
            ssh_keygen: "ssh-keygen".to_owned(),
        },
    })
}

/// Verifies a plugin or provider `.nvx` in development mode, as `pack`'s self-check does: the declared platform stands
/// in for the node and the interim node ceilings bound its capabilities.
fn verify_installable(bytes: &[u8]) -> Result<Verified, Failure> {
    let mode = AdmissionMode::Development {
        epoch: NonZeroU64::MIN,
    };
    let pre = PrecheckPolicy {
        mode,
        trust: None,
        now_unix_s: None,
        expected_digest: None,
        max_bytes: bytes.len() as u64,
    };
    let header = verify_target_independent(bytes, &pre, &mut DiscardSink)
        .map_err(|e| Failure::self_verify(&e))?;
    let pf = crate::declared_platform(&header.manifest);
    let ceilings = Ceilings::interim_node()
        .map_err(|e| Failure::internal(format!("capability registry: {e}")))?;
    let policy = VerificationPolicy {
        mode,
        trust: None,
        platform: &pf,
        abi_basis: AbiBasis::InstalledHost,
        staging_budget_bytes: u64::MAX,
        expected_digest: None,
        now_unix_s: None,
        install_authority: InstallAuthority::Node,
        ceilings: Some(&ceilings),
    };
    verify_slice(bytes, &policy).map_err(|e| Failure::self_verify(&e))
}

/// The session's view, if it is attachable for this deployment; else why not, as nothing done.
fn attach(a: &SessionArgs) -> Result<Value, Failure> {
    let ds = a.session.as_str();
    let (ok, out, err) = ctl(&a.tools, &["console", "dev", "sessions", "show", ds])?;
    let view = serde_json::from_str::<Value>(&out).ok();
    if !ok || view.as_ref().and_then(|v| v.get("session_id")).is_none() {
        let kind = view
            .as_ref()
            .and_then(problem_kind)
            .unwrap_or(ErrorKind::DependencyUnavailable);
        return Err(Failure::after(
            kind,
            Effect::None,
            format!(
                "session {ds} was not read ({}): this command attaches to an existing session and never creates one \
                 (nv-stxctl console dev sessions create|start)",
                err.trim()
            ),
        ));
    }
    let view = view.unwrap_or_default();
    let state = view.get("state").and_then(Value::as_str).unwrap_or("");
    if state != "active" {
        return Err(Failure::after(
            ErrorKind::StateConflict,
            Effect::None,
            format!(
                "session {ds} is {state:?}, not active: nothing was deployed (start it with nv-stxctl console dev \
                 sessions start {ds}; this command never starts one)"
            ),
        ));
    }
    let has = |member: &str, want: &str| {
        view.get(member)
            .and_then(Value::as_array)
            .is_some_and(|l| l.iter().any(|c| c.as_str() == Some(want)))
    };
    if !has("cards", &a.target) {
        return Err(Failure::after(
            ErrorKind::PermissionDenied,
            Effect::None,
            format!(
                "session {ds} does not pin card {}: nothing was deployed",
                a.target
            ),
        ));
    }
    if !has("permitted_operations", "deployments") {
        return Err(Failure::after(
            ErrorKind::PermissionDenied,
            Effect::None,
            format!("session {ds} does not permit deployments: nothing was deployed"),
        ));
    }
    Ok(view)
}

/// The rollout row's verdict for an install of a `kind` release: `active` with the card's installation is success, and
/// so is `installed` with it for a plugin (the card's state for a staged, never activated plugin release; the summary
/// keeps the row's state).
fn judge_install(
    dj: &str,
    artifact: &str,
    kind: ArtifactKind,
    row: &Value,
    reread: &str,
) -> Result<Value, Failure> {
    let s = |k: &str| row.get(k).and_then(Value::as_str);
    let summary = json!({
        "deployment_job_id": dj,
        "artifact": artifact,
        "state": s("state"),
        "installation_id": s("installation_id"),
        "operation_id": s("operation_id"),
        "wait_reason": s("wait_reason"),
        "error_code": s("error_code"),
    });
    match (s("state"), s("installation_id")) {
        (Some("active"), Some(_)) => Ok(summary),
        (Some("installed"), Some(_)) if kind == ArtifactKind::Plugin => Ok(summary),
        (Some("failed"), _) => Err(Failure::after(
            ErrorKind::StateConflict,
            Effect::None,
            format!("job {dj}: the install failed: {summary}"),
        )),
        _ => Err(Failure::after(
            ErrorKind::OutcomeUnknown,
            Effect::Unknown,
            format!("job {dj}: the install is not active yet: {summary}; re-read: {reread}"),
        )),
    }
}

/// `dev --session …`.
pub(crate) fn run(a: &SessionArgs) -> Result<Value, Failure> {
    // 1. the package, before anything leaves this host
    let v = verify_installable(&read(&a.package)?)?;
    let kind = v.manifest.artifact_kind;
    match (kind, &a.instance) {
        (ArtifactKind::Plugin, None) | (ArtifactKind::Provider, Some(_)) => {}
        (ArtifactKind::Plugin, Some(_)) => {
            return Err(Failure::usage(
                "--instance names a provider's hosted instance: a plugin installs by the plugin form and names none",
            ));
        }
        (ArtifactKind::Provider, None) => {
            return Err(Failure::usage(
                "the package is a provider: --instance <name> names the hosted instance it runs in",
            ));
        }
        (k, _) => {
            return Err(Failure::invalid(format!(
                "the package is a {k} artifact: dev --session installs a plugin or a provider (a core goes through \
                 core update --session)"
            )));
        }
    }
    let artifact = v.artifact_digest.to_string();
    // 2. attach, never create
    attach(a)?;
    // 3. the console cache
    let pkg = a.package.display().to_string();
    let (ok, _, err) = ctl(&a.tools, &["console", "packages", "upload", &pkg])?;
    if !ok {
        return Err(Failure::new(
            ErrorKind::DependencyUnavailable,
            format!("the upload of {pkg} to the console failed: {}", err.trim()),
        ));
    }
    // 4. the deployment
    let ds = a.session.as_str();
    let key = match &a.key {
        Some(k) => k.clone(),
        None => core_cmd::fresh_key_with("nvsp-dev")?,
    };
    let mut kind_args = vec!["--kind", kind.as_str()];
    let mut replay = format!(
        "nv-stx-plugin dev --session {ds} --target {} --deploy {pkg}",
        a.target
    );
    if let Some(i) = &a.instance {
        kind_args.extend(["--instance", i.as_str()]);
        replay.push_str(&format!(" --instance {i}"));
    }
    replay.push_str(&format!(" --idempotency-key {key}"));
    let what = format!("{kind} install");
    let (dj, row) = core_cmd::session_job(&SessionJob {
        tools: &a.tools,
        ds,
        target: &a.target,
        artifact: &artifact,
        kind_args: &kind_args,
        key: &key,
        wait_s: a.wait_s,
        poll: a.poll,
        replay: &replay,
        what: &what,
    })?;
    // 5. the verdict
    let reread = format!("nv-stxctl console dev deployments show {ds} {dj}");
    let mut summary = judge_install(&dj, &artifact, kind, &row, &reread)?;
    summary["artifact_kind"] = Value::String(kind.as_str().to_owned());
    summary["session_id"] = Value::String(ds.to_owned());
    summary["target"] = Value::String(a.target.clone());
    summary["idempotency_key"] = Value::String(key);
    Ok(summary)
}

#[cfg(test)]
mod tests;
