//! `nv-stxctl console deploy …` and `console jobs …` (WP-D1-02 slice 1; SEAM-23 §3.18, §3.22, §3.23): the console's
//! deployment jobs, through the console client of [`super`].
//!
//! - `console deploy <sha256:…> --targets <nd_…> [--action stage|core_upgrade|service_upgrade] [--idempotency-key
//!   <key>]`:
//!   `POST /v1/system/deployment-jobs` `{artifact, targets: {devices: [nd_…]}, action}` with an `Idempotency-Key`: the
//!   one given, else one the CLI generates (SEAM-17 §3.24.1), printed on stderr with the replay line. One card, and the
//!   `stage` action or (WP-D1-02 task 6) `core_upgrade`: a cached `core` artifact staged, then planned and started
//!   through the card's `S/upgrades` routes; the card is `active` only once it reconnects running that core (SEAM-23
//!   §3.19), so `console jobs devices <dj_…>` shows its state, wait reason, code and `upgrade_id` meanwhile. A job
//!   the console recorded `failed` at create (the cached artifact is missing, does
//!   not hash to its digest, or its precheck is not verified) is printed and exits by its code's kind: nothing was
//!   sent to the card. A lost answer is `outcome_unknown` (12): replay with the printed key.
//! - S1.10 slice 2 (WP-D0-10 task 8): `--action service_upgrade` (no flags of its own), on exactly one card: a cached
//!   `native-dependency` artifact staged, then planned, started and read through the card's `S/service-upgrades`
//!   routes until the card reports it `installed` (the rollout's `active`; installed, never activated) or `failed`.
//!   The console refuses any other cached kind before anything is sent.
//! - WP-D1-14 (S2.14): the console's plugin-installation actions, each on exactly one card; the console freezes them in
//!   the job and the card's own `/v1/system/plugin-installations` routes decide (a cached `plugin` or `provider`
//!   artifact only; a `core` is refused):
//!   - `--action install [--instance <name>]`: `create` =
//!     `{release: {artifact_digest: <artifact>}, target_instance, expected_generation: "0", desired_state: "active"}`,
//!     the card's v1 `InstallationCreate`. A provider names its hosted instance; a plugin names none (the card's
//!     plugin form, S2.7 3e B1; S2.6), and `create` then carries no `target_instance`. The console decides by the
//!     cached kind: a plugin with `--instance`, or a provider without, is `MGT_FIELD_INVALID`, nothing recorded.
//!   - `--action update --instance <name> --expected-generation <n>`: the same `create` with `n` (at least 1, a
//!     canonical decimal, sent as a decimal string), the instance's generation the caller expects current. A provider
//!     only: the console refuses a plugin update `ERR_UNSUPPORTED` (the card serves plugins at generation 0 only).
//!   - `--action set_state --installation <in_…> --desired enabled|disabled --if-match <rev>`: `installation_id`,
//!     `desired_state` and `expected_revision`, the card's `If-Match` ETag `"r<rev>"` (`<rev>` given as `3`, `r3` or
//!     `"r3"`); no `create`, and the artifact is the installation's release, recorded only (nothing is delivered).
//!
//!   The instance is `[a-z][a-z0-9-]{0,63}` (the card's `target_instance` shape; the card decides which instances it
//!   hosts). A flag of another action, a missing one or a malformed value is a usage error before any connection.
//! - WP-D1-14 task 3: `console deploy … --wait[=<seconds>]` then polls `GET /v1/system/deployment-jobs/{dj}` every
//!   second until the job is `completed` (exit 0) or `failed`/`cancelled` (the first unsuccessful card's
//!   `error_code`'s exit), printing the final job, for at most the limit (bare `--wait`: the node verbs' default; else
//!   1..=3600 s). A job still running at the limit, or a lost poll, is `outcome_unknown` (12) with the job ID printed.
//! - `console jobs list`: `GET /v1/system/deployment-jobs`.
//! - `console jobs show <dj_…>`: `GET /v1/system/deployment-jobs/{dj}`, the job with its per-card rollout states.
//! - `console jobs devices <dj_…>`: `GET /v1/system/deployment-jobs/{dj}/devices`, the per-card states only.
//!
//! The digest, node, installation and job IDs are checked before any connection (exit 2, nothing sent), so none can
//! reshape the path or the body. A staged artifact is inert on the card: only an `install`, `update` or `set_state`
//! job changes an installation, and only through the card's own routes.

use std::io::Write;
use std::time::{Duration, Instant};

use nv_stx_errors::map::cli::exit_code;
use nv_stx_errors::{Effect, registry};
use nv_stx_mgmt_api::installation::MAX_EXPECTED_GENERATION_EXCLUSIVE;
use nv_stx_types::id::{DeploymentJobId, InstallationId, NodeId};

use super::groups::head;
use super::{ConsoleRemote, answer, failed, send};
use crate::remote::{EXIT_INTERNAL, EXIT_USAGE, idem};

/// The deployment jobs (SEAM-23 §3.22 `S/deployment-jobs`).
pub(crate) const DEPLOYMENT_JOBS_PATH: &str = "/v1/system/deployment-jobs";

/// A deployment-job command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JobsCommand {
    /// `deploy <digest> --targets <nd_…> [--action …] [<the action's flags>] [--idempotency-key <key>]`.
    Deploy {
        artifact: String,
        node_id: String,
        action: DeployAction,
        /// `None`: generated at run time.
        key: Option<String>,
        /// `--wait`: poll the job to a terminal state for at most this long.
        wait: Option<Duration>,
    },
    /// `jobs list`.
    List,
    /// `jobs show <dj>`.
    Show(String),
    /// `jobs devices <dj>`.
    Devices(String),
}

/// The action a `console deploy` job runs, with what the console freezes for it (module doc).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DeployAction {
    Stage,
    CoreUpgrade,
    /// A native-dependency service upgrade (S1.10 slice 2).
    ServiceUpgrade,
    Install {
        /// A provider's hosted instance; `None` for a plugin (the card's plugin form).
        instance: Option<String>,
    },
    Update {
        instance: String,
        /// At least 1, below the card's `MAX_EXPECTED_GENERATION_EXCLUSIVE`.
        expected_generation: u64,
    },
    SetState {
        installation: String,
        /// `enabled` or `disabled`.
        desired: String,
        /// At least 1: sent as the ETag `"r<revision>"`.
        revision: u64,
    },
}

impl DeployAction {
    /// The console's action name (SEAM-23 §3.18.1 `JobAction`, snake case).
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::Stage => "stage",
            Self::CoreUpgrade => "core_upgrade",
            Self::ServiceUpgrade => "service_upgrade",
            Self::Install { .. } => "install",
            Self::Update { .. } => "update",
            Self::SetState { .. } => "set_state",
        }
    }

    /// The action's own flags as the replay line repeats them (each value already checked, so shell-safe).
    fn replay_flags(&self) -> String {
        match self {
            Self::Stage | Self::CoreUpgrade | Self::ServiceUpgrade => String::new(),
            Self::Install { instance } => instance
                .as_ref()
                .map_or_else(String::new, |i| format!(" --instance {i}")),
            Self::Update {
                instance,
                expected_generation,
            } => format!(" --instance {instance} --expected-generation {expected_generation}"),
            Self::SetState {
                installation,
                desired,
                revision,
            } => {
                format!(" --installation {installation} --desired {desired} --if-match r{revision}")
            }
        }
    }
}

/// `console deploy`'s flags as given (each at most once; [`super::parse_argv_with`] refuses a repeat).
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct DeployFlags<'a> {
    pub(crate) targets: Option<&'a str>,
    pub(crate) action: Option<&'a str>,
    pub(crate) key: Option<&'a str>,
    pub(crate) instance: Option<&'a str>,
    pub(crate) expected_generation: Option<&'a str>,
    pub(crate) installation: Option<&'a str>,
    pub(crate) desired: Option<&'a str>,
    pub(crate) if_match: Option<&'a str>,
    /// The `--wait[=<seconds>]` token.
    pub(crate) wait: Option<&'a str>,
}

/// The `set_state` values of `desired_state` (SEAM-17 §3.14.3 `DesiredState`; `removed` is a later slice).
const DESIRED: [&str; 2] = ["enabled", "disabled"];

/// An instance name: `[a-z][a-z0-9-]{0,63}`, the card's `target_instance` shape (`InstallationCreate::check`).
pub(crate) fn instance(s: &str) -> Result<String, String> {
    let b = s.as_bytes();
    let ok = b.len() <= 64
        && b.first().is_some_and(u8::is_ascii_lowercase)
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-');
    ok.then(|| s.to_owned())
        .ok_or_else(|| format!("--instance {s} is not an instance name ([a-z][a-z0-9-]{{0,63}})"))
}

/// An update's expected generation: a canonical decimal, at least 1 and below the card's bound (so `n + 1` fits).
fn generation(s: &str) -> Result<u64, String> {
    s.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| s.parse::<u64>().ok())
        .flatten()
        .filter(|n| *n >= 1 && *n < MAX_EXPECTED_GENERATION_EXCLUSIVE && !s.starts_with('0'))
        .ok_or_else(|| {
            format!(
                "--expected-generation {s} is not an update's generation (a decimal from 1; an install is generation 0)"
            )
        })
}

/// A `set_state` revision: `3`, `r3` or `"r3"`, at least 1.
fn revision(s: &str) -> Result<u64, String> {
    let bare = s
        .strip_prefix('"')
        .and_then(|q| q.strip_suffix('"'))
        .filter(|q| q.starts_with('r'))
        .unwrap_or(s);
    let digits = bare.strip_prefix('r').unwrap_or(bare);
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
        .then(|| digits.parse::<u64>().ok())
        .flatten()
        .filter(|n| *n >= 1)
        .ok_or_else(|| {
            "--if-match is the installation's revision (a number from 1, r<number> or \"r<number>\")"
                .to_owned()
        })
}

/// The action `f` names with its own flags; a flag of another action, or a missing one, is refused.
fn deploy_action(f: &DeployFlags<'_>) -> Result<DeployAction, String> {
    let action = f.action.unwrap_or("stage");
    // the flags each action takes beyond --targets, --action and --idempotency-key
    let given = [
        ("--instance", f.instance.is_some()),
        ("--expected-generation", f.expected_generation.is_some()),
        ("--installation", f.installation.is_some()),
        ("--desired", f.desired.is_some()),
        ("--if-match", f.if_match.is_some()),
    ];
    let own: &[&str] = match action {
        // WP-D1-02 task 6: `core_upgrade` upgrades the card's core through its S/upgrades routes (SEAM-23 §3.19); the
        // console refuses it for a cached artifact that is not a core, before anything is sent
        // S1.10 slice 2: `service_upgrade` installs a cached native dependency through the card's S/service-upgrades
        // routes; the console refuses any other kind, before anything is sent
        "stage" | "core_upgrade" | "service_upgrade" => &[],
        "install" => &["--instance"],
        "update" => &["--instance", "--expected-generation"],
        "set_state" => &["--installation", "--desired", "--if-match"],
        _ => {
            return Err(
                "--action is `stage`, `core_upgrade`, `service_upgrade`, `install`, `update` or \
                 `set_state`"
                    .to_owned(),
            );
        }
    };
    if let Some((flag, _)) = given.iter().find(|(n, g)| *g && !own.contains(n)) {
        return Err(format!("{flag} does not apply to --action {action}"));
    }
    // an install's --instance is optional: a provider names its instance, a plugin none (the card's plugin form)
    let optional: &[&str] = if action == "install" {
        &["--instance"]
    } else {
        &[]
    };
    if let Some((flag, _)) = given
        .iter()
        .find(|(n, g)| !*g && own.contains(n) && !optional.contains(n))
    {
        return Err(format!(
            "--action {action} needs {flag} (it takes {})",
            own.join(", ")
        ));
    }
    Ok(match action {
        "stage" => DeployAction::Stage,
        "core_upgrade" => DeployAction::CoreUpgrade,
        "service_upgrade" => DeployAction::ServiceUpgrade,
        "install" => DeployAction::Install {
            instance: f.instance.map(instance).transpose()?,
        },
        "update" => DeployAction::Update {
            instance: instance(f.instance.unwrap_or_default())?,
            expected_generation: generation(f.expected_generation.unwrap_or_default())?,
        },
        _ => {
            let i = f.installation.unwrap_or_default();
            let installation = InstallationId::parse_text(i)
                .ok()
                .filter(|n| n.to_text() == i)
                .map(|_| i.to_owned())
                .ok_or_else(|| format!("{i} is not an installation ID (in_…)"))?;
            let desired = f.desired.unwrap_or_default();
            if !DESIRED.contains(&desired) {
                return Err(format!(
                    "--desired is `enabled` or `disabled`, not {desired} (removal is a later slice)"
                ));
            }
            DeployAction::SetState {
                installation,
                desired: desired.to_owned(),
                revision: revision(f.if_match.unwrap_or_default())?,
            }
        }
    })
}

pub(super) const USAGE: &str = "console jobs serves `list`, `show <dj_…>` and `devices <dj_…>`";

pub(crate) fn dj(s: &str) -> Result<String, String> {
    DeploymentJobId::parse_text(s)
        .ok()
        .filter(|d| d.to_text() == s)
        .map(|_| s.to_owned())
        .ok_or_else(|| format!("{s} is not a deployment job ID (dj_…)"))
}

/// Parses `console deploy <digest>` with its flags.
///
/// # Errors
/// A usage message.
pub(crate) fn parse_deploy(digest: &str, flags: &DeployFlags<'_>) -> Result<JobsCommand, String> {
    let ok = digest.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    if !ok {
        return Err(format!(
            "{digest} is not an artifact digest (sha256:<64 lowercase hex>)"
        ));
    }
    let targets = flags
        .targets
        .ok_or("console deploy needs --targets <nd_…>")?;
    if targets.contains(',') {
        return Err(
            "--targets takes one card in this release (several cards are a later slice)".to_owned(),
        );
    }
    let node_id = NodeId::parse_text(targets)
        .ok()
        .filter(|n| n.to_text() == targets)
        .map(|_| targets.to_owned())
        .ok_or_else(|| format!("{targets} is not a node ID (nd_…)"))?;
    let action = deploy_action(flags)?;
    let key = flags
        .key
        .map(|k| {
            nv_stx_mgmt_api::package::idempotency(k)
                .map(str::to_owned)
                .map_err(|_| {
                    "--idempotency-key is not a valid Idempotency-Key (16-128 of [A-Za-z0-9._~-])"
                        .to_owned()
                })
        })
        .transpose()?;
    let wait = flags.wait.map(crate::remote::wait_limit).transpose()?;
    Ok(JobsCommand::Deploy {
        artifact: digest.to_owned(),
        node_id,
        action,
        key,
        wait,
    })
}

/// Parses the words after `console jobs`.
///
/// # Errors
/// A usage message.
pub(crate) fn parse(words: &[&str]) -> Result<JobsCommand, String> {
    Ok(match words {
        ["list"] => JobsCommand::List,
        ["show", d] => JobsCommand::Show(dj(d)?),
        ["devices", d] => JobsCommand::Devices(dj(d)?),
        _ => return Err(USAGE.to_owned()),
    })
}

/// The create's body: the console's `CreateBody` (module doc), with only the members `action` takes.
pub(crate) fn deploy_body(artifact: &str, node_id: &str, action: &DeployAction) -> String {
    let mut v = serde_json::json!({
        "artifact": artifact, "targets": { "devices": [node_id] }, "action": action.name(),
    });
    // a plugin's create names no instance (the card's plugin form): the member is left out, never sent empty
    let create = |instance: Option<&str>, expected: u64| {
        let mut c = serde_json::json!({
            "release": { "artifact_digest": artifact },
            "expected_generation": expected.to_string(), "desired_state": "active",
        });
        if let Some(i) = instance {
            c["target_instance"] = i.into();
        }
        c
    };
    match action {
        DeployAction::Stage | DeployAction::CoreUpgrade | DeployAction::ServiceUpgrade => {}
        DeployAction::Install { instance } => v["create"] = create(instance.as_deref(), 0),
        DeployAction::Update {
            instance,
            expected_generation,
        } => v["create"] = create(Some(instance), *expected_generation),
        DeployAction::SetState {
            installation,
            desired,
            revision,
        } => {
            v["installation_id"] = installation.as_str().into();
            v["desired_state"] = desired.as_str().into();
            // the card's `If-Match` ETag form, as the console passes it on (request key 10)
            v["expected_revision"] = format!("\"r{revision}\"").into();
        }
    }
    v.to_string()
}

/// The create's head: [`head`]'s with the `Idempotency-Key`.
pub(crate) fn deploy_head(
    host: &str,
    token: Option<&str>,
    key: &str,
    len: usize,
) -> Option<String> {
    keyed_post_head(DEPLOYMENT_JOBS_PATH, host, token, key, len)
}

/// A `POST path` head ([`head`]'s) with the `Idempotency-Key` (also `console profile deploy`'s, WP-D1-02 task 8).
pub(crate) fn keyed_post_head(
    path: &str,
    host: &str,
    token: Option<&str>,
    key: &str,
    len: usize,
) -> Option<String> {
    let h = head("POST", path, host, token, None, Some(len))?;
    // the key is checked (16-128 of [A-Za-z0-9._~-]), so it cannot add a header
    nv_stx_mgmt_api::package::idempotency(key).ok()?;
    let (start, end) = h.split_at(h.rfind("Connection: close\r\n")?);
    Some(format!("{start}Idempotency-Key: {key}\r\n{end}"))
}

/// The refusal a create answer records (a job `failed` at create), if any: the card's rollout `error_code` (also a
/// `console dev deployments create` answer's, whose view is its job's).
pub(super) fn refused_at_create(body: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    if v["state"] != "failed" {
        return None;
    }
    Some(
        v["devices"][0]["error_code"]
            .as_str()
            .unwrap_or("ERR_UNKNOWN_CODE")
            .to_owned(),
    )
}

/// Runs `j` against the console of `c` (`host` its `host:port`).
pub(crate) fn run(
    c: &ConsoleRemote,
    j: &JobsCommand,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let path = match j {
        JobsCommand::Deploy {
            artifact,
            node_id,
            action,
            key,
            wait,
        } => {
            return deploy(
                c,
                (artifact, node_id, action, key.as_deref(), *wait),
                host,
                token,
                out,
                err,
            );
        }
        JobsCommand::List => DEPLOYMENT_JOBS_PATH.to_owned(),
        JobsCommand::Show(d) => format!("{DEPLOYMENT_JOBS_PATH}/{d}"),
        JobsCommand::Devices(d) => format!("{DEPLOYMENT_JOBS_PATH}/{d}/devices"),
    };
    let Some(h) = head("GET", &path, host, token, None, None) else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    match send(c, &[h.as_bytes()]) {
        Ok((status, b)) => answer(c, host, status, &b, out, err),
        Err(f) => failed(host, &f, false, err),
    }
}

fn deploy(
    c: &ConsoleRemote,
    (artifact, node_id, action, key, wait): (
        &str,
        &str,
        &DeployAction,
        Option<&str>,
        Option<Duration>,
    ),
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let key = match key.map_or_else(idem::generate, |k| Ok(k.to_owned())) {
        Ok(k) => k,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_INTERNAL;
        }
    };
    let _ = writeln!(
        err,
        "idempotency key: {key} (replay: nv-stxctl ... console deploy {artifact} --targets {node_id} --action \
         {}{} --idempotency-key {key})",
        action.name(),
        action.replay_flags()
    );
    let body = deploy_body(artifact, node_id, action);
    let Some(h) = deploy_head(host, token, &key, body.len()) else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    let (status, b) = match send(c, &[h.as_bytes(), body.as_bytes()]) {
        Ok(r) => r,
        // the job may have been recorded: replay with the same key
        Err(f) => return failed(host, &f, true, err),
    };
    let started = Instant::now();
    if let Some(limit) = wait
        && (200..300).contains(&status)
        && refused_at_create(&b).is_none()
    {
        let Some(dj) = job_id(&b) else {
            let _ = answer(c, host, status, &b, out, err);
            let _ = writeln!(
                err,
                "nv-stxctl: the console's answer names no deployment job"
            );
            return EXIT_INTERNAL;
        };
        let _ = writeln!(
            err,
            "deployment job {dj} created; polling every 1 s for up to {} s",
            limit.as_secs()
        );
        return poll_job(c, &dj, host, token, started, limit, out, err);
    }
    let rc = answer(c, host, status, &b, out, err);
    if rc != 0 {
        return rc;
    }
    match refused_at_create(&b) {
        None => 0,
        Some(code) => {
            let _ = writeln!(
                err,
                "nv-stxctl: the console refused the deployment ({code}) and recorded the job failed; nothing was sent \
                 to the card"
            );
            registry::lookup_name(&code)
                .and_then(|e| exit_code(e.kind(), Effect::None))
                .unwrap_or(EXIT_INTERNAL)
        }
    }
}

/// How often `--wait` reads the job.
const POLL_EVERY: Duration = Duration::from_secs(1);

/// The job ID a create answer names, checked to be one.
fn job_id(body: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    let d = v["deployment_job_id"].as_str()?;
    DeploymentJobId::parse_text(d)
        .ok()
        .filter(|x| x.to_text() == d)
        .map(|_| d.to_owned())
}

/// The exit of a terminal job (SEAM-23 §3.18.4): `completed` 0; `failed` or `cancelled` the first unsuccessful card's
/// `error_code`'s exit (`ERR_UNKNOWN_CODE`'s when none is named); `None` while the job runs.
fn job_exit(body: &[u8]) -> Option<u8> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    match v["state"].as_str()? {
        "completed" => Some(0),
        "failed" | "cancelled" => {
            let code = v["devices"]
                .as_array()
                .into_iter()
                .flatten()
                .find_map(|d| d["error_code"].as_str())
                .unwrap_or("ERR_UNKNOWN_CODE");
            Some(
                registry::lookup_name(code)
                    .and_then(|e| exit_code(e.kind(), e.effect()))
                    .unwrap_or(EXIT_INTERNAL),
            )
        }
        _ => None,
    }
}

fn outcome_unknown() -> u8 {
    exit_code(nv_stx_errors::ErrorKind::OutcomeUnknown, Effect::Unknown).unwrap_or(EXIT_INTERNAL)
}

/// `--wait`: reads `dj` every second until it is terminal or `limit` has passed since `started`; prints the final job.
#[allow(clippy::too_many_arguments)] // the console call's context plus the bound
fn poll_job(
    c: &ConsoleRemote,
    dj: &str,
    host: &str,
    token: Option<&str>,
    started: Instant,
    limit: Duration,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let Some(h) = head(
        "GET",
        &format!("{DEPLOYMENT_JOBS_PATH}/{dj}"),
        host,
        token,
        None,
        None,
    ) else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    let mut last = "created".to_owned();
    loop {
        let elapsed = started.elapsed();
        if elapsed >= limit {
            let _ = writeln!(
                err,
                "nv-stxctl: deployment job {dj} is still {last} after {} s; read it with `nv-stxctl console jobs show \
                 {dj}`",
                limit.as_secs()
            );
            // SEAM-20 INV-ERR-14: a job still running is neither success nor "nothing done"
            return outcome_unknown();
        }
        std::thread::sleep(POLL_EVERY.min(limit.saturating_sub(elapsed)));
        match send(c, &[h.as_bytes()]) {
            Ok((status, body)) if (200..300).contains(&status) => {
                if let Some(code) = job_exit(&body) {
                    let _ = answer(c, host, status, &body, out, err);
                    return code;
                }
                last = serde_json::from_slice::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|v| v["state"].as_str().map(str::to_owned))
                    .unwrap_or_else(|| "running".to_owned());
            }
            Ok((status, body)) => {
                let _ = writeln!(err, "nv-stxctl: deployment job {dj}");
                return answer(c, host, status, &body, out, err);
            }
            Err(f) => {
                let _ = failed(host, &f, false, err);
                let _ = writeln!(
                    err,
                    "nv-stxctl: lost the poll of deployment job {dj}; read it with `nv-stxctl console jobs show {dj}`"
                );
                return outcome_unknown();
            }
        }
    }
}
