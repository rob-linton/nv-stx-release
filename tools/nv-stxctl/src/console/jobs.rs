//! `nv-stxctl console deploy …` and `console jobs …` (WP-D1-02 slice 1; SEAM-23 §3.18, §3.22, §3.23): the console's
//! deployment jobs, through the console client of [`super`].
//!
//! - `console deploy <sha256:…> --targets <nd_…> [--action stage|core_upgrade] [--idempotency-key <key>]`:
//!   `POST /v1/system/deployment-jobs` `{artifact, targets: {devices: [nd_…]}, action}` with an `Idempotency-Key`: the
//!   one given, else one the CLI generates (SEAM-17 §3.24.1), printed on stderr with the replay line. One card, and the
//!   `stage` action or (WP-D1-02 task 6) `core_upgrade`: a cached `core` artifact staged, then planned and started
//!   through the card's `S/upgrades` routes; the card is `active` only once it reconnects running that core (SEAM-23
//!   §3.19), so `console jobs devices <dj_…>` shows its state, wait reason, code and `upgrade_id` meanwhile. A job
//!   the console recorded `failed` at create (the cached artifact is missing, does
//!   not hash to its digest, or its precheck is not verified) is printed and exits by its code's kind: nothing was
//!   sent to the card. A lost answer is `outcome_unknown` (12): replay with the printed key.
//! - `console jobs list`: `GET /v1/system/deployment-jobs`.
//! - `console jobs show <dj_…>`: `GET /v1/system/deployment-jobs/{dj}`, the job with its per-card rollout states.
//! - `console jobs devices <dj_…>`: `GET /v1/system/deployment-jobs/{dj}/devices`, the per-card states only.
//!
//! The digest, node and job IDs are checked before any connection (exit 2, nothing sent), so none can reshape the path
//! or the body. A staged artifact is inert on the card: nothing here installs or activates it.

use std::io::Write;

use nv_stx_errors::map::cli::exit_code;
use nv_stx_errors::{Effect, registry};
use nv_stx_types::id::{DeploymentJobId, NodeId};

use super::groups::head;
use super::{ConsoleRemote, answer, failed, send};
use crate::remote::{EXIT_INTERNAL, EXIT_USAGE, idem};

/// The deployment jobs (SEAM-23 §3.22 `S/deployment-jobs`).
pub(crate) const DEPLOYMENT_JOBS_PATH: &str = "/v1/system/deployment-jobs";

/// A deployment-job command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JobsCommand {
    /// `deploy <digest> --targets <nd_…> [--action stage|core_upgrade] [--idempotency-key <key>]`.
    Deploy {
        artifact: String,
        node_id: String,
        action: String,
        /// `None`: generated at run time.
        key: Option<String>,
    },
    /// `jobs list`.
    List,
    /// `jobs show <dj>`.
    Show(String),
    /// `jobs devices <dj>`.
    Devices(String),
}

const USAGE: &str = "console jobs serves `list`, `show <dj_…>` and `devices <dj_…>`";

fn dj(s: &str) -> Result<String, String> {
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
pub(crate) fn parse_deploy(
    digest: &str,
    targets: Option<&str>,
    action: Option<&str>,
    key: Option<&str>,
) -> Result<JobsCommand, String> {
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
    let targets = targets.ok_or("console deploy needs --targets <nd_…>")?;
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
    let action = action.unwrap_or("stage");
    // WP-D1-02 task 6: `core_upgrade` upgrades the card's core through its S/upgrades routes (SEAM-23 §3.19); the
    // console refuses it for a cached artifact that is not a core, before anything is sent
    if action != "stage" && action != "core_upgrade" {
        return Err(
            "--action is `stage` or `core_upgrade` in this release (install and activation are a later slice)"
                .to_owned(),
        );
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
    Ok(JobsCommand::Deploy {
        artifact: digest.to_owned(),
        node_id,
        action: action.to_owned(),
        key,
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

/// The create's body.
pub(crate) fn deploy_body(artifact: &str, node_id: &str, action: &str) -> String {
    serde_json::json!({ "artifact": artifact, "targets": { "devices": [node_id] }, "action": action }).to_string()
}

/// The create's head: [`head`]'s with the `Idempotency-Key`.
pub(crate) fn deploy_head(
    host: &str,
    token: Option<&str>,
    key: &str,
    len: usize,
) -> Option<String> {
    let h = head("POST", DEPLOYMENT_JOBS_PATH, host, token, None, Some(len))?;
    // the key is checked (16-128 of [A-Za-z0-9._~-]), so it cannot add a header
    nv_stx_mgmt_api::package::idempotency(key).ok()?;
    let (start, end) = h.split_at(h.rfind("Connection: close\r\n")?);
    Some(format!("{start}Idempotency-Key: {key}\r\n{end}"))
}

/// The refusal a create answer records (a job `failed` at create), if any: the card's rollout `error_code`.
fn refused_at_create(body: &[u8]) -> Option<String> {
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
        } => {
            return deploy(
                c,
                (artifact, node_id, action, key.as_deref()),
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
    (artifact, node_id, action, key): (&str, &str, &str, Option<&str>),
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
         {action} --idempotency-key {key})"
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
