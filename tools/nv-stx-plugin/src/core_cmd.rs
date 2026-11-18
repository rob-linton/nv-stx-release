//! `nv-stx-plugin core bootstrap` and `core update` (WP-D1-06 tasks 5-6; SEAM-23 §3.19; EX-D1-01).
//!
//! - `core bootstrap` installs a signed core-only package on a prepared card over authenticated SSH with a pinned host
//!   key, after verifying it with the normal trust policy (PDE §2 L27; DIST §2.2 L69), and records a bootstrap record
//!   in the PDK console store (`D/core-bootstraps`, SEAM-23 §3.19 "Bootstrap record"). It never formats, flashes,
//!   enrolls, enables the core or development mode, and never takes or stores an SSH credential: the caller's own ssh
//!   agent or keys authenticate, and no option names a key, password or token.
//! - `core update` delivers a core (an unsigned debug core included) through the console's `core_upgrade` deployment
//!   job, i.e. the card's `/v1/system/upgrades` with `artifact_kind = core` over the channel (DIST §2.2 L69, never
//!   SSH replacement). It reports the channel drop and decides completion only by the loaded digest after the
//!   reconnect (DIST §2.2 L71): upload or restart success is never proof.
//!   - With `--session <ds_…>` (WP-D1-06 task 6 proper, S2.6) the job is created through the development session's
//!     `D/deployments` (`nv-stxctl console dev deployments create`, SEAM-17 §3.18.5): the console checks the session
//!     permits `deployments` and pinned the target card. The create carries an `Idempotency-Key` (generated, or the
//!     `--idempotency-key` of an earlier run to replay it), and the job is read back through `D/deployments/{dj}`
//!     until it is terminal or `--wait` has passed. A refusal is "nothing done"; an answer that names no job is
//!     outcome unknown, with the replay command.
//!   - Without `--session` the job is created through `S/deployment-jobs` (`nv-stxctl console deploy`).
//!
//! Both drive `nv-stxctl` for the console calls (its pinned console TLS and session token; the caller passes its
//! console flags through), and `ssh`/`ssh-keygen` (OpenSSH) for the card.

use crate::failure::Failure;
use nv_stx_errors::{Effect, ErrorKind};
use nv_stx_package::core_deb::{CheckedCoreDeb, check_core_deb};
use nv_stx_package::manifest::ArtifactKind;
use nv_stx_package::{
    AbiBasis, AdmissionMode, DiscardSink, InstallAuthority, PrecheckPolicy, TrustPolicy,
    VerificationPolicy, Verified, verify_slice, verify_target_independent,
};
use serde_json::{Value, json};
use std::io::Write;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The `nv-stxctl` global options a caller may pass through for the console (its §3.24.1 console authority). None of
/// them carries a secret: the token stays in the file `--token-file` names.
pub(crate) const CONSOLE_FLAGS: [&str; 4] = ["--profile", "--endpoint", "--pin", "--token-file"];

/// `core update --wait` default: the console's reconnect timeout (600 s) plus the plan and install time.
pub(crate) const DEFAULT_WAIT_S: u32 = 900;

/// Parsed `core bootstrap` arguments.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BootstrapArgs {
    pub(crate) package: PathBuf,
    pub(crate) deb: Option<PathBuf>,
    pub(crate) trust_policy: PathBuf,
    pub(crate) host: String,
    pub(crate) account: String,
    pub(crate) known_hosts: PathBuf,
    pub(crate) session: String,
    pub(crate) tools: Tools,
}

/// Parsed `core update` arguments.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct UpdateArgs {
    pub(crate) package: PathBuf,
    pub(crate) target: String,
    pub(crate) wait_s: u32,
    /// `--session <ds_…>`: create the job through the session's `D/deployments` (task 6); else `S/deployment-jobs`.
    pub(crate) session: Option<String>,
    /// `--idempotency-key`: the `D/deployments` create's key, to replay an earlier run; generated when absent.
    pub(crate) key: Option<String>,
    /// How often the session path reads the job back.
    pub(crate) poll: Duration,
    pub(crate) tools: Tools,
}

/// How often `core update --session` reads the deployment back.
pub(crate) const POLL: Duration = Duration::from_secs(5);

/// The external programs and the console flags passed to `nv-stxctl`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Tools {
    pub(crate) console: Vec<String>,
    pub(crate) nv_stxctl: String,
    pub(crate) ssh: String,
    pub(crate) ssh_keygen: String,
}

/// `core bootstrap|update`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CoreCmd {
    Bootstrap(BootstrapArgs),
    Update(UpdateArgs),
}

/// `[A-Za-z0-9]` plus `extra`, 1..=max bytes, not starting with `-` (never an option to ssh or nv-stxctl).
fn word(s: &str, max: usize, extra: &[u8]) -> bool {
    (1..=max).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

/// A host name or address the ssh command line takes as one word (no user part, no option, no port syntax).
fn valid_host(h: &str) -> bool {
    word(h, 253, b".-:")
}

/// The console's own login-name rule (`api/dev.rs` `valid_account`): 1-32 of `[a-z0-9_-]`, a lowercase letter or `_`
/// first.
fn valid_account(a: &str) -> bool {
    (1..=32).contains(&a.len())
        && a.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && a.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

pub(crate) fn prefixed_id(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix)
        .is_some_and(|r| word(r, 64, b"") && !r.is_empty())
}

/// Parses `core <bootstrap|update> …`.
pub(crate) fn parse_core(args: &[String]) -> Result<CoreCmd, String> {
    let Some((verb, rest)) = args.split_first() else {
        return Err("core needs bootstrap or update".to_owned());
    };
    let bootstrap = match verb.as_str() {
        "bootstrap" => true,
        "update" => false,
        v => return Err(format!("core {v}: unknown verb (bootstrap or update)")),
    };
    let mut seen: Vec<String> = Vec::new();
    let mut vals: std::collections::BTreeMap<&str, String> = std::collections::BTreeMap::new();
    let mut console = Vec::new();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let name = a.as_str();
        let allowed: &[&str] = if bootstrap {
            &[
                "--package",
                "--deb",
                "--trust-policy",
                "--host",
                "--account",
                "--known-hosts",
                "--session",
                "--nv-stxctl",
                "--ssh",
                "--ssh-keygen",
            ]
        } else {
            &[
                "--package",
                "--target",
                "--wait",
                "--session",
                "--idempotency-key",
                "--nv-stxctl",
            ]
        };
        if !allowed.contains(&name) && !CONSOLE_FLAGS.contains(&name) {
            return Err(format!("core {verb}: unexpected argument {a:?}"));
        }
        if seen.contains(a) {
            return Err(format!("core {verb}: {a} given twice"));
        }
        seen.push(a.clone());
        let v = it
            .next()
            .ok_or_else(|| format!("core {verb}: {a} needs a value"))?;
        if CONSOLE_FLAGS.contains(&name) {
            console.push(a.clone());
            console.push(v.clone());
        } else {
            vals.insert(
                allowed.iter().find(|x| **x == name).copied().unwrap_or(""),
                v.clone(),
            );
        }
    }
    let need = |k: &str| {
        vals.get(k)
            .cloned()
            .ok_or_else(|| format!("core {verb}: {k} is required"))
    };
    let tools = Tools {
        console,
        nv_stxctl: vals
            .get("--nv-stxctl")
            .cloned()
            .unwrap_or_else(|| "nv-stxctl".to_owned()),
        ssh: vals
            .get("--ssh")
            .cloned()
            .unwrap_or_else(|| "ssh".to_owned()),
        ssh_keygen: vals
            .get("--ssh-keygen")
            .cloned()
            .unwrap_or_else(|| "ssh-keygen".to_owned()),
    };
    if bootstrap {
        let (host, account, session) = (need("--host")?, need("--account")?, need("--session")?);
        if !valid_host(&host) {
            return Err(format!(
                "core bootstrap: --host {host:?} is not a host name or address"
            ));
        }
        if !valid_account(&account) {
            return Err(format!(
                "core bootstrap: --account {account:?} is not a login name (1-32 of [a-z0-9_-])"
            ));
        }
        if !prefixed_id(&session, "ds_") {
            return Err(format!(
                "core bootstrap: --session {session:?} is not a ds_… ID"
            ));
        }
        Ok(CoreCmd::Bootstrap(BootstrapArgs {
            package: need("--package")?.into(),
            deb: vals.get("--deb").map(PathBuf::from),
            trust_policy: need("--trust-policy")?.into(),
            host,
            account,
            known_hosts: need("--known-hosts")?.into(),
            session,
            tools,
        }))
    } else {
        let target = need("--target")?;
        if !prefixed_id(&target, "nd_") {
            return Err(format!(
                "core update: --target {target:?} is not an nd_… ID"
            ));
        }
        let wait_s = match vals.get("--wait") {
            None => DEFAULT_WAIT_S,
            Some(w) => w
                .parse::<u32>()
                .ok()
                .filter(|n| (1..=86_400).contains(n))
                .ok_or_else(|| format!("core update: --wait {w:?} is not 1-86400 seconds"))?,
        };
        let session = vals.get("--session").cloned();
        if let Some(s) = &session
            && !prefixed_id(s, "ds_")
        {
            return Err(format!("core update: --session {s:?} is not a ds_… ID"));
        }
        let key = vals.get("--idempotency-key").cloned();
        if let Some(k) = &key {
            if session.is_none() {
                return Err(
                    "core update: --idempotency-key belongs to the session path (--session ds_…)"
                        .to_owned(),
                );
            }
            if nv_stx_mgmt_api::package::idempotency(k).is_err() {
                return Err(format!(
                    "core update: --idempotency-key {k:?} is not 16-128 of [A-Za-z0-9._~-]"
                ));
            }
        }
        Ok(CoreCmd::Update(UpdateArgs {
            package: need("--package")?.into(),
            target,
            wait_s,
            session,
            key,
            poll: POLL,
            tools,
        }))
    }
}

pub(crate) fn read(path: &Path) -> Result<Vec<u8>, Failure> {
    std::fs::read(path).map_err(|e| Failure::io(path, &e))
}

/// Verifies a core `.nvx`: `Production` with the trust policy (a signed core) or `Development` (any core, for the
/// channel path, whose card verifies again under its own mode).
fn verify_core(bytes: &[u8], trust: Option<&TrustPolicy>) -> Result<Verified, Failure> {
    // the workstation's wall clock bounds the trust policy's validity window, as the console's precheck uses its own:
    // no SEAM-06 trusted time exists on the PDK host before the card has a core, and nothing here fences or orders
    #[allow(clippy::disallowed_methods)]
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    verify_core_at(bytes, trust, now)
}

/// [`verify_core`] at `now` (seconds since the Unix epoch).
fn verify_core_at(
    bytes: &[u8],
    trust: Option<&TrustPolicy>,
    now: u64,
) -> Result<Verified, Failure> {
    let mode = match trust {
        Some(_) => AdmissionMode::Production,
        None => AdmissionMode::Development {
            epoch: NonZeroU64::MIN,
        },
    };
    // the console's own target-independent precheck reads the manifest (and refuses a bad signature or layout) before
    // the full check, which needs the declared platform
    let pre = PrecheckPolicy {
        mode,
        trust,
        now_unix_s: trust.map(|_| now),
        expected_digest: None,
        max_bytes: bytes.len() as u64,
    };
    let header = verify_target_independent(bytes, &pre, &mut DiscardSink)
        .map_err(|e| Failure::self_verify(&e))?;
    let pf = crate::declared_platform(&header.manifest);
    let policy = VerificationPolicy {
        mode,
        trust,
        platform: &pf,
        abi_basis: AbiBasis::InstalledHost,
        staging_budget_bytes: u64::MAX,
        expected_digest: None,
        now_unix_s: trust.map(|_| now),
        install_authority: InstallAuthority::Node,
        ceilings: None,
    };
    let v = verify_slice(bytes, &policy).map_err(|e| Failure::self_verify(&e))?;
    if v.manifest.artifact_kind != ArtifactKind::Core {
        return Err(Failure::invalid(format!(
            "the package is a {:?} artifact, not a core: plugins and providers install through D/deployments, \
             never the core path",
            v.manifest.artifact_kind
        )));
    }
    Ok(v)
}

/// The `.deb` beside the `.nvx` (the payload file name the manifest lists), unless `--deb` names it.
fn default_deb(package: &Path, v: &Verified) -> Result<PathBuf, Failure> {
    let name = v
        .manifest
        .files
        .iter()
        .find_map(|f| {
            f.path
                .strip_prefix("payload/")
                .filter(|n| n.ends_with(".deb"))
        })
        .ok_or_else(|| Failure::invalid("the core manifest names no payload/*.deb"))?;
    Ok(package
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(name))
}

/// Runs a program with `args`, `input` on stdin; returns (exit success, stdout, stderr).
fn run(
    program: &str,
    args: &[String],
    input: Option<&[u8]>,
) -> Result<(bool, String, String), Failure> {
    let mut c = Command::new(program);
    c.args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = c.spawn().map_err(|e| {
        Failure::new(
            ErrorKind::FeatureNotInstalled,
            format!("{program}: {e} (it must be on PATH, or name it with its option)"),
        )
    })?;
    if let (Some(bytes), Some(mut stdin)) = (input, child.stdin.take()) {
        // a write error is the child exiting early; its status below says why
        let _ = stdin.write_all(bytes);
    }
    let out = child
        .wait_with_output()
        .map_err(|e| Failure::internal(format!("{program}: {e}")))?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

/// The pinned host key: exactly one `--known-hosts` entry for the host (`ssh-keygen -F`, hashed entries included),
/// and its OpenSSH SHA-256 fingerprint (`ssh-keygen -lf -`).
fn pinned_fingerprint(a: &BootstrapArgs) -> Result<String, Failure> {
    let kh = a.known_hosts.display().to_string();
    let (ok, out, _) = run(
        &a.tools.ssh_keygen,
        &["-F".into(), a.host.clone(), "-f".into(), kh.clone()],
        None,
    )?;
    let keys: Vec<&str> = out
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .collect();
    if !ok || keys.len() != 1 {
        return Err(Failure::invalid(format!(
            "{kh} must hold exactly one key for {} (it holds {}): pin the card's host key first, out of band",
            a.host,
            keys.len()
        )));
    }
    let line = format!("{}\n", keys[0]);
    let (ok, out, err) = run(
        &a.tools.ssh_keygen,
        &[
            "-l".into(),
            "-E".into(),
            "sha256".into(),
            "-f".into(),
            "-".into(),
        ],
        Some(line.as_bytes()),
    )?;
    let fp = out
        .split_whitespace()
        .find(|w| w.starts_with("SHA256:"))
        .filter(|f| f.len() == 50)
        .map(str::to_owned);
    match (ok, fp) {
        (true, Some(f)) => Ok(f),
        _ => Err(Failure::internal(format!(
            "ssh-keygen could not fingerprint the pinned key: {}",
            err.trim()
        ))),
    }
}

/// The ssh argv: pinned host key only (no trust on first use, no other known-hosts file, no key update), batch mode
/// (never a password prompt), the account by name. No identity file or credential is named: ssh's own agent or keys
/// authenticate.
fn ssh_argv(a: &BootstrapArgs, remote: &str) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for o in [
        "BatchMode=yes".to_owned(),
        "StrictHostKeyChecking=yes".to_owned(),
        format!("UserKnownHostsFile={}", a.known_hosts.display()),
        "GlobalKnownHostsFile=/dev/null".to_owned(),
        "UpdateHostKeys=no".to_owned(),
    ] {
        v.push("-o".into());
        v.push(o);
    }
    v.extend([
        "-l".into(),
        a.account.clone(),
        "--".into(),
        a.host.clone(),
        remote.to_owned(),
    ]);
    v
}

/// The one remote command: the checked `.deb` from stdin into a private temporary directory, its digest checked
/// again there, `dpkg -i`, the installed status and version printed, `daemon-reload`. The name, digest and version are
/// checked words, never shell syntax.
fn install_script(deb: &CheckedCoreDeb, sha_hex: &str) -> String {
    let name = deb.file_name();
    let script = r#"set -eu; umask 077; d=$(mktemp -d); trap 'rm -rf "$d"' EXIT; cat > "$d/@NAME@"; echo "@SHA@  $d/@NAME@" | sha256sum -c --quiet >&2; sudo -n dpkg -i "$d/@NAME@" >&2; echo "installed: $(dpkg-query -W -f='${Status} ${Version}' nv-stx-core)"; sudo -n systemctl daemon-reload"#;
    script.replace("@SHA@", sha_hex).replace("@NAME@", name)
}

/// `nv-stxctl --authority console <console flags> --output json <args>`. `--authority console` always: without it an
/// explicit `--endpoint`/`--pin` falls back to node authority and the console verbs are unknown there (a console
/// profile agrees with it; a node profile is refused by nv-stxctl).
pub(crate) fn ctl(t: &Tools, args: &[&str]) -> Result<(bool, String, String), Failure> {
    let mut v = vec!["--authority".to_owned(), "console".to_owned()];
    v.extend(t.console.iter().cloned());
    v.extend(["--output".to_owned(), "json".to_owned()]);
    v.extend(args.iter().map(|s| (*s).to_owned()));
    run(&t.nv_stxctl, &v, None)
}

/// `core bootstrap` (task 5).
pub(crate) fn run_bootstrap(a: &BootstrapArgs) -> Result<Value, Failure> {
    // 1. everything is checked before anything leaves this host
    let policy_bytes = read(&a.trust_policy)?;
    let trust = TrustPolicy::from_json(&policy_bytes).map_err(|e| {
        Failure::invalid(format!(
            "{}: not a trust policy: {e:?}",
            a.trust_policy.display()
        ))
    })?;
    let v = verify_core(&read(&a.package)?, Some(&trust))?;
    let deb_path = match &a.deb {
        Some(p) => p.clone(),
        None => default_deb(&a.package, &v)?,
    };
    let deb = check_core_deb(&v, read(&deb_path)?).map_err(|r| {
        Failure::invalid(format!(
            "{}: not the core's payload: {} {}",
            deb_path.display(),
            r.code.as_str(),
            r.detail
        ))
    })?;
    // the payload name goes into the remote command: a plain file-name word only (checked, never quoted shell)
    if !word(deb.file_name(), 128, b"._+~-") {
        return Err(Failure::invalid(format!(
            "the payload name {:?} is not a plain .deb file name",
            deb.file_name()
        )));
    }
    let anchors: Vec<String> = v.signers.iter().map(|s| s.key_id.clone()).collect();
    if !(1..=8).contains(&anchors.len()) {
        return Err(Failure::invalid(format!(
            "the core verified with {} signers; a bootstrap record names 1-8 trust anchors",
            anchors.len()
        )));
    }
    let fingerprint = pinned_fingerprint(a)?;
    let artifact = v.artifact_digest.to_string();
    let sha = nv_stx_package::digest::hex(&nv_stx_package::sha256(deb.bytes()));
    // 2. the install over ssh (the side effect)
    let (ok, out, err) = run(
        &a.tools.ssh,
        &ssh_argv(a, &install_script(&deb, &sha)),
        Some(deb.bytes()),
    )?;
    let want = format!("installed: install ok installed {}", v.manifest.version);
    if !ok || !out.lines().any(|l| l.trim_end() == want) {
        // the command may have run partly: dpkg may or may not have installed it
        return Err(Failure::after(
            ErrorKind::OutcomeUnknown,
            Effect::Unknown,
            format!(
                "the install on {} did not confirm {want:?}: {} (read `dpkg-query -W nv-stx-core` on the card)",
                a.host,
                err.trim().lines().last().unwrap_or("no output")
            ),
        ));
    }
    // 3. the record: the session's artifact first (the console requires it), then the bootstrap record
    let triple = v.manifest.target.triple.clone();
    let (ok, _, err) = ctl(
        &a.tools,
        &[
            "console",
            "dev",
            "artifacts",
            "record",
            &a.session,
            "--artifact-digest",
            &artifact,
            "--package",
            &v.manifest.name,
            "--artifact-target",
            &triple,
            "--abi",
            "core",
        ],
    )?;
    let mut record = vec![
        "console".to_owned(),
        "dev".into(),
        "core-bootstraps".into(),
        "record".into(),
        a.session.clone(),
        "--host-key".into(),
        fingerprint.clone(),
        "--bootstrap-account".into(),
        a.account.clone(),
        "--bootstrap-artifact".into(),
        artifact.clone(),
        "--verification".into(),
        "verified".into(),
    ];
    for k in &anchors {
        record.extend(["--trust-anchor".to_owned(), k.clone()]);
    }
    let retry = format!("nv-stxctl {}", record.join(" "));
    if !ok {
        return Err(Failure::after(
            ErrorKind::DependencyUnavailable,
            Effect::Committed,
            format!(
                "the core is installed on {}, but the session artifact record failed: {}; record it, then: {retry}",
                a.host,
                err.trim()
            ),
        ));
    }
    let refs: Vec<&str> = record.iter().map(String::as_str).collect();
    let (ok, out, err) = ctl(&a.tools, &refs)?;
    if !ok {
        return Err(Failure::after(
            ErrorKind::DependencyUnavailable,
            Effect::Committed,
            format!(
                "the core is installed on {}, but the bootstrap record failed: {}; retry: {retry}",
                a.host,
                err.trim()
            ),
        ));
    }
    Ok(json!({
        "host": a.host,
        "host_key_fingerprint": fingerprint,
        "account": a.account,
        "artifact_digest": artifact,
        "version": v.manifest.version,
        "deb": deb.file_name(),
        "deb_sha256": sha,
        "trust_anchors": anchors,
        "record": serde_json::from_str::<Value>(&out).unwrap_or(Value::String(out)),
        "next": "the core is installed, not enabled: enable it on the card (nv-stxctl core enable) when ready",
    }))
}

/// `core update` (task 6).
pub(crate) fn run_update(a: &UpdateArgs) -> Result<Value, Failure> {
    let v = verify_core(&read(&a.package)?, None)?;
    let artifact = v.artifact_digest.to_string();
    let pkg = a.package.display().to_string();
    let (ok, _, err) = ctl(&a.tools, &["console", "packages", "upload", &pkg])?;
    if !ok {
        return Err(Failure::new(
            ErrorKind::DependencyUnavailable,
            format!("the upload of {pkg} to the console failed: {}", err.trim()),
        ));
    }
    if let Some(ds) = &a.session {
        return session_update(a, ds, &artifact);
    }
    let wait = format!("--wait={}", a.wait_s);
    let (_, out, err) = ctl(
        &a.tools,
        &[
            "console",
            "deploy",
            &artifact,
            "--targets",
            &a.target,
            "--action",
            "core_upgrade",
            &wait,
        ],
    )?;
    let job: Value = serde_json::from_str(&out).map_err(|_| {
        Failure::after(
            ErrorKind::OutcomeUnknown,
            Effect::Unknown,
            format!("the deployment's answer was not read: {}", err.trim()),
        )
    })?;
    let dj = job
        .get("deployment_job_id")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            Failure::after(
                ErrorKind::OutcomeUnknown,
                Effect::Unknown,
                "the deployment's answer names no deployment_job_id",
            )
        })?
        .to_owned();
    let (_, out, err) = ctl(&a.tools, &["console", "jobs", "devices", &dj])?;
    let row = serde_json::from_str::<Value>(&out)
        .ok()
        .and_then(|d| {
            d.get("items")?
                .as_array()?
                .iter()
                .find(|r| r.get("node_id").and_then(Value::as_str) == Some(a.target.as_str()))
                .cloned()
        })
        .ok_or_else(|| {
            Failure::after(
                ErrorKind::OutcomeUnknown,
                Effect::Unknown,
                format!(
                    "job {dj}: the card's rollout was not read ({}); re-read: nv-stxctl console jobs devices {dj}",
                    err.trim()
                ),
            )
        })?;
    judge(
        &dj,
        &artifact,
        &row,
        &format!("nv-stxctl console jobs devices {dj}"),
    )
}

/// A fresh `Idempotency-Key`: `nvsp-core-` and 128 random bits in hex (42 bytes of `[a-z0-9-]`).
fn fresh_key() -> Result<String, Failure> {
    fresh_key_with("nvsp-core")
}

/// A fresh `Idempotency-Key`: `<prefix>-` and 128 random bits in hex; `prefix` is `[a-z0-9-]`, at most 32 bytes.
pub(crate) fn fresh_key_with(prefix: &str) -> Result<String, Failure> {
    let mut b = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b))
        .map_err(|e| Failure::internal(format!("/dev/urandom: {e}")))?;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!("{prefix}-{hex}"))
}

/// The `kind` of a problem document's public `code` (SEAM-20 §3.12), if it names one.
pub(crate) fn problem_kind(v: &Value) -> Option<ErrorKind> {
    let code = v.get("code")?.as_str()?;
    (0u16..=255)
        .filter_map(ErrorKind::from_wire)
        .find(|k| k.public_code() == code)
}

/// The rollout row of `target` in a `D/deployments/{dj}` view.
fn device_row(job: &Value, target: &str) -> Option<Value> {
    job.get("devices")?
        .as_array()?
        .iter()
        .find(|r| r.get("node_id").and_then(Value::as_str) == Some(target))
        .cloned()
}

/// `core update --session` (task 6 proper): the job through the session's `D/deployments`, read back through
/// `D/deployments/{dj}` until it is terminal or `--wait` has passed, then judged by the target's rollout row.
fn session_update(a: &UpdateArgs, ds: &str, artifact: &str) -> Result<Value, Failure> {
    let key = match &a.key {
        Some(k) => k.clone(),
        None => fresh_key()?,
    };
    let replay = format!(
        "nv-stx-plugin core update --package {} --target {} --session {ds} --idempotency-key {key}",
        a.package.display(),
        a.target
    );
    let (dj, row) = session_job(&SessionJob {
        tools: &a.tools,
        ds,
        target: &a.target,
        artifact,
        kind_args: &[],
        key: &key,
        wait_s: a.wait_s,
        poll: a.poll,
        replay: &replay,
        what: "core deployment",
    })?;
    let reread = format!("nv-stxctl console dev deployments show {ds} {dj}");
    let mut summary = judge(&dj, artifact, &row, &reread)?;
    summary["session_id"] = Value::String(ds.to_owned());
    summary["idempotency_key"] = Value::String(key);
    Ok(summary)
}

/// One deployment created through a development session's `D/deployments` (`nv-stxctl console dev deployments
/// create`) and read back through `D/deployments/{dj}` until it is terminal or the wait has passed.
pub(crate) struct SessionJob<'a> {
    pub(crate) tools: &'a Tools,
    pub(crate) ds: &'a str,
    pub(crate) target: &'a str,
    pub(crate) artifact: &'a str,
    /// The `create` options after `--target`: none for a core, `--kind …` (and a provider's `--instance …`) else.
    pub(crate) kind_args: &'a [&'a str],
    pub(crate) key: &'a str,
    pub(crate) wait_s: u32,
    pub(crate) poll: Duration,
    /// The command that replays the run with the same key.
    pub(crate) replay: &'a str,
    /// What is deployed, for the messages ("core deployment", "plugin install").
    pub(crate) what: &'a str,
}

/// Runs `j`: the deployment's `dj_…` and the target's last-read rollout row. A console refusal (a problem document)
/// is "nothing done" with its kind; an answer naming no job is outcome unknown with the replay command; a target row
/// that was never read is outcome unknown with the re-read command.
pub(crate) fn session_job(j: &SessionJob<'_>) -> Result<(String, Value), Failure> {
    let ds = j.ds;
    let replay = j.replay;
    let started = Instant::now();
    let mut argv = vec![
        "console",
        "dev",
        "deployments",
        "create",
        ds,
        j.artifact,
        "--target",
        j.target,
    ];
    argv.extend_from_slice(j.kind_args);
    argv.extend(["--idempotency-key", j.key]);
    let (_, out, err) = ctl(j.tools, &argv)?;
    let answer = serde_json::from_str::<Value>(&out).ok();
    let Some(dj) = answer
        .as_ref()
        .and_then(|j| j.get("deployment_job_id")?.as_str())
        .map(str::to_owned)
    else {
        // a problem document is the console's refusal: no job was created
        if let Some(kind) = answer.as_ref().and_then(problem_kind) {
            return Err(Failure::after(
                kind,
                Effect::None,
                format!(
                    "session {ds}: the console refused the {} ({}); nothing was sent to the card",
                    j.what,
                    err.trim()
                ),
            ));
        }
        // SEAM-20 INV-ERR-14: a lost answer to a create is never "nothing done"
        return Err(Failure::after(
            ErrorKind::OutcomeUnknown,
            Effect::Unknown,
            format!(
                "session {ds}: the deployment's answer was not read ({}); the console may have created it: \
                 `nv-stxctl console dev deployments list {ds}` tells, and a replay answers the same job: {replay}",
                err.trim()
            ),
        ));
    };
    let reread = format!("nv-stxctl console dev deployments show {ds} {dj}");
    let limit = Duration::from_secs(u64::from(j.wait_s));
    let mut job = answer.unwrap_or_default();
    loop {
        let terminal = matches!(
            job.get("state").and_then(Value::as_str),
            Some("completed" | "failed" | "cancelled")
        );
        let elapsed = started.elapsed();
        if terminal || elapsed >= limit {
            break;
        }
        std::thread::sleep(j.poll.min(limit.saturating_sub(elapsed)));
        let (_, out, _) = ctl(j.tools, &["console", "dev", "deployments", "show", ds, &dj])?;
        // a read that fails keeps the last view; the next poll (or the limit) decides
        if let Ok(v) = serde_json::from_str::<Value>(&out)
            && v.get("deployment_job_id").and_then(Value::as_str) == Some(dj.as_str())
        {
            job = v;
        }
    }
    let row = device_row(&job, j.target).ok_or_else(|| {
        Failure::after(
            ErrorKind::OutcomeUnknown,
            Effect::Unknown,
            format!(
                "job {dj}: the card's rollout was not read (job state {}); re-read: {reread}",
                job.get("state")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
            ),
        )
    })?;
    Ok((dj, row))
}

/// The rollout row's verdict: `active` with the target as the loaded digest is the only success. `reread` is the
/// command that reads the row again.
pub(crate) fn judge(dj: &str, artifact: &str, row: &Value, reread: &str) -> Result<Value, Failure> {
    let s = |k: &str| row.get(k).and_then(Value::as_str);
    let summary = json!({
        "deployment_job_id": dj,
        "artifact": artifact,
        "state": s("state"),
        "upgrade_id": s("upgrade_id"),
        "loaded_digest": s("loaded_digest"),
        "disconnected_at": s("disconnected_at"),
        "wait_reason": s("wait_reason"),
        "error_code": s("error_code"),
    });
    match (s("state"), s("loaded_digest")) {
        (Some("active"), Some(d)) if d == artifact => Ok(summary),
        (Some("failed"), _) => Err(Failure::after(
            ErrorKind::StateConflict,
            Effect::None,
            format!("job {dj}: the core upgrade failed: {summary}"),
        )),
        _ => Err(Failure::after(
            ErrorKind::OutcomeUnknown,
            Effect::Unknown,
            format!(
                "job {dj}: not active with the target loaded (channel drop and reconnect not confirmed): {summary}; \
                 re-read: {reread}"
            ),
        )),
    }
}

#[cfg(test)]
mod tests;
