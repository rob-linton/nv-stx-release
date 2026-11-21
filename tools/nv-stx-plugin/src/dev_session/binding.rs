//! The bucket binding step of `dev --session` (S2.6, WP-D1-06 task 3; SEAM-16 §3.7.3, §3.8): a plugin installation
//! never runs until a bucket binding names it, so after the install `dev --session` binds the installation it just made
//! to the caller's `--bucket`, enables the binding and reads it back until its effective state is `active`.
//!
//! The three routes are cluster-authority `ProductDispatch` rows (CP-023, `agent.mgmt.cluster`), never console `D/`
//! routes and never channel-delegable, so they go through `nv-stxctl --authority cluster <cluster flags> --output json
//! api call <operation> …`: the registry row fixes the method, path, body bound and `Idempotency-Key` rule, and
//! `nv-stxctl` refuses a row it does not have before any connection. The caller's cluster flags (`--cluster-profile`, or
//! `--cluster-endpoint`, `--cluster-ca-file` and `--cluster-token-file`) pass through as `nv-stxctl`'s own `--profile`,
//! `--endpoint`, `--ca-file` and `--token-file`; the bearer token stays in its file, never on argv.
//!
//! - **Create** (`namespaces.buckets.plugin_bindings.create`, `PluginBindingCreate`): the installation from the rollout
//!   row, the verified release digest, and one subscription per `extension.hooks[]` declaration of the package's
//!   manifest (`hook`, `mode`, `required`), `deadline_ms` from `--deadline-ms` for a `sync` or `streaming` one and none
//!   for any other mode (the manifest declares no deadline, and the catalogue's defaults are OD-EXT-14's, uncoded), and
//!   the binding's `settings` from `--config` when given (none otherwise: the card then checks `{}` against the
//!   release's `bucket_binding` schema, so a release with required settings refuses the create `MGT_FIELD_INVALID`,
//!   and the failure then names `--config`). The body goes in a private 0600 file (`api call --file` reads bodies only
//!   from such a file), removed after the call.
//! - **Enable** (`namespaces.buckets.plugin_bindings.enable`): no body.
//! - **Read** (`namespaces.buckets.plugin_bindings.get`, ADMIN §5 L167's `GET /plugin-bindings/{binding_id}`): the
//!   binding's `effective_state` (`PluginBindingView`), read until `active` or `--wait` has passed since the enable.
//!   An `nv-stxctl` that predates the route refuses the read before sending anything (its usage exit); the step then
//!   ends at once as outcome unknown with the re-read command, never as success.
//!
//! Both writes carry an `Idempotency-Key` derived from the run's key (`<key>.bind-create`, `<key>.bind-enable`), so a
//! replay of the whole command with `--idempotency-key` answers the same binding instead of creating a second one.
//! A card refusal (a problem document) is a failure with the card's kind and code; a write whose answer was not read is
//! outcome unknown with the replay command; `pending` at the limit is outcome unknown with the re-read command (SEAM-20
//! INV-ERR-14); any other effective state (`suspended`, `disabled`, …) is a state conflict.

use super::SessionArgs;
use crate::core_cmd::{fresh_key_with, prefixed_id, problem_kind};
use crate::failure::Failure;
use nv_stx_errors::{Effect, ErrorKind};
use serde_json::{Map, Value, json};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// `dev --session`'s cluster flags and the `nv-stxctl` global option each one passes through as.
pub(super) const CLUSTER_FLAGS: [(&str, &str); 4] = [
    ("--cluster-profile", "--profile"),
    ("--cluster-endpoint", "--endpoint"),
    ("--cluster-ca-file", "--ca-file"),
    ("--cluster-token-file", "--token-file"),
];

/// `nv-stxctl`'s usage exit (SEAM-20 §3.26): the call was refused before anything was sent.
const CTL_USAGE: i32 = 2;

/// The registry operations (SEAM-17 route registry; the read is ADMIN §5 L167's, not yet a row).
const OP_CREATE: &str = "namespaces.buckets.plugin_bindings.create";
const OP_ENABLE: &str = "namespaces.buckets.plugin_bindings.enable";
const OP_GET: &str = "namespaces.buckets.plugin_bindings.get";

/// The `Idempotency-Key` bound (SEAM-20 §3.16: 16-128 bytes).
const MAX_KEY: usize = 128;

/// `--bucket <namespace_id>/<bucket_id>`: the bucket the installation is bound to. It must already exist; this command
/// never creates one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Bucket {
    pub(crate) namespace: String,
    pub(crate) bucket: String,
}

impl Bucket {
    /// Parses `ns_…/bk_…`.
    pub(super) fn parse(s: &str) -> Result<Bucket, String> {
        match s.split_once('/') {
            Some((ns, bk)) if prefixed_id(ns, "ns_") && prefixed_id(bk, "bk_") => Ok(Bucket {
                namespace: ns.to_owned(),
                bucket: bk.to_owned(),
            }),
            _ => Err(format!(
                "dev --session: --bucket {s:?} is not <namespace_id>/<bucket_id> (ns_…/bk_…)"
            )),
        }
    }
}

impl std::fmt::Display for Bucket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.namespace, self.bucket)
    }
}

/// The binding's subscriptions: one per `extension.hooks[]` declaration of the manifest, in its order. A `sync` or
/// `streaming` declaration needs `deadline_ms`; a package that declares no hook has nothing to bind. Refused here, before
/// anything leaves this host.
pub(super) fn subscriptions(
    extension: Option<&Map<String, Value>>,
    deadline_ms: Option<u32>,
) -> Result<Vec<Value>, Failure> {
    let hooks = extension
        .and_then(|e| e.get("hooks"))
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    if hooks.is_empty() {
        return Err(Failure::invalid(
            "the package declares no hook (manifest extension.hooks): there is nothing to bind to the bucket",
        ));
    }
    hooks
        .iter()
        .map(|d| {
            let (Some(hook), Some(mode), Some(required)) = (
                d.get("hook").and_then(Value::as_str),
                d.get("mode").and_then(Value::as_str),
                d.get("required").and_then(Value::as_bool),
            ) else {
                return Err(Failure::invalid(format!(
                    "the manifest's hook declaration {d} has no hook, mode or required"
                )));
            };
            let mut s = json!({"hook": hook, "mode": mode, "required": required});
            if matches!(mode, "sync" | "streaming") {
                let Some(ms) = deadline_ms else {
                    return Err(Failure::usage(format!(
                        "the package declares {hook} in mode {mode}, whose binding needs a deadline: \
                         --deadline-ms <1-30000>"
                    )));
                };
                s["deadline_ms"] = json!(ms);
            }
            Ok(s)
        })
        .collect()
}

/// `key` with `.suffix`, its head cut so the whole stays within [`MAX_KEY`] (keys are ASCII, SEAM-20 §3.16).
fn derived_key(key: &str, suffix: &str) -> String {
    let room = MAX_KEY - suffix.len() - 1;
    let head = key.get(..key.len().min(room)).unwrap_or(key);
    format!("{head}.{suffix}")
}

/// The JSON body in a private 0600 file of a new 0700 directory, both removed on drop.
struct BodyFile {
    dir: PathBuf,
    path: PathBuf,
}

impl BodyFile {
    fn new(body: &[u8]) -> Result<BodyFile, Failure> {
        let dir = std::env::temp_dir().join(format!("nvsp-{}", fresh_key_with("binding")?));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|e| Failure::io(&dir, &e))?;
        let file = BodyFile {
            path: dir.join("binding.json"),
            dir,
        };
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&file.path)
            .and_then(|mut f| f.write_all(body))
            .map_err(|e| Failure::io(&file.path, &e))?;
        Ok(file)
    }
}

impl Drop for BodyFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// One `nv-stxctl` answer: its exit code, stdout and stderr.
struct Answer {
    code: Option<i32>,
    out: String,
    err: String,
}

impl Answer {
    fn json(&self) -> Option<Value> {
        serde_json::from_str(&self.out).ok()
    }

    /// Refused by `nv-stxctl` before anything was sent: its usage exit, with no problem document.
    fn unsent(&self) -> bool {
        self.code == Some(CTL_USAGE) && self.json().as_ref().and_then(problem_kind).is_none()
    }
}

/// `nv-stxctl --authority cluster <cluster flags> --output json api call <args>`.
fn call(a: &SessionArgs, args: &[&str]) -> Result<Answer, Failure> {
    let mut v = vec!["--authority".to_owned(), "cluster".to_owned()];
    v.extend(a.cluster.iter().cloned());
    v.extend(["--output", "json", "api", "call"].map(str::to_owned));
    v.extend(args.iter().map(|s| (*s).to_owned()));
    let program = &a.tools.nv_stxctl;
    let out = Command::new(program)
        .args(&v)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            Failure::new(
                ErrorKind::FeatureNotInstalled,
                format!("{program}: {e} (it must be on PATH, or name it with --nv-stxctl)"),
            )
        })?;
    Ok(Answer {
        code: out.status.code(),
        out: String::from_utf8_lossy(&out.stdout).into_owned(),
        err: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

/// A string member of `v`.
fn text<'v>(v: &'v Value, k: &str) -> Option<&'v str> {
    v.get(k).and_then(Value::as_str)
}

/// The failure of a write whose answer names no binding: the card's refusal (its kind and code), `nv-stxctl`'s own
/// refusal before sending, or an answer that was not read (outcome unknown, with the replay).
fn write_failed(what: &str, ans: &Answer, replay: &str) -> Failure {
    if let Some(p) = ans.json()
        && let Some(kind) = problem_kind(&p)
    {
        return Failure::after(
            kind,
            Effect::None,
            format!(
                "the card refused the {what} ({} {}): the installation stays installed; {}",
                kind.public_code(),
                text(&p, "detail_code").unwrap_or("-"),
                ans.err.trim()
            ),
        );
    }
    if ans.unsent() {
        return Failure::new(
            ErrorKind::InvalidArgument,
            format!(
                "nv-stxctl refused the {what} before sending it ({}): the installation stays installed",
                ans.err.trim()
            ),
        );
    }
    // SEAM-20 INV-ERR-14: a lost answer to a write is never "nothing done"
    Failure::after(
        ErrorKind::OutcomeUnknown,
        Effect::Unknown,
        format!(
            "the {what}'s answer was not read ({}); the card may have made it, and a replay answers the same \
             binding: {replay}",
            ans.err.trim()
        ),
    )
}

/// What the binding create carries besides the installation and release: the manifest's subscriptions and the
/// binding's settings (`--config`), if any.
pub(super) struct Create<'a> {
    pub(super) subscriptions: &'a [Value],
    pub(super) settings: Option<&'a Value>,
}

/// The create body (`PluginBindingCreate`): `settings` only when given, so a release without required settings sees
/// the same body as before `--config` existed.
fn create_body(installation: &str, release: &str, c: &Create<'_>) -> Value {
    let mut body = json!({
        "installation_id": installation,
        "release_digest": release,
        "subscriptions": c.subscriptions,
    });
    if let Some(s) = c.settings {
        body["settings"] = s.clone();
    }
    body
}

/// Creates, enables and reads back the binding of `installation` (release `release`) on `a.bucket`, with `create`'s
/// subscriptions and settings; `key` is the run's key and `replay` the command that replays the run. The answer is the
/// summary's binding members (`bucket`, `binding_id`, `binding_state`, `binding_generation`).
pub(super) fn bind(
    a: &SessionArgs,
    installation: &str,
    release: &str,
    create: &Create<'_>,
    key: &str,
    replay: &str,
) -> Result<Value, Failure> {
    let Some(b) = &a.bucket else {
        return Err(Failure::internal("dev --session: no --bucket to bind"));
    };
    let (ns, bk) = (b.namespace.as_str(), b.bucket.as_str());
    // 1. create
    let body = create_body(installation, release, create);
    let file = BodyFile::new(body.to_string().as_bytes())?;
    let path = file.path.display().to_string();
    let create_key = derived_key(key, "bind-create");
    let ans = call(
        a,
        &[
            OP_CREATE,
            ns,
            bk,
            "--file",
            &path,
            "--idempotency-key",
            &create_key,
        ],
    )?;
    drop(file);
    let created = ans.json();
    let Some((bd, mut generation)) = created.as_ref().and_then(|v| {
        let bd = text(v, "binding_id").filter(|s| prefixed_id(s, "bd_"))?;
        Some((bd.to_owned(), text(v, "generation")?.to_owned()))
    }) else {
        let mut f = write_failed(&format!("binding create on bucket {b}"), &ans, replay);
        // the card checks absent settings as `{}`: a release whose binding schema has required fields refuses them
        if create.settings.is_none()
            && created.as_ref().and_then(|p| text(p, "detail_code")) == Some("MGT_FIELD_INVALID")
        {
            f.detail.push_str(
                "; no binding settings were sent, and the release may require some: give them as a JSON object \
                 file with --config <file.json>",
            );
        }
        return Err(f);
    };
    // 2. enable
    let enable_key = derived_key(key, "bind-enable");
    let ans = call(
        a,
        &[OP_ENABLE, ns, bk, &bd, "--idempotency-key", &enable_key],
    )?;
    let enabled = ans.json();
    match enabled
        .as_ref()
        .filter(|v| text(v, "binding_id") == Some(bd.as_str()))
    {
        Some(v) => {
            if let Some(g) = text(v, "generation") {
                generation = g.to_owned();
            }
        }
        None => {
            return Err(write_failed(
                &format!("enable of binding {bd}"),
                &ans,
                replay,
            ));
        }
    }
    // 3. read back until active or the limit
    let mut reread = String::from("nv-stxctl --authority cluster");
    for f in &a.cluster {
        reread.push(' ');
        reread.push_str(f);
    }
    reread.push_str(&format!(" api call {OP_GET} {ns} {bk} {bd}"));
    let started = Instant::now();
    let limit = Duration::from_secs(u64::from(a.wait_s));
    let mut state: Option<String> = None;
    let mut why = String::new();
    loop {
        let ans = call(a, &[OP_GET, ns, bk, &bd])?;
        match ans.json() {
            Some(v) if text(&v, "binding_id") == Some(bd.as_str()) => {
                if let Some(g) = text(&v, "generation") {
                    generation = g.to_owned();
                }
                state = text(&v, "effective_state").map(str::to_owned);
            }
            Some(p) if problem_kind(&p).is_some() => {
                why = format!(
                    "the read was refused: {} {}",
                    text(&p, "code").unwrap_or("-"),
                    text(&p, "detail_code").unwrap_or("-")
                );
            }
            _ => why = format!("the read was not answered: {}", ans.err.trim()),
        }
        match state.as_deref() {
            Some("active") => {
                return Ok(json!({
                    "bucket": b.to_string(),
                    "binding_id": bd,
                    "binding_state": "active",
                    "binding_generation": generation,
                }));
            }
            Some("pending") | None => {}
            Some(other) => {
                return Err(Failure::after(
                    ErrorKind::StateConflict,
                    Effect::None,
                    format!(
                        "binding {bd} on bucket {b} is enabled (generation {generation}) but its effective state is \
                         {other}, not active; re-read: {reread}"
                    ),
                ));
            }
        }
        // a read this nv-stxctl cannot make never becomes one by waiting
        if ans.unsent() {
            break;
        }
        let elapsed = started.elapsed();
        if elapsed >= limit {
            break;
        }
        std::thread::sleep(a.poll.min(limit.saturating_sub(elapsed)));
    }
    // SEAM-20 INV-ERR-14: an enabled binding whose activation was not seen is outcome unknown, never success
    let seen = state.unwrap_or_else(|| format!("unread ({why})"));
    Err(Failure::after(
        ErrorKind::OutcomeUnknown,
        Effect::Unknown,
        format!(
            "binding {bd} on bucket {b} is enabled (generation {generation}) but its effective state is {seen}, not \
             active, after {} s; re-read: {reread}",
            a.wait_s
        ),
    ))
}
