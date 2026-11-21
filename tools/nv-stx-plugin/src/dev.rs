//! `nv-stx-plugin dev --invoke <hook>` (WP-D1-07 slice 1): build the project for the host, start its worker under
//! the local-development sandbox plan (`nv_stx_extension::sandbox::local_dev`, SEAM-16 §3.21 "Local development
//! launch") and call one metadata gate on the real SDK loop. `dev --callback config.options` (WP-D2-02 task 3) asks
//! the worker's `#[callback("config.options")]` for one page of a field's choices the same way, and
//! `dev --callback config.validate` asks its `#[callback("config.validate")]` for a verdict on a candidate.
//!
//! local development, never isolation evidence: the plan has seccomp, Landlock, rlimits, no-new-privs, fd hygiene
//! and parent death, and no namespace, private mount, uid map or cgroup. The report says so in its `label`, and a
//! result is never host, integration or card evidence (SEAM-16 INV-EXT-68). Nothing is installed, bound or sent to a
//! card. The build is the project's own `cargo build --offline --locked` for the host target (no `--target`, D35),
//! never the release pipeline of `pack`.
//!
//! Host calls (WP-D2-02 slice 5): the worker is granted the capabilities its `nv-stx-plugin.toml` requests, as far as
//! local development implements them (`log.emit`, `state.private`, `metric.emit`, `metadata.read`;
//! `local_dev::DEV_PLATFORM_CAPABILITIES`), and each
//! invocation's allowlist is computed for its own hook. The binding's private state is one in-memory store for the
//! whole run: every invocation, served session and replacement worker of one `dev --serve` sees the same state, and it
//! is gone when the run ends. Each invocation's correlation is 16 fresh random bytes.
//!
//! Metrics (WP-D2-02 slice 7): `metric.emit` is granted when requested, and the package's `[[metrics]]` (checked as the
//! verifier checks them) are the binding's approved set, under the fixed dev binding `bd_00000000000000000000000001`
//! (`local_dev::DEV_BINDING`; SEAM-02 refuses the all-zero ID). Accepted calls are `tracing` events in this process;
//! the run's report does not list them.
//!
//! Webhook egress (S4.23 slice 2 piece A): with `--webhook-destinations <file.toml>` ([`webhook`]) the worker's
//! `egress_request` (0x0011, `egress:https-webhook-v1`) reaches the destinations the file configures for the dev
//! binding's namespace (`local_dev::DEV_NAMESPACE`): the broker signs each POST with the destination's key and dials
//! through the production egress policy, so this sends real HTTPS requests. Without the file the method answers
//! `EXT_UNSUPPORTED`.

use crate::failure::Failure;
use nv_stx_errors::{ErrorKind, registry};
use nv_stx_extension::sandbox::local_dev::{
    self, BindingConfigOffer, DeclaredMetric, DeclaredMetrics, DenyCode, EgressNet, ExtError,
    GateOutcome, HookId, LOCAL_DEV_LABEL, LaunchError, LocalDevWorker, MemoryStateStore,
    MetricKind, OptionsQuery, PrePublishOutcome, QueryError, ValidateQuery, ValidateVerdict,
    WebhookDestinations, WebhookEgress,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

mod webhook;

/// How long the gate may take (the worker is then cancelled and the run fails, never passes).
const INVOKE_DEADLINE: Duration = Duration::from_secs(2);
/// How long the worker gets to exit after `GOAWAY` before it is killed.
const EXIT_GRACE: Duration = Duration::from_secs(2);
/// The characters of cargo's stderr shown after a failed build.
const TAIL_CHARS: usize = 1200;

/// Parsed `dev` arguments: exactly one of `hook` (`--invoke`) and `serve` (`--serve`).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DevArgs {
    pub(crate) dir: PathBuf,
    pub(crate) hook: Option<String>,
    pub(crate) serve: Option<PathBuf>,
    /// `--worker`: a worker executable already built for this host, run instead of building `dir` (a host with no
    /// cargo, such as a bench host; exclusive with `--dir`).
    pub(crate) worker: Option<PathBuf>,
    pub(crate) meta: BTreeMap<String, String>,
    pub(crate) content_type: String,
    /// `--invoke object.committed` or `object.pre-publish` only: the object's bucket, key and length.
    pub(crate) object: Option<(String, String, u64)>,
    /// `--body` (S3.2), `--invoke object.committed` only: a file holding the object's bytes, exactly `--size` of them,
    /// which `read_range` reads. Without it `read_range` answers `EXT_UNSUPPORTED`.
    pub(crate) body: Option<PathBuf>,
    /// `--callback config.options` or `config.validate` (WP-D2-02 task 3): the query, exclusive with `--invoke` and
    /// `--serve`.
    pub(crate) callback: Option<CallbackArgs>,
    /// `--config`: a JSON file with the binding's settings, canonicalised (RFC 8785) before the worker gets them in
    /// `HELLO_ACK` (WP-D2-02 slice 4). Without it the worker gets `{}`.
    pub(crate) config: Option<PathBuf>,
    /// `--webhook-destinations` (S4.23 slice 2 piece A): a TOML file naming the run's webhook destinations
    /// ([`webhook_destinations`]), which `egress_request` reaches. Without it the method answers `EXT_UNSUPPORTED`.
    pub(crate) webhook_destinations: Option<PathBuf>,
}

/// The query of `dev --callback`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CallbackArgs {
    /// `config.options`.
    Options(OptionsArgs),
    /// `config.validate`.
    Validate(ValidateArgs),
}

/// The query of `dev --callback config.options`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct OptionsArgs {
    /// `--field`: the field whose choices are asked for.
    pub(crate) field: String,
    /// `--dep <field>=<json>`, in order.
    pub(crate) deps: Vec<(String, String)>,
    /// `--search`.
    pub(crate) search: Option<String>,
    /// `--cursor`.
    pub(crate) cursor: Option<String>,
    /// `--page-size`, default [`DEFAULT_PAGE_SIZE`].
    pub(crate) page_size: u16,
}

/// The query of `dev --callback config.validate`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ValidateArgs {
    /// `--field <id> --value <json>` pairs: the candidate's values, in order.
    pub(crate) values: Vec<(String, String)>,
    /// `--dep <field>=<json>`, in order.
    pub(crate) deps: Vec<(String, String)>,
}

/// The callbacks `dev --callback` serves.
const OPTIONS_CALLBACK: &str = "config.options";
const VALIDATE_CALLBACK: &str = "config.validate";
/// The page size when `--page-size` is not given.
const DEFAULT_PAGE_SIZE: u16 = 50;

/// The observer hook `--bucket`, `--key` and `--size` describe.
const COMMITTED: &str = "object.committed";
/// The candidate gate they describe too (WP-D2-02): the candidate's bucket, key and length.
const PRE_PUBLISH: &str = "object.pre-publish";
/// The hooks whose input is an object, not request metadata alone.
const OBJECT_HOOKS: [&str; 2] = [COMMITTED, PRE_PUBLISH];

/// `dev --invoke <hook> [--dir <project> | --worker <exe>] [--config <file.json>] [--meta <key>=<value>]...
/// [--content-type <type>] [--bucket <b> --key <k> --size <n>] [--body <file>]` (`--bucket`, `--key` and `--size`
/// with `object.committed` and `object.pre-publish` only; `--body` with `object.committed` only), or
/// `dev --callback config.options --field <id> [--dir <project> | --worker <exe>] [--config <file.json>]
/// [--dep <field>=<json>]... [--search <text>] [--cursor <c>] [--page-size <n>]`, or
/// `dev --callback config.validate --field <id> --value <json> [--field <id> --value <json>]...
/// [--dir <project> | --worker <exe>] [--config <file.json>] [--dep <field>=<json>]...`, or
/// `dev --serve <socket> [--dir <project> | --worker <exe>] [--config <file.json>]`.
pub(crate) fn parse_dev(args: &[String]) -> Result<DevArgs, String> {
    let (mut dir, mut hook, mut content_type, mut serve) = (None, None, None, None);
    let (mut worker, mut config, mut body) = (None, None, None);
    let mut webhook_destinations = None;
    let (mut bucket, mut key, mut size) = (None, None, None);
    let mut meta = BTreeMap::new();
    let (mut callback, mut search, mut cursor, mut page_size) = (None, None, None, None);
    // `--field`, each with the `--value` that follows it (config.validate) or none (config.options)
    let mut fields: Vec<(String, Option<String>)> = Vec::new();
    let mut deps: Vec<(String, String)> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--callback" => {
                if callback.replace(value()?.clone()).is_some() {
                    return Err("--callback given twice".into());
                }
            }
            "--field" => {
                let f = value()?;
                if fields.iter().any(|(g, _)| g == f) {
                    return Err(format!("--field {f:?} given twice"));
                }
                fields.push((f.clone(), None));
            }
            "--value" => {
                let v = value()?;
                match fields.last_mut() {
                    Some((_, slot @ None)) => *slot = Some(v.clone()),
                    _ => return Err("each --value follows its own --field".into()),
                }
            }
            "--search" => {
                if search.replace(value()?.clone()).is_some() {
                    return Err("--search given twice".into());
                }
            }
            "--cursor" => {
                if cursor.replace(value()?.clone()).is_some() {
                    return Err("--cursor given twice".into());
                }
            }
            "--page-size" => {
                let v = value()?;
                let n = v
                    .parse::<u16>()
                    .ok()
                    .filter(|n| (1..=200).contains(n))
                    .ok_or_else(|| format!("--page-size {v:?} is not 1-200"))?;
                if page_size.replace(n).is_some() {
                    return Err("--page-size given twice".into());
                }
            }
            "--dep" => {
                let v = value()?;
                let (f, json) = v
                    .split_once('=')
                    .ok_or_else(|| format!("--dep {v:?} is not <field>=<json>"))?;
                if f.is_empty() {
                    return Err(format!("--dep {v:?} has an empty field"));
                }
                if deps.iter().any(|(d, _)| d == f) {
                    return Err(format!("--dep field {f:?} given twice"));
                }
                deps.push((f.to_owned(), json.to_owned()));
            }
            "--dir" => {
                if dir.replace(PathBuf::from(value()?)).is_some() {
                    return Err("--dir given twice".into());
                }
            }
            "--invoke" => {
                if hook.replace(value()?.clone()).is_some() {
                    return Err("--invoke given twice".into());
                }
            }
            "--content-type" => {
                if content_type.replace(value()?.clone()).is_some() {
                    return Err("--content-type given twice".into());
                }
            }
            "--serve" => {
                if serve.replace(PathBuf::from(value()?)).is_some() {
                    return Err("--serve given twice".into());
                }
            }
            "--worker" => {
                if worker.replace(PathBuf::from(value()?)).is_some() {
                    return Err("--worker given twice".into());
                }
            }
            "--config" => {
                if config.replace(PathBuf::from(value()?)).is_some() {
                    return Err("--config given twice".into());
                }
            }
            "--body" => {
                if body.replace(PathBuf::from(value()?)).is_some() {
                    return Err("--body given twice".into());
                }
            }
            "--webhook-destinations" => {
                if webhook_destinations
                    .replace(PathBuf::from(value()?))
                    .is_some()
                {
                    return Err("--webhook-destinations given twice".into());
                }
            }
            "--bucket" => {
                if bucket.replace(value()?.clone()).is_some() {
                    return Err("--bucket given twice".into());
                }
            }
            "--key" => {
                if key.replace(value()?.clone()).is_some() {
                    return Err("--key given twice".into());
                }
            }
            "--size" => {
                let v = value()?;
                let n = v
                    .parse::<u64>()
                    .map_err(|_| format!("--size {v:?} is not a byte count"))?;
                if size.replace(n).is_some() {
                    return Err("--size given twice".into());
                }
            }
            "--meta" => {
                let v = value()?;
                let (k, val) = v
                    .split_once('=')
                    .ok_or_else(|| format!("--meta {v:?} is not <key>=<value>"))?;
                if k.is_empty() {
                    return Err(format!("--meta {v:?} has an empty key"));
                }
                if meta.insert(k.to_owned(), val.to_owned()).is_some() {
                    return Err(format!("--meta key {k:?} given twice"));
                }
            }
            other => return Err(format!("unknown dev argument {other:?}")),
        }
    }
    let modes = [hook.is_some(), serve.is_some(), callback.is_some()];
    match modes.iter().filter(|m| **m).count() {
        0 => {
            return Err(
                "dev needs --invoke <hook>, --callback config.options|config.validate or --serve <socket>"
                    .into(),
            );
        }
        1 => {}
        _ => return Err("--invoke, --callback and --serve are exclusive".into()),
    }
    // the host sends each gate's metadata; a served worker or a callback takes none from the command line
    if hook.is_none() && (!meta.is_empty() || content_type.is_some()) {
        return Err("--meta and --content-type go with --invoke only".into());
    }
    let paging = search.is_some() || cursor.is_some() || page_size.is_some();
    let callback = match callback.as_deref() {
        Some(OPTIONS_CALLBACK) => {
            let field = match fields.as_slice() {
                [] => return Err("--callback config.options needs --field <id>".into()),
                [(f, None)] => f.clone(),
                [(_, Some(_))] => {
                    return Err("--value goes with --callback config.validate only".into());
                }
                _ => return Err("--callback config.options takes one --field".into()),
            };
            Some(CallbackArgs::Options(OptionsArgs {
                field,
                deps,
                search,
                cursor,
                page_size: page_size.unwrap_or(DEFAULT_PAGE_SIZE),
            }))
        }
        Some(VALIDATE_CALLBACK) => {
            if fields.is_empty() {
                return Err(
                    "--callback config.validate needs --field <id> --value <json> (one or more)"
                        .into(),
                );
            }
            if paging {
                return Err(
                    "--search, --cursor and --page-size go with --callback config.options only"
                        .into(),
                );
            }
            let values = fields
                .into_iter()
                .map(|(f, v)| match v {
                    Some(v) => Ok((f, v)),
                    None => Err(f),
                })
                .collect::<Result<Vec<_>, _>>()
                .map_err(|f| format!("--field {f:?} has no --value"))?;
            Some(CallbackArgs::Validate(ValidateArgs { values, deps }))
        }
        Some(name) => {
            return Err(format!(
                "--callback {name:?}: the callbacks are {OPTIONS_CALLBACK} and {VALIDATE_CALLBACK}"
            ));
        }
        None if !fields.is_empty() || !deps.is_empty() || paging => {
            return Err(
                "--field, --value, --dep, --search, --cursor and --page-size go with --callback only"
                    .into(),
            );
        }
        None => None,
    };
    if dir.is_some() && worker.is_some() {
        return Err("--dir and --worker are exclusive".into());
    }
    // the committed object is an observer's input and the candidate a pre-publish gate's; put.admit sees request
    // metadata only (INV-EXT-32)
    let object_hook = hook.as_deref().filter(|h| OBJECT_HOOKS.contains(h));
    let object = match (object_hook, bucket, key, size) {
        (Some(_), Some(b), Some(k), Some(n)) => Some((b, k, n)),
        (Some(h), ..) => {
            return Err(format!("--invoke {h} needs --bucket, --key and --size"));
        }
        (None, None, None, None) => None,
        (None, ..) => {
            return Err(format!(
                "--bucket, --key and --size go with --invoke {COMMITTED} or {PRE_PUBLISH} only"
            ));
        }
    };
    // the object's bytes are read through source.read, which only object.committed may hold (§3.9.1 byte access)
    if body.is_some() && hook.as_deref() != Some(COMMITTED) {
        return Err(format!("--body goes with --invoke {COMMITTED} only"));
    }
    Ok(DevArgs {
        dir: dir.unwrap_or_else(|| PathBuf::from(".")),
        hook,
        serve,
        worker,
        meta,
        content_type: content_type.unwrap_or_else(|| "application/octet-stream".to_owned()),
        object,
        body,
        callback,
        config,
        webhook_destinations,
    })
}

/// The binding's settings from an author's `--config` file: parsed as strict I-JSON (`nv_stx_package::json`, the
/// parser of SEAM-19's manifest: no duplicate key, integers only, no `null`, as the PCFG descriptor types allow),
/// required to be an object, re-serialised as RFC 8785 JCS by the same module's `jcs` (the artifact digest's
/// canonicaliser), and held to the broker's 32 KiB bound. The values against the worker's `#[config]` schema are
/// [`checked_worker`]'s check, once the worker is built.
pub(crate) fn canonical_settings(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let v = nv_stx_package::json::parse_strict(bytes, false)?;
    if !v.is_object() {
        return Err("the settings are not a JSON object".into());
    }
    let jcs = nv_stx_package::json::jcs(&v)?;
    if jcs.len() > local_dev::MAX_SETTINGS_JSON {
        return Err(format!(
            "the canonical settings are {} bytes, over the {} byte bound",
            jcs.len(),
            local_dev::MAX_SETTINGS_JSON
        ));
    }
    Ok(jcs)
}

/// The settings the worker gets: `--config`'s, canonicalised, or `{}`.
fn settings(a: &DevArgs) -> Result<BindingConfigOffer, Failure> {
    let Some(path) = &a.config else {
        return Ok(BindingConfigOffer::default());
    };
    let bytes = std::fs::read(path).map_err(|e| Failure::io(path, &e))?;
    let settings_json = canonical_settings(&bytes)
        .map_err(|why| Failure::invalid(format!("{}: {why}", path.display())))?;
    Ok(BindingConfigOffer { settings_json })
}

/// The one worker executable the host build produced, from cargo's JSON build records.
pub(crate) fn worker_executable(cargo_stdout: &str) -> Result<PathBuf, String> {
    let exes: Vec<PathBuf> = cargo_stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v["reason"] == "compiler-artifact")
        .filter(|v| {
            v["target"]["kind"]
                .as_array()
                .is_some_and(|k| k.iter().any(|x| x == "bin"))
        })
        .filter_map(|v| v["executable"].as_str().map(PathBuf::from))
        .collect();
    match exes.as_slice() {
        [one] => Ok(one.clone()),
        [] => Err("the build produced no worker executable (no bin target)".into()),
        _ => Err(format!(
            "the build produced {} executables; a worker project has one bin target",
            exes.len()
        )),
    }
}

fn build_host(dir: &Path) -> Result<PathBuf, Failure> {
    let manifest = dir.join("Cargo.toml");
    if !manifest.is_file() {
        return Err(Failure::new(
            ErrorKind::NotFound,
            format!("{}: no Cargo.toml", dir.display()),
        ));
    }
    // the project directory is the working directory, so rustup honours the project's rust-toolchain.toml
    let out = Command::new("cargo")
        .args(["build", "--offline", "--locked", "--message-format", "json"])
        .arg("--manifest-path")
        .arg(&manifest)
        .current_dir(dir)
        .output()
        .map_err(|e| Failure::internal(format!("cargo did not start: {e}")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let start = err.len().saturating_sub(TAIL_CHARS);
        let tail = err.get(start..).unwrap_or(&err);
        return Err(Failure::invalid(format!(
            "the host build failed ({}):\n{tail}",
            out.status
        )));
    }
    worker_executable(&String::from_utf8_lossy(&out.stdout)).map_err(Failure::invalid)
}

/// The gate's answer as the report shows it: the outcome, the reason and, for a deny, the plugin's code (a declared
/// code, `ERR_PLUGIN_CODE_UNDECLARED`, or `null` for none; WP-D2-02 slice 6).
fn outcome_json(o: &GateOutcome) -> Value {
    let (name, why, code) = match o {
        GateOutcome::Continue => ("continue", None, None),
        GateOutcome::Deny { reason, code } => (
            "deny",
            Some(reason.as_str()),
            code.as_ref().map(DenyCode::as_str),
        ),
        GateOutcome::Restrict { restriction } => ("restrict", Some(restriction.as_str()), None),
        GateOutcome::RequireProfile { profile } => {
            ("require_profile", Some(profile.as_str()), None)
        }
        GateOutcome::Indeterminate { reason } => ("indeterminate", Some(reason.as_str()), None),
    };
    json!({ "outcome": name, "reason": why, "code": code })
}

/// The error codes the project's package declares (WP-D2-02 slice 6): `nv-stx-plugin.toml`'s `[[errors]]`, which
/// `pack` writes unchanged as the manifest's `extension.errors[]`, checked by V12
/// (`nv_stx_package::extension::check_error_declarations`), so a declaration V12 refuses fails the run before anything
/// is built. A project without the file, and a `--worker` run (no project), declare none: every code is then reported
/// as `ERR_PLUGIN_CODE_UNDECLARED`.
fn declared_codes(a: &DevArgs) -> Result<Vec<String>, Failure> {
    from_author_manifest(a, declared_codes_of)
}

/// Reads the project's `nv-stx-plugin.toml` with `read`; a project without the file, and a `--worker` run (no
/// project), give the empty list.
fn from_author_manifest<T>(
    a: &DevArgs,
    read: fn(&str) -> Result<Vec<T>, String>,
) -> Result<Vec<T>, Failure> {
    if a.worker.is_some() {
        return Ok(Vec::new());
    }
    let path = a.dir.join("nv-stx-plugin.toml");
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(Failure::io(&path, &e)),
    };
    read(&text).map_err(|why| Failure::invalid(format!("{}: {why}", path.display())))
}

/// The capabilities the project's package requests (WP-D2-02 slice 5): `nv-stx-plugin.toml`'s `[capabilities]`, read
/// as `pack` reads them, so a request `pack` would refuse fails the run before anything is built. A project without
/// the file, and a `--worker` run, request none, and every host call is then denied.
fn requested_capabilities(a: &DevArgs) -> Result<Vec<String>, Failure> {
    from_author_manifest(a, requested_capabilities_of)
}

/// The capability names an author manifest's text requests.
pub(crate) fn requested_capabilities_of(text: &str) -> Result<Vec<String>, String> {
    let author: toml::Table = toml::from_str(text).map_err(|e| e.to_string())?;
    let Some(caps) = author.get("capabilities") else {
        return Ok(Vec::new());
    };
    let table: BTreeMap<String, toml::Value> = caps
        .as_table()
        .ok_or("[capabilities] is not a table")?
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let requests = crate::check::capabilities(&table).map_err(|f| f.to_string())?;
    Ok(requests.into_iter().map(|c| c.name).collect())
}

/// The metrics the project's package declares (WP-D2-02 slice 7): `nv-stx-plugin.toml`'s `[[metrics]]`, which `pack`
/// writes unchanged as the manifest's `extension.metrics[]`, checked here by the schema's name and count bounds, V10
/// (`check_metric_declarations`: unique, no `nvstx_` prefix, declared exactly when `metric.emit` is requested) and V12
/// (`check_metric_help`), so a declaration the verifier refuses fails the run before anything is built. They become
/// the run's approved set under the fixed dev binding (`local_dev::DEV_BINDING`). A project without the file, and a
/// `--worker` run, declare none.
fn declared_metrics(a: &DevArgs) -> Result<Option<DeclaredMetrics>, Failure> {
    let metrics = from_author_manifest(a, declared_metrics_of)?;
    if metrics.is_empty() {
        return Ok(None);
    }
    local_dev::dev_metrics(metrics)
        .map(Some)
        .map_err(|e| Failure::invalid(format!("[[metrics]]: {e}")))
}

/// The declared metrics of an author manifest's text, through the schema bounds, V10 and V12.
pub(crate) fn declared_metrics_of(text: &str) -> Result<Vec<DeclaredMetric>, String> {
    use nv_stx_package::extension::manifest::{self as pkg, MetricDecl, MetricKind as Kind};
    let author: toml::Table = toml::from_str(text).map_err(|e| e.to_string())?;
    let decls: Vec<MetricDecl> = match author.get("metrics") {
        None => Vec::new(),
        Some(v) => v
            .clone()
            .try_into()
            .map_err(|e: toml::de::Error| format!("[[metrics]]: {e}"))?,
    };
    if decls.len() > pkg::MAX_METRICS {
        return Err(format!(
            "[[metrics]]: more than {} declarations",
            pkg::MAX_METRICS
        ));
    }
    if let Some(d) = decls.iter().find(|d| !pkg::metric_name_ok(&d.name)) {
        return Err(format!(
            "[[metrics]] name {:?}: not [a-z][a-z0-9_]{{0,47}}",
            d.name
        ));
    }
    let requested = requested_capabilities_of(text)?;
    pkg::check_metric_declarations(&decls, requested.iter().map(String::as_str))
        .map_err(|e| format!("V10: {e}"))?;
    pkg::check_metric_help(&decls).map_err(|e| format!("V12: {e}"))?;
    Ok(decls
        .into_iter()
        .map(|d| DeclaredMetric {
            name: d.name,
            kind: match d.kind {
                Kind::Counter => MetricKind::Counter,
                Kind::Gauge => MetricKind::Gauge,
            },
        })
        .collect())
}

/// What the worker of one `dev` run serves as its binding: the settings (slice 4), the declared codes (slice 6), the
/// requested capabilities and the binding's state (slice 5), one store shared by every worker of the run, and the
/// declared metrics (slice 7).
#[derive(Clone)]
struct DevBinding {
    config: BindingConfigOffer,
    codes: Vec<String>,
    capabilities: Vec<String>,
    state: MemoryStateStore,
    metrics: Option<DeclaredMetrics>,
    /// `--webhook-destinations`' set and how the broker reaches it (S4.23 slice 2 piece A).
    egress: Option<(Arc<WebhookDestinations>, EgressNet)>,
}

impl DevBinding {
    /// Launches `exe` (refused unless its bytes are `pinned`, when given) as this binding's worker: its settings,
    /// codes, grant and state.
    fn launch(
        &self,
        exe: &Path,
        scratch: &Path,
        pinned: Option<[u8; 32]>,
    ) -> Result<LocalDevWorker, LaunchError> {
        local_dev::launch_configured(exe, scratch, pinned, &self.config).map(|mut w| {
            w.set_declared_codes(self.codes.clone());
            // the allowlist is computed per invocation for its own hook (SEAM-16 §3.12.4), from this grant
            w.grant_requested(&self.capabilities);
            w.set_state_store(self.state.clone());
            if let Some(m) = &self.metrics {
                w.set_metrics(m.clone());
            }
            // SEAM-16 INV-EXT-60: the worker's only way out is the broker's egress, for the dev binding's namespace
            if let Some((set, net)) = &self.egress {
                w.set_egress(Box::new(WebhookEgress::new(
                    Arc::clone(set),
                    local_dev::DEV_BINDING,
                    local_dev::DEV_NAMESPACE,
                    net.clone(),
                )));
            }
            w
        })
    }
}

/// The declared codes of an author manifest's text, through V12.
pub(crate) fn declared_codes_of(text: &str) -> Result<Vec<String>, String> {
    let author: toml::Table = toml::from_str(text).map_err(|e| e.to_string())?;
    let mut extension = serde_json::Map::new();
    if let Some(errors) = author.get("errors") {
        let errors = serde_json::to_value(errors).map_err(|e| e.to_string())?;
        extension.insert("errors".to_owned(), errors);
    }
    let decls = nv_stx_package::extension::check_error_declarations(&extension)
        .map_err(|e| format!("V12 errors: {e}"))?;
    Ok(decls.into_iter().map(|d| d.code).collect())
}

/// A pre-publish answer as the run prints it: `publish` with the proposal exactly as the gate answered (storage
/// prefixes it with `x-nvstx-plugin-<binding>-` and rechecks it before anything is stored), or `deny`/`indeterminate`
/// with the reason.
fn prepublish_json(o: &PrePublishOutcome) -> Value {
    match o {
        PrePublishOutcome::Publish { metadata } => {
            let proposal: Vec<Value> = metadata
                .iter()
                .map(|(n, v)| {
                    json!({
                        "name": String::from_utf8_lossy(n),
                        "value": String::from_utf8_lossy(v),
                    })
                })
                .collect();
            json!({ "outcome": "publish", "reason": null, "metadata": proposal })
        }
        PrePublishOutcome::Deny { reason } => {
            json!({ "outcome": "deny", "reason": reason.as_str() })
        }
        PrePublishOutcome::Indeterminate { reason } => {
            json!({ "outcome": "indeterminate", "reason": reason.as_str() })
        }
    }
}

/// A gate failure takes its EXT code's registered kind (`internal` if the code is not registered).
fn gate_failure(hook: &str, e: ExtError) -> Failure {
    let code = e.code_name();
    let kind = registry::lookup_name(code).map_or(ErrorKind::Internal, |entry| entry.kind());
    Failure::new(kind, format!("{hook}: the gate failed: {code}"))
}

fn launch_failure(e: LaunchError) -> Failure {
    match e {
        LaunchError::Executable(ref io) if io.kind() == std::io::ErrorKind::NotFound => {
            Failure::new(ErrorKind::NotFound, e.to_string())
        }
        other => Failure::internal(other.to_string()),
    }
}

/// Creates the worker's scratch directory: a fresh, unguessable name under the temp directory, made by this call
/// (never one that already exists, so another user cannot pre-create or symlink it) with mode 0700.
fn make_scratch() -> Result<PathBuf, Failure> {
    use std::hash::{BuildHasher, RandomState};
    use std::os::unix::fs::DirBuilderExt;
    let base = std::env::temp_dir();
    let mut last = None;
    for attempt in 0u32..16 {
        // RandomState's keys come from the system random source (once per thread, then stepped per new state)
        let tag = RandomState::new().hash_one((std::process::id(), attempt));
        let dir = base.join(format!("nvstx-plugin-dev-{tag:016x}"));
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = Some((dir, e)),
            Err(e) => return Err(Failure::io(&dir, &e)),
        }
    }
    let (dir, e) = last.unwrap_or_else(|| {
        (
            base.clone(),
            std::io::Error::other("no scratch directory attempt"),
        )
    });
    Err(Failure::io(&dir, &e))
}

/// Runs `dev --invoke`, `dev --callback` or `dev --serve`.
pub(crate) fn run_dev(a: &DevArgs) -> Result<Value, Failure> {
    // read and canonicalised before any build or launch, so a bad file fails fast and runs nothing
    let binding = DevBinding {
        config: settings(a)?,
        codes: declared_codes(a)?,
        capabilities: requested_capabilities(a)?,
        // one binding's state for the whole run (WP-D2-02 slice 5)
        state: MemoryStateStore::new(),
        metrics: declared_metrics(a)?,
        egress: a
            .webhook_destinations
            .as_deref()
            .map(webhook::webhook_destinations)
            .transpose()?,
    };
    match (&a.hook, &a.serve, &a.callback) {
        (Some(h), _, _) => run_invoke(a, h, &binding),
        (None, Some(sock), _) => run_serve(a, sock, binding),
        (None, None, Some(CallbackArgs::Options(c))) => run_options(a, c, &binding),
        (None, None, Some(CallbackArgs::Validate(c))) => run_validate(a, c, &binding),
        (None, None, None) => Err(Failure::usage(
            "dev needs --invoke <hook>, --callback config.options|config.validate or --serve <socket>",
        )),
    }
}

/// A callback failure: the management route reports an unavailable resolver or validator as
/// `MGT_VALIDATION_UNAVAILABLE` (SEAM-17 §3.16.6 step 8 and §3.16.7, SEAM-16 §3.22.5), so the run takes that code's
/// registered kind (`dependency_unavailable`), with the EXT code that caused it named in the detail; never an empty page
/// and never a valid verdict.
fn callback_failure(name: &str, e: ExtError) -> Failure {
    let kind = registry::lookup_name("MGT_VALIDATION_UNAVAILABLE")
        .map_or(ErrorKind::DependencyUnavailable, |entry| entry.kind());
    Failure::new(
        kind,
        format!("{name}: the callback is unavailable: {}", e.code_name()),
    )
}

fn query_usage(e: QueryError) -> Failure {
    Failure::usage(format!("the query is out of bounds: {e:?}"))
}

/// Builds (or takes) the worker, launches it as `binding`'s worker (its settings travel in `HELLO_ACK`; a callback makes
/// no host call, SEAM-16 INV-EXT-47, so the grant, state and metrics are never reached), runs `ask` on it and reports
/// `ask`'s members with the callback `name`, the worker's exit and the label. An `ask` error (an author error, an answer
/// of another kind or out of bounds, a host call, a timeout or a crash) fails the run as [`callback_failure`].
fn run_callback(
    a: &DevArgs,
    binding: &DevBinding,
    name: &str,
    ask: impl FnOnce(&mut LocalDevWorker) -> Result<Value, ExtError>,
) -> Result<Value, Failure> {
    let exe = checked_worker(a, binding)?;
    let scratch = make_scratch()?;
    let run = (|| {
        let mut worker = binding
            .launch(&exe, &scratch, None)
            .map_err(launch_failure)?;
        let answer = ask(&mut worker);
        let exit = worker.finish(EXIT_GRACE);
        let answer = answer.map_err(|e| callback_failure(name, e))?;
        let exit = exit.map_err(|e| Failure::internal(format!("waiting for the worker: {e}")))?;
        let mut report = json!({
            "label": LOCAL_DEV_LABEL,
            "callback": name,
            "worker": exe.display().to_string(),
            "worker_exit": format!("{exit:?}"),
        });
        if let (Some(r), Value::Object(members)) = (report.as_object_mut(), answer) {
            r.extend(members);
        }
        Ok::<_, Failure>(report)
    })();
    let _ = std::fs::remove_dir_all(&scratch);
    run
}

/// Runs `dev --callback config.options`: asks the worker's `#[callback("config.options")]` for one page of the field's
/// choices and reports the page. A page, even an empty one, is a successful run (exit 0); an author error, a non-page
/// answer, a page out of bounds, a timeout or a crash is a failure. Local development, never isolation evidence: no
/// scope, schema digest or policy generation is stated.
fn run_options(a: &DevArgs, c: &OptionsArgs, binding: &DevBinding) -> Result<Value, Failure> {
    let mut query = OptionsQuery::new(&c.field, c.page_size).map_err(query_usage)?;
    for (f, json) in &c.deps {
        query = query.dependency(f, json).map_err(query_usage)?;
    }
    if let Some(s) = &c.search {
        query = query.search(s).map_err(query_usage)?;
    }
    if let Some(cur) = &c.cursor {
        query = query.cursor(cur).map_err(query_usage)?;
    }
    run_callback(a, binding, OPTIONS_CALLBACK, |worker| {
        let page = worker.config_options(&query, INVOKE_DEADLINE)?;
        let options: Vec<Value> = page
            .options
            .iter()
            .map(|o| {
                json!({
                    "value": o.value,
                    "label": o.label,
                    "available": o.available,
                    "reason": (!o.reason.is_empty()).then_some(o.reason.as_str()),
                })
            })
            .collect();
        Ok(json!({
            "field": c.field,
            "result": {
                "options": options,
                "next_cursor": page.next_cursor,
                "options_revision": page.options_revision,
            },
        }))
    })
}

/// Runs `dev --callback config.validate`: asks the worker's `#[callback("config.validate")]` for its verdict on the
/// candidate the `--field`/`--value` pairs make, and reports it. A stated verdict, valid or invalid with its findings, is
/// a successful run (exit 0): the callback answered, as a gate's `Deny` does under `--invoke`. An author error, a missing
/// or contradictory verdict, an answer of another kind, a finding out of bounds, a timeout or a crash is a failure (exit
/// 10, `dependency_unavailable`), never valid. Local development, never isolation evidence.
fn run_validate(a: &DevArgs, c: &ValidateArgs, binding: &DevBinding) -> Result<Value, Failure> {
    let ((f0, v0), rest) = c
        .values
        .split_first()
        .ok_or_else(|| Failure::usage("--callback config.validate needs --field and --value"))?;
    let mut query = ValidateQuery::new(f0, v0).map_err(query_usage)?;
    for (f, v) in rest {
        query = query.value(f, v).map_err(query_usage)?;
    }
    for (f, json) in &c.deps {
        query = query.dependency(f, json).map_err(query_usage)?;
    }
    run_callback(a, binding, VALIDATE_CALLBACK, |worker| {
        // SEAM-16 INV-EXT-47: only a verdict the worker stated, and the broker accepted, is printed; an error never
        // becomes "valid" (SEAM-17 §3.16.6 step 8)
        let verdict = worker.config_validate(&query, INVOKE_DEADLINE)?;
        let (valid, findings) = match &verdict {
            ValidateVerdict::Valid => (true, Vec::new()),
            ValidateVerdict::Invalid(findings) => (
                false,
                findings
                    .iter()
                    .map(|f| json!({"field_id": f.field_id, "code": f.code, "message": f.message}))
                    .collect(),
            ),
        };
        Ok(json!({
            "fields": c.values.iter().map(|(f, _)| f.as_str()).collect::<Vec<_>>(),
            "result": { "valid": valid, "field_errors": findings },
        }))
    })
}

/// The package name the worker's schema is wrapped under for the check below; the packed descriptor's `package_id`
/// only has to equal the name the lint is given.
const CHECK_PACKAGE: &str = "dev-config-check";

/// [`worker_exe`], with an author's `--config` settings validated against the worker's own `#[config]` schema by the
/// agent's PCFG engine (`nv_stx_mgmt_api::pcfg::settings`, SEAM-17 §3.16.6 step 7) before any worker is launched: the
/// schema is the one `pack` packs, wrapped in the same packed descriptor and passed through the same V9 lint. A refusal
/// names each field's pointer, reason and code, never its value. A worker without a `#[config]` schema, and a run
/// without `--config` (the worker gets `{}`, a binding with no settings), are not checked.
fn checked_worker(a: &DevArgs, binding: &DevBinding) -> Result<PathBuf, Failure> {
    let exe = worker_exe(a)?;
    if a.config.is_none() {
        return Ok(exe);
    }
    let bytes = std::fs::read(&exe).map_err(|e| Failure::io(&exe, &e))?;
    let Some(schema) = crate::pack::embedded_schema(&bytes)? else {
        return Ok(exe);
    };
    // the schema check only: a declared validate callback is run by `--callback config.validate`, not here
    let (packed, _, _) = crate::pack::descriptor(CHECK_PACKAGE, Some(&schema), &[])?;
    let descriptor: Value = serde_json::from_slice(&packed)
        .map_err(|e| Failure::internal(format!("descriptor: {e}")))?;
    let linted = nv_stx_mgmt_api::pcfg::linted_descriptor(packed.len(), &descriptor, CHECK_PACKAGE)
        .map_err(|r| {
            Failure::invalid(format!(
                "the worker's #[config] schema is refused: {}",
                r.detail()
            ))
        })?;
    let settings: Value = serde_json::from_slice(&binding.config.settings_json)
        .map_err(|e| Failure::internal(format!("settings: {e}")))?;
    linted
        .validate_settings(crate::pack::SCOPE, &settings)
        .map_err(|errors| {
            let fields: Vec<String> = errors
                .iter()
                .map(|e| format!("{} {} ({})", e.pointer, e.reason.as_str(), e.reason.code()))
                .collect();
            Failure::invalid(format!(
                "--config does not satisfy the worker's #[config] schema: {}",
                fields.join("; ")
            ))
        })?;
    Ok(exe)
}

/// The worker to run: `--worker` as given (it must be an existing file), else the project's host build.
fn worker_exe(a: &DevArgs) -> Result<PathBuf, Failure> {
    match &a.worker {
        Some(w) if w.is_file() => Ok(w.clone()),
        Some(w) => Err(Failure::new(
            ErrorKind::NotFound,
            format!("{}: no worker executable", w.display()),
        )),
        None => build_host(&a.dir),
    }
}

/// Removes the socket `dev --serve` bound, when it stops: created only after its own `bind` succeeded, so a path it
/// never bound (one that already existed, or another instance's live socket) is never unlinked.
struct BoundSocket(PathBuf);

impl Drop for BoundSocket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `dev --serve <socket>`: builds the project, starts its worker under the local-development plan, binds `socket`
/// (a path that must not exist yet; mode 0600) and answers each `nvpv/1` session of `nv-stx.dev-gate.v1` from a bed's
/// nv-stx-storage built with `dev-gate` (SEAM-16 §3.19.5). Once listening it prints one JSON line with the `label`, the
/// `socket`, the worker's `release_digest` and the `provider_uid`, the values storage's `[dev_gate]` table takes. It
/// serves until killed. Each session runs on its own thread and its own worker, which dies with the session (parent
/// death), so storage's `put.admit` session and its `object.committed` session never wait on each other. Every
/// session's worker serves the same binding, so all of them share the run's one state store (WP-D2-02 slice 5). Local
/// development, never isolation evidence.
#[allow(clippy::print_stderr)] // each session's end, on stderr so stdout stays the one ready line
fn run_serve(a: &DevArgs, sock: &Path, binding: DevBinding) -> Result<Value, Failure> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    // storage's [dev_gate].socket must be absolute, so the ready line names the absolute path
    let sock = std::path::absolute(sock).map_err(|e| Failure::io(sock, &e))?;
    let sock = sock.as_path();
    let exe = checked_worker(a, &binding)?;
    let scratch = make_scratch()?;
    let served = (|| {
        // a first launch proves the worker starts and gives the ready line its digest; each session then runs on a
        // worker of its own (below), so this one is stopped once the digest is read
        let worker = binding
            .launch(&exe, &scratch, None)
            .map_err(launch_failure)?;
        let digest = worker.digest();
        drop(worker);
        // bind refuses a path that exists, so an old socket or another file is never replaced, and only a socket this
        // call bound is removed when it stops
        let listener = UnixListener::bind(sock).map_err(|e| Failure::io(sock, &e))?;
        let _bound = BoundSocket(sock.to_path_buf());
        std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| Failure::io(sock, &e))?;
        let ready = json!({
            "label": LOCAL_DEV_LABEL,
            "socket": sock.display().to_string(),
            "release_digest": hex(&digest),
            "provider_uid": local_dev::serve_uid(),
            "worker": exe.display().to_string(),
        });
        let mut out = std::io::stdout().lock();
        writeln!(out, "{ready}").map_err(|e| Failure::internal(format!("stdout: {e}")))?;
        out.flush()
            .map_err(|e| Failure::internal(format!("stdout: {e}")))?;
        drop(out);
        for stream in listener.incoming() {
            let stream = match stream {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("nv-stx-plugin dev --serve: accept failed: {e}");
                    continue;
                }
            };
            // WP-D1-07 task 5 slice 2 (the XO's condition): every host session runs on its own thread and worker, so
            // a slow or wedged object.committed observer holds only its own session, never put.admit's
            let (exe, binding) = (exe.clone(), binding.clone());
            let spawned = std::thread::Builder::new()
                .name("dev-serve-session".to_owned())
                .spawn(move || serve_session(&exe, digest, &binding, stream));
            if let Err(e) = spawned {
                eprintln!("nv-stx-plugin dev --serve: session thread failed: {e}");
            }
        }
        Err::<Value, _>(Failure::internal("the listener stopped"))
    })();
    let _ = std::fs::remove_dir_all(&scratch);
    served
}

/// One host session of `dev --serve`, on a worker launched for it (its scratch directory its own, removed after). The
/// worker is launched from this thread, so it dies with the session; a launch that fails closes the stream unanswered,
/// and the host's gate fails closed (SEAM-16 INV-EXT-18). Every launch, the session's first included, runs only the
/// release the ready line announced (`pinned`): bytes swapped on disk are refused before the spawn, never run.
#[allow(clippy::print_stderr)] // each session's end, on stderr so stdout stays the one ready line
fn serve_session(
    exe: &Path,
    pinned: [u8; 32],
    binding: &DevBinding,
    mut stream: std::os::unix::net::UnixStream,
) {
    let scratch = match make_scratch() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("nv-stx-plugin dev --serve: session scratch failed: {e:?}");
            return;
        }
    };
    // every worker of the session, a replacement included, serves the same binding: its declared codes (WP-D2-02 slice
    // 6), its grant and its state (slice 5), so a replaced worker finds the state its predecessor left
    let launch = || binding.launch(exe, &scratch, Some(pinned));
    // SEAM-16 INV-EXT-29: the session's first worker is the announced release too, checked before the spawn
    match launch() {
        // WP-D1-07 task 7: a worker that crashed or timed out is replaced by a fresh one before the session's next
        // dispatch, so one bad hook never wedges the session; the replacement runs only if the executable's bytes are
        // still the release this session's HELLO pinned (checked on the descriptor it executes, before the spawn)
        Ok(mut worker) => {
            let served = local_dev::serve_dev_gate(&mut stream, &mut worker, launch);
            match served {
                Ok(end) => eprintln!("nv-stx-plugin dev --serve: session ended: {end:?}"),
                Err(e) => eprintln!("nv-stx-plugin dev --serve: session failed: {e:?}"),
            }
        }
        Err(e) => eprintln!("nv-stx-plugin dev --serve: session worker failed to launch: {e:?}"),
    }
    let _ = std::fs::remove_dir_all(&scratch);
}

/// Runs `dev --invoke`: the report names the hook, the outcome, the worker's exit and the label. A `Continue` or a
/// `Deny` is a successful run (exit 0): the gate answered. A gate that times out, errors or crashes is a failure.
fn run_invoke(a: &DevArgs, name: &str, binding: &DevBinding) -> Result<Value, Failure> {
    let hook = HookId::from_name(name)
        .ok_or_else(|| Failure::usage(format!("{name:?} is not a catalogued hook")))?;
    let exe = checked_worker(a, binding)?;
    let scratch = make_scratch()?;
    let run = (|| {
        let mut worker = binding
            .launch(&exe, &scratch, None)
            .map_err(launch_failure)?;
        let outcome = match &a.object {
            // a candidate gate: its proposal, DENY or INDETERMINATE is the answer (an author error, timeout or crash
            // fails the run, never a publish)
            Some((bucket, key, size)) if name == PRE_PUBLISH => {
                let input = local_dev::CandidateInput {
                    bucket: bucket.clone(),
                    key: key.clone(),
                    size: *size,
                    content_type: a.content_type.clone(),
                    user_metadata: a.meta.clone(),
                    // the broker session issues the Source handle (S3.2)
                    source_handle: Vec::new(),
                };
                worker
                    .pre_publish(hook, input, INVOKE_DEADLINE)
                    .map(|o| prepublish_json(&o))
            }
            // an observer: its Ack is the answer (an author error, timeout or crash fails the run)
            Some((bucket, key, size)) => {
                let input = local_dev::CommittedInput {
                    bucket: bucket.clone(),
                    key: key.clone(),
                    size: *size,
                    content_type: a.content_type.clone(),
                    user_metadata: a.meta.clone(),
                    // the broker session issues the Source handle (S3.2)
                    source_handle: Vec::new(),
                    // not a job: `nv-stx-plugin dev` delivers no job (S3.4)
                    job_handle: Vec::new(),
                    output_grant: Vec::new(),
                    version_seq: 0,
                    version_kind: 0,
                };
                if let Some(path) = &a.body {
                    let bytes = std::fs::read(path)
                        .map_err(|e| Failure::usage(format!("--body {}: {e}", path.display())))?;
                    if bytes.len() as u64 != *size {
                        return Err(Failure::usage(format!(
                            "--body is {} bytes but --size is {size}",
                            bytes.len()
                        )));
                    }
                    worker.set_source_bytes(local_dev::MemorySource::new(bucket, key, bytes));
                }
                worker
                    .notify(hook, input, INVOKE_DEADLINE)
                    .map(|()| json!({ "outcome": "ack", "reason": null }))
            }
            None => worker
                .invoke(hook, a.meta.clone(), &a.content_type, INVOKE_DEADLINE)
                .map(|o| outcome_json(&o)),
        };
        let exit = worker.finish(EXIT_GRACE);
        let outcome = outcome.map_err(|e| gate_failure(name, e))?;
        let exit = exit.map_err(|e| Failure::internal(format!("waiting for the worker: {e}")))?;
        Ok::<_, Failure>(json!({
            "label": LOCAL_DEV_LABEL,
            "hook": name,
            "result": outcome,
            "worker": exe.display().to_string(),
            "worker_exit": format!("{exit:?}"),
        }))
    })();
    let _ = std::fs::remove_dir_all(&scratch);
    run
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn dev_arguments() {
        let a = parse_dev(&v(&[
            "--invoke",
            "put.admit",
            "--meta",
            "dataset-id=ds-1",
            "--meta",
            "note=a=b",
            "--dir",
            "p",
        ]))
        .unwrap();
        assert_eq!(a.hook.as_deref(), Some("put.admit"));
        assert_eq!(a.serve, None);
        let s = parse_dev(&v(&["--serve", "/run/g.sock", "--dir", "p"])).unwrap();
        assert_eq!(
            (s.hook, s.serve),
            (None, Some(PathBuf::from("/run/g.sock")))
        );
        let w = parse_dev(&v(&["--serve", "/run/g.sock", "--worker", "/w/demo"])).unwrap();
        assert_eq!(w.worker, Some(PathBuf::from("/w/demo")));
        assert_eq!(a.dir, PathBuf::from("p"));
        assert_eq!(a.meta.get("dataset-id").map(String::as_str), Some("ds-1"));
        assert_eq!(a.meta.get("note").map(String::as_str), Some("a=b"));
        assert_eq!(a.content_type, "application/octet-stream");
        assert_eq!(a.object, None);
        let c = parse_dev(&v(&[
            "--invoke",
            "object.committed",
            "--bucket",
            "b1",
            "--key",
            "k/1",
            "--size",
            "65536",
            "--meta",
            "dataset-id=ds-7",
        ]))
        .unwrap();
        assert_eq!(c.object, Some(("b1".into(), "k/1".into(), 65536)));
        assert_eq!(c.body, None);
        // S3.2: an observer takes its object's bytes from --body
        let b = parse_dev(&v(&[
            "--invoke",
            "object.committed",
            "--bucket",
            "b1",
            "--key",
            "k/1",
            "--size",
            "3",
            "--body",
            "/tmp/o",
        ]))
        .unwrap();
        assert_eq!(b.body, Some(PathBuf::from("/tmp/o")));
        // WP-D2-02: a candidate gate takes the candidate's bucket, key and size too
        let pp = parse_dev(&v(&[
            "--invoke",
            "object.pre-publish",
            "--bucket",
            "b1",
            "--key",
            "k/1",
            "--size",
            "3",
        ]))
        .unwrap();
        assert_eq!(pp.object, Some(("b1".into(), "k/1".into(), 3)));
        for bad in [
            &[
                "--invoke",
                "object.pre-publish",
                "--bucket",
                "b",
                "--key",
                "k",
            ][..],
            &["--invoke", "object.pre-publish"][..],
            &[
                "--invoke",
                "object.committed",
                "--bucket",
                "b",
                "--key",
                "k",
            ][..],
            &["--invoke", "put.admit", "--bucket", "b"][..],
            &[
                "--invoke",
                "object.committed",
                "--bucket",
                "b",
                "--key",
                "k",
                "--size",
                "-1",
            ][..],
            &["--invoke", "object.committed", "--size", "1", "--size", "2"][..],
            // S3.2: --body only with object.committed (pre-publish has no byte access), and once
            &[
                "--invoke",
                "object.pre-publish",
                "--bucket",
                "b",
                "--key",
                "k",
                "--size",
                "1",
                "--body",
                "/o",
            ][..],
            &["--invoke", "put.admit", "--body", "/o"][..],
            &["--serve", "/s", "--body", "/o"][..],
            &[
                "--invoke",
                "object.committed",
                "--bucket",
                "b",
                "--key",
                "k",
                "--size",
                "1",
                "--body",
                "/o",
                "--body",
                "/p",
            ][..],
            &["--serve", "/s", "--key", "k"][..],
            &["--dir", "p"][..],
            &["--invoke"][..],
            &["--invoke", "put.admit", "--meta", "novalue"][..],
            &["--invoke", "put.admit", "--meta", "=x"][..],
            &["--invoke", "put.admit", "--meta", "k=1", "--meta", "k=2"][..],
            &["--invoke", "put.admit", "--invoke", "head.admit"][..],
            &["--invoke", "put.admit", "--bogus"][..],
            &["--serve"][..],
            &["--invoke", "put.admit", "--serve", "/s"][..],
            &["--serve", "/s", "--serve", "/t"][..],
            &["--serve", "/s", "--meta", "k=v"][..],
            &["--serve", "/s", "--content-type", "text/csv"][..],
            &["--serve", "/s", "--worker", "/w", "--dir", "p"][..],
            &["--serve", "/s", "--worker", "/w", "--worker", "/x"][..],
        ] {
            assert!(parse_dev(&v(bad)).is_err(), "{bad:?}");
        }
    }

    /// WP-D2-02 slice 4: `--config` is taken once, with `--invoke` or `--serve`; absent, the worker gets `{}`.
    #[test]
    fn dev_config_argument() {
        let a = parse_dev(&v(&["--invoke", "put.admit", "--config", "s.json"])).unwrap();
        assert_eq!(a.config, Some(PathBuf::from("s.json")));
        let s = parse_dev(&v(&["--serve", "/s", "--config", "/c/s.json"])).unwrap();
        assert_eq!(s.config, Some(PathBuf::from("/c/s.json")));
        let none = parse_dev(&v(&["--invoke", "put.admit"])).unwrap();
        assert_eq!(none.config, None);
        assert_eq!(settings(&none).unwrap(), BindingConfigOffer::default());
        for bad in [
            &["--invoke", "put.admit", "--config"][..],
            &["--invoke", "put.admit", "--config", "a", "--config", "b"][..],
        ] {
            assert!(parse_dev(&v(bad)).is_err(), "{bad:?}");
        }
    }

    /// ALLOW: the author's file is re-serialised as RFC 8785 (keys ordered, no whitespace, minimal escapes); the
    /// expected bytes are written out here, not computed. DENY: a non-object, a duplicate key, a float, `null`,
    /// invalid JSON, and canonical settings over 32 KiB.
    #[test]
    fn config_files_are_canonicalised_or_refused() {
        let pretty = b"{\n  \"required\": [\"dataset-id\"],\n  \"max_rows\": 1000,\n  \"note\": \"caf\\u00e9 \\/ ok\"\n}\n";
        assert_eq!(
            canonical_settings(pretty).unwrap(),
            "{\"max_rows\":1000,\"note\":\"caf\u{e9} / ok\",\"required\":[\"dataset-id\"]}"
                .as_bytes()
        );
        assert_eq!(canonical_settings(b" { } ").unwrap(), b"{}");
        let big = format!(
            "{{\"k\":\"{}\"}}",
            "x".repeat(local_dev::MAX_SETTINGS_JSON - 8)
        );
        assert_eq!(
            canonical_settings(big.as_bytes()).unwrap().len(),
            local_dev::MAX_SETTINGS_JSON,
            "exactly 32 KiB is accepted"
        );
        let over = format!(
            "{{\"k\":\"{}\"}}",
            "x".repeat(local_dev::MAX_SETTINGS_JSON - 7)
        );
        for (case, bad) in [
            ("array", &b"[1]"[..]),
            ("string", b"\"x\""),
            ("duplicate key", b"{\"a\":1,\"a\":2}"),
            ("float", b"{\"a\":1.5}"),
            ("null", b"{\"a\":null}"),
            ("invalid", b"{\"a\":"),
            ("trailing", b"{} {}"),
            ("over 32 KiB", over.as_bytes()),
        ] {
            assert!(canonical_settings(bad).is_err(), "{case}");
        }
    }

    #[test]
    fn dev_callback_arguments() {
        let c = parse_dev(&v(&[
            "--callback",
            "config.options",
            "--field",
            "compression",
            "--dep",
            "family=\"lossless\"",
            "--dep",
            "level=3",
            "--search",
            "z",
            "--cursor",
            "p2",
            "--page-size",
            "10",
        ]))
        .unwrap();
        assert_eq!((c.hook, c.serve), (None, None));
        assert_eq!(
            c.callback,
            Some(CallbackArgs::Options(OptionsArgs {
                field: "compression".into(),
                deps: vec![
                    ("family".into(), "\"lossless\"".into()),
                    ("level".into(), "3".into())
                ],
                search: Some("z".into()),
                cursor: Some("p2".into()),
                page_size: 10,
            }))
        );
        let d = parse_dev(&v(&["--callback", "config.options", "--field", "f"])).unwrap();
        assert!(
            matches!(d.callback, Some(CallbackArgs::Options(o)) if o.page_size == DEFAULT_PAGE_SIZE)
        );
        for bad in [
            &["--callback", "config.options"][..],
            &[
                "--callback",
                "config.options",
                "--field",
                "f",
                "--value",
                "1",
            ][..],
            &["--callback", "config.option", "--field", "f"][..],
            &[
                "--callback",
                "config.options",
                "--field",
                "f",
                "--page-size",
                "0",
            ][..],
            &[
                "--callback",
                "config.options",
                "--field",
                "f",
                "--page-size",
                "201",
            ][..],
            &["--callback", "config.options", "--field", "f", "--dep", "x"][..],
            &[
                "--callback",
                "config.options",
                "--field",
                "f",
                "--dep",
                "=1",
            ][..],
            &[
                "--callback",
                "config.options",
                "--field",
                "f",
                "--dep",
                "a=1",
                "--dep",
                "a=2",
            ][..],
            &[
                "--callback",
                "config.options",
                "--field",
                "f",
                "--meta",
                "k=v",
            ][..],
            &[
                "--callback",
                "config.options",
                "--field",
                "f",
                "--invoke",
                "put.admit",
            ][..],
            &[
                "--callback",
                "config.options",
                "--field",
                "f",
                "--serve",
                "/s",
            ][..],
            &[
                "--callback",
                "config.options",
                "--field",
                "f",
                "--field",
                "g",
            ][..],
            &["--invoke", "put.admit", "--field", "f"][..],
            &["--serve", "/s", "--page-size", "5"][..],
        ] {
            assert!(parse_dev(&v(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn dev_callback_validate_arguments() {
        let c = parse_dev(&v(&[
            "--callback",
            "config.validate",
            "--field",
            "level",
            "--value",
            "5",
            "--dep",
            "family=\"fast\"",
            "--field",
            "mode",
            "--value",
            "\"small\"",
        ]))
        .unwrap();
        assert_eq!(
            c.callback,
            Some(CallbackArgs::Validate(ValidateArgs {
                values: vec![
                    ("level".into(), "5".into()),
                    ("mode".into(), "\"small\"".into())
                ],
                deps: vec![("family".into(), "\"fast\"".into())],
            }))
        );
        let cb = ["--callback", "config.validate"];
        for bad in [
            &cb[..],
            &[&cb[..], &["--field", "level"]].concat()[..],
            &[&cb[..], &["--value", "5"]].concat()[..],
            &[
                &cb[..],
                &["--field", "level", "--value", "5", "--value", "6"],
            ]
            .concat()[..],
            &[&cb[..], &["--field", "a", "--value", "1", "--field", "b"]].concat()[..],
            &[
                &cb[..],
                &[
                    "--field", "a", "--value", "1", "--field", "a", "--value", "2",
                ],
            ]
            .concat()[..],
            &[&cb[..], &["--field", "a", "--value", "1", "--search", "z"]].concat()[..],
            &[&cb[..], &["--field", "a", "--value", "1", "--cursor", "c"]].concat()[..],
            &[
                &cb[..],
                &["--field", "a", "--value", "1", "--page-size", "5"],
            ]
            .concat()[..],
            &[&cb[..], &["--field", "a", "--value", "1", "--meta", "k=v"]].concat()[..],
            &["--invoke", "put.admit", "--value", "1"][..],
        ] {
            assert!(parse_dev(&v(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_worker_is_the_one_bin_artifact() {
        let lib = r#"{"reason":"compiler-artifact","target":{"kind":["lib"]},"executable":null}"#;
        let bin = r#"{"reason":"compiler-artifact","target":{"kind":["bin"]},"executable":"/t/debug/demo"}"#;
        let bin2 = r#"{"reason":"compiler-artifact","target":{"kind":["bin"]},"executable":"/t/debug/other"}"#;
        let done = r#"{"reason":"build-finished","success":true}"#;
        assert_eq!(
            worker_executable(&[lib, bin, done].join("\n")),
            Ok(PathBuf::from("/t/debug/demo"))
        );
        assert!(worker_executable(&[lib, done].join("\n")).is_err());
        assert!(worker_executable(&[bin, bin2].join("\n")).is_err());
    }

    /// The hand-written code-syntax vectors shared with the broker's and the SDK's copies of the rule.
    fn code_vectors() -> Vec<(bool, String)> {
        include_str!("../../../schemas/records/fixtures/ext/plugin-code-syntax.v1.txt")
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| {
                let (verdict, quoted) = l.split_once(' ').unwrap();
                let code = quoted.strip_prefix('"').unwrap().strip_suffix('"').unwrap();
                (verdict == "valid", code.to_owned())
            })
            .collect()
    }

    /// WP-D2-02 slice 6: V12 (`check_error_declarations`, the rule `dev` reads declared codes through) and the broker's
    /// copy (`nv_stx_extension_api::hooks::PluginCode`) agree with the hand-written vectors, which
    /// `ct_ext_21_session` also holds the SDK's copy to. Non-vacuous: both verdicts occur, with the 64- and 65-byte edges.
    #[test]
    fn v12_and_the_broker_agree_on_the_code_vectors() {
        use nv_stx_extension_api::hooks::PluginCode;
        let vectors = code_vectors();
        assert!(vectors.iter().filter(|(v, _)| *v).count() >= 8);
        assert!(vectors.iter().filter(|(v, _)| !*v).count() >= 15);
        assert!(vectors.iter().any(|(v, c)| *v && c.len() == 64));
        assert!(vectors.iter().any(|(v, c)| !*v && c.len() == 65));
        for (valid, code) in &vectors {
            let ext = json!({"errors": [{"code": code, "kind": "validation_failed", "retry": "no",
                "message": "m"}]});
            let v12 = nv_stx_package::extension::check_error_declarations(ext.as_object().unwrap());
            assert_eq!(v12.is_ok(), *valid, "V12 on {code:?}: {v12:?}");
            if !valid {
                assert_eq!(
                    v12,
                    Err(nv_stx_package::extension::ErrorDeclProblem::CodeSyntax { index: 0 }),
                    "{code:?}"
                );
            }
            assert_eq!(
                PluginCode::new(code).is_some(),
                *valid,
                "broker on {code:?}"
            );
        }
    }

    /// WP-D2-02 slice 6: the declared codes come from `[[errors]]` through V12. ALLOW: two declarations give their
    /// codes in order; no `[[errors]]` gives none. DENY: a declaration V12 refuses (bad syntax, a duplicate) fails.
    #[test]
    fn declared_codes_are_read_through_v12() {
        let decl = |code: &str| {
            format!(
                "[[errors]]\ncode = \"{code}\"\nkind = \"validation_failed\"\nretry = \"no\"\nmessage = \"m\"\n"
            )
        };
        let head = "[package]\nname = \"demo\"\n";
        assert_eq!(
            declared_codes_of(&format!(
                "{head}{}{}",
                decl("missing-dataset-id"),
                decl("dataset.bad")
            )),
            Ok(vec![
                "missing-dataset-id".to_owned(),
                "dataset.bad".to_owned()
            ])
        );
        assert_eq!(declared_codes_of(head), Ok(Vec::new()));
        for bad in [
            format!("{head}{}", decl("Missing")),
            format!("{head}{}{}", decl("dup-code"), decl("dup-code")),
            "not toml [".to_owned(),
        ] {
            assert!(declared_codes_of(&bad).is_err(), "{bad}");
        }
    }

    /// WP-D2-02 slice 7: the declared metrics come from `[[metrics]]` through the schema bounds, V10 and V12. ALLOW:
    /// two declarations with `metric.emit` requested give their names and kinds in order; neither gives none. DENY:
    /// metrics without the request, the request without metrics, a duplicate, the `nvstx_` prefix, a bad name, an
    /// unknown kind, an unknown key, a help with a placeholder, and 65 declarations each fail.
    #[test]
    fn declared_metrics_are_read_through_v10_and_v12() {
        let head = "[package]\nname = \"demo\"\n";
        let emit = "[capabilities]\nrequest = [\"metric.emit\"]\n";
        let decl = |name: &str, kind: &str, help: &str| {
            format!("[[metrics]]\nname = \"{name}\"\nkind = \"{kind}\"\nhelp = \"{help}\"\n")
        };
        assert_eq!(
            declared_metrics_of(&format!(
                "{head}{emit}{}{}",
                decl("rows_seen", "counter", "rows read"),
                decl("queue_depth", "gauge", "")
            )),
            Ok(vec![
                DeclaredMetric {
                    name: "rows_seen".to_owned(),
                    kind: MetricKind::Counter
                },
                DeclaredMetric {
                    name: "queue_depth".to_owned(),
                    kind: MetricKind::Gauge
                },
            ])
        );
        assert_eq!(declared_metrics_of(head), Ok(Vec::new()));
        let many: String = (0..65)
            .map(|i| decl(&format!("m{i}"), "gauge", "h"))
            .collect();
        for (bad, says) in [
            (
                format!("{head}{}", decl("rows_seen", "counter", "h")),
                "V10",
            ),
            (format!("{head}{emit}"), "V10"),
            (
                format!(
                    "{head}{emit}{}{}",
                    decl("rows_seen", "counter", "h"),
                    decl("rows_seen", "gauge", "h")
                ),
                "V10",
            ),
            (
                format!("{head}{emit}{}", decl("nvstx_rows", "counter", "h")),
                "V10",
            ),
            (
                format!("{head}{emit}{}", decl("Rows", "counter", "h")),
                "name",
            ),
            (
                format!("{head}{emit}{}", decl("rows", "summary", "h")),
                "[[metrics]]",
            ),
            (
                format!("{head}{emit}{}unit = \"s\"\n", decl("rows", "counter", "h")),
                "[[metrics]]",
            ),
            (
                format!("{head}{emit}{}", decl("rows", "counter", "{x}")),
                "V12",
            ),
            (format!("{head}{emit}{many}"), "more than 64"),
        ] {
            let e = declared_metrics_of(&bad).unwrap_err();
            assert!(e.contains(says), "{bad}: {e}");
        }
    }

    /// WP-D2-02 slice 5: `dev` reads `[capabilities]` as `pack` does: both forms, sorted by name; no section is no
    /// request; a name requested twice, or a long form with an unknown key, fails the run.
    #[test]
    fn requested_capabilities_are_read_as_pack_reads_them() {
        let head = "[package]\nname = \"demo\"\n";
        assert_eq!(
            requested_capabilities_of(&format!(
                "{head}[capabilities]\nrequest = [\"state.private\"]\n[capabilities.\"log.emit\"]\nversion = \"1\"\nreason = \"r\"\n"
            )),
            Ok(vec!["log.emit".to_owned(), "state.private".to_owned()])
        );
        assert_eq!(
            requested_capabilities_of(&format!("{head}[capabilities]\nrequest = []\n")),
            Ok(Vec::new())
        );
        assert_eq!(requested_capabilities_of(head), Ok(Vec::new()));
        for bad in [
            format!("{head}[capabilities]\nrequest = [\"state.private\", \"state.private\"]\n"),
            format!(
                "{head}[capabilities.\"log.emit\"]\nversion = \"1\"\nreason = \"r\"\nscope = \"x\"\n"
            ),
            // a top-level key, before the first table header
            format!("capabilities = 3\n{head}"),
        ] {
            assert!(requested_capabilities_of(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn scratch_directories_are_fresh_private_and_distinct() {
        use std::os::unix::fs::PermissionsExt;
        let a = make_scratch().unwrap();
        let b = make_scratch().unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let (ma, mb) = (mode(&a), mode(&b));
        std::fs::remove_dir(&a).unwrap();
        std::fs::remove_dir(&b).unwrap();
        assert_ne!(a, b);
        assert_eq!((ma, mb), (0o700, 0o700));
        assert!(
            a.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("nvstx-plugin-dev-") && n.len() == 17 + 16)
        );
    }
}
