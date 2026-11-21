//! A tier-B `ctl` step (WP-D4-02 task 3; MASTER_PLAN §9.8.10 WP-D4-02: "public S3, management API and `nv-stxctl`
//! only"; XO ruling, 17 November 2026): one `nv-stxctl` command from a reviewed allowlist, never a development or
//! local-admin one.
//!
//! At load ([`errors`]), a `ctl` argv is its command words followed by the command's arguments. Its leading words must
//! be exactly one of [`ALLOWED`] (the longest that matches is the command); everything after them is an argument, and
//! every argument is refused ([`arg_refusal`]) when it:
//! - selects nv-stxctl's target, transport, session credentials or output ([`TARGET_FLAGS`]): those are bound at run
//!   time only (`--nvstxctl-arg`), never written in a scenario;
//! - is an inline or interactive secret ([`secret_flag`]): nv-stxctl's secret sources are a 0600 file, a descriptor or
//!   SSM (tools/nv-stxctl/src/secrets.rs), and the driver closes stdin and passes no descriptor, so only
//!   `--password-file`, `--password-ssm` and `--key-file` name one;
//! - names a development or local-admin family ([`DENIED_WORDS`]), a `/dev/` or `/local/` route, fault arming or a
//!   failpoint (the tier-B rules of [`super::tier_b_path_refusal`] and [`super::failpoint_like`]);
//! - is a short option, a bare `--`, empty, or holds a control character.
//!
//! An argument may hold `{name}` placeholders (the `mgmt` rules); the same checks run again on the filled value before
//! anything is run ([`fill_args`]).
//!
//! At run time ([`ctl_step`]) the bound program (`--nvstxctl <path>`) runs as the argv
//! `<path> <words…> <bound args…> <step args…>` (no shell, stdin, stdout and stderr closed, killed at the step
//! timeout). The words come first because nv-stxctl picks a command family from its first words
//! (tools/nv-stxctl/src/main.rs `family`: `grant`, `s3 identity-mappings` and `s3 folder-security` are matched on
//! `argv[0..]`), so a bound argument before them would turn an S3 command into a refused profile-grammar one; the
//! bound arguments come before the step's, so no step argument can take a bound flag's value. The step is judged on the
//! exit code against `expect.exit` (SEAM-20 §3.26, `schemas/errors/cli-exit-codes.v1.toml`):
//! - the expected code: as expected;
//! - 2 (invalid_argument: a usage error, which cannot be told apart from a refused request), not started, killed at
//!   the timeout or ended by a signal: [`StepResult::CtlFailed`], a harness failure, as a failing lab fault controller;
//! - 9 (not supported or not installed): [`StepResult::Unsupported`];
//! - 13 (transport failure, nothing done): [`StepResult::NotReached`], a harness failure, as an unreachable endpoint;
//! - any other code: [`StepResult::Mismatch`], a product failure.
//!
//! The record ([`CtlReport`], a step's `ctl` in `steps.json.raw`) holds the words, the argument counts, the expected
//! and observed exit and the times. It never holds an argument value, a bound argument, stdout, stderr or the program's
//! path (`<nvstxctl>`): any of them may name an endpoint or a credential source.

use super::run::{StepResult, utc};
use super::{Step, failpoint_like, fill, tier_b_path_refusal};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

/// How the nv-stxctl program appears in a record: by role, never by its path.
pub const NVSTXCTL_ARGV0: &str = "<nvstxctl>";

/// The reviewed allowlist: every nv-stxctl command a tier-B `ctl` step may run, by its words. Each is a row of
/// tools/nv-stxctl/src/commands/table.rs built by `node(...)` (the node's `agent.mgmt`), `cluster(...)`
/// (`agent.mgmt.cluster` over the node transport) or `s3(...)` (an S3 endpoint, SigV4): the public S3 and management
/// interfaces only. A test reads that table and refuses an entry that is not such a row
/// (`tests::the_allowlist_is_node_cluster_and_s3_rows_of_the_nv_stxctl_table`).
///
/// Left out on purpose, whatever their constructor:
/// - `api get` and `api call` (`node`): each takes an arbitrary route or operation, so it could reach `/dev/v1` or a
///   fault-arming route; a scenario reaches a `/v1` route through a `mgmt` step, which tier B checks;
/// - every `console(...)` row (the console's API, `console dev …` included: `/dev/v1` sessions, faults, builds);
/// - every `local(...)` row (the agent's local sockets: `agent.mgmt.local`, the root-only `agent.admin.local` and
///   `agent.recovery.local`: `development …`, `core update`, `trust reprovision`, `recovery …`, `node claim`,
///   `console unregister|renew`);
/// - every `offline(...)` row (no connection, so no interface to exercise: `schema`, `profile …`, `core
///   enable|disable`, `development explain`);
/// - `login` and `logout`: their words are also `console(...)` rows, and which one runs is decided by the bound
///   profile's authority, not by the words, so the allowlist cannot keep them off the console. The session is part of
///   the run-time binding instead: the operator logs in before the run (the profile's token file), as the `mgmt`
///   steps' bearer token comes from a 0600 file.
pub const ALLOWED: &[&[&str]] = &[
    // node: discovery and feature state (agent.mgmt, read-only)
    &["health", "show"],
    &["capabilities", "show"],
    &["backup", "status"],
    &["billing", "status"],
    &["platform", "status"],
    &["readiness", "show"],
    &["api", "matrix"],
    // node: a node's own facts (agent.mgmt, read-only)
    &["node", "footprint"],
    &["node", "show"],
    &["node", "roles"],
    &["node", "services"],
    &["node", "capabilities"],
    &["node", "ownership", "list"],
    &["node", "topology", "show"],
    &["node", "resource-policy", "get"],
    &["node", "reservations", "show"],
    &["node", "inventory", "show"],
    &["node", "accelerators", "show"],
    &["node", "storage-discoveries", "show"],
    &["platform", "baseline", "show"],
    // node: system health, diagnostics, audit, logs, events, metrics and observability (agent.mgmt)
    &["system", "health", "show"],
    &["system", "diagnostics", "show"],
    &["system", "support-bundle", "create"],
    &["system", "audit", "list"],
    &["system", "logs", "list"],
    &["events", "watch"],
    &["system", "metrics"],
    &["system", "observability", "validate"],
    &["system", "observability", "apply"],
    &["system", "observability", "show"],
    &["system", "observability", "get"],
    &["system", "observability", "alerts"],
    // node: configuration, accounts, trust (agent.mgmt registry routes; mutations go through the API's own checks)
    &["config", "show"],
    &["config", "export"],
    &["config", "apply"],
    &["config", "validate"],
    &["accounts", "list"],
    &["accounts", "create"],
    &["accounts", "disable"],
    &["me", "show"],
    &["trust", "show"],
    &["trust", "update"],
    // node: operations, plugin packages and upgrades (agent.mgmt registry routes)
    &["operations", "list"],
    &["operations", "show"],
    &["plugins", "upload"],
    &["plugins", "import-dir"],
    &["plugins", "uploads", "show"],
    &["plugins", "uploads", "delete"],
    &["plugins", "staged", "show"],
    &["plugins", "install"],
    &["service-upgrades", "plan"],
    &["service-upgrades", "start"],
    &["upgrades", "plan"],
    &["upgrades", "start"],
    &["upgrades", "show"],
    // node: the node's console binding over agent.mgmt (a `node(...)` row, not the console's API)
    &["console", "bindings", "show"],
    &["console", "register"],
    // cluster: the broker and racks verbs (agent.mgmt.cluster)
    &["search"],
    &["index", "list"],
    &["bucket", "versions"],
    &["racks", "snapshot"],
    &["racks", "watch"],
    // s3: SigV4 to the S3 endpoint (destination grants, SID mappings, folder security descriptors)
    &["grant", "create"],
    &["grant", "revoke"],
    &["s3", "identity-mappings", "set"],
    &["s3", "identity-mappings", "show"],
    &["s3", "identity-mappings", "delete"],
    &["s3", "identity-mappings", "list"],
    &["s3", "folder-security", "put"],
    &["s3", "folder-security", "get"],
    &["s3", "folder-security", "delete"],
];

/// Words that name a development or local-admin family: never a command word or an argument of a `ctl` step.
pub const DENIED_WORDS: [&str; 6] = [
    "development",
    "recovery",
    "reprovision",
    "core",
    "core-update",
    "local",
];

/// The flags that select nv-stxctl's target, transport, session credentials or output (tools/nv-stxctl/src: the
/// profile grammar's `--profile`, `--authority`, `--endpoint`, `--ca-file`, `--pin`, `--token-file`, `--output` in
/// profile.rs and remote.rs; the local sockets' `--socket`; the S3 commands' `--endpoint`, `--sni`, `--ca`,
/// `--credentials` in s3.rs; S2.19 slice 2's `--token-ssm` and `--credentials-ssm`, the same session token and S3
/// credentials through the operator host's SSM helper). Bound at run time only, with `--nvstxctl-arg`.
pub const TARGET_FLAGS: [&str; 13] = [
    "--profile",
    "--authority",
    "--endpoint",
    "--ca-file",
    "--pin",
    "--token-file",
    "--token-ssm",
    "--socket",
    "--sni",
    "--ca",
    "--credentials",
    "--credentials-ssm",
    "--output",
];

/// The secret sources a step may name: a 0600 file or an SSM parameter name, never the secret.
pub const SECRET_SOURCES: [&str; 3] = ["--password-file", "--password-ssm", "--key-file"];

/// The SEAM-20 §3.26 exit codes (`schemas/errors/cli-exit-codes.v1.toml`); `expect.exit` names one, never
/// [`EXIT_USAGE`].
pub const EXIT_CODES: [i32; 17] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17];
/// invalid_argument: a usage error and a refused request share it, so it is never a verdict.
pub const EXIT_USAGE: i32 = 2;
/// Not supported or not installed.
pub const EXIT_UNSUPPORTED: i32 = 9;
/// Deadline, cancellation or transport failure with nothing done.
pub const EXIT_TRANSPORT: i32 = 13;
/// The most arguments a step may give after its words.
pub const MAX_ARGS: usize = 64;
/// The longest argument, written or filled.
pub const MAX_ARG_BYTES: usize = 4096;

/// The allowlisted command `argv` starts with (the longest that matches) and the arguments after it.
pub fn command(argv: &[String]) -> Option<(&'static [&'static str], &[String])> {
    ALLOWED
        .iter()
        .filter(|w| argv.len() >= w.len() && w.iter().zip(argv).all(|(a, b)| *a == b.as_str()))
        .max_by_key(|w| w.len())
        .map(|w| (*w, &argv[w.len()..]))
}

/// A flag that would carry a secret inline or ask for one interactively (the driver closes stdin and passes no
/// descriptor): `--key`, or any flag naming a password, secret, token or private key that is not a
/// [`SECRET_SOURCES`] entry. `name` is the flag before any `=`.
pub fn secret_flag(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    !SECRET_SOURCES.contains(&n.as_str())
        && (n == "--key"
            || ["password", "secret", "token", "private"]
                .iter()
                .any(|w| n.contains(w)))
}

/// Why a `ctl` argument (written, or filled at run time) is refused, or `None` (module docs). The reason never holds
/// the argument.
pub fn arg_refusal(a: &str) -> Option<&'static str> {
    if a.is_empty() || a.len() > MAX_ARG_BYTES || a.chars().any(char::is_control) {
        return Some("not 1-4096 bytes without a control character");
    }
    if a == "--" {
        return Some("a bare `--` would change how nv-stxctl reads the arguments after it");
    }
    if a.starts_with('-') && !a.starts_with("--") {
        return Some("a short option: nv-stxctl takes long options only");
    }
    if a.starts_with("--") {
        let name = a.split('=').next().unwrap_or(a).to_ascii_lowercase();
        if TARGET_FLAGS.contains(&name.as_str()) {
            return Some(
                "it selects nv-stxctl's target, transport, session or output: bind it at run time with \
                 --nvstxctl-arg, never in a scenario",
            );
        }
        if secret_flag(&name) {
            return Some(
                "an inline or interactive secret: name a 0600 file or an SSM parameter (--password-file, \
                 --password-ssm, --key-file)",
            );
        }
    }
    let lower = a.to_ascii_lowercase();
    if DENIED_WORDS.contains(&lower.as_str()) {
        return Some("it names a development or local-admin command family");
    }
    if failpoint_like(a) || a.split(['=', ',']).any(failpoint_like) {
        return Some("it names a failpoint: no failpoints in tier B");
    }
    if lower.contains("/dev/")
        || lower.ends_with("/dev")
        || lower.contains("/local/")
        || tier_b_path_refusal(&lower).is_some()
    {
        return Some(
            "it names a `/dev/` or `/local/` route or fault arming: never a tier-B interface",
        );
    }
    None
}

/// The first few leading tokens of `argv` that look like command words (`[a-z0-9-]`), for a refusal message that
/// never shows an argument value.
fn shown_words(argv: &[String]) -> String {
    argv.iter()
        .take(4)
        .take_while(|w| {
            !w.is_empty()
                && w.len() <= 32
                && w.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The load-time refusals of a `ctl` argv (module docs), each without its step prefix.
pub fn errors(argv: &[String]) -> Vec<String> {
    let mut e = Vec::new();
    let Some((_, args)) = command(argv) else {
        let shown = shown_words(argv);
        let family = argv
            .iter()
            .take(2)
            .any(|w| DENIED_WORDS.contains(&w.as_str()));
        e.push(format!(
            "ctl `{shown}` is not an allowlisted nv-stxctl command{}: a tier-B ctl step runs a node, cluster or S3 \
             command of the reviewed list only, never a console, local-socket, offline, development or local-admin \
             one, nor `api call`/`api get`",
            if family {
                " (a development or local-admin family)"
            } else {
                ""
            }
        ));
        return e;
    };
    if args.len() > MAX_ARGS {
        e.push(format!("ctl has more than {MAX_ARGS} arguments"));
    }
    for (k, a) in args.iter().enumerate() {
        let k = k + 1;
        if let Err(why) = fill(a, |_| Some(String::new())) {
            e.push(format!("ctl argument {k}: {why}"));
        }
        if let Some(why) = arg_refusal(a) {
            e.push(format!("ctl argument {k} is refused: {why}"));
        }
    }
    e
}

/// The step's arguments (after its words) with their placeholders filled from `vars`, each checked again
/// ([`arg_refusal`]). The error names the argument and placeholder, never a value.
pub fn fill_args(args: &[String], vars: &BTreeMap<String, String>) -> Result<Vec<String>, String> {
    args.iter()
        .enumerate()
        .map(|(k, a)| {
            let v = fill(a, |n| vars.get(n).cloned())
                .map_err(|e| format!("ctl argument {}: {e}", k + 1))?;
            match arg_refusal(&v) {
                Some(why) => Err(format!(
                    "ctl argument {} as filled is refused: {why}; nothing was run",
                    k + 1
                )),
                None => Ok(v),
            }
        })
        .collect()
}

/// A `ctl` step's line in `steps.json.raw` (a step's `ctl`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CtlReport {
    /// Always [`NVSTXCTL_ARGV0`].
    pub program: &'static str,
    /// The allowlisted command's words.
    pub words: Vec<&'static str>,
    /// How many arguments the step gave after its words (never their values).
    pub args: usize,
    /// How many `--nvstxctl-arg` arguments were bound (never their values).
    pub bound_args: usize,
    pub expected_exit: i32,
    /// The exit code; `None` when it was not run or did not exit by itself (killed at the timeout, a signal).
    pub exit: Option<i32>,
    /// Absent when nothing was run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_utc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended_utc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

/// The exit a step expects: `expect.exit`, else 0.
pub fn expected_exit(s: &Step) -> i32 {
    s.expect.as_ref().and_then(|x| x.exit).unwrap_or(0)
}

/// Runs one `ctl` step (module docs): `program` is the bound nv-stxctl, `bound` the `--nvstxctl-arg` arguments.
/// Returns the step's result, its detail and its record.
pub(crate) async fn ctl_step(
    s: &Step,
    program: Option<&Path>,
    bound: &[String],
    vars: &BTreeMap<String, String>,
    timeout: Duration,
) -> (StepResult, Option<String>, Option<CtlReport>) {
    let Some((words, args)) = s.ctl.as_deref().and_then(command) else {
        return (
            StepResult::NotSent,
            Some("not an allowlisted ctl step (Scenario::parse refuses it)".to_owned()),
            None,
        );
    };
    let expected = expected_exit(s);
    let mut r = CtlReport {
        program: NVSTXCTL_ARGV0,
        words: words.to_vec(),
        args: args.len(),
        bound_args: bound.len(),
        expected_exit: expected,
        exit: None,
        started_utc: None,
        ended_utc: None,
        duration_ms: None,
    };
    // the load-time checks again, so a step never runs on an argv Scenario::parse would refuse
    if let Some(why) = errors(s.ctl.as_deref().unwrap_or_default())
        .into_iter()
        .next()
    {
        return (StepResult::NotSent, Some(why), Some(r));
    }
    let filled = match fill_args(args, vars) {
        Ok(f) => f,
        Err(why) => return (StepResult::NotSent, Some(why), Some(r)),
    };
    let Some(program) = program else {
        return (
            StepResult::NotSent,
            Some("no --nvstxctl is bound: nothing was run".to_owned()),
            Some(r),
        );
    };
    // the driver clock of the record (per SEAM-01 §3.20 `driver_clock`)
    #[allow(clippy::disallowed_methods)]
    let started = SystemTime::now();
    let t0 = Instant::now();
    let spawned = Command::new(program)
        .args(words)
        .args(bound)
        .args(&filled)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let stamp = |r: &mut CtlReport| {
        #[allow(clippy::disallowed_methods)] // the driver clock of the record
        let ended = SystemTime::now();
        r.started_utc = Some(utc(started));
        r.ended_utc = Some(utc(ended));
        r.duration_ms = Some(u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX));
    };
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => {
            stamp(&mut r);
            // an io::Error's text names its kind, never the path
            return (
                StepResult::CtlFailed,
                Some(format!("nv-stxctl did not start: {e}; nothing was run")),
                Some(r),
            );
        }
    };
    let deadline = t0 + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                stamp(&mut r);
                return (
                    StepResult::CtlFailed,
                    Some(format!(
                        "nv-stxctl did not exit within {timeout:?} and was killed"
                    )),
                    Some(r),
                );
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                stamp(&mut r);
                return (
                    StepResult::CtlFailed,
                    Some(format!("nv-stxctl's wait failed: {e}")),
                    Some(r),
                );
            }
        }
    };
    stamp(&mut r);
    r.exit = status.code();
    let (result, detail) = judge(status.code(), expected);
    (result, detail, Some(r))
}

/// Judges an exit code against the expected one (module docs).
pub fn judge(code: Option<i32>, expected: i32) -> (StepResult, Option<String>) {
    match code {
        None => (
            StepResult::CtlFailed,
            Some("nv-stxctl was ended by a signal".to_owned()),
        ),
        Some(c) if c == expected => (StepResult::AsExpected, None),
        Some(EXIT_USAGE) => (
            StepResult::CtlFailed,
            Some(format!(
                "nv-stxctl exited {EXIT_USAGE} (invalid_argument: a usage error under the bound arguments cannot be \
                 told apart from a refused request), expected {expected}"
            )),
        ),
        Some(EXIT_UNSUPPORTED) => (
            StepResult::Unsupported,
            Some(format!(
                "nv-stxctl exited {EXIT_UNSUPPORTED} (not supported or not installed), expected {expected}"
            )),
        ),
        Some(EXIT_TRANSPORT) => (
            StepResult::NotReached,
            Some(format!(
                "nv-stxctl exited {EXIT_TRANSPORT} (transport failure, nothing done), expected {expected}"
            )),
        ),
        Some(c) => (
            StepResult::Mismatch,
            Some(format!("nv-stxctl exited {c}, expected {expected}")),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| (*w).to_owned()).collect()
    }

    /// One row of nv-stxctl's command table: its constructor, its words and the text of its call.
    struct Row {
        ctor: &'static str,
        words: Vec<String>,
        call: String,
    }

    const CTORS: [&str; 6] = ["node", "cluster", "s3", "console", "local", "offline"];

    /// The rows of tools/nv-stxctl/src/commands/table.rs, read as text (the oracle: nv-stxctl is a binary, never a
    /// dependency). A row is a call `<ctor>(` in the `COMMANDS` slice; its words are the string literals of the first
    /// `&[...]` after its id (for `local`, after its socket and id).
    fn table_rows() -> Vec<Row> {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tools/nv-stxctl/src/commands/table.rs"
        ))
        .expect("tools/nv-stxctl/src/commands/table.rs is readable");
        let at = text
            .find("const COMMANDS")
            .expect("the table has its COMMANDS slice");
        let body = &text[at..];
        let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
        let mut starts: Vec<(usize, &'static str)> = Vec::new();
        for ctor in CTORS {
            let pat = format!("{ctor}(");
            let mut from = 0;
            while let Some(i) = body[from..].find(&pat) {
                let i = from + i;
                // a call, not prose ("node(s)" in a summary): its first argument is the id literal, or for `local`
                // the socket constant
                let first = body[i + pat.len()..].trim_start().bytes().next();
                if (i == 0 || !ident(body.as_bytes()[i - 1]))
                    && first.is_some_and(|b| b == b'"' || b.is_ascii_uppercase())
                {
                    starts.push((i, ctor));
                }
                from = i + pat.len();
            }
        }
        starts.sort_unstable();
        let mut rows = Vec::new();
        for (k, &(i, ctor)) in starts.iter().enumerate() {
            let end = starts.get(k + 1).map_or(body.len(), |n| n.0);
            let call = &body[i..end];
            // the id is the first string literal; the words the first `&[...]` after it
            let id_open = call.find('"').expect("a row has an id");
            let id_close = id_open + 1 + call[id_open + 1..].find('"').expect("a closed id");
            let rest = &call[id_close + 1..];
            let open = rest.find("&[").expect("a row has its words");
            let close = open + rest[open..].find(']').expect("closed words");
            let words = rest[open + 2..close]
                .split('"')
                .skip(1)
                .step_by(2)
                .map(str::to_owned)
                .collect();
            rows.push(Row {
                ctor,
                words,
                call: call.to_owned(),
            });
        }
        rows
    }

    /// The independent oracle (XO ruling, 17 November 2026): every allowlisted command is a `node`, `cluster` or `s3`
    /// row of nv-stxctl's table that calls no `/dev/v1` (`D`), local-path (`L`) or console (`C`) operation, and no
    /// `console`, `local` or `offline` row has allowlisted words. A command renamed, removed or moved to a local
    /// socket, the console or offline fails here.
    #[test]
    fn the_allowlist_is_node_cluster_and_s3_rows_of_the_nv_stxctl_table() {
        let rows = table_rows();
        // the parse found the table: each constructor's rows, and the ones this test must see refused
        for ctor in CTORS {
            assert!(
                rows.iter().any(|r| r.ctor == ctor),
                "no {ctor}(...) row parsed"
            );
        }
        let find = |w: &[&str]| {
            rows.iter()
                .filter(|r| r.words == w)
                .map(|r| r.ctor)
                .collect::<Vec<_>>()
        };
        assert_eq!(find(&["console", "dev", "faults", "create"]), ["console"]);
        assert_eq!(find(&["development", "enable"]), ["local"]);
        assert_eq!(find(&["core", "enable"]), ["offline"]);
        assert_eq!(find(&["api", "call"]), ["node"]);
        assert_eq!(find(&["health", "show"]), ["node"]);
        assert!(rows.len() > 150, "{} rows parsed", rows.len());
        let has_op = |call: &str, kind: char| {
            let pat = format!("{kind}(\"");
            call.match_indices(&pat).any(|(i, _)| {
                i == 0 || {
                    let b = call.as_bytes()[i - 1];
                    !(b.is_ascii_alphanumeric() || b == b'_')
                }
            })
        };
        for w in ALLOWED {
            let matching: Vec<&Row> = rows.iter().filter(|r| r.words == *w).collect();
            assert!(
                !matching.is_empty(),
                "allowlisted `{}` is no row of nv-stxctl's table",
                w.join(" ")
            );
            for r in &matching {
                assert!(
                    matches!(r.ctor, "node" | "cluster" | "s3"),
                    "allowlisted `{}` is a {}(...) row",
                    w.join(" "),
                    r.ctor
                );
                for kind in ['D', 'L', 'C'] {
                    assert!(
                        !has_op(&r.call, kind),
                        "allowlisted `{}` calls a {kind}(...) operation",
                        w.join(" ")
                    );
                }
            }
        }
        for r in rows
            .iter()
            .filter(|r| matches!(r.ctor, "console" | "local" | "offline"))
        {
            assert!(
                !ALLOWED.iter().any(|w| r.words == *w),
                "{}(...) row `{}` is allowlisted",
                r.ctor,
                r.words.join(" ")
            );
        }
        // the rows left out on purpose still have the reason ALLOWED's docs give: `api get` takes any route, and
        // `login`/`logout` are console rows too
        assert_eq!(find(&["api", "get"]), ["node"]);
        for w in [&["login"], &["logout"]] {
            assert!(find(w).contains(&"console"), "{w:?}");
        }
    }

    /// The allowlist is reviewed as a set: no duplicate, no denied word, no `api get`/`api call`.
    #[test]
    fn the_allowlist_has_no_duplicate_or_denied_entry() {
        let mut seen = std::collections::BTreeSet::new();
        for w in ALLOWED {
            assert!(seen.insert(*w), "`{}` listed twice", w.join(" "));
            assert!(
                !w.iter().any(|x| DENIED_WORDS.contains(x)),
                "{}",
                w.join(" ")
            );
            assert!(*w != ["api", "get"] && *w != ["api", "call"]);
            assert!(*w != ["login"] && *w != ["logout"]);
        }
        assert_eq!(ALLOWED.len(), 71);
    }

    /// The longest allowlisted prefix is the command; what follows it is an argument.
    #[test]
    fn the_command_is_the_longest_allowlisted_prefix() {
        let a = argv(&["node", "show", "nd_1"]);
        let (w, rest) = command(&a).unwrap();
        assert_eq!((w, rest), (&["node", "show"][..], &a[2..]));
        let a = argv(&["search", "--tenant", "t"]);
        assert_eq!(command(&a).unwrap().0, ["search"]);
        let a = argv(&["s3", "folder-security", "get"]);
        assert_eq!(command(&a).unwrap().0, ["s3", "folder-security", "get"]);
        for refused in [
            &["node", "claim"][..],
            &["api", "call", "system.upgrades.list"],
            &["api"],
            &["console", "dev", "faults", "create"],
            &["health"],
            &["login", "--username", "u"],
            &["logout"],
            &[],
        ] {
            assert!(command(&argv(refused)).is_none(), "{refused:?}");
        }
    }

    /// DENY: each target flag (also as `--flag=value`), inline and interactive secrets, denied words, `/dev/` and
    /// `/local/` routes, fault arming, failpoints, short options and a bare `--`; PRESERVE: ordinary arguments and the
    /// secret sources.
    #[test]
    fn argument_refusals() {
        for f in TARGET_FLAGS {
            assert!(arg_refusal(f).unwrap().contains("target"), "{f}");
            assert!(arg_refusal(&format!("{f}=x")).is_some(), "{f}=x");
        }
        for f in [
            "--password",
            "--password=x",
            "--token",
            "--secret",
            "--key",
            "--private-key",
            "--password-prompt",
            "--password-fd",
            "--secret-out",
            "--Token",
        ] {
            assert!(arg_refusal(f).unwrap().contains("secret"), "{f}");
        }
        for a in [
            "development",
            "local",
            "core",
            "/dev/v1/sessions",
            "https://h/dev/v1/x",
            "/local/v1/development",
            "faults",
            "/v1/system/faults",
            "io.w6.before_commit",
            "--failpoint",
            "x=io.w6.before_commit",
            "-h",
            "--",
            "",
            "a\nb",
        ] {
            assert!(arg_refusal(a).is_some(), "{a:?}");
        }
        for a in [
            "--password-file",
            "--password-ssm",
            "--key-file",
            "--idempotency-key",
            "--node",
            "nd_00000000000000000000000001",
            "/var/tmp/x.json",
            "--max-seconds",
            "5",
            "{node}",
        ] {
            assert_eq!(arg_refusal(a), None, "{a}");
        }
    }

    /// A filled value is checked again; the error never holds it.
    #[test]
    fn filled_arguments_are_checked_again() {
        let mut vars = BTreeMap::new();
        vars.insert("v".to_owned(), "--endpoint".to_owned());
        let e = fill_args(&argv(&["{v}"]), &vars).unwrap_err();
        assert!(e.contains("argument 1 as filled is refused"), "{e}");
        assert!(!e.contains("--endpoint"), "{e}");
        vars.insert("v".to_owned(), "nd_1".to_owned());
        assert_eq!(fill_args(&argv(&["{v}"]), &vars).unwrap(), ["nd_1"]);
        assert_eq!(
            fill_args(&argv(&["{w}"]), &vars).unwrap_err(),
            "ctl argument 1: placeholder `{w}` has no value"
        );
    }

    /// The exit judgement (SEAM-20 §3.26).
    #[test]
    fn exits_are_judged() {
        assert_eq!(judge(Some(0), 0).0, StepResult::AsExpected);
        assert_eq!(judge(Some(9), 9).0, StepResult::AsExpected);
        assert_eq!(judge(Some(4), 0).0, StepResult::Mismatch);
        assert_eq!(judge(Some(1), 0).0, StepResult::Mismatch);
        assert_eq!(judge(Some(2), 0).0, StepResult::CtlFailed);
        assert_eq!(judge(Some(9), 0).0, StepResult::Unsupported);
        assert_eq!(judge(Some(13), 0).0, StepResult::NotReached);
        assert_eq!(judge(None, 0).0, StepResult::CtlFailed);
    }
}
