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
//!
//! S3 commands (S2.19 slice 15 (iii), [`is_s3_command`]; `super`'s module docs, "ctl S3 commands"):
//! - a step with `actor` runs as `<path> <words…> <bound args…> <connection…> <step args…>`, the connection being
//!   [`CONNECTION_FLAGS`] with the values of the actor's `--actor` binding ([`connection`]); a bound argument naming one
//!   of those flags runs nothing ([`StepResult::NotSent`]), so a run never passes nv-stxctl two of them;
//! - stdout (at most [`MAX_STDOUT_BYTES`] kept) and stderr (at most [`MAX_STDERR_BYTES`]) are read, never recorded;
//! - a negative step ([`judge_negative`]) observes as its guard the S3 `<Code>` of nv-stxctl's refusal line on stderr,
//!   else its `x-nv-stx-error-code` ([`stderr_guard`]): exit 0 is the forbidden command accepted
//!   ([`StepResult::Mismatch`], observed [`OBSERVED_ACCEPTED`]); the expected exit with the guard passes; the guard with
//!   another exit fails; any other code, or none, leaves the guard unproven ([`StepResult::GuardUnproven`], NO DATA);
//!   2, 9, 13, a kill or a signal keep [`judge`]'s results;
//! - a positive step that exited as expected then checks `expect.stdout` ([`stdout_mismatch`]) and takes each `save`
//!   from its one-token stdout ([`stdout_token`]); either failing is [`StepResult::Mismatch`], its detail naming the
//!   entry or placeholder, never a value.

use super::run::{StepResult, utc};
use super::{Step, failpoint_like, fill, tier_b_path_refusal};
use nv_stx_testkit::evidence::OBSERVED_ACCEPTED;
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::Read;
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
/// The S3 connection flags a step's `actor` binds (tools/nv-stxctl/src/s3.rs: every S3 verb's `--endpoint`, `--sni`,
/// `--ca`, `--credentials`), in the order they are passed.
pub const CONNECTION_FLAGS: [&str; 4] = ["--endpoint", "--sni", "--ca", "--credentials"];
/// A ctl `save`'s only source: the whole stdout, one token ([`stdout_token`]).
pub const SAVE_STDOUT: &str = "stdout";
/// The most `expect.stdout` entries a step may name.
pub const MAX_STDOUT_EXPECT: usize = 16;
/// The most stdout kept to judge (the rest is read and dropped).
pub const MAX_STDOUT_BYTES: usize = 64 << 10;
/// The most stderr kept to find a refusal's codes in.
pub const MAX_STDERR_BYTES: usize = 4096;

/// Whether a command's words are an S3-served command (`grant …`, `s3 …`): the commands whose connection an actor
/// binds and whose refusal line names the S3 `<Code>`.
pub fn is_s3_command(words: &[&str]) -> bool {
    matches!(words.first(), Some(&"grant") | Some(&"s3"))
}

/// An `expect.stdout` entry, written or filled: 1-[`MAX_ARG_BYTES`] bytes of printable ASCII or tab.
pub fn valid_stdout_prefix(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= MAX_ARG_BYTES
        && p.bytes().all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
}

/// The S3 connection arguments of an actor's binding: [`CONNECTION_FLAGS`] with the endpoint's address and SNI, the
/// run's CA file and the actor's credentials file.
pub fn connection(addr: &str, sni: &str, ca: &Path, creds: &Path) -> Vec<String> {
    let mut v = Vec::with_capacity(8);
    for (f, x) in CONNECTION_FLAGS.iter().zip([
        addr.to_owned(),
        sni.to_owned(),
        ca.display().to_string(),
        creds.display().to_string(),
    ]) {
        v.push((*f).to_owned());
        v.push(x);
    }
    v
}

/// The guard nv-stxctl's refusal line on stderr names (`… HTTP <s>, Code <C>, x-nv-stx-error-code <E>`, s3.rs
/// `classify`): the S3 `<Code>` (1-64 ASCII letters and digits), else the `x-nv-stx-error-code` (1-64 of
/// `[A-Z0-9_]`), else `None`. Nothing else of stderr is ever returned.
pub fn stderr_guard(stderr: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(stderr);
    let token = |marker: &str, ok: fn(u8) -> bool| {
        text.match_indices(marker).find_map(|(i, m)| {
            let t: String = text[i + m.len()..]
                .bytes()
                .take_while(|b| ok(*b))
                .map(char::from)
                .collect();
            (1..=64).contains(&t.len()).then_some(t)
        })
    };
    token(", Code ", |b| b.is_ascii_alphanumeric()).or_else(|| {
        token(", x-nv-stx-error-code ", |b| {
            b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'
        })
    })
}

/// The 0-based index of the first `prefixes` entry no stdout line after the previous entry's starts with, or `None`
/// when every entry matched in order.
pub fn stdout_mismatch(stdout: &[u8], prefixes: &[String]) -> Option<usize> {
    let text = String::from_utf8_lossy(stdout);
    let mut lines = text.lines();
    prefixes
        .iter()
        .position(|p| !lines.by_ref().any(|l| l.starts_with(p.as_str())))
}

/// The one token a `save` takes: stdout less its trailing line end, 1-[`MAX_ARG_BYTES`] bytes of visible ASCII (no
/// space, tab or second line), else `None`.
pub fn stdout_token(stdout: &[u8]) -> Option<String> {
    let t = std::str::from_utf8(stdout).ok()?;
    let t = t.strip_suffix('\n').unwrap_or(t);
    let t = t.strip_suffix('\r').unwrap_or(t);
    (!t.is_empty() && t.len() <= MAX_ARG_BYTES && t.bytes().all(|b| (0x21..=0x7e).contains(&b)))
        .then(|| t.to_owned())
}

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
    /// How many S3 connection arguments the step's `actor` bound ([`connection`]; never their values); absent when
    /// none.
    #[serde(skip_serializing_if = "is_zero")]
    pub connection_args: usize,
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

/// What one `ctl` step came to: its result, detail and record, the guard a negative step observed and the
/// placeholders a positive step saved.
#[derive(Debug)]
pub(crate) struct CtlOutcome {
    pub(crate) result: StepResult,
    pub(crate) detail: Option<String>,
    pub(crate) report: Option<CtlReport>,
    pub(crate) observed_guard: Option<String>,
    pub(crate) saves: Vec<(String, String)>,
}

impl CtlOutcome {
    fn new(result: StepResult, detail: Option<String>, report: Option<CtlReport>) -> Self {
        CtlOutcome {
            result,
            detail,
            report,
            observed_guard: None,
            saves: Vec::new(),
        }
    }
}

/// `r`'s first `cap` bytes, read to its end on its own thread (so a full pipe never blocks the child).
fn drain(mut r: impl Read + Send + 'static, cap: usize) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(k) => {
                    let room = cap.saturating_sub(kept.len()).min(k);
                    kept.extend_from_slice(buf.get(..room).unwrap_or_default());
                }
            }
        }
        kept
    })
}

/// Runs one `ctl` step (module docs): `program` is the bound nv-stxctl, `bound` the `--nvstxctl-arg` arguments and
/// `conn` the step actor's S3 connection ([`connection`]; empty without an `actor`).
pub(crate) async fn ctl_step(
    s: &Step,
    program: Option<&Path>,
    bound: &[String],
    conn: &[String],
    vars: &BTreeMap<String, String>,
    timeout: Duration,
) -> CtlOutcome {
    let Some((words, args)) = s.ctl.as_deref().and_then(command) else {
        return CtlOutcome::new(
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
        connection_args: conn.len(),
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
        return CtlOutcome::new(StepResult::NotSent, Some(why), Some(r));
    }
    // nv-stxctl given a connection flag twice: which one wins is its parser's business, never the run's
    if !conn.is_empty()
        && bound.iter().any(|b| {
            let name = b.split('=').next().unwrap_or(b);
            CONNECTION_FLAGS.contains(&name)
        })
    {
        return CtlOutcome::new(
            StepResult::NotSent,
            Some(
                "the step's actor binds the S3 connection, and an --nvstxctl-arg names one of its flags too: \
                 nothing was run"
                    .to_owned(),
            ),
            Some(r),
        );
    }
    let filled = match fill_args(args, vars) {
        Ok(f) => f,
        Err(why) => return CtlOutcome::new(StepResult::NotSent, Some(why), Some(r)),
    };
    let stdout_expect = match s
        .expect
        .as_ref()
        .map_or(&[][..], |x| &x.stdout[..])
        .iter()
        .enumerate()
        .map(|(k, p)| {
            fill(p, |n| vars.get(n).cloned())
                .map_err(|e| format!("expect.stdout entry {}: {e}", k + 1))
                .and_then(|v| {
                    valid_stdout_prefix(&v).then_some(v).ok_or_else(|| {
                        format!(
                            "expect.stdout entry {} as filled is not printable ASCII or tab",
                            k + 1
                        )
                    })
                })
        })
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(v) => v,
        Err(why) => {
            return CtlOutcome::new(
                StepResult::NotSent,
                Some(format!("{why}; nothing was run")),
                Some(r),
            );
        }
    };
    let Some(program) = program else {
        return CtlOutcome::new(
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
        .args(conn)
        .args(&filled)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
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
            return CtlOutcome::new(
                StepResult::CtlFailed,
                Some(format!("nv-stxctl did not start: {e}; nothing was run")),
                Some(r),
            );
        }
    };
    // read on their own threads; never joined after a kill (a grandchild may hold a pipe open)
    let out = child.stdout.take().map(|p| drain(p, MAX_STDOUT_BYTES));
    let err = child.stderr.take().map(|p| drain(p, MAX_STDERR_BYTES));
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
                return CtlOutcome::new(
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
                return CtlOutcome::new(
                    StepResult::CtlFailed,
                    Some(format!("nv-stxctl's wait failed: {e}")),
                    Some(r),
                );
            }
        }
    };
    stamp(&mut r);
    r.exit = status.code();
    let joined = |h: Option<std::thread::JoinHandle<Vec<u8>>>| {
        h.and_then(|h| h.join().ok()).unwrap_or_default()
    };
    let (stdout, stderr) = (joined(out), joined(err));
    let mut o = match &s.negative {
        Some(neg) => {
            let (result, detail, observed) =
                judge_negative(status.code(), expected, &neg.guard, &stderr);
            CtlOutcome {
                observed_guard: observed,
                ..CtlOutcome::new(result, detail, None)
            }
        }
        None => {
            let (result, detail) = judge(status.code(), expected);
            judge_output(result, detail, s, &stdout, &stdout_expect)
        }
    };
    o.report = Some(r);
    o
}

/// A positive step's stdout once its exit held (module docs): `expect.stdout` (already filled), then each `save`.
fn judge_output(
    result: StepResult,
    detail: Option<String>,
    s: &Step,
    stdout: &[u8],
    stdout_expect: &[String],
) -> CtlOutcome {
    if result != StepResult::AsExpected {
        return CtlOutcome::new(result, detail, None);
    }
    if let Some(k) = stdout_mismatch(stdout, stdout_expect) {
        return CtlOutcome::new(
            StepResult::Mismatch,
            Some(format!(
                "nv-stxctl's stdout holds no line for expect.stdout entry {} after the entries before it",
                k + 1
            )),
            None,
        );
    }
    let mut saves = Vec::new();
    for name in s.save.keys() {
        match stdout_token(stdout) {
            Some(v) => saves.push((name.clone(), v)),
            None => {
                return CtlOutcome::new(
                    StepResult::Mismatch,
                    Some(format!(
                        "save {name}: nv-stxctl's stdout is not one token of visible ASCII"
                    )),
                    None,
                );
            }
        }
    }
    CtlOutcome {
        saves,
        ..CtlOutcome::new(result, None, None)
    }
}

/// Judges a negative step (module docs): (result, detail, observed guard). The detail names exits and codes only.
pub fn judge_negative(
    code: Option<i32>,
    expected: i32,
    guard: &str,
    stderr: &[u8],
) -> (StepResult, Option<String>, Option<String>) {
    if code == Some(0) {
        return (
            StepResult::Mismatch,
            Some(format!(
                "nv-stxctl exited 0: the forbidden command was accepted, expected exit {expected} {guard}"
            )),
            Some(OBSERVED_ACCEPTED.to_owned()),
        );
    }
    let observed = stderr_guard(stderr);
    match code {
        None | Some(EXIT_USAGE | EXIT_UNSUPPORTED | EXIT_TRANSPORT) if code != Some(expected) => {
            let (result, detail) = judge(code, expected);
            (result, detail, observed)
        }
        Some(c) if observed.as_deref() == Some(guard) && c == expected => {
            (StepResult::AsExpected, None, observed)
        }
        Some(c) if observed.as_deref() == Some(guard) => (
            StepResult::Mismatch,
            Some(format!(
                "nv-stxctl exited {c} {guard}, expected exit {expected}"
            )),
            observed,
        ),
        c => (
            StepResult::GuardUnproven,
            Some(format!(
                "nv-stxctl exited {} refused by {}, not by the expected guard {guard}",
                c.map_or_else(|| "by a signal".to_owned(), |c| c.to_string()),
                observed.as_deref().unwrap_or("no error code")
            )),
            observed,
        ),
    }
}

fn is_zero(n: &usize) -> bool {
    *n == 0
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

    /// S2.19 slice 15 (iii): the S3 commands are the `grant` and `s3` rows of the allowlist, and every one of them is
    /// a `s3(...)` row of nv-stxctl's table (the oracle of
    /// `the_allowlist_is_node_cluster_and_s3_rows_of_the_nv_stxctl_table`); no node or cluster command is one.
    #[test]
    fn the_s3_commands_are_the_tables_s3_rows() {
        let rows = table_rows();
        let s3: Vec<&&[&str]> = ALLOWED.iter().filter(|w| is_s3_command(w)).collect();
        assert_eq!(s3.len(), 9, "the nine S3-served verbs of S2.19 slice 15");
        for w in ALLOWED {
            let ctors: Vec<&str> = rows
                .iter()
                .filter(|r| r.words == *w)
                .map(|r| r.ctor)
                .collect();
            assert_eq!(
                is_s3_command(w),
                ctors.iter().all(|c| *c == "s3"),
                "`{}`: {ctors:?}",
                w.join(" ")
            );
        }
    }

    /// The guard of a refusal line is its S3 `<Code>`, else its `x-nv-stx-error-code`; nothing else of stderr (a
    /// path, a host, free text) is ever taken, and a malformed or over-long code is none.
    #[test]
    fn the_stderr_guard_is_the_refusal_lines_code() {
        let g = |s: &str| stderr_guard(s.as_bytes());
        assert_eq!(
            g("nv-stxctl: grant create: HTTP 403, Code InvalidAccessKeyId\n").as_deref(),
            Some("InvalidAccessKeyId")
        );
        assert_eq!(
            g("nv-stxctl: identity-mappings set: HTTP 409, Code BucketAlreadyOwnedByYou, x-nv-stx-error-code AUZ_SID_IN_USE\n")
                .as_deref(),
            Some("BucketAlreadyOwnedByYou")
        );
        assert_eq!(
            g("nv-stxctl: folder-security put: HTTP 503, x-nv-stx-error-code IO_PUBLISH_CONFLICT\n").as_deref(),
            Some("IO_PUBLISH_CONFLICT")
        );
        for none in [
            "",
            "nv-stxctl: grant create: 10.0.0.1:443: no verified connection: refused\n",
            "nv-stxctl: grant create: HTTP 500\n",
            "Code NoSuchKey without the line's comma\n",
            &format!("x: HTTP 404, Code {}\n", "A".repeat(65)),
        ] {
            assert_eq!(g(none), None, "{none:?}");
        }
        assert_eq!(
            stderr_guard(b"x: HTTP 404, Code NoSuchKey\xff\n").as_deref(),
            Some("NoSuchKey")
        );
    }

    /// `expect.stdout` entries match line prefixes in order, each on a later line; `save` takes one visible token.
    #[test]
    fn stdout_prefixes_and_the_saved_token() {
        let out = b"principal:pr_1\tS-1-5-21-1001\t2026-11-22T00:00:00Z\t1\nprincipal:pr_2\tS-1-5-21-1002\tx\t1\n";
        let v = |p: &[&str]| p.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(stdout_mismatch(out, &[]), None);
        assert_eq!(
            stdout_mismatch(
                out,
                &v(&["principal:pr_1\tS-1-5-21-1001\t", "principal:pr_2\t"])
            ),
            None
        );
        // the wrong order, a value that is not a line's start, a second match of one line
        assert_eq!(
            stdout_mismatch(out, &v(&["principal:pr_2\t", "principal:pr_1\t"])),
            Some(1)
        );
        assert_eq!(stdout_mismatch(out, &v(&["S-1-5-21-1001"])), Some(0));
        assert_eq!(
            stdout_mismatch(out, &v(&["principal:pr_2", "principal:pr_2"])),
            Some(1)
        );
        assert_eq!(
            stdout_token(b"gt_0123456789abcdefghjkmnpqrs\n").as_deref(),
            Some("gt_0123456789abcdefghjkmnpqrs")
        );
        for bad in [&b""[..], b"\n", b"a b\n", b"a\tb\n", b"a\nb\n", b"\xff\n"] {
            assert_eq!(stdout_token(bad), None, "{bad:?}");
        }
        assert!(
            valid_stdout_prefix("a\tb") && !valid_stdout_prefix("a\nb") && !valid_stdout_prefix("")
        );
    }

    /// A negative step's judgement: exit 0 is the forbidden command accepted; the expected exit with the guard passes;
    /// the guard with another exit fails; another code or none is unproven; 2, 9, 13 and a signal keep `judge`'s.
    #[test]
    fn negative_exits_are_judged() {
        let line = b"nv-stxctl: grant revoke: HTTP 403, Code AccessDenied\n";
        let j = |code, err: &[u8]| judge_negative(code, 4, "AccessDenied", err);
        assert_eq!(
            j(Some(4), line),
            (
                StepResult::AsExpected,
                None,
                Some("AccessDenied".to_owned())
            )
        );
        let (r, _, o) = j(Some(0), b"");
        assert_eq!(
            (r, o.as_deref()),
            (StepResult::Mismatch, Some(OBSERVED_ACCEPTED))
        );
        assert_eq!(j(Some(5), line).0, StepResult::Mismatch);
        let (r, d, o) = j(
            Some(4),
            b"nv-stxctl: grant revoke: HTTP 403, Code InvalidAccessKeyId\n",
        );
        assert_eq!(
            (r, o.as_deref()),
            (StepResult::GuardUnproven, Some("InvalidAccessKeyId"))
        );
        assert!(
            d.unwrap()
                .contains("not by the expected guard AccessDenied")
        );
        assert_eq!(j(Some(4), b"").0, StepResult::GuardUnproven);
        assert_eq!(j(Some(2), line).0, StepResult::CtlFailed);
        assert_eq!(j(Some(9), line).0, StepResult::Unsupported);
        assert_eq!(j(Some(13), line).0, StepResult::NotReached);
        assert_eq!(j(None, line).0, StepResult::CtlFailed);
    }

    /// The connection an actor binds: the four S3 flags, in order, with the endpoint, SNI, CA and credentials file.
    #[test]
    fn an_actors_connection_is_the_four_s3_flags() {
        let c = connection(
            "127.0.0.1:443",
            "bed.s3.local",
            Path::new("/r/ca.pem"),
            Path::new("/r/creds-n"),
        );
        assert_eq!(
            c,
            [
                "--endpoint",
                "127.0.0.1:443",
                "--sni",
                "bed.s3.local",
                "--ca",
                "/r/ca.pem",
                "--credentials",
                "/r/creds-n"
            ]
        );
        // each is a target flag: a scenario can never write one itself
        for f in CONNECTION_FLAGS {
            assert!(TARGET_FLAGS.contains(&f), "{f}");
        }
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
