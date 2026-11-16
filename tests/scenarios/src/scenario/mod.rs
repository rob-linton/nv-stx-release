//! `scenario.toml` v1 and its driver (WP-D1-09 task 1; PDE §4 L85, §6 L129; per SEAM-01 §3.19-§3.20).
//!
//! A scenario lives at `tests/scenarios/<seam-code>/<scenario>/scenario.toml` (per SEAM-01 §3.19), for example
//! `tests/scenarios/s3/put-get-head-delete/scenario.toml` for SEAM-07 (code S3):
//!
//! ```toml
//! schema  = "nv-stx.scenario.v1"
//! code    = "s3"                       # the seam code, lower case: the parent directory's parent
//! name    = "put-get-head-delete"      # the parent directory
//! seed    = 20261109
//! purpose = "what the scenario shows"
//!
//! [health]
//! probes = ["s3-endpoint-reachable"]   # run before and after the steps
//!
//! [[step]]
//! op   = "put"                         # put | get | head | list | delete
//! key  = "scenarios/s3/object-1"       # for `list`, the prefix
//! size = 1048576                       # put only, and required there
//!
//! [[step]]
//! op     = "get"
//! key    = "scenarios/s3/object-1"
//! expect = { status = 200, body = "same-as-put" }
//! ```
//!
//! Every table refuses unknown fields; a missing or other `schema` is refused before anything else is read, so a later
//! version is never half-read as this one. [`Scenario::load`] also refuses a file whose `code` and `name` are not its
//! two directory names. Object bytes are a pure function of `seed` and `key` ([`object_index`]), so a GET is checked
//! against the PUT without keeping its body. `expect` is optional: the status defaults to the op's S3 success status
//! ([`Op::default_status`]).
//!
//! Optional, additive (WP-D3-01 task 3; a file without them parses and runs as before):
//!
//! ```toml
//! [[actor]]
//! name = "a"                           # a slug; each actor is bound to its own endpoint and credentials at run time
//!
//! [[step]]
//! actor = "a"                          # required on every step iff [[actor]] is declared
//! via   = "b"                          # the actor whose endpoint (address, SNI/Host, bucket) carries the request;
//!                                      # default the step's own actor; the credentials stay the step actor's
//! id    = "a-cross"                    # a slug, unique; the step's assertion ID (default `step-<n>-<op>`)
//! op    = "get"
//! key   = "k"
//! expect   = { status = 403 }          # a negative step needs an explicit status that is not 2xx
//! negative = { paired_positive = "a-own", pairing = "denied-vs-permitted-same-fixture",
//!              guard = "InvalidAccessKeyId",
//!              falsified_by = "known-invalid" }   # or "deliberate-omission"; the pair is an earlier positive step's id
//! ```
//!
//! With actors declared, an object's bytes are a function of `seed`, actor and key ([`object_index_for`]): the same key
//! put by two actors has different bytes, and `same-as-put` names the latest earlier put of that key by the same actor.
//!
//! Management steps, optional and additive (S2.9 part A): a step with `op = "mgmt"` sends one HTTPS request to a `/v1`
//! route of the management endpoint bound to its actor at run time, beside the S3 steps:
//!
//! ```toml
//! [[step]]
//! id              = "install"
//! op              = "mgmt"
//! method          = "POST"                 # GET | POST | PUT | PATCH | DELETE
//! path            = "/v1/tenants/{tenant}/plugin-installations"   # `/v1/...`; `{name}` is a placeholder
//! body            = { plugin = "{plugin}" }  # optional; a table, sent as JSON; its string values may hold placeholders
//! idempotency_key = "install-{plugin}"     # optional; sent as `Idempotency-Key`
//! if_match        = '"{version}"'          # optional; sent as `If-Match`
//! expect          = { status = 201, json = { "/plugin" = "{plugin}" } }
//! save            = { installation = "/id" }   # the answer's value at that JSON Pointer becomes `{installation}`
//! ```
//!
//! A `mgmt` step names `method`, `path` and `expect.status` (there is no default status), and never `key`, `size`,
//! `via` or `body = "same-as-put"`; the mgmt fields are refused on an S3 step. A placeholder is `{name}`, `name` 1-64
//! of `[a-z0-9_]`; a `{` always opens one. Its value comes from `--var name=value` or an earlier step's `save`; a value
//! filled into `path` is percent-encoded outside the URI unreserved characters. `expect` adds, for `mgmt` only, `code`
//! (the problem document's `code`), `pointer` (a JSON Pointer the problem's `field_errors[].pointer` must name) and
//! `json` (JSON Pointer -> the expected value, a string compared with a string there, or with the JSON text of a number
//! or boolean). A negative `mgmt` step's `guard` is the problem's `code`, and it names no `expect.code` and no `save`.
//!
//! Writer-lock and wait steps, optional and additive (S5.12; SEAM-06 §3.7, the S3 extension operations 58-62):
//!
//! ```toml
//! [[step]]
//! actor            = "a"
//! id               = "a-acquire"
//! op               = "lock"
//! lock             = "acquire"             # acquire | heartbeat | release | reconcile | break
//! key              = "k"                   # POST /{bucket}/{key}?x-nv-stx-lock-<lock>
//! lock_token       = "{a_token}"           # optional; the signed `x-nv-stx-lock-token`
//! expected_counter = "{a_counter}"         # optional; the signed `x-nv-stx-lock-expected-counter`
//! reason           = "operator break"      # optional; the signed `x-nv-stx-lock-reason`
//! save             = { a_token = "LockToken", a_counter = "FencingCounter" }   # <WriterLockResult> element names
//!
//! [[step]]
//! op = "wait"
//! ms = 61000                               # 1..=600000; sends nothing and asserts nothing
//! ```
//!
//! A `lock` step names `lock` and `key`; its status defaults to 200. `lock_token`, `expected_counter` and `reason` are
//! 1 or more printable ASCII bytes with placeholders (the `mgmt` rules), each sent as its signed `x-nv-stx-lock-*`
//! header; whether the operation accepts the header is the server's to judge, so a scenario may send one to show its
//! refusal. `lock_token` is also allowed on `put` (the whole PutObject's token); the other lock fields are refused on
//! every op but `lock`. A `lock` step's `save` maps a placeholder to an element of the answer's `<WriterLockResult>`
//! (1-64 of `[A-Za-z0-9]`, a letter first), read from a 2xx answer only; a negative `lock` step saves nothing. A `wait`
//! step names `ms` and may name its `actor` (whose pause it is), and nothing else; it is neither an assertion nor a
//! request, and needs no `actor` when `[[actor]]` is declared. A negative `put` wrote nothing, so `same-as-put` never
//! names one.
//!
//! `expect.retry_after = true | false`, optional on every S3 step (`lock` and `put` included) and refused on `mgmt`:
//! the answer must carry a `Retry-After` header (`true`) or none (`false`). It tells two refusals with the same status
//! and `<Code>` apart where the renderer sends `Retry-After` for one kind only.
//!
//! [`run`] executes a scenario against a real S3 endpoint and builds its `nv-stx.evidence.run.v1` record.

pub mod run;

use serde::Deserialize;
use std::collections::BTreeMap;

/// The `schema` of a v1 scenario.
pub const SCENARIO_V1: &str = "nv-stx.scenario.v1";
/// The longest key a step may name (the S3 key limit, SEAM-07 §3.24).
pub const MAX_KEY_BYTES: usize = 1024;
/// The largest single PUT a step may ask for (5 GiB, the S3 single-PUT limit).
pub const MAX_PUT_BYTES: u64 = 5 << 30;

/// A parsed, checked scenario.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    /// Always [`SCENARIO_V1`].
    pub schema: String,
    /// The code of the seam the scenario exercises, lower case (`s3` for SEAM-07), 1-8 of `[a-z0-9]`; the scenario's
    /// directory sits under `tests/scenarios/<code>/`.
    pub code: String,
    /// The scenario's name within its seam directory, `[a-z0-9-]+`; its directory's name.
    pub name: String,
    /// Seeds the object bytes ([`object_index`]).
    pub seed: u64,
    /// What the scenario shows, in one sentence.
    pub purpose: String,
    /// The probes run before and after the steps.
    pub health: Health,
    /// `[[actor]]`: the parties the steps act as; empty means one implicit actor on the single endpoint.
    #[serde(default, rename = "actor")]
    pub actors: Vec<Actor>,
    /// The steps, run in order.
    #[serde(rename = "step")]
    pub steps: Vec<Step>,
}

/// `[[actor]]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Actor {
    /// A slug (`[a-z0-9-]`, 1-64), unique among the actors.
    pub name: String,
}

/// `[health]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Health {
    /// Run before the first step and after the last; at least one.
    pub probes: Vec<Probe>,
}

/// A health probe (closed vocabulary).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Probe {
    /// A TCP connect and a verified TLS handshake with the endpoint ([`run::S3EndpointReachable`]).
    S3EndpointReachable,
}

/// A step's operation: an S3 operation, `lock` (an S3 writer-lock extension operation), `mgmt` (one management-API
/// request), or `wait` (a pause).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Op {
    Put,
    Get,
    Head,
    List,
    Delete,
    Mgmt,
    Lock,
    Wait,
}

impl Op {
    /// The status a step expects when its `expect` names none: the operation's S3 success status. `mgmt` has none
    /// (0): a `mgmt` step must name its `expect.status`; `wait` sends nothing (0).
    pub fn default_status(self) -> u16 {
        match self {
            Op::Delete => 204,
            Op::Put | Op::Get | Op::Head | Op::List | Op::Lock => 200,
            Op::Mgmt | Op::Wait => 0,
        }
    }

    /// The lower-case name, as written in `scenario.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Op::Put => "put",
            Op::Get => "get",
            Op::Head => "head",
            Op::List => "list",
            Op::Delete => "delete",
            Op::Mgmt => "mgmt",
            Op::Lock => "lock",
            Op::Wait => "wait",
        }
    }
}

/// A `lock` step's writer-lock operation (SEAM-06 §3.7; S3 operations 58-62).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LockAction {
    Acquire,
    Heartbeat,
    Release,
    Reconcile,
    Break,
}

impl LockAction {
    /// The lower-case name, as written in `scenario.toml`.
    pub fn as_str(self) -> &'static str {
        match self {
            LockAction::Acquire => "acquire",
            LockAction::Heartbeat => "heartbeat",
            LockAction::Release => "release",
            LockAction::Reconcile => "reconcile",
            LockAction::Break => "break",
        }
    }

    /// The request's query, a bare parameter: `POST /{bucket}/{key}?x-nv-stx-lock-<action>`.
    pub fn query(self) -> &'static str {
        match self {
            LockAction::Acquire => "x-nv-stx-lock-acquire",
            LockAction::Heartbeat => "x-nv-stx-lock-heartbeat",
            LockAction::Release => "x-nv-stx-lock-release",
            LockAction::Reconcile => "x-nv-stx-lock-reconcile",
            LockAction::Break => "x-nv-stx-lock-break",
        }
    }
}

/// The longest `wait` a step may ask for (10 minutes).
pub const MAX_WAIT_MS: u64 = 600_000;

/// The signed header each lock field is sent as: (field, header).
pub const LOCK_HEADERS: [(&str, &str); 3] = [
    ("lock_token", "x-nv-stx-lock-token"),
    ("expected_counter", "x-nv-stx-lock-expected-counter"),
    ("reason", "x-nv-stx-lock-reason"),
];

/// A `mgmt` step's HTTP method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Method {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl Method {
    /// The method token, as sent.
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
            Method::Put => "PUT",
            Method::Patch => "PATCH",
            Method::Delete => "DELETE",
        }
    }
}

/// `[[step]]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub op: Op,
    /// The object key; for `list`, the prefix. Required on an S3 step, refused on `mgmt`.
    #[serde(default)]
    pub key: Option<String>,
    /// The object size in bytes; `put` only, and required there.
    pub size: Option<u64>,
    pub expect: Option<Expect>,
    /// The declared actor this step acts as (its credentials); required iff `[[actor]]` is declared.
    #[serde(default)]
    pub actor: Option<String>,
    /// The declared actor whose endpoint carries the request; absent means the step's own actor.
    #[serde(default)]
    pub via: Option<String>,
    /// The step's ID (a slug, unique), used as its assertion ID and by a negative step's `paired_positive`.
    #[serde(default)]
    pub id: Option<String>,
    /// Makes the step a negative assertion: the request must be refused by `guard`.
    #[serde(default)]
    pub negative: Option<Negative>,
    /// `mgmt` only, and required there: the HTTP method.
    #[serde(default)]
    pub method: Option<Method>,
    /// `mgmt` only, and required there: the route, `/v1/...`, with placeholders.
    #[serde(default)]
    pub path: Option<String>,
    /// `mgmt` only: the request's JSON body, a table whose string values may hold placeholders.
    #[serde(default)]
    pub body: Option<serde_json::Value>,
    /// `mgmt` only: the `Idempotency-Key` header, with placeholders.
    #[serde(default)]
    pub idempotency_key: Option<String>,
    /// `mgmt` only: the `If-Match` header, with placeholders.
    #[serde(default)]
    pub if_match: Option<String>,
    /// `mgmt` and `lock` only: placeholder name -> the JSON Pointer (`mgmt`) or the `<WriterLockResult>` element name
    /// (`lock`) of the answer's value it takes, for later steps.
    #[serde(default)]
    pub save: BTreeMap<String, String>,
    /// `lock` only, and required there: the writer-lock operation.
    #[serde(default)]
    pub lock: Option<LockAction>,
    /// `lock` and `put` only: the signed `x-nv-stx-lock-token` header, with placeholders.
    #[serde(default)]
    pub lock_token: Option<String>,
    /// `lock` only: the signed `x-nv-stx-lock-expected-counter` header, with placeholders.
    #[serde(default)]
    pub expected_counter: Option<String>,
    /// `lock` only: the signed `x-nv-stx-lock-reason` header, with placeholders.
    #[serde(default)]
    pub reason: Option<String>,
    /// `wait` only, and required there: the pause in milliseconds, 1..=[`MAX_WAIT_MS`].
    #[serde(default)]
    pub ms: Option<u64>,
}

/// A negative step's assertion (`nv_stx_testkit::evidence` negative `AssertionRecord`, SEAM-01 INV-WS-25).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Negative {
    /// The `id` of an earlier positive step on the same fixture.
    pub paired_positive: String,
    pub pairing: NegativePairing,
    /// The S3 error `<Code>` (or `x-nv-stx-error-code`) that must refuse the request; on a `mgmt` step, the problem
    /// document's `code`.
    pub guard: String,
    pub falsified_by: NegativeFalsification,
}

/// How a negative step pairs with its positive (the testkit's pairings a scenario run can carry).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NegativePairing {
    DeniedVsPermittedSameFixture,
}

/// How a negative step is shown able to fail (never by disabling production security).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NegativeFalsification {
    KnownInvalid,
    DeliberateOmission,
}

/// A step's expected result.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expect {
    /// The HTTP status; absent means [`Op::default_status`] (a `mgmt` step must name it).
    pub status: Option<u16>,
    /// The body; `get` only.
    pub body: Option<BodyExpect>,
    /// `mgmt` only: the problem document's `code`.
    #[serde(default)]
    pub code: Option<String>,
    /// `mgmt` only: a JSON Pointer the problem document's `field_errors[].pointer` must name.
    #[serde(default)]
    pub pointer: Option<String>,
    /// `mgmt` only: JSON Pointer -> the value the answer holds there (with placeholders).
    #[serde(default)]
    pub json: BTreeMap<String, String>,
    /// S3 steps only: the answer carries a `Retry-After` header (`true`) or none (`false`); absent, not checked.
    #[serde(default)]
    pub retry_after: Option<bool>,
}

/// What a GET's body must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BodyExpect {
    /// Exactly the bytes the latest earlier `put` of the same key wrote (length and SHA-256).
    SameAsPut,
}

impl Step {
    /// The status this step expects.
    pub fn expected_status(&self) -> u16 {
        self.expect
            .as_ref()
            .and_then(|e| e.status)
            .unwrap_or_else(|| self.op.default_status())
    }

    /// The body this step expects, if any.
    pub fn expected_body(&self) -> Option<BodyExpect> {
        self.expect.as_ref().and_then(|e| e.body)
    }

    /// The actor whose endpoint carries this step's request: `via`, else the step's own actor.
    pub fn endpoint_actor(&self) -> Option<&str> {
        self.via.as_deref().or(self.actor.as_deref())
    }

    /// The lock fields this step sets: (field, signed header, template), in [`LOCK_HEADERS`] order.
    pub fn lock_fields(&self) -> impl Iterator<Item = (&'static str, &'static str, &str)> {
        LOCK_HEADERS
            .iter()
            .zip([&self.lock_token, &self.expected_counter, &self.reason])
            .filter_map(|(&(field, header), v)| v.as_deref().map(|t| (field, header, t)))
    }

    /// This step's assertion ID: its `id`, else `step-<n>-<op>` for the 1-based step `n`.
    pub fn assertion_id(&self, n: usize) -> String {
        self.id
            .clone()
            .unwrap_or_else(|| format!("step-{n}-{}", self.op.as_str()))
    }
}

/// The generator index of `key`'s bytes: the first 8 bytes of SHA-256(`key`), little-endian. With the scenario seed
/// it selects the object's bytes in [`crate::s3load::data`], so the same seed and key always give the same bytes.
pub fn object_index(key: &str) -> u64 {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, key.as_bytes());
    let mut w = [0u8; 8];
    w.copy_from_slice(&d.as_ref()[..8]);
    u64::from_le_bytes(w)
}

/// The generator index of the object `actor` puts at `key`: [`object_index`] of `actor` NUL `key`, so the same key in
/// two actors' namespaces has different bytes; without an actor (no `[[actor]]` declared), [`object_index`]`(key)`.
pub fn object_index_for(actor: Option<&str>, key: &str) -> u64 {
    match actor {
        None => object_index(key),
        Some(a) => object_index(&format!("{a}\0{key}")),
    }
}

fn is_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A key the driver can put into a request line and a signature unchanged: URI-unreserved characters and `/`, no
/// leading `/` and no `.` or `..` segment (a server must never be asked to normalise a key, SEAM-07 INV-S3-02).
pub fn valid_key(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= MAX_KEY_BYTES
        && !k.starts_with('/')
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~/".contains(&b))
        && !k.split('/').any(|seg| seg == "." || seg == "..")
}

/// A placeholder's name: 1-64 of `[a-z0-9_]`.
pub fn valid_var_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A JSON Pointer a step may name: a leading `/` (the whole document is never named), at most 1024 bytes.
fn valid_pointer(p: &str) -> bool {
    p.starts_with('/') && p.len() <= 1024
}

/// An XML element name a `lock` step may save: 1-64 of `[A-Za-z0-9]`, a letter first.
pub fn valid_element(s: &str) -> bool {
    s.len() <= 64
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// A header value a lock field may hold, before or after its placeholders are filled: 1 or more printable ASCII
/// bytes (0x20..=0x7E).
pub fn valid_header_text(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// An error code a step may expect: 1-64 of `[A-Za-z0-9_]`, not [`nv_stx_testkit::evidence::OBSERVED_ACCEPTED`].
fn valid_code(c: &str) -> bool {
    !c.is_empty()
        && c.len() <= 64
        && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && c != nv_stx_testkit::evidence::OBSERVED_ACCEPTED
}

/// `template` with each `{name}` replaced by `value(name)`.
///
/// # Errors
/// A `}` that closes nothing, an unclosed `{`, a name that is not [`valid_var_name`], or a name `value` has no value
/// for. The message names the placeholder, never a value.
pub fn fill(template: &str, value: impl Fn(&str) -> Option<String>) -> Result<String, String> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(at) = rest.find(['{', '}']) {
        out.push_str(&rest[..at]);
        if rest.as_bytes()[at] == b'}' {
            return Err("a `}` closes no placeholder".to_owned());
        }
        let after = &rest[at + 1..];
        let close = after.find('}').ok_or("a `{` opens no closed placeholder")?;
        let name = &after[..close];
        if !valid_var_name(name) {
            return Err(format!("placeholder `{{{name}}}` is not 1-64 of [a-z0-9_]"));
        }
        out.push_str(&value(name).ok_or_else(|| format!("placeholder `{{{name}}}` has no value"))?);
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// `v` with [`fill`] applied to every string value inside it (object keys are kept as written).
///
/// # Errors
/// The first [`fill`] error.
pub fn fill_json(
    v: &serde_json::Value,
    value: &impl Fn(&str) -> Option<String>,
) -> Result<serde_json::Value, String> {
    use serde_json::Value;
    Ok(match v {
        Value::String(s) => Value::String(fill(s, value)?),
        Value::Array(a) => Value::Array(
            a.iter()
                .map(|x| fill_json(x, value))
                .collect::<Result<_, _>>()?,
        ),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, x)| Ok((k.clone(), fill_json(x, value)?)))
                .collect::<Result<_, String>>()?,
        ),
        other => other.clone(),
    })
}

impl Scenario {
    /// Parses and checks a `scenario.toml`. The `schema` is checked first: a missing or other one is refused before
    /// any other field is read.
    pub fn parse(text: &str) -> Result<Scenario, String> {
        let table: toml::Table = toml::from_str(text).map_err(|e| format!("not TOML: {e}"))?;
        match table.get("schema") {
            None => {
                return Err(format!(
                    "no `schema`: a v1 scenario says `schema = \"{SCENARIO_V1}\"`"
                ));
            }
            Some(toml::Value::String(s)) if s == SCENARIO_V1 => {}
            Some(toml::Value::String(s)) => {
                return Err(format!("schema \"{s}\" is not \"{SCENARIO_V1}\""));
            }
            Some(other) => {
                return Err(format!(
                    "schema is a {}, not \"{SCENARIO_V1}\"",
                    other.type_str()
                ));
            }
        }
        let sc: Scenario = toml::Value::Table(table)
            .try_into()
            .map_err(|e| format!("not a valid {SCENARIO_V1}: {e}"))?;
        let errors = sc.errors();
        if errors.is_empty() {
            Ok(sc)
        } else {
            Err(errors.join("; "))
        }
    }

    /// Reads and parses a `scenario.toml` file, and checks its place in the layout: the file is named
    /// `scenario.toml`, its directory is `name` and that directory's parent is `code` (per SEAM-01 §3.19).
    pub fn load(path: &std::path::Path) -> Result<Scenario, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let sc = Scenario::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        sc.check_location(path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(sc)
    }

    /// Refuses a path that is not `<code>/<name>/scenario.toml` for this scenario.
    pub fn check_location(&self, path: &std::path::Path) -> Result<(), String> {
        let file = path.file_name().and_then(|f| f.to_str());
        if file != Some("scenario.toml") {
            return Err("the file is not named scenario.toml".to_owned());
        }
        let dir_name = |p: Option<&std::path::Path>| {
            p.and_then(|d| d.file_name())
                .and_then(|n| n.to_str())
                .map(str::to_owned)
                .unwrap_or_default()
        };
        let scenario_dir = path.parent();
        let name_dir = dir_name(scenario_dir);
        let code_dir = dir_name(scenario_dir.and_then(|d| d.parent()));
        if name_dir != self.name {
            return Err(format!(
                "name `{}` is not its directory `{name_dir}` (layout <seam-code>/<scenario>/scenario.toml)",
                self.name
            ));
        }
        if code_dir != self.code {
            return Err(format!(
                "code `{}` is not its seam directory `{code_dir}` (layout <seam-code>/<scenario>/scenario.toml)",
                self.code
            ));
        }
        Ok(())
    }

    /// The rules serde cannot express.
    fn errors(&self) -> Vec<String> {
        let mut e = Vec::new();
        if self.code.is_empty()
            || self.code.len() > 8
            || !self
                .code
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            e.push(format!(
                "code `{}` is not a seam code: 1-8 of [a-z0-9], the seam's code in lower case",
                self.code
            ));
        }
        if !is_slug(&self.name) {
            e.push(format!("name `{}` is not 1-64 of [a-z0-9-]", self.name));
        }
        if self.purpose.trim().is_empty() {
            e.push("purpose is empty".to_owned());
        }
        if self.health.probes.is_empty() {
            e.push(
                "[health] probes is empty: a run without a probe is NO DATA (per SEAM-01 §3.20)"
                    .to_owned(),
            );
        }
        if self.steps.is_empty() {
            e.push("no [[step]]".to_owned());
        }
        let mut actor_names = std::collections::BTreeSet::new();
        for a in &self.actors {
            if !is_slug(&a.name) {
                e.push(format!("actor `{}` is not 1-64 of [a-z0-9-]", a.name));
            }
            if !actor_names.insert(a.name.as_str()) {
                e.push(format!("actor `{}` is declared twice", a.name));
            }
        }
        let mut ids = std::collections::BTreeSet::new();
        for (i, s) in self.steps.iter().enumerate() {
            let n = i + 1;
            for (field, v) in [("actor", &s.actor), ("via", &s.via)] {
                match v {
                    Some(a) if self.actors.is_empty() => e.push(format!(
                        "step {n}: `{field}` names `{a}` but no [[actor]] is declared"
                    )),
                    Some(a) if !actor_names.contains(a.as_str()) => e.push(format!(
                        "step {n}: {field} `{a}` is not a declared [[actor]]"
                    )),
                    _ => {}
                }
            }
            if s.op == Op::Wait {
                wait_errors(n, s, &mut e);
                continue;
            }
            if !self.actors.is_empty() && s.actor.is_none() {
                e.push(format!(
                    "step {n}: [[actor]] is declared, so the step names its `actor`"
                ));
            }
            if s.ms.is_some() {
                e.push(format!(
                    "step {n}: `ms` is for wait only, not {}",
                    s.op.as_str()
                ));
            }
            if let Some(id) = &s.id {
                // `step-` is the default assertion ID's form: an explicit one could collide with another step's
                if !is_slug(id) || id.starts_with("step-") {
                    e.push(format!(
                        "step {n}: id `{id}` is not 1-64 of [a-z0-9-] or starts with `step-`"
                    ));
                }
                if !ids.insert(id.as_str()) {
                    e.push(format!("step {n}: id `{id}` is used twice"));
                }
            }
            if let Some(neg) = &s.negative {
                match s.expect.as_ref().and_then(|x| x.status) {
                    Some(st) if !(200..300).contains(&st) => {}
                    _ => e.push(format!(
                        "step {n}: a negative step needs an explicit expect.status that is not 2xx"
                    )),
                }
                if s.expected_body().is_some() {
                    e.push(format!("step {n}: a negative step expects no body"));
                }
                if !valid_code(&neg.guard) {
                    e.push(format!(
                        "step {n}: guard `{}` is not an error code (1-64 of [A-Za-z0-9_], not {})",
                        neg.guard,
                        nv_stx_testkit::evidence::OBSERVED_ACCEPTED
                    ));
                }
                match self.steps[..i]
                    .iter()
                    .find(|p| p.id.as_deref() == Some(neg.paired_positive.as_str()))
                {
                    None => e.push(format!(
                        "step {n}: paired_positive `{}` is no earlier step's id",
                        neg.paired_positive
                    )),
                    Some(p) if p.negative.is_some() => e.push(format!(
                        "step {n}: paired_positive `{}` is a negative step, not a positive one",
                        neg.paired_positive
                    )),
                    Some(_) => {}
                }
            }
            if s.op == Op::Lock {
                lock_errors(n, s, &mut e);
            } else {
                if s.lock.is_some() {
                    e.push(format!(
                        "step {n}: `lock` is for lock steps only, not {}",
                        s.op.as_str()
                    ));
                }
                for (field, _, t) in s.lock_fields() {
                    if field == "lock_token" && s.op == Op::Put {
                        header_template(n, field, t, &mut e);
                    } else if field == "lock_token" {
                        e.push(format!(
                            "step {n}: `lock_token` is for lock and put steps only, not {}",
                            s.op.as_str()
                        ));
                    } else {
                        e.push(format!(
                            "step {n}: `{field}` is for lock steps only, not {}",
                            s.op.as_str()
                        ));
                    }
                }
            }
            if s.op == Op::Mgmt {
                mgmt_errors(n, s, &mut e);
            } else {
                let expect = s.expect.as_ref();
                for (field, set) in [
                    ("method", s.method.is_some()),
                    ("path", s.path.is_some()),
                    ("body", s.body.is_some()),
                    ("idempotency_key", s.idempotency_key.is_some()),
                    ("if_match", s.if_match.is_some()),
                    // a lock step saves from its <WriterLockResult> (`lock_errors`)
                    ("save", !s.save.is_empty() && s.op != Op::Lock),
                    ("expect.code", expect.is_some_and(|x| x.code.is_some())),
                    (
                        "expect.pointer",
                        expect.is_some_and(|x| x.pointer.is_some()),
                    ),
                    ("expect.json", expect.is_some_and(|x| !x.json.is_empty())),
                ] {
                    if set {
                        e.push(format!(
                            "step {n}: `{field}` is for mgmt steps only, not {}",
                            s.op.as_str()
                        ));
                    }
                }
                match &s.key {
                    None => e.push(format!("step {n}: a {} needs `key`", s.op.as_str())),
                    Some(k) if !valid_key(k) => e.push(format!(
                        "step {n}: key `{k}` is not 1-{MAX_KEY_BYTES} bytes of [A-Za-z0-9-._~/] without a leading `/` \
                         or a `.`/`..` segment"
                    )),
                    Some(_) => {}
                }
            }
            match (s.op, s.size) {
                (Op::Put, None) => e.push(format!("step {n}: a put needs `size`")),
                (Op::Put, Some(z)) if z > MAX_PUT_BYTES => e.push(format!(
                    "step {n}: size {z} exceeds the {MAX_PUT_BYTES}-byte single PUT"
                )),
                (Op::Put, Some(_)) | (_, None) => {}
                (op, Some(_)) => e.push(format!(
                    "step {n}: `size` is for put only, not {}",
                    op.as_str()
                )),
            }
            if let Some(st) = s.expect.as_ref().and_then(|x| x.status)
                && !(100..=599).contains(&st)
            {
                e.push(format!(
                    "step {n}: expect.status {st} is not an HTTP status"
                ));
            }
            if s.expected_body() == Some(BodyExpect::SameAsPut) {
                let key = s.key.as_deref().unwrap_or_default();
                if s.op != Op::Get {
                    e.push(format!("step {n}: body = \"same-as-put\" is for get only"));
                } else if self.put_size_before(i, key).is_none() {
                    e.push(format!(
                        "step {n}: body = \"same-as-put\" but no earlier put of `{key}`"
                    ));
                }
            }
        }
        e
    }

    /// The size of the latest put of `key` before step index `i` (0-based) by step `i`'s actor (with no `[[actor]]`
    /// declared, every step's actor is the same implicit one). A negative put is skipped: it must be refused, so it
    /// wrote nothing (and a run whose negative put was accepted stops there).
    pub fn put_size_before(&self, i: usize, key: &str) -> Option<u64> {
        let actor = self.steps.get(i).and_then(|s| s.actor.as_deref());
        self.steps[..i.min(self.steps.len())]
            .iter()
            .rev()
            .find(|s| {
                s.op == Op::Put
                    && s.negative.is_none()
                    && s.key.as_deref() == Some(key)
                    && s.actor.as_deref() == actor
            })
            .and_then(|s| s.size)
    }
}

/// A lock field's template (step `n`, 1-based): printable ASCII with a valid placeholder syntax; its value only exists
/// at run time.
fn header_template(n: usize, field: &str, t: &str, e: &mut Vec<String>) {
    if !valid_header_text(t) {
        e.push(format!(
            "step {n}: {field} is not 1 or more printable ASCII"
        ));
    }
    if let Err(why) = fill(t, |_| Some(String::new())) {
        e.push(format!("step {n}: {field}: {why}"));
    }
}

/// The rules of a `lock` step (step `n`, 1-based) serde cannot express; its key and the mgmt-only fields are checked
/// with the S3 steps'.
fn lock_errors(n: usize, s: &Step, e: &mut Vec<String>) {
    if s.lock.is_none() {
        e.push(format!("step {n}: a lock step needs `lock`"));
    }
    for (field, _, t) in s.lock_fields() {
        header_template(n, field, t, e);
    }
    for (var, elem) in &s.save {
        if !valid_var_name(var) {
            e.push(format!(
                "step {n}: save `{var}` is not a placeholder name (1-64 of [a-z0-9_])"
            ));
        }
        if !valid_element(elem) {
            e.push(format!(
                "step {n}: save {var}: `{elem}` is not an XML element name (1-64 of [A-Za-z0-9], a letter first)"
            ));
        }
    }
    if s.negative.is_some() && !s.save.is_empty() {
        e.push(format!("step {n}: a negative step saves nothing"));
    } else if !s.save.is_empty() && !(200..300).contains(&s.expected_status()) {
        e.push(format!(
            "step {n}: a lock step saves from a 2xx <WriterLockResult> only, not a {} answer",
            s.expected_status()
        ));
    }
}

/// The rules of a `wait` step (step `n`, 1-based): `ms`, an optional `actor`, nothing else.
fn wait_errors(n: usize, s: &Step, e: &mut Vec<String>) {
    match s.ms {
        None => e.push(format!("step {n}: a wait needs `ms`")),
        Some(ms) if !(1..=MAX_WAIT_MS).contains(&ms) => {
            e.push(format!("step {n}: ms {ms} is not 1..={MAX_WAIT_MS}"))
        }
        Some(_) => {}
    }
    for (field, set) in [
        ("key", s.key.is_some()),
        ("size", s.size.is_some()),
        ("expect", s.expect.is_some()),
        ("via", s.via.is_some()),
        ("id", s.id.is_some()),
        ("negative", s.negative.is_some()),
        ("method", s.method.is_some()),
        ("path", s.path.is_some()),
        ("body", s.body.is_some()),
        ("idempotency_key", s.idempotency_key.is_some()),
        ("if_match", s.if_match.is_some()),
        ("save", !s.save.is_empty()),
        ("lock", s.lock.is_some()),
        ("lock_token", s.lock_token.is_some()),
        ("expected_counter", s.expected_counter.is_some()),
        ("reason", s.reason.is_some()),
    ] {
        if set {
            e.push(format!(
                "step {n}: `{field}` is not for a wait (a wait names `ms` and its `actor` only)"
            ));
        }
    }
}

/// The rules of a `mgmt` step (step `n`, 1-based) serde cannot express.
fn mgmt_errors(n: usize, s: &Step, e: &mut Vec<String>) {
    // a placeholder's syntax is checked here; its value only exists at run time
    let template = |field: &str, t: &str, e: &mut Vec<String>| {
        if let Err(why) = fill(t, |_| Some(String::new())) {
            e.push(format!("step {n}: {field}: {why}"));
        }
    };
    for (field, set) in [("key", s.key.is_some()), ("via", s.via.is_some())] {
        if set {
            e.push(format!("step {n}: `{field}` is for S3 steps, not mgmt"));
        }
    }
    if s.method.is_none() {
        e.push(format!("step {n}: a mgmt step needs `method`"));
    }
    match &s.path {
        None => e.push(format!("step {n}: a mgmt step needs `path`")),
        Some(p) if !p.starts_with("/v1/") || !p.bytes().all(|b| (0x21..=0x7e).contains(&b)) => e
            .push(format!(
                "step {n}: path `{p}` is not a `/v1/` route of visible ASCII"
            )),
        Some(p) => template("path", p, e),
    }
    match &s.body {
        None => {}
        Some(b @ serde_json::Value::Object(_)) => {
            if let Err(why) = fill_json(b, &|_| Some(String::new())) {
                e.push(format!("step {n}: body: {why}"));
            }
        }
        Some(_) => e.push(format!("step {n}: `body` is not a table")),
    }
    for (field, v) in [
        ("idempotency_key", &s.idempotency_key),
        ("if_match", &s.if_match),
    ] {
        if let Some(v) = v {
            if v.is_empty() || !v.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
                e.push(format!("step {n}: {field} is not 1 or more visible ASCII"));
            }
            template(field, v, e);
        }
    }
    for (var, p) in &s.save {
        if !valid_var_name(var) {
            e.push(format!(
                "step {n}: save `{var}` is not a placeholder name (1-64 of [a-z0-9_])"
            ));
        }
        if !valid_pointer(p) {
            e.push(format!(
                "step {n}: save {var}: `{p}` is not a JSON Pointer with a leading `/`"
            ));
        }
    }
    if s.negative.is_some() && !s.save.is_empty() {
        e.push(format!("step {n}: a negative step saves nothing"));
    }
    let Some(x) = &s.expect else {
        e.push(format!(
            "step {n}: a mgmt step needs an explicit expect.status"
        ));
        return;
    };
    if x.status.is_none() {
        e.push(format!(
            "step {n}: a mgmt step needs an explicit expect.status"
        ));
    }
    if let Some(c) = &x.code {
        if s.negative.is_some() {
            e.push(format!(
                "step {n}: a negative step's code is its guard, not expect.code"
            ));
        }
        if !valid_code(c) {
            e.push(format!(
                "step {n}: expect.code `{c}` is not an error code (1-64 of [A-Za-z0-9_])"
            ));
        }
    }
    if x.retry_after.is_some() {
        e.push(format!(
            "step {n}: `expect.retry_after` is for S3 steps, not mgmt"
        ));
    }
    if let Some(p) = &x.pointer
        && !valid_pointer(p)
    {
        e.push(format!(
            "step {n}: expect.pointer `{p}` is not a JSON Pointer with a leading `/`"
        ));
    }
    for (p, v) in &x.json {
        if !valid_pointer(p) {
            e.push(format!(
                "step {n}: expect.json `{p}` is not a JSON Pointer with a leading `/`"
            ));
        }
        template("expect.json", v, e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = r#"
schema  = "nv-stx.scenario.v1"
code    = "lk"
name    = "t"
seed    = 1
purpose = "p"

[health]
probes = ["s3-endpoint-reachable"]
"#;

    fn parse(steps: &str) -> Result<Scenario, String> {
        Scenario::parse(&format!("{HEAD}\n{steps}"))
    }

    fn refused(steps: &str, want: &str) {
        let e = parse(steps).unwrap_err();
        assert!(e.contains(want), "`{want}` not in: {e}");
    }

    const ACQUIRE: &str = r#"
[[step]]
id   = "acq"
op   = "lock"
lock = "acquire"
key  = "k"
save = { tok = "LockToken", ctr = "FencingCounter" }
"#;

    /// The lock fields, `wait` and a put's token parse; a lock step's status defaults to 200, a wait's to none.
    #[test]
    fn lock_wait_and_put_token_parse() {
        let sc = parse(&format!(
            r#"{ACQUIRE}
[[step]]
op               = "lock"
lock             = "break"
key              = "k"
expected_counter = "{{ctr}}"
reason           = "operator break"
expect           = {{ status = 409 }}
negative         = {{ paired_positive = "acq", pairing = "denied-vs-permitted-same-fixture", guard = "OperationAborted", falsified_by = "known-invalid" }}

[[step]]
op = "wait"
ms = 61000

[[step]]
op         = "put"
key        = "k"
size       = 10
lock_token = "{{tok}}"
"#
        ))
        .unwrap();
        let s = &sc.steps;
        assert_eq!((s[0].op, s[0].lock), (Op::Lock, Some(LockAction::Acquire)));
        assert_eq!(s[0].expected_status(), 200);
        assert_eq!(s[0].save.get("tok").map(String::as_str), Some("LockToken"));
        assert_eq!(
            s[1].lock.map(LockAction::query),
            Some("x-nv-stx-lock-break")
        );
        let fields: Vec<_> = s[1].lock_fields().collect();
        assert_eq!(
            fields,
            [
                (
                    "expected_counter",
                    "x-nv-stx-lock-expected-counter",
                    "{ctr}"
                ),
                ("reason", "x-nv-stx-lock-reason", "operator break")
            ]
        );
        assert_eq!(
            (s[2].op, s[2].ms, s[2].expected_status()),
            (Op::Wait, Some(61000), 0)
        );
        assert_eq!(
            s[3].lock_fields().collect::<Vec<_>>(),
            [("lock_token", "x-nv-stx-lock-token", "{tok}")]
        );
        for (a, q) in [
            (LockAction::Acquire, "x-nv-stx-lock-acquire"),
            (LockAction::Heartbeat, "x-nv-stx-lock-heartbeat"),
            (LockAction::Release, "x-nv-stx-lock-release"),
            (LockAction::Reconcile, "x-nv-stx-lock-reconcile"),
        ] {
            assert_eq!(a.query(), q);
        }
    }

    /// DENY: lock fields on get, list and mgmt are refused, `lock_token` everywhere but lock and put; PRESERVE: the
    /// same fields parse on a lock step (`lock_wait_and_put_token_parse`).
    #[test]
    fn lock_fields_refused_off_lock_steps() {
        for op in ["get", "list", "head", "delete"] {
            for (field, value) in [
                ("lock", "\"acquire\""),
                ("expected_counter", "\"1\""),
                ("reason", "\"r\""),
            ] {
                refused(
                    &format!("[[step]]\nop = \"{op}\"\nkey = \"k\"\n{field} = {value}\n"),
                    &format!("step 1: `{field}` is for lock steps only, not {op}"),
                );
            }
            refused(
                &format!("[[step]]\nop = \"{op}\"\nkey = \"k\"\nlock_token = \"t\"\n"),
                &format!("step 1: `lock_token` is for lock and put steps only, not {op}"),
            );
        }
        let mgmt = "[[step]]\nop = \"mgmt\"\nmethod = \"GET\"\npath = \"/v1/x\"\nexpect = { status = 200 }\n";
        refused(
            &format!("{mgmt}lock = \"release\"\n"),
            "step 1: `lock` is for lock steps only, not mgmt",
        );
        refused(
            &format!("{mgmt}lock_token = \"t\"\n"),
            "step 1: `lock_token` is for lock and put steps only, not mgmt",
        );
        refused(
            &format!("{mgmt}reason = \"r\"\n"),
            "step 1: `reason` is for lock steps only, not mgmt",
        );
        // a put's save stays mgmt/lock only
        refused(
            "[[step]]\nop = \"put\"\nkey = \"k\"\nsize = 1\nsave = { a = \"LockToken\" }\n",
            "step 1: `save` is for mgmt steps only, not put",
        );
        refused(
            "[[step]]\nop = \"put\"\nkey = \"k\"\nsize = 1\nms = 5\n",
            "step 1: `ms` is for wait only, not put",
        );
    }

    /// DENY: a lock step without `lock` or `key`, a bad save element, a save on a negative or non-2xx step, a
    /// non-printable header or a broken placeholder, and a wait without `ms`, outside its range or with other fields.
    #[test]
    fn lock_and_wait_rules() {
        refused(
            "[[step]]\nop = \"lock\"\nkey = \"k\"\n",
            "step 1: a lock step needs `lock`",
        );
        refused(
            "[[step]]\nop = \"lock\"\nlock = \"acquire\"\n",
            "step 1: a lock needs `key`",
        );
        refused(
            "[[step]]\nop = \"lock\"\nlock = \"acquire\"\nkey = \"k\"\nsave = { t = \"<LockToken>\" }\n",
            "is not an XML element name",
        );
        refused(
            "[[step]]\nop = \"lock\"\nlock = \"acquire\"\nkey = \"k\"\nsave = { T = \"LockToken\" }\n",
            "save `T` is not a placeholder name",
        );
        refused(
            "[[step]]\nop = \"lock\"\nlock = \"acquire\"\nkey = \"k\"\nexpect = { status = 409 }\nsave = { t = \"LockToken\" }\n",
            "saves from a 2xx <WriterLockResult> only",
        );
        refused(
            &format!(
                "{ACQUIRE}[[step]]\nop = \"lock\"\nlock = \"acquire\"\nkey = \"k\"\nsave = {{ t = \"LockToken\" }}\n\
                 expect = {{ status = 409 }}\nnegative = {{ paired_positive = \"acq\", pairing = \
                 \"denied-vs-permitted-same-fixture\", guard = \"OperationAborted\", falsified_by = \"known-invalid\" }}\n"
            ),
            "step 2: a negative step saves nothing",
        );
        refused(
            "[[step]]\nop = \"lock\"\nlock = \"heartbeat\"\nkey = \"k\"\nlock_token = \"a\\tb\"\n",
            "step 1: lock_token is not 1 or more printable ASCII",
        );
        refused(
            "[[step]]\nop = \"lock\"\nlock = \"heartbeat\"\nkey = \"k\"\nlock_token = \"{Tok}\"\n",
            "step 1: lock_token: placeholder `{Tok}` is not 1-64 of [a-z0-9_]",
        );
        refused(
            "[[step]]\nop = \"lock\"\nlock = \"acquire\"\nkey = \"k\"\nsize = 1\n",
            "step 1: `size` is for put only, not lock",
        );
        refused("[[step]]\nop = \"wait\"\n", "step 1: a wait needs `ms`");
        refused(
            "[[step]]\nop = \"wait\"\nms = 0\n",
            "step 1: ms 0 is not 1..=600000",
        );
        refused(
            "[[step]]\nop = \"wait\"\nms = 600001\n",
            "step 1: ms 600001 is not 1..=600000",
        );
        for (field, value) in [
            ("key", "\"k\""),
            ("id", "\"w\""),
            ("expect", "{ status = 200 }"),
            ("lock_token", "\"t\""),
        ] {
            refused(
                &format!("[[step]]\nop = \"wait\"\nms = 1\n{field} = {value}\n"),
                &format!("step 1: `{field}` is not for a wait"),
            );
        }
    }

    /// A wait needs no actor when actors are declared (it may name one, which must be declared); every other step
    /// still does.
    #[test]
    fn wait_actor_is_optional() {
        let actors = "[[actor]]\nname = \"a\"\n";
        parse(&format!(
            "{actors}[[step]]\nactor = \"a\"\nop = \"put\"\nkey = \"k\"\nsize = 1\n[[step]]\nop = \"wait\"\nms = 1\n\
             [[step]]\nactor = \"a\"\nop = \"wait\"\nms = 1\n"
        ))
        .unwrap();
        refused(
            &format!("{actors}[[step]]\nactor = \"z\"\nop = \"wait\"\nms = 1\n"),
            "step 1: actor `z` is not a declared [[actor]]",
        );
        refused(
            &format!("{actors}[[step]]\nop = \"lock\"\nlock = \"acquire\"\nkey = \"k\"\n"),
            "step 1: [[actor]] is declared, so the step names its `actor`",
        );
    }

    /// A negative put wrote nothing: `same-as-put` names the latest earlier positive put of the key.
    #[test]
    fn same_as_put_skips_a_negative_put() {
        let sc = parse(
            r#"
[[step]]
id   = "p"
op   = "put"
key  = "k"
size = 10

[[step]]
op       = "put"
key      = "k"
size     = 20
expect   = { status = 409 }
negative = { paired_positive = "p", pairing = "denied-vs-permitted-same-fixture", guard = "OperationAborted", falsified_by = "known-invalid" }

[[step]]
op     = "get"
key    = "k"
expect = { status = 200, body = "same-as-put" }
"#,
        )
        .unwrap();
        assert_eq!(sc.put_size_before(2, "k"), Some(10));
    }

    #[test]
    fn element_and_header_text() {
        assert!(valid_element("LockToken") && valid_element("A1"));
        assert!(!valid_element("") && !valid_element("1A") && !valid_element("a-b"));
        assert!(!valid_element(&"a".repeat(65)));
        assert!(valid_header_text("a b ~") && !valid_header_text("") && !valid_header_text("a\nb"));
    }

    /// `expect.retry_after` parses on S3 steps (lock, put and get) and is absent by default; DENY: refused on mgmt.
    #[test]
    fn retry_after_parses_on_s3_steps_and_is_refused_on_mgmt() {
        let sc = parse(&format!(
            r#"{ACQUIRE}
[[step]]
op       = "lock"
lock     = "acquire"
key      = "k"
expect   = {{ status = 409, retry_after = true }}
negative = {{ paired_positive = "acq", pairing = "denied-vs-permitted-same-fixture", guard = "OperationAborted", falsified_by = "known-invalid" }}

[[step]]
op     = "put"
key    = "k"
size   = 1
expect = {{ status = 200, retry_after = false }}

[[step]]
op  = "get"
key = "k"
"#
        ))
        .unwrap();
        let ra = |i: usize| sc.steps[i].expect.as_ref().and_then(|x| x.retry_after);
        assert_eq!(
            (ra(0), ra(1), ra(2), ra(3)),
            (None, Some(true), Some(false), None)
        );
        refused(
            "[[step]]\nop = \"mgmt\"\nmethod = \"GET\"\npath = \"/v1/x\"\nexpect = { status = 503, retry_after = true }\n",
            "step 1: `expect.retry_after` is for S3 steps, not mgmt",
        );
        refused(
            "[[step]]\nop = \"get\"\nkey = \"k\"\nexpect = { retry_after = \"yes\" }\n",
            "not a valid",
        );
    }
}
