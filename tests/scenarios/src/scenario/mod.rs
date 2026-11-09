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
//! [`run`] executes a scenario against a real S3 endpoint and builds its `nv-stx.evidence.run.v1` record.

pub mod run;

use serde::Deserialize;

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
    /// The steps, run in order.
    #[serde(rename = "step")]
    pub steps: Vec<Step>,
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

/// A step's S3 operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Op {
    Put,
    Get,
    Head,
    List,
    Delete,
}

impl Op {
    /// The status a step expects when its `expect` names none: the operation's S3 success status.
    pub fn default_status(self) -> u16 {
        match self {
            Op::Delete => 204,
            Op::Put | Op::Get | Op::Head | Op::List => 200,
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
        }
    }
}

/// `[[step]]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub op: Op,
    /// The object key; for `list`, the prefix.
    pub key: String,
    /// The object size in bytes; `put` only, and required there.
    pub size: Option<u64>,
    pub expect: Option<Expect>,
}

/// A step's expected result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expect {
    /// The HTTP status; absent means [`Op::default_status`].
    pub status: Option<u16>,
    /// The body; `get` only.
    pub body: Option<BodyExpect>,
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
            .and_then(|e| e.status)
            .unwrap_or_else(|| self.op.default_status())
    }

    /// The body this step expects, if any.
    pub fn expected_body(&self) -> Option<BodyExpect> {
        self.expect.and_then(|e| e.body)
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
        for (i, s) in self.steps.iter().enumerate() {
            let n = i + 1;
            if !valid_key(&s.key) {
                e.push(format!(
                    "step {n}: key `{}` is not 1-{MAX_KEY_BYTES} bytes of [A-Za-z0-9-._~/] without a leading `/` or a \
                     `.`/`..` segment",
                    s.key
                ));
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
            if let Some(st) = s.expect.and_then(|x| x.status)
                && !(100..=599).contains(&st)
            {
                e.push(format!(
                    "step {n}: expect.status {st} is not an HTTP status"
                ));
            }
            if s.expected_body() == Some(BodyExpect::SameAsPut) {
                if s.op != Op::Get {
                    e.push(format!("step {n}: body = \"same-as-put\" is for get only"));
                } else if self.put_size_before(i, &s.key).is_none() {
                    e.push(format!(
                        "step {n}: body = \"same-as-put\" but no earlier put of `{}`",
                        s.key
                    ));
                }
            }
        }
        e
    }

    /// The size of the latest put of `key` before step index `i` (0-based).
    pub fn put_size_before(&self, i: usize, key: &str) -> Option<u64> {
        self.steps[..i.min(self.steps.len())]
            .iter()
            .rev()
            .find(|s| s.op == Op::Put && s.key == key)
            .and_then(|s| s.size)
    }
}
