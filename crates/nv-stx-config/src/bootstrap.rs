//! The node bootstrap file `/etc/nv-stx/node.toml`, schema `nv-stx.node-bootstrap.v1` (SEAM-19 §3.10, layer L3).
//!
//! [`NodeBootstrap::parse`] turns the file's text into typed values or a [`BootstrapError`]. It reads no file, no
//! environment variable and no clock: the agent reads the file, records its digest (§3.10 L3 row) and exits 78
//! without a restart loop on any error (§3.12 startup step 2). Every table has a closed key set, so an unknown key is
//! refused with its exact dotted path, and mode, development epoch, `[enrollment]` and console settings can never be
//! set here (they are simply not keys of this schema).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64};

use toml::{Table, Value};

use crate::layering::{ConfigValue, KeyPath};

/// The schema tag every bootstrap file names first.
pub const SCHEMA: &str = "nv-stx.node-bootstrap.v1";

/// Where the bootstrap file lives (SEAM-19 §3.9, §3.10). The agent and `nv-stxctl core enable` read it here; this
/// crate only names the path and reads no file.
pub const NODE_TOML: &str = "/etc/nv-stx/node.toml";

/// The largest bootstrap file a reader accepts: the §3.10 example is under 2 KiB, so 64 KiB is generous and keeps a
/// mistaken or hostile file from being read into memory.
pub const MAX_BOOTSTRAP_BYTES: u64 = 64 << 10;

/// Upper bound on `instance_id` and the topology tags (bytes).
pub const MAX_TAG_BYTES: usize = 128;

/// Upper bound on a Linux interface name (`IFNAMSIZ` 16 including the NUL).
pub const MAX_INTERFACE_BYTES: usize = 15;

/// The L0 default of `resources.state_budget_bytes`: 16 MiB of core-owned mutable state (MVP §3 L197).
pub const DEFAULT_STATE_BUDGET_BYTES: u64 = 16 << 20;

/// The L0 default of `resources.staging_budget_bytes`: 2 GiB of separately bounded package staging (DIST §4 L119).
pub const DEFAULT_STAGING_BUDGET_BYTES: u64 = 2 << 30;

/// The closed key set of each table of v1 (table path, keys); the empty path is the top level.
// SEAM-19 INV-DEP-41: unknown configuration keys are rejected; mode and epoch are not keys (INV-DEP-14).
pub const DECLARED_KEYS: &[(&str, &[&str])] = &[
    (
        "",
        &[
            "schema",
            "instance_id",
            "topology",
            "management",
            "resources",
            "development",
            "time",
            "providers",
        ],
    ),
    // `power-domain` is the MVP §11 example key kept verbatim, the one exception to snake_case (SEAM-19 §3.10)
    ("topology", &["site", "rack", "server", "power-domain"]),
    (
        "management",
        &["bind", "cluster_bind", "interface", "local_socket"],
    ),
    (
        "resources",
        &["preset", "state_budget_bytes", "staging_budget_bytes"],
    ),
    // WP-D3-17 B1: the three `verifier_*` keys name the development verifier (dev trust domain only; all or none)
    (
        "development",
        &[
            "dedicated_card",
            "verifier_endpoint",
            "verifier_member_id",
            "verifier_member_public_key",
        ],
    ),
    ("time", &["servo_owner"]),
    // interim (S1.18, nv-stx-59's ruling Q2): replaced by the system installation record
    ("providers", &["hosted"]),
];

/// The provider instances `[providers] hosted` may name: a closed list (interim, S1.18 slice 1; replaced by the
/// system installation record).
pub const HOSTABLE_PROVIDERS: &[&str] = &["cp-023"];

/// A parsed, validated `node.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeBootstrap {
    /// The card's instance identifier.
    pub instance_id: String,
    /// Placement tags; SEAM-11 owns their meaning. Absent tags stay `None`.
    pub topology: Topology,
    /// The management listener (SEAM-12 owns planes and ports).
    pub management: Management,
    /// The resource preset choice and the core's budgets.
    pub resources: Resources,
    /// The operator's development declarations.
    pub development: Development,
    /// Who owns the clock servo (§3.25).
    pub time: TimeOwnership,
    /// The provider processes the agent hosts (interim; replaced by the system installation record).
    pub providers: Providers,
}

/// `[providers]` (interim, S1.18 slice 1, nv-stx-59's ruling Q2; replaced by the system installation record). An
/// absent table or key, or an empty list, hosts nothing, so the empty core is unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Providers {
    /// `hosted`: distinct members of [`HOSTABLE_PROVIDERS`], in file order.
    pub hosted: Vec<String>,
}

impl Providers {
    /// Whether `instance` (for example `cp-023`) is hosted.
    #[must_use]
    pub fn hosts(&self, instance: &str) -> bool {
        self.hosted.iter().any(|h| h == instance)
    }
}

/// `[topology]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Topology {
    /// `site`.
    pub site: Option<String>,
    /// `rack`.
    pub rack: Option<String>,
    /// `server`.
    pub server: Option<String>,
    /// `power-domain`.
    pub power_domain: Option<String>,
}

/// `[management]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Management {
    /// Explicit `address:port` binds: never a wildcard, never port 0, at least one.
    pub bind: Vec<SocketAddr>,
    /// `agent.mgmt.cluster` (SEAM-12 0x0007) binds, the same rules as `bind` and none of its addresses; empty (the
    /// default, key absent) binds no cluster listener.
    pub cluster_bind: Vec<SocketAddr>,
    /// The interface to wait for; the agent never falls back to another.
    pub interface: String,
    /// Whether the local management socket is offered (default `true`).
    pub local_socket: bool,
}

/// `[resources]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resources {
    /// The admitted resource preset (default `empty-core@2`, SEAM-19 §3.10; `empty-core@1` still resolves).
    pub preset: PresetRef,
    /// Core-owned mutable state budget in bytes.
    pub state_budget_bytes: NonZeroU64,
    /// Package staging budget in bytes.
    pub staging_budget_bytes: NonZeroU64,
}

/// A preset reference `<name>@<revision>`; revisions are immutable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresetRef {
    /// Lowercase `[a-z0-9-]` name.
    pub name: String,
    /// Revision, from 1.
    pub revision: NonZeroU32,
}

impl fmt::Display for PresetRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.name, self.revision)
    }
}

/// `[development]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Development {
    /// The operator declares the card dedicated to development (required before `development enable`, §3.21).
    pub dedicated_card: bool,
    /// The development verifier the agent asks for its card's device admission while the node is in `Development`
    /// (WP-D3-17 B1): `verifier_endpoint`, `verifier_member_id` and `verifier_member_public_key`, all three or none.
    /// Inert in every other mode; absent, the agent never contacts a verifier.
    pub verifier: Option<DevVerifier>,
}

/// `[development] verifier_*` (WP-D3-17 B1): where the development verifier's `verifier.api` listens and the member
/// key its device decisions must verify under. The values are the ones `nv-stx-verifier serve --run-file` publishes
/// (`listen`, `member_id`, `member_public_key`). The verifier's TLS identity is checked against the card's own
/// development root, never against this table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevVerifier {
    /// `verifier_endpoint`: an `address:port` literal, never unspecified, never port 0.
    pub endpoint: SocketAddr,
    /// `verifier_member_id`: the admission-signer member ID (32 lowercase hex digits, not all zero).
    pub member_id: [u8; 16],
    /// `verifier_member_public_key`: its ES256 key, an uncompressed SEC 1 P-256 point (130 lowercase hex digits,
    /// starting `04`).
    pub member_public_key: [u8; 65],
}

/// `[time]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeOwnership {
    /// The one admitted clock-servo owner; never an nv-stx component (default `platform`).
    pub servo_owner: String,
}

/// Why a bootstrap file was refused. Every variant is a configuration error: the agent exits 78 (§3.12 step 2).
/// No variant carries the file's text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootstrapError {
    /// Not valid TOML, at this 1-based position.
    Syntax {
        /// Line.
        line: usize,
        /// Column (characters).
        column: usize,
    },
    /// `schema` is absent or names another schema; the file is not read as v1.
    UnsupportedSchema {
        /// The value found, if it was a string.
        found: Option<String>,
    },
    /// A key this schema does not declare (SEAM-19 §3.10 `DEP_CONFIG_UNKNOWN_KEY`).
    UnknownKey {
        /// Its dotted path.
        path: String,
    },
    /// A required key is absent.
    Missing {
        /// Its dotted path.
        path: String,
    },
    /// A key has the wrong type or a refused value.
    Invalid {
        /// Its dotted path.
        path: String,
        /// What is wrong.
        reason: &'static str,
    },
}

impl fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { line, column } => write!(
                f,
                "node.toml is not valid TOML at line {line}, column {column}"
            ),
            Self::UnsupportedSchema { found: Some(s) } => {
                write!(f, "node.toml schema {s:?} is not {SCHEMA:?}")
            }
            Self::UnsupportedSchema { found: None } => {
                write!(f, "node.toml must name schema = {SCHEMA:?}")
            }
            Self::UnknownKey { path } => write!(f, "node.toml: unknown key `{path}`"),
            Self::Missing { path } => write!(f, "node.toml: required key `{path}` is missing"),
            Self::Invalid { path, reason } => write!(f, "node.toml: `{path}` {reason}"),
        }
    }
}

impl BootstrapError {
    /// The registered SEAM-20 code of this refusal: `DEP_CONFIG_UNKNOWN_KEY` (DEP 20) for an unknown key. The other
    /// refusals are SEAM-19 §6 `DEP_CONFIG_INVALID`, which is not registered yet, so they report no code (`None`),
    /// never an invented one.
    pub const fn code(&self) -> Option<nv_stx_errors::ErrorCode> {
        match self {
            // SEAM-20 INV-ERR-02: the registered code, from the generated registry (SEAM-19 INV-DEP-41's refusal)
            Self::UnknownKey { .. } => Some(nv_stx_errors::dep::DEP_CONFIG_UNKNOWN_KEY),
            Self::Syntax { .. }
            | Self::UnsupportedSchema { .. }
            | Self::Missing { .. }
            | Self::Invalid { .. } => None,
        }
    }
}

impl std::error::Error for BootstrapError {}

impl NodeBootstrap {
    /// Parses and validates the text of a `node.toml`.
    ///
    /// # Errors
    /// [`BootstrapError`]: invalid TOML, a missing or other `schema`, an unknown key, a missing required key, or a
    /// wrong type or refused value.
    pub fn parse(text: &str) -> Result<Self, BootstrapError> {
        let root: Table = text.parse().map_err(|e: toml::de::Error| {
            let (line, column) = position(text, e.span().map_or(0, |s| s.start));
            BootstrapError::Syntax { line, column }
        })?;
        // The schema tag first: another version is never read with v1's rules (SEAM-19 §5).
        match root.get("schema") {
            Some(Value::String(s)) if s == SCHEMA => {}
            Some(Value::String(s)) => {
                return Err(BootstrapError::UnsupportedSchema {
                    found: Some(s.clone()),
                });
            }
            _ => return Err(BootstrapError::UnsupportedSchema { found: None }),
        }
        check_keys(&root)?;

        let instance_id = tag(req(&root, "", "instance_id")?)?;

        let topology = match table(&root, "", "topology")? {
            None => Topology::default(),
            Some(t) => Topology {
                site: opt(t, "topology", "site")?.map(tag).transpose()?,
                rack: opt(t, "topology", "rack")?.map(tag).transpose()?,
                server: opt(t, "topology", "server")?.map(tag).transpose()?,
                power_domain: opt(t, "topology", "power-domain")?.map(tag).transpose()?,
            },
        };

        let m = table(&root, "", "management")?.ok_or_else(|| missing("management"))?;
        let bind = binds(req(m, "management", "bind")?)?;
        let cluster_bind = match opt(m, "management", "cluster_bind")? {
            None => Vec::new(),
            Some(v) => {
                let path = v.1.clone();
                let c = binds(v)?;
                // SEAM-17 OD-MGT-01: the node and cluster authorities are distinct listeners, never one socket
                if c.iter().any(|a| bind.contains(a)) {
                    return Err(invalid(&path, "must not repeat a management.bind address"));
                }
                c
            }
        };
        let management = Management {
            bind,
            cluster_bind,
            interface: interface(req(m, "management", "interface")?)?,
            local_socket: match opt(m, "management", "local_socket")? {
                None => true,
                Some(v) => boolean(v)?,
            },
        };

        let r = table(&root, "", "resources")?;
        let resources = Resources {
            preset: match r
                .map(|t| opt(t, "resources", "preset"))
                .transpose()?
                .flatten()
            {
                None => PresetRef {
                    name: "empty-core".into(),
                    // the §3.10 default is empty-core@2 (bound to the fsp01 BOM r3); a revision is immutable (§5),
                    // so @1 keeps resolving for a node.toml that names it
                    revision: NonZeroU32::MIN.saturating_add(1),
                },
                Some(v) => preset(v)?,
            },
            state_budget_bytes: budget(r, "state_budget_bytes", DEFAULT_STATE_BUDGET_BYTES)?,
            staging_budget_bytes: budget(r, "staging_budget_bytes", DEFAULT_STAGING_BUDGET_BYTES)?,
        };

        let development = match table(&root, "", "development")? {
            None => Development::default(),
            Some(t) => Development {
                dedicated_card: match opt(t, "development", "dedicated_card")? {
                    None => false,
                    Some(v) => boolean(v)?,
                },
                verifier: dev_verifier(t)?,
            },
        };

        let time = TimeOwnership {
            servo_owner: match table(&root, "", "time")?
                .map(|t| opt(t, "time", "servo_owner"))
                .transpose()?
                .flatten()
            {
                None => "platform".into(),
                Some(v) => servo_owner(v)?,
            },
        };

        let providers = Providers {
            hosted: match table(&root, "", "providers")?
                .map(|t| opt(t, "providers", "hosted"))
                .transpose()?
                .flatten()
            {
                None => Vec::new(),
                Some(v) => hosted(v)?,
            },
        };

        Ok(Self {
            instance_id,
            topology,
            management,
            resources,
            development,
            time,
            providers,
        })
    }

    /// The L3 layer input (SEAM-19 §3.10): every configuration key this file set or defaulted, at its
    /// [`DECLARED_KEYS`] path (`schema` is the format tag, not a key). Absent topology tags are absent here too.
    pub fn layer_values(&self) -> BTreeMap<KeyPath, ConfigValue> {
        let mut out = BTreeMap::new();
        let mut put = |path: &str, v: ConfigValue| {
            // every path here is a DECLARED_KEYS path, which KeyPath accepts (a test pins it)
            if let Ok(k) = KeyPath::new(path) {
                out.insert(k, v);
            }
        };
        let s = |v: &str| ConfigValue::String(v.to_owned());
        // TOML integers are i64, so a parsed budget always fits; the default constants are small
        let int = |n: NonZeroU64| ConfigValue::Integer(i64::try_from(n.get()).unwrap_or(i64::MAX));
        put("instance_id", s(&self.instance_id));
        for (k, v) in [
            ("topology.site", &self.topology.site),
            ("topology.rack", &self.topology.rack),
            ("topology.server", &self.topology.server),
            ("topology.power-domain", &self.topology.power_domain),
        ] {
            if let Some(v) = v {
                put(k, s(v));
            }
        }
        put(
            "management.bind",
            ConfigValue::StringList(
                self.management
                    .bind
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
        );
        if !self.management.cluster_bind.is_empty() {
            put(
                "management.cluster_bind",
                ConfigValue::StringList(
                    self.management
                        .cluster_bind
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                ),
            );
        }
        put("management.interface", s(&self.management.interface));
        put(
            "management.local_socket",
            ConfigValue::Bool(self.management.local_socket),
        );
        put("resources.preset", s(&self.resources.preset.to_string()));
        put(
            "resources.state_budget_bytes",
            int(self.resources.state_budget_bytes),
        );
        put(
            "resources.staging_budget_bytes",
            int(self.resources.staging_budget_bytes),
        );
        put(
            "development.dedicated_card",
            ConfigValue::Bool(self.development.dedicated_card),
        );
        if let Some(v) = &self.development.verifier {
            put("development.verifier_endpoint", s(&v.endpoint.to_string()));
            put(
                "development.verifier_member_id",
                s(&lower_hex(&v.member_id)),
            );
            put(
                "development.verifier_member_public_key",
                s(&lower_hex(&v.member_public_key)),
            );
        }
        put("time.servo_owner", s(&self.time.servo_owner));
        if !self.providers.hosted.is_empty() {
            put(
                "providers.hosted",
                ConfigValue::StringList(self.providers.hosted.clone()),
            );
        }
        out
    }
}

/// `providers.hosted`: an array of distinct [`HOSTABLE_PROVIDERS`] members (empty hosts nothing).
fn hosted((v, path): (&Value, String)) -> Result<Vec<String>, BootstrapError> {
    let Value::Array(items) = v else {
        return Err(invalid(
            &path,
            "must be an array of provider instance names",
        ));
    };
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        let Value::String(s) = item else {
            return Err(invalid(
                &path,
                "must be an array of provider instance names",
            ));
        };
        // SEAM-19 INV-DEP-41: a closed list; an instance this build cannot host is refused, never ignored
        if !HOSTABLE_PROVIDERS.contains(&s.as_str()) {
            return Err(invalid(&path, "names a provider this node cannot host"));
        }
        if out.contains(s) {
            return Err(invalid(&path, "must not repeat a provider"));
        }
        out.push(s.clone());
    }
    Ok(out)
}

/// `[development] verifier_*`: all three keys or none (WP-D3-17 B1).
fn dev_verifier(t: &Table) -> Result<Option<DevVerifier>, BootstrapError> {
    let endpoint = opt(t, "development", "verifier_endpoint")?;
    let member_id = opt(t, "development", "verifier_member_id")?;
    let member_key = opt(t, "development", "verifier_member_public_key")?;
    match (endpoint, member_id, member_key) {
        (None, None, None) => Ok(None),
        (Some(e), Some(i), Some(k)) => Ok(Some(DevVerifier {
            endpoint: verifier_endpoint(e)?,
            member_id: fixed_hex::<16>(i, "must be 32 lowercase hex digits, not all zero")?,
            member_public_key: {
                let (_, path) = k.clone();
                let point = fixed_hex::<65>(
                    k,
                    "must be an uncompressed P-256 point: 130 lowercase hex digits starting 04",
                )?;
                if point[0] != 0x04 {
                    return Err(invalid(
                        &path,
                        "must be an uncompressed P-256 point: 130 lowercase hex digits starting 04",
                    ));
                }
                point
            },
        })),
        // a partial verifier is refused, never half-configured: the first present key names the refusal
        (e, i, k) => {
            let path = e
                .or(i)
                .or(k)
                .map_or_else(|| "development".to_owned(), |(_, p)| p);
            Err(invalid(
                &path,
                "needs verifier_endpoint, verifier_member_id and verifier_member_public_key together",
            ))
        }
    }
}

/// `development.verifier_endpoint`: an `address:port` literal, never unspecified, never port 0.
fn verifier_endpoint(v: (&Value, String)) -> Result<SocketAddr, BootstrapError> {
    let (s, path) = string(v)?;
    // a literal only: a host name is never resolved, so the agent dials exactly what the operator wrote
    let a: SocketAddr = s
        .parse()
        .map_err(|_| invalid(&path, "must be an address:port literal"))?;
    // SEAM-12 INV-NET-01: an explicit configured address, never a wildcard
    if a.ip().is_unspecified() {
        return Err(invalid(&path, "must not name a wildcard address"));
    }
    if a.port() == 0 {
        return Err(invalid(&path, "must name a port other than 0"));
    }
    Ok(a)
}

/// Exactly `N` bytes as `2 N` lowercase hex digits, not all zero.
fn fixed_hex<const N: usize>(
    v: (&Value, String),
    reason: &'static str,
) -> Result<[u8; N], BootstrapError> {
    let (s, path) = string(v)?;
    // lowercase only, so a value has one spelling
    if s.len() != N.saturating_mul(2)
        || !s
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(invalid(&path, reason));
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        let at = i.saturating_mul(2);
        *o = s
            .get(at..at.saturating_add(2))
            .and_then(|pair| u8::from_str_radix(pair, 16).ok())
            .ok_or_else(|| invalid(&path, reason))?;
    }
    if out.iter().all(|x| *x == 0) {
        return Err(invalid(&path, reason));
    }
    Ok(out)
}

/// Lowercase hex, the form `fixed_hex` reads.
fn lower_hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(
        String::with_capacity(b.len().saturating_mul(2)),
        |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        },
    )
}

/// 1-based (line, column) of a byte offset; an offset past the text or inside a character clamps to the end.
fn position(text: &str, offset: usize) -> (usize, usize) {
    let before = text.get(..offset).unwrap_or(text);
    let line = before.matches('\n').count().saturating_add(1);
    let column = before
        .rsplit('\n')
        .next()
        .map_or(0, |l| l.chars().count())
        .saturating_add(1);
    (line, column)
}

fn join(parent: &str, key: &str) -> String {
    if parent.is_empty() {
        key.to_owned()
    } else {
        format!("{parent}.{key}")
    }
}

fn missing(path: &str) -> BootstrapError {
    BootstrapError::Missing {
        path: path.to_owned(),
    }
}

fn invalid(path: &str, reason: &'static str) -> BootstrapError {
    BootstrapError::Invalid {
        path: path.to_owned(),
        reason,
    }
}

/// Every key of every known table is declared; the first unknown one (in key order) is named.
fn check_keys(root: &Table) -> Result<(), BootstrapError> {
    for (path, keys) in DECLARED_KEYS {
        let t = if path.is_empty() {
            root
        } else {
            match root.get(*path) {
                Some(Value::Table(t)) => t,
                // absent here; a non-table value is reported by the typed pass
                _ => continue,
            }
        };
        let declared: BTreeSet<&str> = keys.iter().copied().collect();
        if let Some(k) = t.keys().find(|k| !declared.contains(k.as_str())) {
            return Err(BootstrapError::UnknownKey {
                path: join(path, k),
            });
        }
    }
    Ok(())
}

fn table<'a>(t: &'a Table, parent: &str, key: &str) -> Result<Option<&'a Table>, BootstrapError> {
    match t.get(key) {
        None => Ok(None),
        Some(Value::Table(inner)) => Ok(Some(inner)),
        Some(_) => Err(invalid(&join(parent, key), "must be a table")),
    }
}

fn opt<'a>(
    t: &'a Table,
    parent: &str,
    key: &str,
) -> Result<Option<(&'a Value, String)>, BootstrapError> {
    Ok(t.get(key).map(|v| (v, join(parent, key))))
}

fn req<'a>(t: &'a Table, parent: &str, key: &str) -> Result<(&'a Value, String), BootstrapError> {
    opt(t, parent, key)?.ok_or_else(|| missing(&join(parent, key)))
}

fn string((v, path): (&Value, String)) -> Result<(&str, String), BootstrapError> {
    match v {
        Value::String(s) => Ok((s.as_str(), path)),
        _ => Err(invalid(&path, "must be a string")),
    }
}

fn boolean((v, path): (&Value, String)) -> Result<bool, BootstrapError> {
    match v {
        Value::Boolean(b) => Ok(*b),
        _ => Err(invalid(&path, "must be true or false")),
    }
}

/// A non-empty identifier or tag of at most [`MAX_TAG_BYTES`] bytes with no control characters.
fn tag(v: (&Value, String)) -> Result<String, BootstrapError> {
    let (s, path) = string(v)?;
    if s.is_empty() {
        return Err(invalid(&path, "must not be empty"));
    }
    if s.len() > MAX_TAG_BYTES {
        return Err(invalid(&path, "is longer than 128 bytes"));
    }
    if s.chars().any(char::is_control) {
        return Err(invalid(&path, "must not contain control characters"));
    }
    Ok(s.to_owned())
}

/// `management.bind`: explicit socket-address literals, never unspecified, never port 0, no duplicates, at least one.
fn binds((v, path): (&Value, String)) -> Result<Vec<SocketAddr>, BootstrapError> {
    let Value::Array(items) = v else {
        return Err(invalid(
            &path,
            "must be an array of \"address:port\" strings",
        ));
    };
    if items.is_empty() {
        return Err(invalid(&path, "must name at least one address:port"));
    }
    let mut out: Vec<SocketAddr> = Vec::with_capacity(items.len());
    for item in items {
        let Value::String(s) = item else {
            return Err(invalid(
                &path,
                "must be an array of \"address:port\" strings",
            ));
        };
        // a literal only: a host name is never resolved, so the bind is exactly what the operator wrote
        let a: SocketAddr = s
            .parse()
            .map_err(|_| invalid(&path, "entries must be address:port literals"))?;
        // SEAM-12 INV-NET-01: no wildcard or unspecified bind; every bind names an explicit configured address
        if a.ip().is_unspecified() {
            return Err(invalid(&path, "must not bind a wildcard address"));
        }
        if a.port() == 0 {
            return Err(invalid(&path, "must name a port other than 0"));
        }
        if out.contains(&a) {
            return Err(invalid(&path, "must not repeat an address:port"));
        }
        out.push(a);
    }
    Ok(out)
}

/// `management.interface`: a Linux interface name.
fn interface(v: (&Value, String)) -> Result<String, BootstrapError> {
    let (s, path) = string(v)?;
    if s.is_empty() || s.len() > MAX_INTERFACE_BYTES {
        return Err(invalid(&path, "must be 1 to 15 bytes"));
    }
    if s == "."
        || s == ".."
        || s.chars()
            .any(|c| c == '/' || c.is_whitespace() || c.is_control())
    {
        return Err(invalid(&path, "is not a valid interface name"));
    }
    Ok(s.to_owned())
}

/// `resources.preset`: `<name>@<revision>`, name `[a-z0-9-]+`, revision from 1.
fn preset(v: (&Value, String)) -> Result<PresetRef, BootstrapError> {
    let (s, path) = string(v)?;
    let bad = || {
        invalid(
            &path,
            "must be <name>@<revision> (lowercase name, revision from 1)",
        )
    };
    let (name, rev) = s.split_once('@').ok_or_else(bad)?;
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(bad());
    }
    if rev.is_empty() || !rev.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let revision = rev
        .parse::<u32>()
        .ok()
        .and_then(NonZeroU32::new)
        .ok_or_else(bad)?;
    Ok(PresetRef {
        name: name.to_owned(),
        revision,
    })
}

/// A `resources` budget: a positive TOML integer (never a float or a string), else the L0 default.
fn budget(r: Option<&Table>, key: &str, default: u64) -> Result<NonZeroU64, BootstrapError> {
    let Some((v, path)) = r.map(|t| opt(t, "resources", key)).transpose()?.flatten() else {
        return NonZeroU64::new(default).ok_or_else(|| invalid(key, "has no default"));
    };
    match v {
        Value::Integer(i) => u64::try_from(*i)
            .ok()
            .and_then(NonZeroU64::new)
            .ok_or_else(|| invalid(&path, "must be a positive integer")),
        _ => Err(invalid(
            &path,
            "must be an integer (bytes), never a float or a string",
        )),
    }
}

/// `time.servo_owner`: the admitted clock-servo owner, never an nv-stx component.
fn servo_owner(v: (&Value, String)) -> Result<String, BootstrapError> {
    let s = tag(v.clone())?;
    // SEAM-19 INV-DEP-34: nv-stx runs no clock servo and never sets the system clock
    if s.to_ascii_lowercase().starts_with("nv-stx") {
        return Err(invalid(
            &v.1,
            "must name the platform's clock owner, never an nv-stx component",
        ));
    }
    Ok(s)
}
