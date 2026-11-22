//! Profiles (S1.6 task 7; SEAM-17 §3.24.1 [PROPOSED] and OD-MGT-31 (a): a profile names the endpoint, and therefore
//! the authority; owner rulings S7-R1..R7).
//!
//! - The file is `$XDG_CONFIG_HOME/nv-stxctl/config.toml`, else `$HOME/.config/nv-stxctl/config.toml`: `version = 1`,
//!   an optional `default_profile = "<name>"` and `[profiles.<name>]` tables, `<name>` matching
//!   `[a-z0-9][a-z0-9_-]{0,31}`. Members: `authority` (`node`, `console` or `cluster`, required), `endpoint` (an https
//!   URL, required), `ca_file` (required for `node`, refused for `console`), `pin` (`sha256:<64 lowercase hex>`, the
//!   console's TLS anchor hash: required for `console`, refused otherwise; S7-R9), `output` (`agent`, `table`,
//!   `json` or `raw`, optional; S2.19 slice 2: `agent` when absent) and `ssm_helper` (an absolute path to the operator
//!   host's `ssm-secrets.py`, optional; S2.19 slice 2, the source of every `--<secret>-ssm <name>`: the S3 verbs, which
//!   take no profile, use the `default_profile`'s, [`default_ssm_helper`]).
//! - Parsing is strict (S7-R1): an unknown key, member or version, a bad name or a non-https endpoint is a usage error
//!   naming the key, never its value. The file never holds a token: a key named like a token or a secret is refused.
//!   A missing file is no error until a profile is asked for.
//! - Selection (S7-R2): `--profile <name>`, else `default_profile`, else none, which is explicit flags only, as before
//!   profiles. `--endpoint`, `--ca-file` and `--output` override the profile's values one by one.
//! - Tokens (S7-R3): with a profile and no `--token-file`, the token is `$XDG_STATE_HOME/nv-stxctl/<name>.token`
//!   (else `$HOME/.local/state/nv-stxctl/<name>.token`), read under [`remote::load_token`]'s rules. The CLI writes a
//!   token only at `login` and removes it only at `logout` (WP-D1-14 task 2, `remote/login.rs`: 0600, atomic).
//! - Authority (S7-R4): `--authority node|console|cluster` defaults to the profile's, else `node`. The endpoint fixes
//!   the authority on the wire, so a flag that differs from the profile's is a usage error. This build serves node
//!   and console authority ([`crate::console`], WP-D1-14; S7-R8): each takes only its own verbs, decided before any
//!   connection. At `cluster` authority (S4.21) it serves only `racks snapshot`, `racks watch`, `metrics` (S4.22),
//!   `usage metered` (S4.20 P1b-3c1), the broker verbs, `api call` of a
//!   cluster-authority registry row and the password `login` that opens their session, over the node transport's
//!   endpoint, CA file and token rules (a cluster profile's `ca_file` is the serving node's MK until SEAM-13
//!   OD-ID-23's cluster leaf exists); every other verb and an `api call` of a node-only row are refused there, and
//!   the racks verbs and an `api call` of a cluster-only row at node authority, before any connection.
//! - Local verbs ignore profiles; `--profile` on one is a usage error (S7-R5).
//! - `profile list` and `profile show [<name>]` (S7-R6) print the profiles, the token path and whether it exists,
//!   never a token; `--output json` applies.
//! - Every refusal here is a usage error, exit 2 (SEAM-20 §3.26; S7-R7).

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;

use serde::Serialize;

use crate::console::{self, ConsoleFallback, ConsoleRemote};
use crate::remote::{self, Fallback, Output, OwnerCheck};

/// An environment lookup (`std::env::var_os` in `main`), injected so tests never touch the process environment.
pub(crate) type Env<'a> = &'a dyn Fn(&str) -> Option<OsString>;

/// The management authority a profile names (SEAM-17 §3.24.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Authority {
    /// A node's `agent.mgmt`.
    Node,
    /// The console.
    Console,
    /// The cluster endpoint.
    Cluster,
}

impl Authority {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "node" => Some(Self::Node),
            "console" => Some(Self::Console),
            "cluster" => Some(Self::Cluster),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::Console => "console",
            Self::Cluster => "cluster",
        }
    }
}

/// One `[profiles.<name>]` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Profile {
    pub(crate) authority: Authority,
    pub(crate) endpoint: String,
    pub(crate) ca_file: Option<PathBuf>,
    /// The console's TLS anchor hash (`pin`), console profiles only.
    pub(crate) pin: Option<[u8; 32]>,
    pub(crate) output: Option<Output>,
    /// S2.19 slice 2 (D3): the absolute path of the operator host's `ssm-secrets.py`, which every `--<secret>-ssm <name>`
    /// runs as `get <name> --out -`; absent on the card, where that flag is refused.
    pub(crate) ssm_helper: Option<PathBuf>,
}

/// The profile file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Config {
    pub(crate) default_profile: Option<String>,
    pub(crate) profiles: BTreeMap<String, Profile>,
}

/// What an invocation outside the local verbs does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Invocation {
    /// A remote command, at node authority.
    Remote(remote::Remote),
    /// A command at console authority (WP-D1-14).
    Console(ConsoleRemote),
    /// `profile list`.
    List { config: Config, output: Output },
    /// `profile show [<name>]`.
    Show {
        name: String,
        profile: Profile,
        default: bool,
        token_file: Option<PathBuf>,
        output: Output,
    },
}

/// A profile name: `[a-z0-9][a-z0-9_-]{0,31}`.
fn valid_name(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes().enumerate().all(|(i, c)| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || (i > 0 && (c == b'_' || c == b'-'))
        })
}

/// A key as an error message shows it: escaped and at most 64 characters.
fn shown(k: &str) -> String {
    k.chars().take(64).flat_map(char::escape_default).collect()
}

/// Whether a key is named like a token or a secret (S7-R1): the file never holds one.
fn secret_like(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    ["token", "secret", "password"]
        .iter()
        .any(|w| k.contains(w))
}

/// The refusal of a secret-named key.
fn secret_refused(key: &str) -> String {
    format!(
        "{key} is refused: the profile file never holds a token or a secret (a token lives in \
         $XDG_STATE_HOME/nv-stxctl/<name>.token, mode 0600)"
    )
}

/// One `[profiles.<name>]` table (`name` already checked).
fn parse_profile(name: &str, v: &toml::Value) -> Result<Profile, String> {
    let at = |m: &str| format!("profiles.{name}.{}", shown(m));
    let t = v
        .as_table()
        .ok_or_else(|| format!("profiles.{name} must be a table"))?;
    let (mut authority, mut endpoint, mut ca_file, mut output) = (None, None, None, None);
    let (mut pin, mut ssm_helper) = (None, None);
    for (m, val) in t {
        if secret_like(m) {
            return Err(secret_refused(&at(m)));
        }
        let text = || {
            val.as_str()
                .ok_or_else(|| format!("{} must be a string", at(m)))
        };
        match m.as_str() {
            "authority" => {
                authority = Some(
                    Authority::parse(text()?)
                        .ok_or_else(|| format!("{} must be node, console or cluster", at(m)))?,
                );
            }
            "endpoint" => {
                let e = text()?;
                remote::parse_endpoint(e).ok_or_else(|| {
                    format!("{} must be an https URL, https://host[:port]", at(m))
                })?;
                endpoint = Some(e.to_owned());
            }
            "ca_file" => {
                let p = text()?;
                // S7-R1 as amended (review MED-2, owner re-ruled HIGH): the trust anchor never depends on the
                // directory nv-stxctl runs in, so a relative path (or `~`) is refused
                if !std::path::Path::new(p).is_absolute() {
                    return Err(format!("{} must be an absolute path", at(m)));
                }
                ca_file = Some(PathBuf::from(p));
            }
            "pin" => {
                // S7-R9: the key is named, never the value
                pin = Some(console::parse_pin(text()?).ok_or_else(|| {
                    format!("{} must be sha256:<64 lowercase hex digits>", at(m))
                })?);
            }
            "output" => {
                output = Some(
                    remote::output(text()?)
                        .map_err(|_| format!("{} must be agent, table, json or raw", at(m)))?,
                );
            }
            // S2.19 slice 2 (D3): the operator host's SSM helper, for `--password-ssm <name>`; a card-side profile
            // has none, so the flag is refused there before anything is sent
            "ssm_helper" => {
                let p = text()?;
                if !std::path::Path::new(p).is_absolute() {
                    return Err(format!("{} must be an absolute path", at(m)));
                }
                ssm_helper = Some(PathBuf::from(p));
            }
            _ => {
                return Err(format!(
                    "unknown member `{}` in [profiles.{name}]",
                    shown(m)
                ));
            }
        }
    }
    let authority = authority.ok_or_else(|| format!("{} is required", at("authority")))?;
    let endpoint = endpoint.ok_or_else(|| format!("{} is required", at("endpoint")))?;
    if authority == Authority::Node && ca_file.is_none() {
        return Err(format!("{} is required for authority node", at("ca_file")));
    }
    // S7-R9: a console is pinned by its anchor hash, a node by its MK file; neither takes the other's
    if authority == Authority::Console {
        if ca_file.is_some() {
            return Err(format!(
                "{} is refused for authority console",
                at("ca_file")
            ));
        }
        if pin.is_none() {
            return Err(format!("{} is required for authority console", at("pin")));
        }
    } else if pin.is_some() {
        return Err(format!(
            "{} is refused for authority {}",
            at("pin"),
            authority.as_str()
        ));
    }
    Ok(Profile {
        authority,
        endpoint,
        ca_file,
        pin,
        output,
        ssm_helper,
    })
}

/// Parses the profile file's text (S7-R1).
///
/// # Errors
/// A message naming the offending key, never its value.
pub(crate) fn parse_config(text: &str) -> Result<Config, String> {
    let table: toml::Table = toml::from_str(text).map_err(|e| {
        // the parser's own message may quote the file's text, so only the position is told (S7-R1)
        match e.span() {
            Some(s) => format!(
                "not valid TOML at line {} (a syntax error or a duplicate key or table)",
                text.get(..s.start)
                    .map_or(0, |t| t.matches('\n').count())
                    .saturating_add(1)
            ),
            None => "not valid TOML (a syntax error or a duplicate key or table)".to_owned(),
        }
    })?;
    let mut config = Config::default();
    let mut version = None;
    for (k, v) in &table {
        if secret_like(k) {
            return Err(secret_refused(&shown(k)));
        }
        match k.as_str() {
            "version" => version = Some(v),
            "default_profile" => {
                let name = v
                    .as_str()
                    .filter(|n| valid_name(n))
                    .ok_or("default_profile must be a profile name, [a-z0-9][a-z0-9_-]{0,31}")?;
                config.default_profile = Some(name.to_owned());
            }
            "profiles" => {
                let t = v
                    .as_table()
                    .ok_or("profiles must be [profiles.<name>] tables")?;
                for (name, p) in t {
                    if !valid_name(name) {
                        return Err(format!(
                            "profiles.{} is not a profile name, [a-z0-9][a-z0-9_-]{{0,31}}",
                            shown(name)
                        ));
                    }
                    config
                        .profiles
                        .insert(name.clone(), parse_profile(name, p)?);
                }
            }
            _ => return Err(format!("unknown key `{}`", shown(k))),
        }
    }
    match version.map(toml::Value::as_integer) {
        Some(Some(1)) => {}
        Some(_) => {
            return Err("version is not supported: this nv-stxctl reads version = 1".to_owned());
        }
        None => return Err("version is required (version = 1)".to_owned()),
    }
    if config
        .default_profile
        .as_ref()
        .is_some_and(|d| !config.profiles.contains_key(d))
    {
        return Err("default_profile names no [profiles.<name>] table".to_owned());
    }
    Ok(config)
}

/// An XDG base directory: `xdg` when it is set and absolute, else `$HOME/<home_rel>` (the XDG Base Directory rule).
fn base_dir(env: Env<'_>, xdg: &str, home_rel: &str) -> Option<PathBuf> {
    env(xdg)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            env("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|h| h.join(home_rel))
        })
}

/// The profile file (S7-R1).
pub(crate) fn config_path(env: Env<'_>) -> Option<PathBuf> {
    base_dir(env, "XDG_CONFIG_HOME", ".config").map(|d| d.join("nv-stxctl").join("config.toml"))
}

/// A profile's token file (S7-R3).
pub(crate) fn token_path(env: Env<'_>, name: &str) -> Option<PathBuf> {
    base_dir(env, "XDG_STATE_HOME", ".local/state")
        .map(|d| d.join("nv-stxctl").join(format!("{name}.token")))
}

/// The profile file and where it was looked for; a missing file is an empty configuration.
fn load(env: Env<'_>) -> Result<(Option<PathBuf>, Config), String> {
    let Some(path) = config_path(env) else {
        return Ok((None, Config::default()));
    };
    match std::fs::read_to_string(&path) {
        Ok(text) => parse_config(&text)
            .map(|c| (Some(path.clone()), c))
            .map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((Some(path), Config::default())),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

/// The `ssm_helper` of the profile file's `default_profile` (S2.19 slice 2): the S3 verbs take no profile, so their
/// `--credentials-ssm` and `--lock-token-ssm` use the default profile's helper. `None` without a profile file, a
/// default profile or a helper in it, which those flags refuse.
///
/// # Errors
/// The profile file's refusal (a usage error naming the key, never a value).
pub(crate) fn default_ssm_helper(env: Env<'_>) -> Result<Option<PathBuf>, String> {
    let (_, config) = load(env)?;
    Ok(config
        .default_profile
        .as_deref()
        .and_then(|n| config.profiles.get(n))
        .and_then(|p| p.ssm_helper.clone()))
}

/// The refusal of a profile name the file does not hold.
fn unknown(name: &str, path: Option<&PathBuf>) -> String {
    match path {
        Some(p) => format!(
            "unknown profile `{}` (profiles are read from {})",
            shown(name),
            p.display()
        ),
        None => format!(
            "unknown profile `{}` (no profile file: neither XDG_CONFIG_HOME nor HOME is set)",
            shown(name)
        ),
    }
}

/// Whether `argv` puts `--profile` on a local verb (S7-R5): `core enable|disable`, `development ...`,
/// `trust reprovision ...` or `node claim|claim-info ...`, which ignore profiles.
pub(crate) fn profile_on_local(argv: &[&str]) -> bool {
    let Some(at) = argv.iter().position(|a| *a == "--profile") else {
        return false;
    };
    let rest: Vec<&str> = argv
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != at && *i != at.saturating_add(1))
        .map(|(_, a)| *a)
        .collect();
    crate::core::parse_argv(&rest).is_some()
        || crate::development::is_development(&rest)
        || crate::reprovision::is_reprovision(&rest)
        || crate::local::is_local(&rest)
        || crate::recovery::is_recovery(&rest)
        || crate::backup::is_backup_verify(&rest)
        || crate::package::is_package_verify(&rest)
}

/// Parses an invocation outside the local verbs: the profile verbs, or a remote command with its profile applied.
///
/// # Errors
/// A usage message.
pub(crate) fn parse(argv: &[&str], env: Env<'_>) -> Result<Invocation, String> {
    let (mut profile_flag, mut authority_flag) = (None, None);
    let (mut rest, mut words, mut opts) = (Vec::new(), Vec::new(), Vec::new());
    let mut it = argv.iter();
    while let Some(&a) = it.next() {
        let slot = match a {
            "--profile" => &mut profile_flag,
            "--authority" => &mut authority_flag,
            // WP-D1-14: `trust update`'s `--retry` is one token; the word after it is never its value (nor after
            // `login`'s `--password-prompt`, S2.19 slice 2)
            "--retry" | "--password-prompt" => {
                rest.push(a);
                opts.push((a, None));
                continue;
            }
            _ => {
                rest.push(a);
                // WP-D1-14: `--wait[=<seconds>]` is one token and takes no separate value
                if remote::is_wait_flag(a) {
                    opts.push((a, None));
                } else if a.starts_with("--") {
                    // every other remote option takes a value (it stays with its option and is never read as a word),
                    // except the console's value-less switches: reading the next argument as their value would hide
                    // a following `--endpoint` or `--pin` from the retarget rule below and send the profile's token
                    // to that target
                    let v = if crate::console::VALUELESS_SWITCHES.contains(&a) {
                        None
                    } else {
                        it.next().copied()
                    };
                    rest.extend(v);
                    opts.push((a, v));
                } else {
                    words.push(a);
                }
                continue;
            }
        };
        let v = it
            .next()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("{a} needs a value"))?;
        if slot.replace(*v).is_some() {
            return Err(format!("{a} given twice"));
        }
    }
    let (path, config) = load(env)?;
    if words.first() == Some(&"profile") {
        if profile_flag.is_some() || authority_flag.is_some() {
            return Err(
                "`profile list|show` takes no --profile or --authority: profile show <name>"
                    .to_owned(),
            );
        }
        let mut output = None;
        for (o, v) in opts {
            if o != "--output" {
                return Err(format!("{o} does not apply to `profile list|show`"));
            }
            let v = v
                .filter(|v| !v.is_empty())
                .ok_or("--output needs a value")?;
            if output.replace(remote::output(v)?).is_some() {
                return Err("--output given twice".to_owned());
            }
        }
        let output = output.unwrap_or_default();
        let name = match words.as_slice() {
            ["profile", "list"] => return Ok(Invocation::List { config, output }),
            ["profile", "show"] => config
                .default_profile
                .clone()
                .ok_or("profile show needs a name: there is no default_profile")?,
            ["profile", "show", name] => (*name).to_owned(),
            _ => {
                return Err(
                    "the profile commands are `profile list` and `profile show [<name>]`"
                        .to_owned(),
                );
            }
        };
        let profile = config
            .profiles
            .get(&name)
            .cloned()
            .ok_or_else(|| unknown(&name, path.as_ref()))?;
        return Ok(Invocation::Show {
            default: config.default_profile.as_deref() == Some(name.as_str()),
            token_file: token_path(env, &name),
            name,
            profile,
            output,
        });
    }
    // S7-R2: --profile, else default_profile, else none
    let selected = profile_flag
        .map(str::to_owned)
        .or(config.default_profile.clone());
    let profile = match selected.as_deref() {
        Some(n) => Some((
            n,
            config
                .profiles
                .get(n)
                .ok_or_else(|| unknown(n, path.as_ref()))?,
        )),
        None => None,
    };
    let flag = authority_flag
        .map(|a| {
            Authority::parse(a)
                .ok_or_else(|| format!("--authority {a}: use node, console or cluster"))
        })
        .transpose()?;
    // S7-R4: the endpoint fixes the authority on the wire, so the flag only confirms the profile's
    let authority = match (flag, profile) {
        (Some(f), Some((n, p))) if f != p.authority => {
            return Err(format!(
                "--authority {} does not match profile {n}'s authority {}: the endpoint fixes the authority",
                f.as_str(),
                p.authority.as_str()
            ));
        }
        (Some(f), _) => f,
        (None, Some((_, p))) => p.authority,
        (None, None) => Authority::Node,
    };
    // S7-R4, S7-R8: this build serves node and console authority, and at cluster authority only the S4.21 racks verbs,
    // the S4.2 broker verbs (XO ruling A, 17 November 2026: search, index list, bucket versions), (S3.9 slice 5) `job
    // reprocess`, the S4.19 inventory
    // verbs (tenant, namespace, bucket and user show and list), the S2.19 slice 11 namespace writes (security-profile
    // set, role-bindings grant|revoke), the S2.19 slice 15 bucket plugin-binding verbs (create, show, enable, disable,
    // config show|set), the S2.19 slice 13 system verbs (membership show|declare|drain|remove, role-bindings grant,
    // ingress-groups show|frontend-config|apply), the S2.19 slice 14 limits verbs (tenant, namespace and user limits
    // show and set), the S2.19 slice 16 verbs (system time-policy show|set, bucket integrity show|set, namespace
    // backup-policies create|show|verify), the S2.19 slice C18 verbs (user create, namespace keys list|show, racks
    // sessions create), the S2.19 slice C19 verbs (tenant create, namespace restores create|show|abort, bucket
    // plugin-bindings config options), `bucket ownership transfer` (the S4.19 gap), the S2.19 namespace key and export
    // verbs (namespace keys rotate|revoke, namespace backups export|exports show), the S2.19 tenant verbs (tenant
    // plugin-installations enable|disable, namespace create, user s3-credentials create|revoke), `api call` of a
    // cluster row, and the login that gives their session and the logout that ends it; anything else at cluster
    // authority is refused here, before any connection
    if authority == Authority::Console {
        return console_invocation(&rest, &opts, profile, env);
    }
    let cluster = authority == Authority::Cluster;
    if cluster
        && !matches!(
            words.as_slice(),
            ["racks", "snapshot" | "watch"]
                | ["racks", "sessions", "create"]
                | ["user", "create"]
                | ["namespace", "keys", ..]
                | ["tenant", "create", ..]
                | ["namespace", "restores", ..]
                | ["metrics"]
                | ["usage", "metered"]
                | ["search"]
                | ["index", "list"]
                | ["bucket", "versions"]
                | ["job", "reprocess"]
                | [
                    "namespace",
                    "security-profile" | "role-bindings" | "backup-policies" | "backups",
                    ..
                ]
                | ["bucket", "plugin-bindings", ..]
                | [
                    "system",
                    "membership" | "role-bindings" | "ingress-groups",
                    ..
                ]
                | ["system", "time-policy", ..]
                | ["bucket", "integrity", ..]
                | ["bucket", "ownership", "transfer"]
                | ["tenant", "plugin-installations", ..]
                // S2.19 tenant verbs: the namespace create and a tenant user's S3 key add and revoke
                | ["namespace", "create", ..]
                | ["user", "s3-credentials", ..]
                | ["tenant" | "namespace" | "bucket" | "user", "show" | "list"]
                | ["tenant" | "namespace" | "user", "limits", "show" | "set"]
                // S2.19: a tenant's and a namespace's usage
                | ["tenant" | "namespace", "usage", "show"]
                | ["login" | "logout"]
                | ["api", "call", ..]
        )
    {
        return Err(CLUSTER_UNSUPPORTED.to_owned());
    }
    let fallback = remote_fallback(&opts, profile, env)?;
    let r = remote::parse_argv_with(&rest, &fallback)?;
    // SEAM-17 INV-MGT-03: the endpoint fixes the authority on the wire, so a verb of the other authority is refused
    // here rather than sent to be misdirected
    match (&r.command, cluster) {
        // S4.21: `api call` at the authority its registry row is served at, node or cluster (call::Call::served_at)
        (remote::Command::Call(c), cluster) => c.served_at(cluster).map(|()| Invocation::Remote(r)),
        (
            remote::Command::RacksSnapshot { .. }
            | remote::Command::RacksWatch { .. }
            | remote::Command::RacksSessionCreate { .. }
            | remote::Command::UserCreate { .. }
            | remote::Command::KeyList { .. }
            | remote::Command::KeyShow { .. }
            | remote::Command::TenantCreate { .. }
            | remote::Command::RestoreCreate { .. }
            | remote::Command::RestoreShow { .. }
            | remote::Command::RestoreAbort { .. }
            | remote::Command::PluginBindingConfigOptions { .. }
            | remote::Command::NsMetrics { .. }
            | remote::Command::UsageMetered(_)
            | remote::Command::Search(_)
            | remote::Command::IndexList { .. }
            | remote::Command::BucketVersions { .. }
            | remote::Command::JobReprocess { .. }
            | remote::Command::NsSecurityProfileSet { .. }
            | remote::Command::NsRoleBindingGrant { .. }
            | remote::Command::NsRoleBindingRevoke { .. }
            | remote::Command::PluginBindingCreate { .. }
            | remote::Command::PluginBindingShow { .. }
            | remote::Command::PluginBindingEnable { .. }
            | remote::Command::PluginBindingDisable { .. }
            | remote::Command::PluginBindingConfigShow { .. }
            | remote::Command::PluginBindingConfigSet { .. }
            | remote::Command::MembershipShow
            | remote::Command::MembershipDeclare { .. }
            | remote::Command::MembershipDrain { .. }
            | remote::Command::MembershipRemove { .. }
            | remote::Command::SystemRoleBindingGrant { .. }
            | remote::Command::IngressGroupShow { .. }
            | remote::Command::IngressGroupFrontendConfig { .. }
            | remote::Command::IngressGroupApply { .. }
            | remote::Command::LimitsSet { .. }
            | remote::Command::TimePolicyShow
            | remote::Command::TimePolicySet { .. }
            | remote::Command::BucketIntegrityShow { .. }
            | remote::Command::BucketIntegritySet { .. }
            | remote::Command::BucketOwnershipTransfer { .. }
            | remote::Command::BackupPolicyCreate { .. }
            | remote::Command::BackupPolicyShow { .. }
            | remote::Command::BackupPolicyVerify { .. }
            | remote::Command::BackupCreate { .. }
            | remote::Command::BackupShow { .. }
            | remote::Command::KeyRotate { .. }
            | remote::Command::KeyRevoke { .. }
            | remote::Command::BackupExport { .. }
            | remote::Command::BackupExportShow { .. }
            | remote::Command::TenantInstallationCreate { .. }
            | remote::Command::TenantInstallationList { .. }
            | remote::Command::TenantInstallationShow { .. }
            | remote::Command::TenantInstallationEnable { .. }
            | remote::Command::TenantInstallationDisable { .. }
            | remote::Command::NamespaceCreate { .. }
            | remote::Command::UserCredentialCreate { .. }
            | remote::Command::UserCredentialRevoke { .. }
            | remote::Command::Inventory(_),
            false,
        ) => Err(format!(
            "`{}` is a cluster-authority route (agent.mgmt.cluster): give --authority cluster with the cluster \
                 endpoint, or a cluster profile",
            words.join(" ")
        )),
        (
            remote::Command::RacksSnapshot { .. }
            | remote::Command::RacksWatch { .. }
            | remote::Command::RacksSessionCreate { .. }
            | remote::Command::UserCreate { .. }
            | remote::Command::KeyList { .. }
            | remote::Command::KeyShow { .. }
            | remote::Command::TenantCreate { .. }
            | remote::Command::RestoreCreate { .. }
            | remote::Command::RestoreShow { .. }
            | remote::Command::RestoreAbort { .. }
            | remote::Command::PluginBindingConfigOptions { .. }
            | remote::Command::NsMetrics { .. }
            | remote::Command::UsageMetered(_)
            | remote::Command::Search(_)
            | remote::Command::IndexList { .. }
            | remote::Command::BucketVersions { .. }
            | remote::Command::JobReprocess { .. }
            | remote::Command::NsSecurityProfileSet { .. }
            | remote::Command::NsRoleBindingGrant { .. }
            | remote::Command::NsRoleBindingRevoke { .. }
            | remote::Command::PluginBindingCreate { .. }
            | remote::Command::PluginBindingShow { .. }
            | remote::Command::PluginBindingEnable { .. }
            | remote::Command::PluginBindingDisable { .. }
            | remote::Command::PluginBindingConfigShow { .. }
            | remote::Command::PluginBindingConfigSet { .. }
            | remote::Command::MembershipShow
            | remote::Command::MembershipDeclare { .. }
            | remote::Command::MembershipDrain { .. }
            | remote::Command::MembershipRemove { .. }
            | remote::Command::SystemRoleBindingGrant { .. }
            | remote::Command::IngressGroupShow { .. }
            | remote::Command::IngressGroupFrontendConfig { .. }
            | remote::Command::IngressGroupApply { .. }
            | remote::Command::LimitsSet { .. }
            | remote::Command::TimePolicyShow
            | remote::Command::TimePolicySet { .. }
            | remote::Command::BucketIntegrityShow { .. }
            | remote::Command::BucketIntegritySet { .. }
            | remote::Command::BucketOwnershipTransfer { .. }
            | remote::Command::BackupPolicyCreate { .. }
            | remote::Command::BackupPolicyShow { .. }
            | remote::Command::BackupPolicyVerify { .. }
            | remote::Command::BackupCreate { .. }
            | remote::Command::BackupShow { .. }
            | remote::Command::KeyRotate { .. }
            | remote::Command::KeyRevoke { .. }
            | remote::Command::BackupExport { .. }
            | remote::Command::BackupExportShow { .. }
            | remote::Command::TenantInstallationCreate { .. }
            | remote::Command::TenantInstallationList { .. }
            | remote::Command::TenantInstallationShow { .. }
            | remote::Command::TenantInstallationEnable { .. }
            | remote::Command::TenantInstallationDisable { .. }
            | remote::Command::NamespaceCreate { .. }
            | remote::Command::UserCredentialCreate { .. }
            | remote::Command::UserCredentialRevoke { .. }
            | remote::Command::Inventory(_)
            | remote::Command::Login { .. }
            | remote::Command::Logout,
            true,
        )
        | (_, false) => Ok(Invocation::Remote(r)),
        (_, true) => Err(CLUSTER_UNSUPPORTED.to_owned()),
    }
}

/// The refusal of a verb this build does not serve at cluster authority.
const CLUSTER_UNSUPPORTED: &str = "authority cluster is not supported by this nv-stxctl build for this command: at \
                                   cluster authority it serves `login --username`, `logout`, `racks snapshot`, \
                                   `racks watch`, `racks sessions create`, `user create`, `namespace keys \
                                   list|show|rotate|revoke`, \
                                   `tenant create`, `namespace restores create|show|abort`, `bucket plugin-bindings \
                                   config options`, \
                                   `metrics`, `usage metered`, `search`, `index list`, `bucket versions`, \
                                   `job reprocess`, the `tenant`, `namespace`, `bucket` and `user` show and list verbs, \
                                   `namespace security-profile set`, `namespace role-bindings grant|revoke`, `bucket plugin-bindings \
                                   create|show|enable|disable|config show|config set`, `system membership \
                                   show|declare|drain|remove`, `system role-bindings grant`, `system \
                                   ingress-groups show|frontend-config|apply`, `system time-policy show|set`, \
                                   `bucket integrity show|set`, `namespace backup-policies create|show|verify`, \
                                   `namespace backups create|show|export|exports show`, `tenant \
                                   plugin-installations create|list|show|enable|disable`, `namespace create`, \
                                   `user s3-credentials create|revoke`, \
                                   the `tenant`, `namespace` and `user` limits show and set verbs, `tenant usage \
                                   show`, `namespace usage show` and `api call` of a \
                                   cluster-authority route only";

/// The node and cluster transports' fallback from the selected profile (S7-R2, S7-R3).
fn remote_fallback(
    opts: &[(&str, Option<&str>)],
    profile: Option<(&str, &Profile)>,
    env: Env<'_>,
) -> Result<Fallback, String> {
    Ok(match profile {
        None => Fallback::default(),
        Some((n, p)) => {
            // S2.19 slice 2: `--token-ssm` names the token as `--token-file` does
            let explicit_token = opts
                .iter()
                .any(|(o, _)| *o == "--token-file" || *o == "--token-ssm");
            // S7-R3 as amended (review MED-1, owner re-ruled HIGH): the profile's token goes only to the profile's own
            // endpoint under its own CA. An explicit --endpoint or --ca-file means another target, which gets no
            // profile token (as before profiles existed) unless --token-file names one
            let retargeted = opts
                .iter()
                .any(|(o, _)| *o == "--endpoint" || *o == "--ca-file");
            let token_file = if explicit_token || retargeted {
                None
            } else {
                Some(token_path(env, n).ok_or(
                    "no token file for the profile: set XDG_STATE_HOME or HOME, or give --token-file",
                )?)
            };
            Fallback {
                endpoint: Some(p.endpoint.clone()),
                ca_file: p.ca_file.clone(),
                token_file,
                output: p.output,
                ssm_helper: p.ssm_helper.clone(),
            }
        }
    })
}

/// A console-authority command with its profile applied (S7-R8): the profile's token goes only to the profile's own
/// endpoint under its own pin, so an explicit `--endpoint` or `--pin` sends none unless `--token-file` names one.
fn console_invocation(
    rest: &[&str],
    opts: &[(&str, Option<&str>)],
    profile: Option<(&str, &Profile)>,
    env: Env<'_>,
) -> Result<Invocation, String> {
    let fallback = match profile {
        None => ConsoleFallback::default(),
        Some((n, p)) => {
            // S2.19 slice 2: `--token-ssm` names the token as `--token-file` does
            let explicit_token = opts
                .iter()
                .any(|(o, _)| *o == "--token-file" || *o == "--token-ssm");
            let retargeted = opts
                .iter()
                .any(|(o, _)| *o == "--endpoint" || *o == "--pin");
            let token_file = if explicit_token || retargeted {
                None
            } else {
                Some(token_path(env, n).ok_or(
                    "no token file for the profile: set XDG_STATE_HOME or HOME, or give --token-file",
                )?)
            };
            ConsoleFallback {
                endpoint: Some(p.endpoint.clone()),
                pin: p.pin,
                token_file,
                output: p.output,
                ssm_helper: p.ssm_helper.clone(),
            }
        }
    };
    console::parse_argv_with(rest, &fallback).map(Invocation::Console)
}

/// Rows as aligned columns, two spaces apart, trailing blanks trimmed.
fn columns<const N: usize>(rows: &[[&str; N]]) -> String {
    let mut widths = [0_usize; N];
    for row in rows {
        for (w, c) in widths.iter_mut().zip(row) {
            *w = (*w).max(c.len());
        }
    }
    let mut s = String::new();
    for row in rows {
        let cells: Vec<String> = row
            .iter()
            .zip(widths)
            .map(|(c, w)| format!("{c:<w$}"))
            .collect();
        s.push_str(cells.join("  ").trim_end());
        s.push('\n');
    }
    s
}

/// An `output` value as the file spells it.
fn output_text(o: Output) -> &'static str {
    o.as_str()
}

impl Invocation {
    /// The output mode the invocation resolved: the flag, else the profile's `output`, else `agent` (S2.19 D1).
    pub(crate) fn output(&self) -> Output {
        match self {
            Self::Remote(r) => r.output,
            Self::Console(c) => c.output,
            Self::List { output, .. } | Self::Show { output, .. } => *output,
        }
    }

    /// The same invocation printing as `o` (S2.19 slice 2: `main` runs an `agent` or `raw` invocation as `json`).
    pub(crate) fn set_output(&mut self, o: Output) {
        match self {
            Self::Remote(r) => r.output = o,
            Self::Console(c) => c.output = o,
            Self::List { output, .. } | Self::Show { output, .. } => *output = o,
        }
    }
}

/// `profile list` (S7-R6): NAME, AUTHORITY, ENDPOINT and DEFAULT (`*`).
pub(crate) fn list(config: &Config, output: Output) -> String {
    #[derive(Serialize)]
    struct Row<'a> {
        name: &'a str,
        authority: Authority,
        endpoint: &'a str,
        default: bool,
    }
    #[derive(Serialize)]
    struct List<'a> {
        profiles: Vec<Row<'a>>,
    }
    let rows: Vec<Row<'_>> = config
        .profiles
        .iter()
        .map(|(name, p)| Row {
            name,
            authority: p.authority,
            endpoint: &p.endpoint,
            default: config.default_profile.as_deref() == Some(name.as_str()),
        })
        .collect();
    match output {
        Output::Json | Output::Agent | Output::Raw => {
            let mut s = serde_json::to_string(&List { profiles: rows }).unwrap_or_default();
            s.push('\n');
            s
        }
        Output::Table => {
            let mut table = vec![["NAME", "AUTHORITY", "ENDPOINT", "DEFAULT"]];
            table.extend(rows.iter().map(|r| {
                [
                    r.name,
                    r.authority.as_str(),
                    r.endpoint,
                    if r.default { "*" } else { "" },
                ]
            }));
            columns(&table)
        }
    }
}

/// `profile show` (S7-R6): the resolved values, the token path and whether it exists; the token is never read.
pub(crate) fn show(
    name: &str,
    p: &Profile,
    default: bool,
    token_file: Option<&PathBuf>,
    output: Output,
) -> String {
    #[derive(Serialize)]
    struct Show<'a> {
        name: &'a str,
        authority: Authority,
        endpoint: &'a str,
        ca_file: Option<String>,
        pin: Option<String>,
        output: Option<&'static str>,
        default: bool,
        token_file: Option<String>,
        token_present: bool,
    }
    let present = token_file.is_some_and(|t| std::fs::symlink_metadata(t).is_ok());
    let v = Show {
        name,
        authority: p.authority,
        endpoint: &p.endpoint,
        ca_file: p.ca_file.as_ref().map(|c| c.display().to_string()),
        pin: p.pin.as_ref().map(console::pin_text),
        output: p.output.map(output_text),
        default,
        token_file: token_file.map(|t| t.display().to_string()),
        token_present: present,
    };
    match output {
        Output::Json | Output::Agent | Output::Raw => {
            let mut s = serde_json::to_string(&v).unwrap_or_default();
            s.push('\n');
            s
        }
        Output::Table => columns(&[
            ["NAME", v.name],
            ["AUTHORITY", v.authority.as_str()],
            ["ENDPOINT", v.endpoint],
            ["CA-FILE", v.ca_file.as_deref().unwrap_or("-")],
            ["PIN", v.pin.as_deref().unwrap_or("-")],
            ["OUTPUT", v.output.unwrap_or("-")],
            ["DEFAULT", if v.default { "yes" } else { "no" }],
            ["TOKEN-FILE", v.token_file.as_deref().unwrap_or("-")],
            ["TOKEN", if present { "present" } else { "absent" }],
        ]),
    }
}

/// Runs `inv`; a remote command's token file owner is checked by `owned`.
pub(crate) fn run(
    inv: &Invocation,
    owned: &OwnerCheck,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let text = match inv {
        Invocation::Remote(r) => return remote::run_with(r, owned, out, err),
        Invocation::Console(c) => return console::run(c, owned, out, err),
        Invocation::List { config, output } => list(config, *output),
        Invocation::Show {
            name,
            profile,
            default,
            token_file,
            output,
        } => show(name, profile, *default, token_file.as_ref(), *output),
    };
    let _ = out.write_all(text.as_bytes());
    0
}

#[cfg(test)]
mod tests;
