//! The console authority (WP-D1-14 slice 1; SEAM-17 §3.24.1 `--authority` and nv-stx3's S7-R8/R9 rulings of
//! 8 November 2026; SEAM-23 §3.23 and OD-CON-12 (a)): the workstation CLI against the console API.
//!
//! `nv-stxctl [--profile <name>] [--authority console] [--endpoint https://<host>[:<port>]] [--pin sha256:<hex>]
//! [--token-file <path>] [--output table|json] <command>`
//!
//! - `console devices list`: `GET /v1/system/registered-devices`, the console's registry.
//! - `console devices show <node_id>` (slice 3): `GET /v1/system/registered-devices/{node_id}`, one registered card; an
//!   unknown card is the console's concealed 404, exit 5.
//! - `console authorizations list [--user-code <code>]` (WP-D1-14 slice 2; SEAM-23 §3.4.3, §3.23):
//!   `GET /v1/system/device-authorizations?state=pending`, the cards waiting for approval, or `?user_code=<code>`, the
//!   one pending authorization a card displays.
//! - `console authorizations approve <user_code> --fingerprint nvfp1:… [--actions <a,b,…>] [--reason <text>]`
//!   (SEAM-23 §3.23): finds the one pending authorization under the user code, then
//!   `POST /v1/system/device-authorizations/{dz}/approve` `{expected_fingerprint, delegated_actions, reason}`. The
//!   console approves only when the fingerprint is the card's (§3.4.3), so a user code alone claims nothing
//!   (INV-CON-04). Without `--actions` the approval delegates the seam's default set for an enrolled card (§3.5.3, the
//!   PDK role's default: `standard` groups 1-6 plus `dev`, never `transfer`) narrowed to what the card requested, since
//!   the console takes only `delegated_actions ⊆ requested_actions`; the set sent is printed on stderr. A card that
//!   requested none of them is refused locally (exit 2, nothing approved): name the actions with `--actions`. With
//!   `--actions` exactly that list is sent. Every console is a PDK console until WP-D3-29 adds the production role,
//!   whose default omits `dev`.
//!   No pending authorization under the code is exit 5 (`not_found`) with nothing sent; a refusal (a
//!   read-only administrator's `AUZ_DENIED`, a wrong fingerprint) exits by its problem; a lost answer to the approve
//!   is 12 (`outcome_unknown`).
//! - `console authorizations deny <user_code> [--reason <text>]` (slice 4; SEAM-23 §3.4.3, §3.23): the same lookup, then
//!   `POST /v1/system/device-authorizations/{dz}/deny` `{reason}`; the card's redeem then fails
//!   (`CON_AUTHORIZATION_DENIED`). The same exits as approve: no pending authorization is 5 with nothing sent, a lost
//!   answer to the deny is 12.
//! - `console dev sessions create|list|show|stop` (WP-D1-04, [`dev_sessions`]): the PDK console's `/dev/v1/sessions`.
//! - `--pin` (or a console profile's `pin`) is `sha256:` and 64 lowercase hex digits: the SHA-256 of the console's
//!   TLS anchor certificate DER, the `ca_sha256` that `nv-stx-console pin` prints and a card registers (SEAM-23
//!   §3.4.1), never an SPKI hash. The connection is verified only by SEAM-13's `console_client_config`: TLS 1.3, the
//!   pinned anchor the only root (no OS trust store, no disabled verification), the leaf chaining to it, valid now and
//!   for the endpoint's host. A wrong pin fails the handshake before any request byte is written.
//! - The authority is fixed before any connection ([`crate::profile::parse`]): a console verb runs only at console
//!   authority and a node verb only at node authority; `--ca-file` (a node's `MK`) is refused here. With no profile,
//!   `--authority console --endpoint … --pin …` works on flags alone; without a pin there is no console connection.
//! - Tokens follow S7-R3: `--token-file`, else the profile's `<name>.token` in the state directory, read by
//!   [`load_token`] (a regular 0600 file the caller owns, never a link). An explicit `--endpoint` or `--pin` retargets,
//!   so the profile's token is not sent unless `--token-file` names one. A token is never on argv and never printed.
//! - Output and exit codes are the node grammar's (SEAM-20 §3.26): 0 for a 2xx, a problem by its kind and effect, 13
//!   when no verified connection was made, 2 for usage.
//! - `console dev os-actions report|list <ds>` (WP-D1-04, [`dev_os_actions`]): the PDK console's
//!   `/dev/v1/sessions/{ds}/os-actions` records.
//! - `console dev artifacts record|list|show <ds> …` (WP-D1-04, [`dev_artifacts`]): the PDK console's
//!   `/dev/v1/sessions/{ds}/artifacts` records.
//! - `console dev bundles create|list|show <ds> …` (WP-D1-04, [`dev_bundles`]): the PDK console's
//!   `/dev/v1/sessions/{ds}/bundles` reproduction-bundle records.
//! - `console dev core-bootstraps record|list|show <ds> …` (WP-D1-04, [`dev_core_bootstraps`]): the PDK console's
//!   `/dev/v1/sessions/{ds}/core-bootstraps` records of `nv-stx-plugin core bootstrap`.
//! - `console dev builds request|list|show|cancel <ds> …` (WP-D1-04, [`dev_builds`]): the PDK console's
//!   `/dev/v1/sessions/{ds}/builds` records, which the off-card runner moves on.
//! - `console dev runs submit|list|show|cancel <ds> …` (WP-D1-04, [`dev_runs`]): the PDK console's
//!   `/dev/v1/sessions/{ds}/runs` scenario-run records, which the runner moves on.
//! - `console dev faults create|list|show|remove <ds> …` (WP-D1-04, [`dev_faults`]): the PDK console's
//!   `/dev/v1/sessions/{ds}/faults` fault records (recorded only; nothing is armed).

use std::io::Write;
use std::path::PathBuf;

use nv_stx_errors::map::cli::exit_code;
use nv_stx_errors::{Effect, ErrorKind};
use nv_stx_identity::node::NodeFingerprint;
use nv_stx_identity::tls::console::{ConsolePin, console_client_config};
use nv_stx_mgmt_api::health::get_request;
use nv_stx_types::id::DeviceAuthorizationId;

use crate::remote::{
    EXIT_INTERNAL, EXIT_USAGE, Failure, Output, OwnerCheck, exchange_over, load_token, output,
    parse_endpoint, problem_exit, transport_exit,
};

/// The console registry (SEAM-23 §3.13).
const REGISTERED_DEVICES_PATH: &str = "/v1/system/registered-devices";
/// The device authorizations (SEAM-23 §3.4.3).
const DEVICE_AUTHORIZATIONS_PATH: &str = "/v1/system/device-authorizations";
/// The seam's default delegation for an enrolled card (SEAM-23 §3.5.3, the PDK-role default column): `standard` (groups
/// 1-6) plus `dev`, in code order; group 8 `transfer` is never in a default (OD-CON-14).
const DEFAULT_ACTIONS: [&str; 7] = [
    "observe",
    "packages",
    "installations",
    "core_upgrade",
    "node_config",
    "service_ops",
    "dev",
];
/// The approve `reason` when `--reason` is absent.
const DEFAULT_REASON: &str = "approved with nv-stxctl";
/// The deny `reason` when `--reason` is absent.
const DEFAULT_DENY_REASON: &str = "denied with nv-stxctl";
/// The `User-Agent`.
const USER_AGENT: &str = concat!("nv-stxctl/", env!("CARGO_PKG_VERSION"));

/// A console-authority command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConsoleCommand {
    /// `console devices list`: `GET /v1/system/registered-devices`.
    DevicesList,
    /// `console devices show <node_id>`: `GET /v1/system/registered-devices/{node_id}`.
    DevicesShow(String),
    /// `console authorizations list [--user-code <code>]`.
    AuthorizationsList {
        /// The user code a card displays; `None` lists every pending authorization.
        user_code: Option<String>,
    },
    /// `console authorizations approve <user_code> --fingerprint nvfp1:… [--actions …] [--reason …]`.
    /// `console authorizations deny <user_code> [--reason …]`.
    AuthorizationsDeny {
        /// The user code the card displays.
        user_code: String,
        /// The denial's reason.
        reason: String,
    },
    AuthorizationsApprove {
        /// The user code the card displays.
        user_code: String,
        /// The card's fingerprint in its canonical display form.
        fingerprint: String,
        /// The delegated actions, in the order given; `None` for the seam's default set ([`DEFAULT_ACTIONS`]).
        actions: Option<Vec<String>>,
        /// The approval's reason.
        reason: String,
    },
    /// `console dev os-actions …` (WP-D1-04; [`dev_os_actions`]).
    DevOsActions(dev_os_actions::DevOsActionsCommand),
    /// `console dev artifacts …` (WP-D1-04; [`dev_artifacts`]).
    DevArtifacts(dev_artifacts::DevArtifactsCommand),
    /// `console dev bundles …` (WP-D1-04; [`dev_bundles`]).
    DevBundles(dev_bundles::DevBundlesCommand),
    /// `console dev core-bootstraps …` (WP-D1-04; [`dev_core_bootstraps`]).
    DevCoreBootstraps(dev_core_bootstraps::DevCoreBootstrapsCommand),
    /// `console dev builds …` (WP-D1-04; [`dev_builds`]).
    DevBuilds(dev_builds::DevBuildsCommand),
    /// `console dev runs …` (WP-D1-04; [`dev_runs`]).
    DevRuns(dev_runs::DevRunsCommand),
    /// `console dev faults …` (WP-D1-04; [`dev_faults`]).
    DevFaults(dev_faults::DevFaultsCommand),
    /// `console groups …` (WP-D3-29 task 5; [`groups`]).
    Groups(groups::GroupsCommand),
    /// `console dev sessions …` (WP-D1-04; [`dev_sessions`]).
    DevSessions(dev_sessions::DevSessionsCommand),
}

impl ConsoleCommand {
    /// Whether the command changes the console (a lost answer is then `outcome_unknown`, never "nothing done").
    fn mutation(&self) -> bool {
        matches!(
            self,
            Self::AuthorizationsApprove { .. } | Self::AuthorizationsDeny { .. }
        )
    }
}

/// A user code: 1-16 of `[A-Za-z0-9-]` (the console normalises case and `-`, SEAM-23 §3.4.3), so it can never reshape
/// the query.
fn user_code(s: &str) -> Result<String, String> {
    ((1..=16).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        .then(|| s.to_owned())
        .ok_or_else(|| "the user code is 1-16 letters, digits and `-`".to_owned())
}

/// `--actions a,b,…`: each 1-64 of `[a-z0-9._-]`, the console's own rule (SEAM-23 §3.5.3 action names).
fn actions(s: &str) -> Result<Vec<String>, String> {
    s.split(',')
        .map(|a| {
            ((1..=64).contains(&a.len())
                && a.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
                }))
            .then(|| a.to_owned())
            .ok_or_else(|| {
                "--actions is a comma-separated list of action names ([a-z0-9._-])".to_owned()
            })
        })
        .collect()
}

/// One console-authority invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConsoleRemote {
    /// The endpoint host (a name or an IP literal, without brackets); also the identity the leaf must be valid for.
    pub(crate) host: String,
    /// The endpoint port.
    pub(crate) port: u16,
    /// SHA-256 of the console's TLS anchor certificate.
    pub(crate) anchor: [u8; 32],
    /// The console session's access token, in a 0600 file.
    pub(crate) token_file: Option<PathBuf>,
    /// The command.
    pub(crate) command: ConsoleCommand,
    /// `--output`.
    pub(crate) output: Output,
}

/// What a console profile supplies (S7-R2): each value is used only when its flag is absent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ConsoleFallback {
    /// The profile's `endpoint`.
    pub(crate) endpoint: Option<String>,
    /// The profile's `pin`.
    pub(crate) pin: Option<[u8; 32]>,
    /// The profile's token file (S7-R3), absent when the invocation retargets.
    pub(crate) token_file: Option<PathBuf>,
    /// The profile's `output`.
    pub(crate) output: Option<Output>,
}

/// A pin: exactly `sha256:` and 64 lowercase hex digits (S7-R8); `None` for anything else.
pub(crate) fn parse_pin(s: &str) -> Option<[u8; 32]> {
    let hex = s.strip_prefix("sha256:")?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0u8; 32];
    for (o, pair) in out.iter_mut().zip(hex.as_bytes().chunks(2)) {
        *o = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// A pin as `sha256:<hex>`.
pub(crate) fn pin_text(pin: &[u8; 32]) -> String {
    let hex: String = pin.iter().map(|x| format!("{x:02x}")).collect();
    format!("sha256:{hex}")
}

/// Parses argv (without the program name, `--profile` and `--authority`, which [`crate::profile::parse`] took),
/// taking each value a flag does not give from `fb`.
///
/// # Errors
/// A usage message, naming a key and never a pin or token value.
pub(crate) fn parse_argv_with(
    argv: &[&str],
    fb: &ConsoleFallback,
) -> Result<ConsoleRemote, String> {
    let (mut endpoint, mut pin, mut token_file, mut output_flag) = (None, None, None, None);
    // slice 2: the authorization verbs' own options
    let (mut code_flag, mut fingerprint, mut actions_flag, mut reason) = (None, None, None, None);
    let (mut if_match, mut dev_flags) = (None, Vec::new());
    let mut it = argv.iter();
    let mut words = Vec::new();
    while let Some(&a) = it.next() {
        let slot = match a {
            "--endpoint" => &mut endpoint,
            "--pin" => &mut pin,
            "--token-file" => &mut token_file,
            "--output" => &mut output_flag,
            "--user-code" => &mut code_flag,
            "--fingerprint" => &mut fingerprint,
            "--actions" => &mut actions_flag,
            "--reason" => &mut reason,
            "--if-match" => &mut if_match,
            "--ca-file" => {
                return Err(
                    "--ca-file pins a node's MK: the console is pinned by --pin sha256:<anchor>"
                        .to_owned(),
                );
            }
            // the `console dev` verbs' options, in the order given, in ONE list (`--card` belongs to both
            // `dev sessions create` and `dev os-actions report`): each verb's parser takes its own and refuses the rest
            _ if dev_sessions::FLAGS.contains(&a)
                || dev_os_actions::FLAGS.contains(&a)
                || dev_artifacts::FLAGS.contains(&a)
                || dev_bundles::FLAGS.contains(&a)
                || dev_core_bootstraps::FLAGS.contains(&a)
                || dev_builds::FLAGS.contains(&a)
                || dev_runs::FLAGS.contains(&a)
                || dev_faults::FLAGS.contains(&a) =>
            {
                let v = it.next().filter(|v| !v.is_empty());
                dev_flags.push((a, *v.ok_or_else(|| format!("{a} needs a value"))?));
                continue;
            }
            _ if a.starts_with("--") => {
                return Err(format!("{a} does not apply at console authority"));
            }
            _ => {
                words.push(a);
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
    let command = match words.as_slice() {
        ["console", "devices", "list"] => ConsoleCommand::DevicesList,
        ["console", "devices", "show", id] => ConsoleCommand::DevicesShow(
            nv_stx_types::id::NodeId::parse_text(id)
                .map(|_| (*id).to_owned())
                .map_err(|_| format!("{id} is not a node ID (nd_…)"))?,
        ),
        ["console", "dev", "os-actions", rest @ ..] => {
            ConsoleCommand::DevOsActions(dev_os_actions::parse(rest, &dev_flags)?)
        }
        ["console", "dev", "artifacts", rest @ ..] => {
            ConsoleCommand::DevArtifacts(dev_artifacts::parse(rest, &dev_flags)?)
        }
        ["console", "dev", "bundles", rest @ ..] => {
            ConsoleCommand::DevBundles(dev_bundles::parse(rest, &dev_flags)?)
        }
        ["console", "dev", "core-bootstraps", rest @ ..] => {
            ConsoleCommand::DevCoreBootstraps(dev_core_bootstraps::parse(rest, &dev_flags)?)
        }
        ["console", "dev", "builds", rest @ ..] => {
            ConsoleCommand::DevBuilds(dev_builds::parse(rest, &dev_flags)?)
        }
        ["console", "dev", "runs", rest @ ..] => {
            ConsoleCommand::DevRuns(dev_runs::parse(rest, &dev_flags)?)
        }
        ["console", "dev", "faults", rest @ ..] => {
            ConsoleCommand::DevFaults(dev_faults::parse(rest, &dev_flags)?)
        }
        ["console", "groups", rest @ ..] => {
            ConsoleCommand::Groups(groups::parse(rest, if_match.take())?)
        }
        ["console", "dev", "sessions", rest @ ..] => {
            ConsoleCommand::DevSessions(dev_sessions::parse(rest, &dev_flags)?)
        }
        ["console", "authorizations", "list"] => ConsoleCommand::AuthorizationsList {
            user_code: code_flag.map(user_code).transpose()?,
        },
        ["console", "authorizations", "approve", code] => {
            let fp = fingerprint.ok_or("authorizations approve needs --fingerprint nvfp1:…")?;
            // the canonical display form, so the console compares like with like
            let fingerprint = NodeFingerprint::parse_display(fp)
                .map_err(|_| "--fingerprint is not a card fingerprint (nvfp1:…)".to_owned())?
                .display();
            let reason = reason.unwrap_or(DEFAULT_REASON);
            if reason.len() > 256 {
                return Err("--reason is at most 256 bytes".to_owned());
            }
            ConsoleCommand::AuthorizationsApprove {
                user_code: user_code(code)?,
                fingerprint,
                actions: actions_flag.map(actions).transpose()?,
                reason: reason.to_owned(),
            }
        }
        ["console", "authorizations", "deny", code] => {
            let reason = reason.unwrap_or(DEFAULT_DENY_REASON);
            if reason.len() > 256 {
                return Err("--reason is at most 256 bytes".to_owned());
            }
            ConsoleCommand::AuthorizationsDeny {
                user_code: user_code(code)?,
                reason: reason.to_owned(),
            }
        }
        _ => {
            return Err(
                "console authority serves `console devices list|show <node_id>`, `console authorizations list \
                 [--user-code <code>]`, `console authorizations approve <user_code> --fingerprint nvfp1:… \
                 [--actions <a,b>] [--reason <text>]` and `console authorizations deny <user_code> [--reason \
                 <text>]`, `console groups …`, `console dev sessions create|list|show|stop` and `console dev \
                 os-actions report|list`, `console dev artifacts record|list|show`, `console dev bundles \
                 create|list|show`, `console dev core-bootstraps record|list|show`, `console dev builds \
                 request|list|show|cancel`, `console dev runs submit|list|show|cancel` and `console dev faults \
                 create|list|show|remove`; node verbs need node authority"
                    .to_owned(),
            );
        }
    };
    let approve = matches!(command, ConsoleCommand::AuthorizationsApprove { .. });
    if let (Some((f, _)), false) = (
        dev_flags.first(),
        matches!(
            command,
            ConsoleCommand::DevSessions(_)
                | ConsoleCommand::DevOsActions(_)
                | ConsoleCommand::DevArtifacts(_)
                | ConsoleCommand::DevBundles(_)
                | ConsoleCommand::DevCoreBootstraps(_)
                | ConsoleCommand::DevBuilds(_)
                | ConsoleCommand::DevRuns(_)
                | ConsoleCommand::DevFaults(_)
        ),
    ) {
        return Err(format!(
            "{f} belongs to `console dev sessions create`, `console dev os-actions report`, `console dev \
             artifacts record`, `console dev bundles create`, `console dev core-bootstraps record`, `console dev \
             builds request`, `console dev runs submit` or `console dev faults create` only"
        ));
    }
    if if_match.is_some() {
        return Err("--if-match belongs to `console groups rename|delete` only".to_owned());
    }
    if code_flag.is_some() && !matches!(command, ConsoleCommand::AuthorizationsList { .. }) {
        return Err("--user-code belongs to `console authorizations list` only".to_owned());
    }
    let deny = matches!(command, ConsoleCommand::AuthorizationsDeny { .. });
    if !approve && (fingerprint.is_some() || actions_flag.is_some()) {
        return Err(
            "--fingerprint and --actions belong to `console authorizations approve` only"
                .to_owned(),
        );
    }
    if !approve && !deny && reason.is_some() {
        return Err("--reason belongs to `console authorizations approve|deny` only".to_owned());
    }
    let endpoint = endpoint
        .or(fb.endpoint.as_deref())
        .ok_or("--endpoint is required")?;
    let (host, port) = parse_endpoint(endpoint)
        .ok_or_else(|| format!("--endpoint {endpoint} is not https://host[:port]"))?;
    // S7-R8: no pin, no console connection (never a fallback to system roots)
    let anchor = match pin {
        Some(p) => parse_pin(p).ok_or("--pin must be sha256:<64 lowercase hex digits>")?,
        None => fb
            .pin
            .ok_or("--pin is required at console authority (sha256:<ca_sha256>)")?,
    };
    let output = match output_flag.map(output).transpose()? {
        Some(o) => o,
        None => fb.output.unwrap_or_default(),
    };
    Ok(ConsoleRemote {
        host,
        port,
        anchor,
        token_file: token_file
            .map(PathBuf::from)
            .or_else(|| fb.token_file.clone()),
        command,
        output,
    })
}

/// The `POST` head for `path` with a JSON body of `len` bytes: [`get_request`]'s head (its host and token checks, its
/// header order) with the method and the body headers. `None` if that head is not the shape this expects.
fn post_head(path: &str, host: &str, token: Option<&str>, len: usize) -> Option<String> {
    let head = get_request(path, host, token, USER_AGENT).ok()?;
    let rest = head.strip_prefix("GET ")?;
    let rest = rest.strip_suffix("Connection: close\r\n\r\n")?;
    Some(format!(
        "POST {rest}Content-Type: application/json\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
    ))
}

/// One request to the console over a new connection verified by the pinned anchor (SEAM-23 INV-CON-13): the console is
/// authenticated only by `anchor` and the endpoint's name, and the handshake completes before any request byte.
fn send(c: &ConsoleRemote, parts: &[&[u8]]) -> Result<(u16, Vec<u8>), Failure> {
    let pin = ConsolePin {
        anchor_sha256: c.anchor,
        spki_sha256: None,
        identity: c.host.clone(),
    };
    let cfg = console_client_config(pin).map_err(|e| Failure {
        msg: e.to_string(),
        sent: false,
    })?;
    exchange_over(&c.host, c.port, cfg, parts)
}

/// Prints a response (the verified identity on stderr, the body on stdout) and returns its exit code.
fn answer(
    c: &ConsoleRemote,
    host: &str,
    status: u16,
    body: &[u8],
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let _ = writeln!(
        err,
        "console {host} (verified: console-tls-v1, anchor {})",
        pin_text(&c.anchor)
    );
    if !body.is_empty() {
        let _ = out.write_all(body);
        if c.output == Output::Table {
            let _ = writeln!(out);
        }
    }
    if (200..300).contains(&status) {
        0
    } else {
        let _ = writeln!(err, "HTTP {status}");
        problem_exit(body)
    }
}

/// Reports a request that got no answer; `mutation` when it could have changed the console.
fn failed(host: &str, f: &Failure, mutation: bool, err: &mut impl Write) -> u8 {
    let what = if f.sent {
        "no response"
    } else {
        "no verified connection"
    };
    let _ = writeln!(err, "nv-stxctl: {host}: {what}: {}", f.msg);
    transport_exit(f, mutation)
}

/// What `approve` or `deny` sends once the lookup named the authorization.
enum Decision<'a> {
    Approve {
        fingerprint: &'a str,
        explicit: &'a Option<Vec<String>>,
        reason: &'a str,
    },
    Deny {
        reason: &'a str,
    },
}

/// The single pending authorization a `?user_code=` answer lists: its `device_authorization_id` and its
/// `requested_actions`. `Ok(None)` for none, `Err` for a body that is not the list or lists more than one.
fn single_pending(body: &[u8]) -> Result<Option<(String, Vec<String>)>, ()> {
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|_| ())?;
    match v.get("items").and_then(|i| i.as_array()).map(Vec::as_slice) {
        Some([]) => Ok(None),
        Some([one]) => {
            let dz = one
                .get("device_authorization_id")
                .and_then(|d| d.as_str())
                .filter(|d| DeviceAuthorizationId::parse_text(d).is_ok())
                .ok_or(())?;
            let requested = one
                .get("requested_actions")
                .and_then(|r| r.as_array())
                .ok_or(())?
                .iter()
                .map(|a| a.as_str().map(str::to_owned).ok_or(()))
                .collect::<Result<Vec<_>, ()>>()?;
            Ok(Some((dz.to_owned(), requested)))
        }
        _ => Err(()),
    }
}

/// The default delegation for a card that requested `requested`: [`DEFAULT_ACTIONS`] it requested, in code order.
fn default_actions(requested: &[String]) -> Vec<String> {
    DEFAULT_ACTIONS
        .iter()
        .filter(|a| requested.iter().any(|r| r == *a))
        .map(|a| (*a).to_owned())
        .collect()
}

/// Runs `c`, the token file's owner checked by `owned`.
pub(crate) fn run(
    c: &ConsoleRemote,
    owned: &OwnerCheck,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let token = match c
        .token_file
        .as_deref()
        .map(|p| load_token(p, owned))
        .transpose()
    {
        Ok(t) => t,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_USAGE;
        }
    };
    let host = if c.host.contains(':') {
        format!("[{}]:{}", c.host, c.port)
    } else {
        format!("{}:{}", c.host, c.port)
    };
    let get = |target: &str| get_request(target, &host, token.as_deref(), USER_AGENT);
    let (target, approve) = match &c.command {
        ConsoleCommand::DevicesList => (REGISTERED_DEVICES_PATH.to_owned(), None),
        ConsoleCommand::DevicesShow(id) => (format!("{REGISTERED_DEVICES_PATH}/{id}"), None),
        ConsoleCommand::AuthorizationsList { user_code: None } => {
            (format!("{DEVICE_AUTHORIZATIONS_PATH}?state=pending"), None)
        }
        ConsoleCommand::AuthorizationsList { user_code: Some(u) } => {
            (format!("{DEVICE_AUTHORIZATIONS_PATH}?user_code={u}"), None)
        }
        ConsoleCommand::AuthorizationsApprove {
            user_code,
            fingerprint,
            actions,
            reason,
        } => (
            format!("{DEVICE_AUTHORIZATIONS_PATH}?user_code={user_code}"),
            Some(Decision::Approve {
                fingerprint,
                explicit: actions,
                reason,
            }),
        ),
        ConsoleCommand::AuthorizationsDeny { user_code, reason } => (
            format!("{DEVICE_AUTHORIZATIONS_PATH}?user_code={user_code}"),
            Some(Decision::Deny { reason }),
        ),
        ConsoleCommand::DevOsActions(d) => {
            return dev_os_actions::run(c, d, &host, token.as_deref(), out, err);
        }
        ConsoleCommand::DevArtifacts(d) => {
            return dev_artifacts::run(c, d, &host, token.as_deref(), out, err);
        }
        ConsoleCommand::DevBundles(d) => {
            return dev_bundles::run(c, d, &host, token.as_deref(), out, err);
        }
        ConsoleCommand::DevCoreBootstraps(d) => {
            return dev_core_bootstraps::run(c, d, &host, token.as_deref(), out, err);
        }
        ConsoleCommand::DevBuilds(d) => {
            return dev_builds::run(c, d, &host, token.as_deref(), out, err);
        }
        ConsoleCommand::DevRuns(d) => {
            return dev_runs::run(c, d, &host, token.as_deref(), out, err);
        }
        ConsoleCommand::DevFaults(d) => {
            return dev_faults::run(c, d, &host, token.as_deref(), out, err);
        }
        ConsoleCommand::Groups(g) => return groups::run(c, g, &host, token.as_deref(), out, err),
        ConsoleCommand::DevSessions(d) => {
            return dev_sessions::run(c, d, &host, token.as_deref(), out, err);
        }
    };
    let Ok(req) = get(&target) else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    let (status, body) = match send(c, &[req.as_bytes()]) {
        Ok(r) => r,
        // a read: nothing changed whether or not it arrived
        Err(f) => return failed(&host, &f, false, err),
    };
    let Some(decision) = approve else {
        return answer(c, &host, status, &body, out, err);
    };
    let nothing = match decision {
        Decision::Approve { .. } => "nothing approved",
        Decision::Deny { .. } => "nothing denied",
    };
    // approve and deny: the lookup's refusal is the answer; a lookup that names no single pending authorization sends nothing
    if !(200..300).contains(&status) {
        return answer(c, &host, status, &body, out, err);
    }
    let (dz, requested) = match single_pending(&body) {
        Ok(Some(found)) => found,
        Ok(None) => {
            let _ = writeln!(
                err,
                "nv-stxctl: no pending authorization under that user code (expired, used or never created); {nothing}"
            );
            return exit_code(ErrorKind::NotFound, Effect::None).unwrap_or(EXIT_INTERNAL);
        }
        Err(()) => {
            let _ = writeln!(
                err,
                "nv-stxctl: HTTP {status}: the lookup answer is not one pending authorization"
            );
            return EXIT_INTERNAL;
        }
    };
    let (path, payload) = match decision {
        Decision::Deny { reason } => (
            format!("{DEVICE_AUTHORIZATIONS_PATH}/{dz}/deny"),
            serde_json::json!({ "reason": reason }).to_string(),
        ),
        Decision::Approve {
            fingerprint,
            explicit,
            reason,
        } => {
            // the actions given, else the seam's default narrowed to the card's request (never an empty delegation)
            let actions = match explicit {
                Some(a) => a.clone(),
                None => {
                    let d = default_actions(&requested);
                    if d.is_empty() {
                        let _ = writeln!(
                            err,
                            "nv-stxctl: the card requested none of the default actions ({}); name them with \
                             --actions; nothing approved",
                            DEFAULT_ACTIONS.join(",")
                        );
                        return EXIT_USAGE;
                    }
                    let _ = writeln!(err, "delegating the default actions: {}", d.join(","));
                    d
                }
            };
            (
                format!("{DEVICE_AUTHORIZATIONS_PATH}/{dz}/approve"),
                serde_json::json!({
                    "expected_fingerprint": fingerprint,
                    "delegated_actions": actions,
                    "reason": reason,
                })
                .to_string(),
            )
        }
    };
    let Some(head) = post_head(&path, &host, token.as_deref(), payload.len()) else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    match send(c, &[head.as_bytes(), payload.as_bytes()]) {
        Ok((status, body)) => answer(c, &host, status, &body, out, err),
        Err(f) => failed(&host, &f, c.command.mutation(), err),
    }
}

mod dev_artifacts;
mod dev_builds;
mod dev_bundles;
mod dev_core_bootstraps;
mod dev_faults;
mod dev_os_actions;
mod dev_runs;
mod dev_sessions;
mod groups;

#[cfg(test)]
mod tests;
