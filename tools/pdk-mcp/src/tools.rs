//! The MCP tools, each mirroring one `nv-stxctl` verb one to one (per SEAM-17 §3.24.1; WP-D1-15 task 2).
//!
//! Exactly three tools write: `dev_sessions_create` and `dev_sessions_stop`, which create and stop a development session
//! on the PDK console (`/dev/v1/sessions`, per SEAM-17 §3.18.5), and `dev_os_actions_report`, which appends an OS-action
//! record to a session (`/dev/v1/sessions/{ds}/os-actions`, per SEAM-23 §3.20.4). That record only states what the
//! tooling already did over SSH: the console never reaches the card for it, and the tool performs nothing on the card.
//! Every other tool is read-only. No tool may log in, log out, change mode, deliver or reach anything over SSH.
//! Arguments are validated against the tool's schema before anything runs, and the child's argv is built only from
//! validated, typed fields: an argument can never become an option or a second word of the command line, and no value
//! the adapter passes can start with `-`.

use serde_json::{Map, Value, json};

/// The longest wait `operations show --wait=<n>` takes (the CLI's own bound, 1..=3600 s).
pub(crate) const MAX_WAIT_S: u64 = 3600;
/// `console dev sessions create`'s bounds (the CLI's, which are the console's own).
const MAX_CARDS: usize = 16;
const MAX_OPERATIONS: usize = 64;
const MAX_ENDPOINTS: usize = 16;
const MAX_NAME_LEN: usize = 64;
const MAX_ENDPOINT_LEN: usize = 256;
const MIN_TTL_S: u64 = 60;
const MAX_TTL_S: u64 = 86_400;

/// The SEAM-02 canonical ID text pattern after the prefix: 26 lowercase Crockford base32 digits, the first `0`-`7`.
const ID_DIGITS_PATTERN: &str = "[0-7][0-9a-hjkmnp-tv-z]{25}$";
/// A workspace or operation name: the CLI's 1-64 of `[a-z0-9._-]`, never starting with `-`.
const NAME_PATTERN: &str = "^[a-z0-9._][a-z0-9._-]{0,63}$";
/// An external test endpoint: the CLI's 1-256 graphic ASCII bytes, never starting with `-` (0x2D).
const ENDPOINT_PATTERN: &str = "^[!-,.-~][!-~]{0,255}$";
/// `console dev os-actions report`'s unit bound (the CLI's and the console's `MAX_UNIT_LEN`).
const MAX_UNIT_LEN: usize = 256;
/// A systemd unit: 1-256 of ASCII letters, digits and `:` `_` `.` `@` `\` `-` (the console's `valid_unit`), never
/// starting with `-`. In the regex text `\\` is the one literal backslash, and the `-` last in a class is literal.
const UNIT_PATTERN: &str = r"^[A-Za-z0-9:_.@\\][A-Za-z0-9:_.@\\-]{0,255}$";
/// The OS actions `console dev os-actions report` records (the console's `OsActionKind` names).
const OS_ACTIONS: [&str; 2] = ["inspect", "restart"];

/// The arguments a tool takes besides `profile`, and how they become argv.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Args {
    /// None.
    Bare,
    /// `op_id` (required) and `wait_s` (optional): `operations show <op_id> [--wait=<n>]`.
    Operation,
    /// `session_id` (required): `console dev sessions show|stop <ds>` and `console dev os-actions list <ds>`.
    Session,
    /// `cards`, `workspace`, `operations` (required), `endpoints` and `ttl_s` (optional): `console dev sessions create
    /// --card … --workspace … --operations a,b [--endpoint-allow …]… [--ttl …]`.
    Create,
    /// `session_id`, `card`, `action` and `unit` (all required): `console dev os-actions report <ds> --card <nd>
    /// --action <a> --unit <u>`.
    OsReport,
}

impl Args {
    /// The properties this kind takes, `profile` first.
    fn allowed(self) -> &'static [&'static str] {
        match self {
            Self::Bare => &["profile"],
            Self::Operation => &["profile", "op_id", "wait_s"],
            Self::Session => &["profile", "session_id"],
            Self::Create => &[
                "profile",
                "cards",
                "workspace",
                "operations",
                "endpoints",
                "ttl_s",
            ],
            Self::OsReport => &["profile", "session_id", "card", "action", "unit"],
        }
    }
}

/// What a tool does to the card or console, for the MCP annotations.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Effect {
    /// Reads only.
    Read,
    /// Creates something; a repeat creates another.
    Create,
    /// Ends something; a repeat answers it unchanged.
    Stop,
    /// Appends a record and changes nothing else; a repeat appends another.
    Record,
}

/// One tool: its MCP name, its fixed description, the `nv-stxctl` words it runs and the arguments it takes.
pub(crate) struct ToolSpec {
    pub(crate) name: &'static str,
    description: &'static str,
    words: &'static [&'static str],
    args: Args,
    effect: Effect,
}

/// Exactly the tools `tools/list` serves.
pub(crate) const TOOLS: &[ToolSpec] = &[
    ToolSpec {
        name: "capabilities_show",
        description: "Runs `nv-stxctl capabilities show --output json` (GET /v1/capabilities): the node's feature \
                      states. Read-only.",
        words: &["capabilities", "show"],
        args: Args::Bare,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "operations_show",
        description: "Runs `nv-stxctl operations show <op_id> [--wait=<wait_s>] --output json` (GET \
                      /v1/operations/{op_id}): one operation's state; with wait_s, polls until it is terminal (exit \
                      17 when the wait ends first). Read-only.",
        words: &["operations", "show"],
        args: Args::Operation,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "backup_status",
        description: "Runs `nv-stxctl backup status --output json`: the backup family's feature state (exit 9 \
                      until installed). Read-only.",
        words: &["backup", "status"],
        args: Args::Bare,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "billing_status",
        description: "Runs `nv-stxctl billing status --output json`: the billing family's feature state (exit 9 \
                      until installed). Read-only.",
        words: &["billing", "status"],
        args: Args::Bare,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "platform_status",
        description: "Runs `nv-stxctl platform status --output json`: the NVIDIA platform family's feature state \
                      (exit 9 until installed). Read-only.",
        words: &["platform", "status"],
        args: Args::Bare,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "dev_sessions_list",
        description: "Runs `nv-stxctl console dev sessions list --output json` (GET /dev/v1/sessions on the PDK \
                      console): the caller's own development sessions. Needs a console-authority profile. Read-only.",
        words: &["console", "dev", "sessions", "list"],
        args: Args::Bare,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "dev_sessions_show",
        description: "Runs `nv-stxctl console dev sessions show <session_id> --output json` (GET \
                      /dev/v1/sessions/{session_id} on the PDK console): one of the caller's development sessions; \
                      another administrator's session, or none, is not_found (exit 5). Needs a console-authority \
                      profile. Read-only.",
        words: &["console", "dev", "sessions", "show"],
        args: Args::Session,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "dev_sessions_create",
        description: "WRITES. Runs `nv-stxctl console dev sessions create --card <nd_…>… --workspace <workspace> \
                      --operations <a,b,…> [--endpoint-allow <e>]… [--ttl <ttl_s>] --output json` (POST \
                      /dev/v1/sessions on the PDK console): creates a development session on the given cards. Needs \
                      a console-authority profile. A lost answer is an error with kind outcome_unknown (exit 12): \
                      the session may exist, so run dev_sessions_list before creating another.",
        words: &["console", "dev", "sessions", "create"],
        args: Args::Create,
        effect: Effect::Create,
    },
    ToolSpec {
        name: "dev_sessions_stop",
        description: "WRITES. Runs `nv-stxctl console dev sessions stop <session_id> --output json` (POST \
                      /dev/v1/sessions/{session_id}/stop on the PDK console): stops a development session the caller \
                      created; a repeat answers the stopped session unchanged. Needs a console-authority profile. A \
                      lost answer is an error with kind outcome_unknown (exit 12): run dev_sessions_show to see.",
        words: &["console", "dev", "sessions", "stop"],
        args: Args::Session,
        effect: Effect::Stop,
    },
    ToolSpec {
        name: "dev_os_actions_list",
        description: "Runs `nv-stxctl console dev os-actions list <session_id> --output json` (GET \
                      /dev/v1/sessions/{session_id}/os-actions on the PDK console): the OS-action records of one of \
                      the caller's development sessions, in order; another administrator's session, or none, is \
                      not_found (exit 5). Needs a console-authority profile. Read-only.",
        words: &["console", "dev", "os-actions", "list"],
        args: Args::Session,
        effect: Effect::Read,
    },
    ToolSpec {
        name: "dev_os_actions_report",
        description: "WRITES. Runs `nv-stxctl console dev os-actions report <session_id> --card <nd_…> --action \
                      inspect|restart --unit <unit> --output json` (POST /dev/v1/sessions/{session_id}/os-actions on \
                      the PDK console): RECORDS, among the session's OS-action records, an SSH/OS action the tooling has \
                      already performed on a card the session pinned. It performs nothing on the card: the console \
                      never reaches the card for it, and each call appends another record. Needs a console-authority \
                      profile. A card the session did not pin is permission_denied (exit 4); a session that is not \
                      the caller's, stopped or expired is not_found (exit 5). A lost answer is an error with kind \
                      outcome_unknown (exit 12): the action may have been recorded, so run dev_os_actions_list \
                      before reporting it again.",
        words: &["console", "dev", "os-actions", "report"],
        args: Args::OsReport,
        effect: Effect::Record,
    },
];

/// The `profile` property every tool takes: an `nv-stxctl` profile name.
const PROFILE_DESCRIPTION: &str = "The nv-stxctl profile (from $XDG_CONFIG_HOME/nv-stxctl/config.toml) to run under; \
                                   absent means the file's default_profile. The dev_sessions_* and dev_os_actions_* \
                                   tools need a profile of authority console.";

/// The tool named `name`, if one is served.
pub(crate) fn find(name: &str) -> Option<&'static ToolSpec> {
    TOOLS.iter().find(|t| t.name == name)
}

/// The schema of a SEAM-02 ID in its canonical text form, `prefix` ending in `_`.
fn id_schema(prefix: &str, what: &str) -> Value {
    json!({
        "type": "string",
        "pattern": format!("^{prefix}{ID_DIGITS_PATTERN}"),
        "description": format!(
            "The {what} in its canonical SEAM-02 text form ({prefix} and 26 lowercase Crockford base32 digits)."
        ),
    })
}

impl ToolSpec {
    /// Whether the tool writes (creates or ends something), so a run that ends without an answer may have written.
    pub(crate) fn writes(&self) -> bool {
        self.effect != Effect::Read
    }

    /// The `tools/list` entry: name, description, a closed JSON Schema (`additionalProperties: false`) and the
    /// annotations of what the tool does.
    pub(crate) fn listing(&self) -> Value {
        let mut props = Map::new();
        props.insert(
            "profile".to_owned(),
            json!({
                "type": "string",
                "pattern": "^[a-z0-9][a-z0-9_-]{0,31}$",
                "description": PROFILE_DESCRIPTION,
            }),
        );
        let required: &[&str] = match self.args {
            Args::Bare => &[],
            Args::Operation => {
                props.insert("op_id".to_owned(), id_schema("op_", "operation ID"));
                props.insert(
                    "wait_s".to_owned(),
                    json!({
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_WAIT_S,
                        "description": "Poll until the operation is terminal, for at most this many seconds \
                                        (--wait=<wait_s>).",
                    }),
                );
                &["op_id"]
            }
            Args::Session => {
                props.insert(
                    "session_id".to_owned(),
                    id_schema("ds_", "development session ID"),
                );
                &["session_id"]
            }
            Args::Create => {
                props.insert(
                    "cards".to_owned(),
                    json!({
                        "type": "array",
                        "items": id_schema("nd_", "card's node ID"),
                        "minItems": 1,
                        "maxItems": MAX_CARDS,
                        "uniqueItems": true,
                        "description": "The cards, 1 to 16 distinct node IDs (one --card each, in this order).",
                    }),
                );
                props.insert(
                    "workspace".to_owned(),
                    json!({
                        "type": "string",
                        "pattern": NAME_PATTERN,
                        "description": "The disposable workspace: 1-64 of [a-z0-9._-], not starting with -.",
                    }),
                );
                props.insert(
                    "operations".to_owned(),
                    json!({
                        "type": "array",
                        "items": {"type": "string", "pattern": NAME_PATTERN},
                        "minItems": 1,
                        "maxItems": MAX_OPERATIONS,
                        "description": "The permitted operations, 1 to 64 names of 1-64 [a-z0-9._-], none starting \
                                        with - (one --operations a,b,…).",
                    }),
                );
                props.insert(
                    "endpoints".to_owned(),
                    json!({
                        "type": "array",
                        "items": {"type": "string", "pattern": ENDPOINT_PATTERN},
                        "maxItems": MAX_ENDPOINTS,
                        "description": "External test endpoints the session may reach, at most 16, each 1-256 \
                                        graphic ASCII characters not starting with - (one --endpoint-allow each).",
                    }),
                );
                props.insert(
                    "ttl_s".to_owned(),
                    json!({
                        "type": "integer",
                        "minimum": MIN_TTL_S,
                        "maximum": MAX_TTL_S,
                        "description": "The session's lifetime in seconds (--ttl); absent leaves the console's \
                                        default.",
                    }),
                );
                &["cards", "workspace", "operations"]
            }
            Args::OsReport => {
                props.insert(
                    "session_id".to_owned(),
                    id_schema("ds_", "development session ID"),
                );
                props.insert(
                    "card".to_owned(),
                    id_schema("nd_", "node ID of a card the session pinned (--card),"),
                );
                props.insert(
                    "action".to_owned(),
                    json!({
                        "type": "string",
                        "enum": OS_ACTIONS,
                        "description": "The OS action the tooling performed: inspect or restart (--action).",
                    }),
                );
                props.insert(
                    "unit".to_owned(),
                    json!({
                        "type": "string",
                        "pattern": UNIT_PATTERN,
                        "description": "The systemd unit it acted on (--unit): 1-256 of ASCII letters, digits and \
                                        : _ . @ \\ -, not starting with -.",
                    }),
                );
                &["session_id", "card", "action", "unit"]
            }
        };
        let (read_only, destructive, idempotent) = match self.effect {
            Effect::Read => (true, false, true),
            Effect::Create | Effect::Record => (false, false, false),
            Effect::Stop => (false, true, true),
        };
        json!({
            "name": self.name,
            "description": self.description,
            "inputSchema": {
                "type": "object",
                "properties": props,
                "required": required,
                "additionalProperties": false,
            },
            "annotations": {
                "readOnlyHint": read_only,
                "destructiveHint": destructive,
                "idempotentHint": idempotent,
                "openWorldHint": false,
            },
        })
    }

    /// Validates `args` against this tool's schema and builds the child's argv; `wait_s` comes back too, so the
    /// caller can extend the child's deadline by it.
    ///
    /// # Errors
    /// A fixed message (never echoing a value) for a bad argument; nothing runs.
    pub(crate) fn argv(
        &self,
        args: Option<&Value>,
    ) -> Result<(Vec<String>, Option<u64>), &'static str> {
        let empty = Map::new();
        let args = match args {
            None | Some(Value::Null) => &empty,
            Some(Value::Object(m)) => m,
            Some(_) => return Err("arguments must be an object"),
        };
        let allowed = self.args.allowed();
        if args.keys().any(|k| !allowed.contains(&k.as_str())) {
            return Err(
                "unknown argument: this tool takes only the properties its inputSchema lists",
            );
        }
        let profile = match args.get("profile") {
            None => None,
            Some(Value::String(p)) if valid_profile(p) => Some(p.clone()),
            Some(_) => return Err("profile must match ^[a-z0-9][a-z0-9_-]{0,31}$"),
        };
        // `--output json` and `--profile` go before the verb's words, as nv-stxctl's profile layer reads them
        let mut argv = vec!["--output".to_owned(), "json".to_owned()];
        if let Some(p) = profile {
            argv.push("--profile".to_owned());
            argv.push(p);
        }
        argv.extend(self.words.iter().map(|w| (*w).to_owned()));
        let mut wait = None;
        match self.args {
            Args::Bare => {}
            Args::Operation => {
                match args.get("op_id") {
                    Some(Value::String(id)) if valid_id("op_", id) => argv.push(id.clone()),
                    Some(_) => {
                        return Err(
                            "op_id must be the canonical op_ text form (op_ and 26 base32 digits)",
                        );
                    }
                    None => return Err("op_id is required"),
                }
                match args.get("wait_s") {
                    None => {}
                    Some(v) => match v.as_u64() {
                        Some(n) if (1..=MAX_WAIT_S).contains(&n) => {
                            // one token, last, so the CLI's option reader never takes another word as its value
                            argv.push(format!("--wait={n}"));
                            wait = Some(n);
                        }
                        _ => return Err("wait_s must be an integer from 1 to 3600"),
                    },
                }
            }
            Args::Session => match args.get("session_id") {
                // the ds_ form has no `/`, `.` or `-`, so it can neither reshape /dev/v1/sessions/{ds} nor be an
                // option
                Some(Value::String(id)) if valid_id("ds_", id) => argv.push(id.clone()),
                Some(_) => {
                    return Err(
                        "session_id must be the canonical ds_ text form (ds_ and 26 base32 digits)",
                    );
                }
                None => return Err("session_id is required"),
            },
            Args::Create => create_argv(args, &mut argv)?,
            Args::OsReport => os_report_argv(args, &mut argv)?,
        }
        Ok((argv, wait))
    }
}

/// Checks `console dev os-actions report`'s arguments to the CLI's forms (the unit narrowed so it never starts with
/// `-`) and appends `<ds> --card <nd> --action <a> --unit <u>`, each option's value as the one word after it.
fn os_report_argv(args: &Map<String, Value>, argv: &mut Vec<String>) -> Result<(), &'static str> {
    // the ds_ form has no `/`, `.` or `-`, so it can neither reshape /dev/v1/sessions/{ds}/os-actions nor be an option
    let ds = match args.get("session_id") {
        Some(Value::String(id)) if valid_id("ds_", id) => id.as_str(),
        Some(_) => {
            return Err(
                "session_id must be the canonical ds_ text form (ds_ and 26 base32 digits)",
            );
        }
        None => return Err("session_id is required"),
    };
    let card = match args.get("card") {
        Some(Value::String(id)) if valid_id("nd_", id) => id.as_str(),
        Some(_) => {
            return Err("card must be the canonical nd_ text form (nd_ and 26 base32 digits)");
        }
        None => return Err("card is required"),
    };
    let action = match args.get("action") {
        Some(Value::String(a)) => OS_ACTIONS
            .into_iter()
            .find(|k| *k == a.as_str())
            .ok_or("action must be inspect or restart")?,
        Some(_) => return Err("action must be inspect or restart"),
        None => return Err("action is required"),
    };
    let unit = match args.get("unit") {
        Some(Value::String(u)) if valid_unit(u) => u.as_str(),
        Some(_) => {
            return Err(
                "unit must be 1-256 of ASCII letters, digits and : _ . @ \\ -, not starting with -",
            );
        }
        None => return Err("unit is required"),
    };
    argv.push(ds.to_owned());
    argv.extend(["--card".to_owned(), card.to_owned()]);
    argv.extend(["--action".to_owned(), action.to_owned()]);
    argv.extend(["--unit".to_owned(), unit.to_owned()]);
    Ok(())
}

/// A systemd unit: the console's and the CLI's `valid_unit` (1-256 bytes of ASCII letters, digits and `:` `_` `.` `@`
/// `\` `-`, the `\` for systemd's `\x2d` escapes), narrowed so it never starts with `-`.
fn valid_unit(s: &str) -> bool {
    (1..=MAX_UNIT_LEN).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.' | b'@' | b'\\' | b'-')
        })
}

/// The strings of an array argument of `min..=max` items, each passing `ok`.
fn strings(v: Option<&Value>, min: usize, max: usize, ok: fn(&str) -> bool) -> Option<Vec<&str>> {
    let Some(Value::Array(a)) = v else {
        return None;
    };
    if !(min..=max).contains(&a.len()) {
        return None;
    }
    a.iter()
        .map(|x| x.as_str().filter(|s| ok(s)))
        .collect::<Option<Vec<&str>>>()
}

/// Checks `console dev sessions create`'s arguments to the CLI's bounds and appends its options, each option's value
/// as the one word after it (the form nv-stxctl's option scan reads).
fn create_argv(args: &Map<String, Value>, argv: &mut Vec<String>) -> Result<(), &'static str> {
    let cards = strings(args.get("cards"), 1, MAX_CARDS, |s| valid_id("nd_", s))
        .ok_or("cards must be an array of 1 to 16 node IDs in the canonical nd_ text form")?;
    // the canonical text form is unique per ID, so equal text is the same card
    if cards
        .iter()
        .enumerate()
        .any(|(i, c)| cards[..i].contains(c))
    {
        return Err("cards must be distinct");
    }
    let workspace = match args.get("workspace") {
        Some(Value::String(w)) if valid_name(w) => w.as_str(),
        _ => return Err("workspace must be 1-64 of [a-z0-9._-], not starting with -"),
    };
    let operations = strings(args.get("operations"), 1, MAX_OPERATIONS, valid_name).ok_or(
        "operations must be an array of 1 to 64 names, each 1-64 of [a-z0-9._-], not starting with -",
    )?;
    let endpoints = match args.get("endpoints") {
        None => Vec::new(),
        v => strings(v, 0, MAX_ENDPOINTS, valid_endpoint).ok_or(
            "endpoints must be an array of at most 16 strings, each 1-256 graphic ASCII characters, not starting \
             with -",
        )?,
    };
    let ttl = match args.get("ttl_s") {
        None => None,
        Some(v) => Some(
            v.as_u64()
                .filter(|n| (MIN_TTL_S..=MAX_TTL_S).contains(n))
                .ok_or("ttl_s must be an integer from 60 to 86400")?,
        ),
    };
    for c in cards {
        argv.extend(["--card".to_owned(), c.to_owned()]);
    }
    argv.extend(["--workspace".to_owned(), workspace.to_owned()]);
    // no name holds a comma, so the CLI's split on `,` gives back exactly these names
    argv.extend(["--operations".to_owned(), operations.join(",")]);
    for e in endpoints {
        argv.extend(["--endpoint-allow".to_owned(), e.to_owned()]);
    }
    if let Some(t) = ttl {
        argv.extend(["--ttl".to_owned(), t.to_string()]);
    }
    Ok(())
}

/// An `nv-stxctl` profile name: 1-32 bytes of `a-z`, `0-9`, and `_` or `-` after the first.
fn valid_profile(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes().enumerate().all(|(i, c)| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || (i > 0 && (c == b'_' || c == b'-'))
        })
}

/// A workspace or operation name: the CLI's 1-64 bytes of `[a-z0-9._-]`, narrowed so it never starts with `-`.
fn valid_name(s: &str) -> bool {
    (1..=MAX_NAME_LEN).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// An external test endpoint: the CLI's 1-256 bytes of graphic ASCII (no space or control), narrowed so it never
/// starts with `-`.
fn valid_endpoint(s: &str) -> bool {
    (1..=MAX_ENDPOINT_LEN).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes().all(|b| b.is_ascii_graphic())
}

/// The canonical text form of a SEAM-02 ID (per SEAM-02 §3.2): `prefix` (the kind's prefix and `_`), then 26 lowercase
/// Crockford base32 digits whose first is `0`-`7`, not all zero. The CLI parses it again; this check only keeps the
/// argv typed.
fn valid_id(prefix: &str, s: &str) -> bool {
    const ALPHABET: &[u8] = b"0123456789abcdefghjkmnpqrstvwxyz";
    let Some(rest) = s.strip_prefix(prefix) else {
        return false;
    };
    let b = rest.as_bytes();
    b.len() == 26
        && b.iter().all(|c| ALPHABET.contains(c))
        && matches!(b[0], b'0'..=b'7')
        && b.iter().any(|c| *c != b'0')
}

#[cfg(test)]
mod tests;
