//! The MCP tools: read-only, each mirroring one `nv-stxctl` verb one to one (per SEAM-17 §3.24.1; WP-D1-15 task 2).
//!
//! No tool may log in, log out, change mode, deliver, write or reach anything over SSH. Arguments are validated
//! against the tool's schema before anything runs, and the child's argv is built only from validated, typed fields:
//! an argument can never become an option or a second word of the command line.

use serde_json::{Map, Value, json};

/// The longest wait `operations show --wait=<n>` takes (the CLI's own bound, 1..=3600 s).
pub(crate) const MAX_WAIT_S: u64 = 3600;

/// One tool: its MCP name, its fixed description, the `nv-stxctl` words it runs and the arguments it takes.
pub(crate) struct ToolSpec {
    pub(crate) name: &'static str,
    description: &'static str,
    words: &'static [&'static str],
    /// `op_id` (required) and `wait_s` (optional): `operations show <op_id> [--wait=<n>]`.
    operation: bool,
}

/// Exactly the tools `tools/list` serves.
pub(crate) const TOOLS: &[ToolSpec] = &[
    ToolSpec {
        name: "capabilities_show",
        description: "Runs `nv-stxctl capabilities show --output json` (GET /v1/capabilities): the node's feature \
                      states. Read-only.",
        words: &["capabilities", "show"],
        operation: false,
    },
    ToolSpec {
        name: "operations_show",
        description: "Runs `nv-stxctl operations show <op_id> [--wait=<wait_s>] --output json` (GET \
                      /v1/operations/{op_id}): one operation's state; with wait_s, polls until it is terminal (exit \
                      17 when the wait ends first). Read-only.",
        words: &["operations", "show"],
        operation: true,
    },
    ToolSpec {
        name: "backup_status",
        description: "Runs `nv-stxctl backup status --output json`: the backup family's feature state (exit 9 \
                      until installed). Read-only.",
        words: &["backup", "status"],
        operation: false,
    },
    ToolSpec {
        name: "billing_status",
        description: "Runs `nv-stxctl billing status --output json`: the billing family's feature state (exit 9 \
                      until installed). Read-only.",
        words: &["billing", "status"],
        operation: false,
    },
    ToolSpec {
        name: "platform_status",
        description: "Runs `nv-stxctl platform status --output json`: the NVIDIA platform family's feature state \
                      (exit 9 until installed). Read-only.",
        words: &["platform", "status"],
        operation: false,
    },
];

/// The `profile` property every tool takes: an `nv-stxctl` profile name.
const PROFILE_DESCRIPTION: &str = "The nv-stxctl profile (from $XDG_CONFIG_HOME/nv-stxctl/config.toml) to run under; \
                                   absent means the file's default_profile.";

/// The tool named `name`, if one is served.
pub(crate) fn find(name: &str) -> Option<&'static ToolSpec> {
    TOOLS.iter().find(|t| t.name == name)
}

impl ToolSpec {
    /// The `tools/list` entry: name, description and a closed JSON Schema (`additionalProperties: false`).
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
        let mut required = Vec::new();
        if self.operation {
            props.insert(
                "op_id".to_owned(),
                json!({
                    "type": "string",
                    "pattern": "^op_[0-7][0-9a-hjkmnp-tv-z]{25}$",
                    "description": "The operation ID in its canonical SEAM-02 text form (op_ and 26 lowercase \
                                    Crockford base32 digits).",
                }),
            );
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
            required.push("op_id");
        }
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
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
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
        let allowed: &[&str] = if self.operation {
            &["profile", "op_id", "wait_s"]
        } else {
            &["profile"]
        };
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
        let mut argv = vec!["--output".to_owned(), "json".to_owned()];
        if let Some(p) = profile {
            argv.push("--profile".to_owned());
            argv.push(p);
        }
        argv.extend(self.words.iter().map(|w| (*w).to_owned()));
        let mut wait = None;
        if self.operation {
            match args.get("op_id") {
                Some(Value::String(id)) if valid_op_id(id) => argv.push(id.clone()),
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
        Ok((argv, wait))
    }
}

/// An `nv-stxctl` profile name: 1-32 bytes of `a-z`, `0-9`, and `_` or `-` after the first.
fn valid_profile(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes().enumerate().all(|(i, c)| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || (i > 0 && (c == b'_' || c == b'-'))
        })
}

/// The canonical text form of a SEAM-02 `OperationId` (per SEAM-02 §3.2): `op_`, then 26 lowercase Crockford base32
/// digits whose first is `0`-`7`, not all zero. The CLI parses it again; this check only keeps the argv typed.
fn valid_op_id(s: &str) -> bool {
    const ALPHABET: &[u8] = b"0123456789abcdefghjkmnpqrstvwxyz";
    let Some(rest) = s.strip_prefix("op_") else {
        return false;
    };
    let b = rest.as_bytes();
    b.len() == 26
        && b.iter().all(|c| ALPHABET.contains(c))
        && matches!(b[0], b'0'..=b'7')
        && b.iter().any(|c| *c != b'0')
}

#[cfg(test)]
mod tests {
    use super::*;

    const OP: &str = "op_00000000000000000000000001";

    /// ALLOW: the exact argv of every tool, with and without a profile, and `wait_s` as the last single token.
    #[test]
    fn each_tool_builds_its_exact_argv() {
        let cases: &[(&str, Value, &[&str])] = &[
            (
                "capabilities_show",
                json!({}),
                &["--output", "json", "capabilities", "show"],
            ),
            (
                "backup_status",
                json!({"profile": "fsp01"}),
                &["--output", "json", "--profile", "fsp01", "backup", "status"],
            ),
            (
                "billing_status",
                json!({}),
                &["--output", "json", "billing", "status"],
            ),
            (
                "platform_status",
                json!({"profile": "a_b-9"}),
                &[
                    "--output",
                    "json",
                    "--profile",
                    "a_b-9",
                    "platform",
                    "status",
                ],
            ),
            (
                "operations_show",
                json!({"op_id": OP}),
                &["--output", "json", "operations", "show", OP],
            ),
            (
                "operations_show",
                json!({"op_id": OP, "wait_s": 3600, "profile": "p"}),
                &[
                    "--output",
                    "json",
                    "--profile",
                    "p",
                    "operations",
                    "show",
                    OP,
                    "--wait=3600",
                ],
            ),
        ];
        for (name, args, want) in cases {
            let (argv, _) = find(name).unwrap().argv(Some(args)).unwrap();
            assert_eq!(argv, *want, "{name} {args}");
        }
        assert!(find("capabilities_show").unwrap().argv(None).is_ok());
    }

    /// DENY: an op_id that is an option, a shell sequence, another kind, upper case, the wrong length, all zeros or
    /// not a string; a bad wait_s; a bad profile; an extra property; non-object arguments. Paired with the ALLOW above.
    #[test]
    fn injected_or_malformed_arguments_are_refused() {
        let op = find("operations_show").unwrap();
        for id in [
            json!("--profile x"),
            json!("a;b"),
            json!("op_0000000000000000000000000"),
            json!("op_000000000000000000000000001"),
            json!("op_00000000000000000000000000"),
            json!("op_80000000000000000000000001"),
            json!("OP_00000000000000000000000001"),
            json!("op_0000000000000000000000000I"),
            json!("nd_00000000000000000000000001"),
            json!(format!("{OP}\n--wait")),
            json!(1),
            json!(null),
        ] {
            assert!(op.argv(Some(&json!({"op_id": id}))).is_err(), "{id}");
        }
        assert!(op.argv(Some(&json!({}))).is_err());
        for w in [
            json!(0),
            json!(3601),
            json!(-1),
            json!(5.5),
            json!("5"),
            json!(null),
        ] {
            assert!(
                op.argv(Some(&json!({"op_id": OP, "wait_s": w}))).is_err(),
                "{w}"
            );
        }
        let caps = find("capabilities_show").unwrap();
        for p in [
            json!("--endpoint"),
            json!("-x"),
            json!(""),
            json!("Upper"),
            json!("a b"),
            json!("_a"),
            json!("a".repeat(33)),
            json!(7),
        ] {
            assert!(caps.argv(Some(&json!({"profile": p}))).is_err(), "{p}");
        }
        assert!(caps.argv(Some(&json!({"extra": 1}))).is_err());
        assert!(caps.argv(Some(&json!({"op_id": OP}))).is_err());
        assert!(caps.argv(Some(&json!([1]))).is_err());
        assert!(caps.argv(Some(&json!("x"))).is_err());
    }

    /// The listing is exactly five read-only tools with closed schemas; no tool name or word logs in, logs out,
    /// changes mode, delivers, writes or reaches SSH.
    #[test]
    fn listing_is_closed_and_read_only() {
        let names: Vec<&str> = TOOLS.iter().map(|t| t.name).collect();
        assert_eq!(
            names,
            [
                "capabilities_show",
                "operations_show",
                "backup_status",
                "billing_status",
                "platform_status"
            ]
        );
        for t in TOOLS {
            let l = t.listing();
            assert_eq!(l["inputSchema"]["additionalProperties"], json!(false));
            assert_eq!(l["inputSchema"]["type"], json!("object"));
            assert_eq!(l["annotations"]["readOnlyHint"], json!(true));
            for w in t.words {
                assert!(
                    ![
                        "login",
                        "logout",
                        "development",
                        "core",
                        "upload",
                        "update",
                        "delete",
                        "ssh",
                        "deploy"
                    ]
                    .contains(w),
                    "{w}"
                );
            }
        }
    }
}
