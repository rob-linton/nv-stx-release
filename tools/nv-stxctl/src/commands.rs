//! `nv-stxctl schema` and the one command table it prints (S2.19 slice 1a; plan
//! `PLANS/implementation/notes/S2.19-agent-cli.md` §2 rule 4, §3, D7, D8).
//!
//! - [`COMMANDS`] lists every verb nv-stxctl serves: its words, authority, transport (the node's `agent.mgmt`, one of
//!   the three local sockets, the console, an S3 endpoint, or none), the operations it calls (a route-registry
//!   operation, a `/dev/v1` operation, a local path outside the registry, an nv-stx-lb `S3OperationId` or a console
//!   route), and its arguments.
//! - `nv-stxctl schema` prints that table as one JSON document on stdout, `schema` member first. It needs no endpoint,
//!   no credentials and no network, and reads no file. The order is fixed: commands by `id`, values by name.
//!   `nv-stxctl schema --format skill-index` (S2.19 slice 3, [`skill_index`]) prints the same table as the markdown
//!   command index of the nv-stxctl skill (`.claude/skills/nv-stxctl/`); no other argument is accepted.
//! - The node, console and S3 grammars are lexed from this table ([`lex`]). `remote::parse_argv_with` (slice 1b) and
//!   `console::parse_argv_with` (slice 1c) accept exactly the flags their family's rows declare (`agent.mgmt`, and
//!   console), in the shape they declare, plus the connection options, and bind each flag from the lexed argv; which
//!   verb a flag belongs to stays each parser's check. Each S3 parser (`grant`, `s3 identity-mappings`,
//!   `s3 folder-security`, `s3 bucket`, `s3 principal|lock|object`; slice 1c) lexes on its verb's own row, so a verb
//!   accepts exactly that row's flags. The local and offline parsers still lex argv by hand; the tests in
//!   `commands/tests.rs` hold every family to the table: every command's example argv parses through the real parser
//!   of its family, every declared option is accepted, an undeclared one is refused, and every command and option a
//!   usage text names is in the table.
//! - `commands/contract.rs` is the coverage contract: every operation the route registry, the dev OpenAPI, the agent's
//!   local path constants and nv-stx-lb's `SERVED` array define has a command here or a reasoned allowlist entry.

pub(crate) mod lex;
mod skill_index;
mod table;

#[cfg(test)]
mod contract;
#[cfg(test)]
mod skill_tests;
#[cfg(test)]
mod tests;

use std::io::Write;

use serde::Serialize;

pub(crate) use skill_index::skill_index;
pub(crate) use table::{COMMANDS, RESULT_SCHEMAS, VALUES};

/// The `schema` member: a member is only ever added; a removal or a change of meaning is `nv-stxctl.schema.v2`.
pub(crate) const SCHEMA_ID: &str = "nv-stxctl.schema.v1";
/// Where a registry row's `response_schema` lives, relative to the management OpenAPI documents.
const COMPONENTS_REF: &str = "components.v1.json#/components/schemas/";

/// Who answers a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Authority {
    /// A node: its `agent.mgmt` listener or one of its local sockets.
    Node,
    /// A console (`--authority console`).
    Console,
    /// The cluster: a node's `agent.mgmt.cluster` listener (`--authority cluster`, S4.21), reached over the node
    /// transport.
    Cluster,
    /// An S3 endpoint of the node's lb (SigV4).
    S3,
    /// Nothing: an offline or local effect with no route.
    None,
}

/// A local socket of the agent (SEAM-12, SEAM-17 §3.10.5, §3.18.2, §3.19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) enum Socket {
    /// `agent.mgmt.local`.
    #[serde(rename = "agent.mgmt.local")]
    Mgmt,
    /// `agent.admin.local`.
    #[serde(rename = "agent.admin.local")]
    Admin,
    /// `agent.recovery.local`.
    #[serde(rename = "agent.recovery.local")]
    Recovery,
}

/// How a command reaches what answers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transport {
    /// The node's `agent.mgmt` listener over pinned TLS.
    Mgmt,
    /// One of the agent's local sockets (D7: `transport: local`).
    Local(Socket),
    /// The console's API over pinned TLS.
    Console,
    /// An S3 endpoint, SigV4 over TLS.
    S3,
    /// No connection.
    None,
}

impl Transport {
    /// The `transport` member.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Mgmt => "agent.mgmt",
            Self::Local(_) => "local",
            Self::Console => "console",
            Self::S3 => "s3",
            Self::None => "none",
        }
    }

    /// The `socket` member.
    fn socket(self) -> Option<Socket> {
        match self {
            Self::Local(s) => Some(s),
            _ => None,
        }
    }
}

/// One operation a command calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Op {
    /// A route-registry operation (`schemas/openapi/route-registry.v1.json`).
    Registry(&'static str),
    /// A `/dev/v1` operation (`schemas/openapi/nv-stx-dev.v1.openapi.json`).
    Dev(&'static str),
    /// A local route path the agent serves outside the registry (D7).
    Local(&'static str),
    /// An nv-stx-lb `S3OperationId` (`SERVED`).
    S3(&'static str),
    /// A console route, `METHOD /path-template` (D6 (b): the hand list until SEAM-23 has a machine-readable one).
    Console(&'static str),
}

impl Op {
    /// The `source` member.
    pub(crate) fn source(self) -> &'static str {
        match self {
            Self::Registry(_) => "registry",
            Self::Dev(_) => "dev",
            Self::Local(_) => "local",
            Self::S3(_) => "s3",
            Self::Console(_) => "console",
        }
    }

    /// The `id` member.
    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::Registry(s) | Self::Dev(s) | Self::Local(s) | Self::S3(s) | Self::Console(s) => s,
        }
    }
}

/// How an argument is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ArgKind {
    /// A word after the command words, `<value>`.
    Positional,
    /// `--flag <value>`: two arguments.
    Option,
    /// `--flag`, no value.
    Switch,
    /// `--flag` or `--flag=<value>`: one argument.
    Attached,
}

/// One argument of a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Arg {
    /// The flag; `None` for a positional.
    pub(crate) flag: Option<&'static str>,
    /// The value's name in [`VALUES`]; `None` for a switch.
    pub(crate) value: Option<&'static str>,
    /// How it is written.
    pub(crate) kind: ArgKind,
    /// Whether the command needs it.
    pub(crate) required: bool,
    /// Whether it may be given more than once.
    pub(crate) repeat: bool,
    /// Whether it applies only together with other arguments (see the command's examples).
    pub(crate) conditional: bool,
}

impl Arg {
    /// A required positional.
    pub(crate) const fn pos(value: &'static str) -> Self {
        Self::new(None, Some(value), ArgKind::Positional, true, false)
    }
    /// An optional positional.
    pub(crate) const fn opt_pos(value: &'static str) -> Self {
        Self::new(None, Some(value), ArgKind::Positional, false, false)
    }
    /// Optional trailing positionals.
    pub(crate) const fn rest(value: &'static str) -> Self {
        Self::new(None, Some(value), ArgKind::Positional, false, true)
    }
    /// A required `--flag <value>`.
    pub(crate) const fn req(flag: &'static str, value: &'static str) -> Self {
        Self::new(Some(flag), Some(value), ArgKind::Option, true, false)
    }
    /// An optional `--flag <value>`.
    pub(crate) const fn opt(flag: &'static str, value: &'static str) -> Self {
        Self::new(Some(flag), Some(value), ArgKind::Option, false, false)
    }
    /// An optional, repeatable `--flag <value>`.
    pub(crate) const fn many(flag: &'static str, value: &'static str) -> Self {
        Self::new(Some(flag), Some(value), ArgKind::Option, false, true)
    }
    /// A required, repeatable `--flag <value>`.
    pub(crate) const fn req_many(flag: &'static str, value: &'static str) -> Self {
        Self::new(Some(flag), Some(value), ArgKind::Option, true, true)
    }
    /// An optional `--flag`.
    pub(crate) const fn switch(flag: &'static str) -> Self {
        Self::new(Some(flag), None, ArgKind::Switch, false, false)
    }
    /// An optional `--flag[=<value>]`.
    pub(crate) const fn attached(flag: &'static str, value: &'static str) -> Self {
        Self::new(Some(flag), Some(value), ArgKind::Attached, false, false)
    }
    /// The same argument, applying only together with others.
    pub(crate) const fn cond(self) -> Self {
        Self {
            conditional: true,
            ..self
        }
    }

    const fn new(
        flag: Option<&'static str>,
        value: Option<&'static str>,
        kind: ArgKind,
        required: bool,
        repeat: bool,
    ) -> Self {
        Self {
            flag,
            value,
            kind,
            required,
            repeat,
            conditional: false,
        }
    }
}

/// One command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Command {
    /// The stable ID: the words joined by `.`, plus a suffix where two commands share their words.
    pub(crate) id: &'static str,
    /// The command words.
    pub(crate) words: &'static [&'static str],
    /// Who answers it.
    pub(crate) authority: Authority,
    /// How it is reached.
    pub(crate) transport: Transport,
    /// What it calls, in the order it calls them.
    pub(crate) ops: &'static [Op],
    /// Its arguments, positionals in order.
    pub(crate) args: &'static [Arg],
    /// One line.
    pub(crate) summary: &'static str,
    /// Explicit example argv (from the command words on), printed instead of the synthesized one: for arguments that
    /// apply only together, or a command whose minimal form is not enough.
    pub(crate) examples: &'static [&'static [&'static str]],
    /// S2.19 slice 3: the exits this command gives for its own outcomes (code, when), beyond a problem's, which every
    /// command exits by (the document's `exit_codes`).
    pub(crate) exits: &'static [(u8, &'static str)],
}

/// A named value form: what an argument takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct Value {
    /// The name arguments use.
    pub(crate) name: &'static str,
    /// What it is.
    pub(crate) description: &'static str,
    /// A value the parser accepts.
    pub(crate) example: &'static str,
    /// Whether it names where a secret comes from (a file or descriptor; the secret itself is never an argument).
    pub(crate) secret_source: bool,
}

impl Command {
    /// The registry response schema of the command's last registry operation, as a `$ref`.
    pub(crate) fn result_schema(&self) -> Option<String> {
        let op = self.ops.iter().rev().find_map(|o| match o {
            Op::Registry(id) => Some(*id),
            _ => None,
        })?;
        RESULT_SCHEMAS
            .iter()
            .find(|(o, _)| *o == op)
            .map(|(_, s)| format!("{COMPONENTS_REF}{s}"))
    }

    /// The printed examples: the explicit ones when the command has any, else [`Self::example`].
    pub(crate) fn printed_examples(&self) -> Vec<Vec<&'static str>> {
        if self.examples.is_empty() {
            vec![self.example()]
        } else {
            self.examples.iter().map(|e| e.to_vec()).collect()
        }
    }

    /// The minimal argv after the connection options: the words and each required, unconditional argument with its
    /// value's example.
    pub(crate) fn example(&self) -> Vec<&'static str> {
        let mut argv = self.words.to_vec();
        for a in self.args.iter().filter(|a| a.required && !a.conditional) {
            push_arg(&mut argv, a);
        }
        argv
    }
}

/// Appends `a` with its value's example.
pub(crate) fn push_arg(argv: &mut Vec<&'static str>, a: &Arg) {
    let example = a.value.map(value_example);
    match (a.kind, a.flag, example) {
        (ArgKind::Positional, _, Some(v)) => argv.push(v),
        (ArgKind::Option, Some(f), Some(v)) => argv.extend([f, v]),
        (_, Some(f), _) => argv.push(f),
        _ => {}
    }
}

/// The example of the value named `name`; an unknown name is a table error the tests refuse.
pub(crate) fn value_example(name: &str) -> &'static str {
    VALUES
        .iter()
        .find(|v| v.name == name)
        .map_or("", |v| v.example)
}

/// The printed document.
#[derive(Serialize)]
struct Doc {
    schema: &'static str,
    transports: Vec<TransportDoc>,
    values: Vec<Value>,
    /// S2.19 slice 2: `--output`'s modes, `agent` the default for every command.
    output_modes: serde_json::Value,
    /// S2.19 slice 2: the `nv-stxctl.v1` envelope's JSON Schema.
    envelope_schema: serde_json::Value,
    /// S2.19 slice 2: the error object's JSON Schema.
    error_schema: serde_json::Value,
    /// S2.19 slice 2: SEAM-20 §3.26's exit table, read from `schemas/errors/cli-exit-codes.v1.toml`, with the agent
    /// action per code.
    exit_codes: serde_json::Value,
    commands: Vec<CommandDoc>,
}

/// A transport and the options every command over it takes.
#[derive(Serialize)]
struct TransportDoc {
    id: &'static str,
    description: &'static str,
    options: Vec<ArgDoc>,
}

/// A command as printed.
#[derive(Serialize)]
struct CommandDoc {
    id: &'static str,
    words: &'static [&'static str],
    summary: &'static str,
    authority: Authority,
    transport: &'static str,
    socket: Option<Socket>,
    operations: Vec<OpDoc>,
    result_schema: Option<String>,
    args: Vec<ArgDoc>,
    examples: Vec<Vec<&'static str>>,
    /// S2.19 slice 3: the command's own exits.
    exits: Vec<ExitDoc>,
}

/// One of a command's own exits.
#[derive(Serialize)]
struct ExitDoc {
    code: u8,
    when: &'static str,
}

/// An operation as printed.
#[derive(Serialize)]
struct OpDoc {
    source: &'static str,
    id: &'static str,
}

/// An argument as printed.
#[derive(Serialize)]
struct ArgDoc {
    name: &'static str,
    kind: ArgKind,
    value: Option<&'static str>,
    required: bool,
    repeat: bool,
    conditional: bool,
    secret_source: bool,
}

impl ArgDoc {
    fn of(a: &Arg) -> Self {
        Self {
            name: a.flag.or(a.value).unwrap_or(""),
            kind: a.kind,
            value: a.value,
            required: a.required,
            repeat: a.repeat,
            conditional: a.conditional,
            secret_source: a
                .value
                .is_some_and(|v| VALUES.iter().any(|x| x.name == v && x.secret_source)),
        }
    }
}

/// The options of the node and console transports (SEAM-17 §3.24.1); a profile may supply each but `--authority`.
pub(crate) const NODE_OPTIONS: &[Arg] = &[
    Arg::opt("--profile", "profile"),
    Arg::opt("--authority", "authority_node"),
    Arg::opt("--endpoint", "https_endpoint"),
    Arg::opt("--ca-file", "path"),
    Arg::opt("--token-file", "secret_file"),
    // S2.19 slice 2: the session token through the profile's ssm_helper instead of a token file (not with it)
    Arg::opt("--token-ssm", "ssm_parameter"),
    Arg::opt("--output", "output"),
];
/// The console transport's options (S7-R8).
pub(crate) const CONSOLE_OPTIONS: &[Arg] = &[
    Arg::opt("--profile", "profile"),
    Arg::req("--authority", "authority_console"),
    Arg::opt("--endpoint", "https_endpoint"),
    Arg::opt("--pin", "pin"),
    Arg::opt("--token-file", "secret_file"),
    // S2.19 slice 2: the session token through the profile's ssm_helper instead of a token file (not with it)
    Arg::opt("--token-ssm", "ssm_parameter"),
    Arg::opt("--output", "output"),
];

/// The transports, each with its common options.
fn transports() -> Vec<TransportDoc> {
    let doc = |id, description, opts: &[Arg]| TransportDoc {
        id,
        description,
        options: opts.iter().map(ArgDoc::of).collect(),
    };
    vec![
        doc(
            "agent.mgmt",
            "the node's management listener over TLS pinned by --ca-file (the node's MK certificate); --endpoint and \
             --ca-file are needed unless a profile supplies them; the token is read from --token-file or the profile's \
             token file, or with --token-ssm through the profile's ssm_helper on the operator host. A command of \
             authority cluster reaches the node's agent.mgmt.cluster listener the same way (--authority cluster, its \
             endpoint, the node's MK file until a cluster certificate exists)",
            NODE_OPTIONS,
        ),
        doc(
            "console",
            "a console's API over TLS pinned by --pin; --endpoint and --pin are needed unless a console profile \
             supplies them",
            CONSOLE_OPTIONS,
        ),
        doc(
            "local",
            "one of the agent's local sockets (the command's socket member), on the card itself; each command takes \
             its own --socket",
            &[],
        ),
        doc(
            "s3",
            "an S3 endpoint of the node's lb, SigV4-signed with the 0600 credentials file (or --credentials-ssm, \
             through the default profile's ssm_helper); each command takes its own connection options",
            &[],
        ),
        doc("none", "no connection: an offline or local effect", &[]),
    ]
}

/// The document, as printed by `nv-stxctl schema` (without the final newline).
pub(crate) fn schema_json() -> String {
    let mut commands: Vec<&Command> = COMMANDS.iter().collect();
    commands.sort_by_key(|c| c.id);
    let mut values = VALUES.to_vec();
    values.sort_by_key(|v| v.name);
    let mut agent = crate::agent::schema_members();
    let mut take = |k: &str| {
        agent
            .get_mut(k)
            .map(serde_json::Value::take)
            .unwrap_or_default()
    };
    let doc = Doc {
        schema: SCHEMA_ID,
        transports: transports(),
        values,
        output_modes: take("output_modes"),
        envelope_schema: take("envelope_schema"),
        error_schema: take("error_schema"),
        exit_codes: take("exit_codes"),
        commands: commands
            .into_iter()
            .map(|c| CommandDoc {
                id: c.id,
                words: c.words,
                summary: c.summary,
                authority: c.authority,
                transport: c.transport.name(),
                socket: c.transport.socket(),
                operations: c
                    .ops
                    .iter()
                    .map(|o| OpDoc {
                        source: o.source(),
                        id: o.id(),
                    })
                    .collect(),
                result_schema: c.result_schema(),
                args: c.args.iter().map(ArgDoc::of).collect(),
                examples: c.printed_examples(),
                exits: c
                    .exits
                    .iter()
                    .map(|&(code, when)| ExitDoc { code, when })
                    .collect(),
            })
            .collect(),
    };
    // plain data with string keys: serialisation cannot fail
    serde_json::to_string_pretty(&doc).unwrap_or_default()
}

/// Whether `argv` is the `schema` command (with or without arguments; [`cli`] refuses all but `--format skill-index`).
pub(crate) fn is_schema(argv: &[&str]) -> bool {
    argv.first() == Some(&"schema")
}

/// What `schema` prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SchemaFormat {
    /// The JSON document ([`schema_json`]).
    Json,
    /// S2.19 slice 3: the skill's markdown command index ([`skill_index::skill_index`]).
    SkillIndex,
}

/// `schema`'s argv: `schema` alone, or `schema --format skill-index`; anything else is a usage message.
///
/// # Errors
/// The usage message, for any other argument.
pub(crate) fn parse_schema(argv: &[&str]) -> Result<SchemaFormat, String> {
    match argv {
        ["schema"] => Ok(SchemaFormat::Json),
        ["schema", "--format", "skill-index"] => Ok(SchemaFormat::SkillIndex),
        _ => Err("schema takes no arguments but --format skill-index: it needs no endpoint, profile or credentials\n\
                  usage: nv-stxctl schema [--format skill-index]"
            .to_owned()),
    }
}

/// `nv-stxctl schema`: the document on stdout, exit 0; `schema --format skill-index`: the skill's command index on
/// stdout, exit 0; any other argument is a usage error (2) with nothing printed on stdout.
pub(crate) fn cli(argv: &[&str], out: &mut impl Write, err: &mut impl Write) -> u8 {
    let printed = match parse_schema(argv) {
        Ok(SchemaFormat::Json) => writeln!(out, "{}", schema_json()),
        Ok(SchemaFormat::SkillIndex) => write!(out, "{}", skill_index()),
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return crate::remote::EXIT_USAGE;
        }
    };
    match printed {
        Ok(()) => 0,
        Err(_) => crate::remote::EXIT_INTERNAL,
    }
}
