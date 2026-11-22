//! The command table's tests (S2.19 slice 1a).
//!
//! - **Table and parsers agree** (the node, console and S3 parsers lex on the table since slices 1b and 1c, the local
//!   and offline ones by hand): every printed example parses through the real parser `main` would hand it to; every
//!   optional argument is accepted on top of it; every conditional argument is in an explicit example; every command
//!   and option a usage text names is in the table.
//! - **Operations have independent oracles:** a node command's registry operations equal `remote::CLI_CALLS`, which
//!   `cli_calls_resolve_to_their_operations` proves against the requests the commands build; `RESULT_SCHEMAS` equals
//!   the route registry row for row; the coverage contract holds over the real sources, and it bites.
//! - **`schema`'s output** is one deterministic JSON document of the pinned shape.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;

use serde_json::{Value as Json, json};

use super::contract::{self, ALLOWLIST, Allow, Reason, Served, Source};
use super::{
    Arg, ArgKind, Authority, COMMANDS, Command, Op, RESULT_SCHEMAS, SCHEMA_ID, Transport, VALUES,
    cli, push_arg, schema_json,
};
use crate::profile::{self, Invocation};

/// The node connection options every node example is parsed with.
const NODE_PREFIX: [&str; 4] = [
    "--endpoint",
    "https://node.example:8443",
    "--ca-file",
    "/var/tmp/nv-stxctl-example-mk.pem",
];
/// The console connection options every console example is parsed with.
const CONSOLE_PREFIX: [&str; 6] = [
    "--authority",
    "console",
    "--endpoint",
    "https://console.example:8443",
    "--pin",
    "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
];
/// The options a node or console command takes from its transport.
const TRANSPORT_OPTIONS: [&str; 7] = [
    "--profile",
    "--authority",
    "--endpoint",
    "--ca-file",
    "--pin",
    "--token-file",
    "--output",
];

/// No environment: no profile file.
/// S2.19 slice 2: the S3 verbs' SSM helper (the default profile's in `main`), so `--credentials-ssm` and
/// `--lock-token-ssm` examples parse.
fn s3_helper() -> Option<&'static std::path::Path> {
    Some(std::path::Path::new("/opt/ops/ssm-secrets.py"))
}

fn no_env(_: &str) -> Option<OsString> {
    None
}

/// The family `main` hands `argv` to before the profile grammar, in `main`'s order, and that family's parse.
fn local_family(argv: &[&str]) -> Option<(&'static str, Result<(), String>)> {
    if super::is_schema(argv) {
        return Some(("schema", super::parse_schema(argv).map(drop)));
    }
    if crate::core::parse_argv(argv).is_some() {
        return Some(("core", Ok(())));
    }
    if crate::explain::is_explain(argv) {
        return Some(("explain", crate::explain::parse_argv(argv).map(drop)));
    }
    if crate::traces::is_traces(argv) {
        return Some(("traces", crate::traces::parse_argv(argv).map(drop)));
    }
    if crate::development::is_development(argv) {
        return Some((
            "development",
            crate::development::parse_argv(argv).map(drop),
        ));
    }
    if crate::core_update::is_core_update(argv) {
        return Some((
            "core_update",
            crate::core_update::parse_argv(argv).map(drop),
        ));
    }
    if crate::reprovision::is_reprovision(argv) {
        return Some((
            "reprovision",
            crate::reprovision::parse_argv(argv).map(drop),
        ));
    }
    if crate::recovery::is_recovery(argv) {
        return Some(("recovery", crate::recovery::parse(argv).map(drop)));
    }
    if crate::local::is_local(argv) {
        return Some(("local", crate::local::parse_local(argv).map(drop)));
    }
    if crate::package::is_package_verify(argv) {
        return Some(("package", crate::package::parse_argv(argv).map(drop)));
    }
    if crate::s3::is_grant(argv) {
        return Some((
            "grant",
            crate::s3::parse_argv_with(argv, s3_helper()).map(drop),
        ));
    }
    if crate::s3::identity::is_identity_mappings(argv) {
        return Some((
            "identity",
            crate::s3::identity::parse_argv_with(argv, s3_helper()).map(drop),
        ));
    }
    if crate::s3::folder::is_folder_security(argv) {
        return Some((
            "folder",
            crate::s3::folder::parse_argv_with(argv, s3_helper()).map(drop),
        ));
    }
    if crate::s3::bucket::is_s3_bucket(argv) {
        return Some((
            "bucket",
            crate::s3::bucket::parse_argv_with(argv, s3_helper()).map(drop),
        ));
    }
    if crate::s3::admin_b::is_admin_b(argv) {
        return Some((
            "admin_b",
            crate::s3::admin_b::parse_argv_with(argv, s3_helper()).map(drop),
        ));
    }
    None
}

/// A profile file with one node profile, `lab`, in a directory of its own; removed on drop.
struct ProfileDir(std::path::PathBuf);

impl ProfileDir {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("nv-stxctl-commands-{tag}-{}", std::process::id()));
        let conf = dir.join("nv-stxctl");
        std::fs::create_dir_all(&conf).unwrap();
        // S2.19 slice 2: every profile names the operator host's SSM helper, which `--password-ssm` needs
        std::fs::write(
            conf.join("config.toml"),
            "version = 1\n\n[profiles.lab]\nauthority = \"node\"\nendpoint = \"https://10.0.0.5:7443\"\n\
             ca_file = \"/etc/nv-stx/lab-mk.pem\"\nssm_helper = \"/opt/ops/ssm-secrets.py\"\n\n\
             [profiles.con]\nauthority = \"console\"\nendpoint = \"https://console.example:8443\"\n\
             pin = \"sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"\n\
             ssm_helper = \"/opt/ops/ssm-secrets.py\"\n\n\
             [profiles.clu]\nauthority = \"cluster\"\nendpoint = \"https://10.0.0.5:7444\"\n\
             ca_file = \"/etc/nv-stx/lab-mk.pem\"\nssm_helper = \"/opt/ops/ssm-secrets.py\"\n",
        )
        .unwrap();
        Self(dir)
    }

    fn env(&self) -> impl Fn(&str) -> Option<OsString> + '_ {
        move |k| (k == "XDG_CONFIG_HOME").then(|| self.0.clone().into_os_string())
    }
}

impl Drop for ProfileDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Parses `argv` (from the command words on) as `c`'s family would, with its transport's connection options.
fn parse(c: &Command, argv: &[&str], profiles: &ProfileDir) -> Result<(), String> {
    let prefixed = |prefix: &[&'static str]| -> Vec<&str> {
        prefix.iter().copied().chain(argv.iter().copied()).collect()
    };
    match c.transport {
        Transport::Mgmt | Transport::Console => {
            if let Some((family, _)) = local_family(argv) {
                return Err(format!("main hands it to the {family} family first"));
            }
            let console = c.transport == Transport::Console;
            // S2.19 slice 2: every `-ssm` twin (`--password-ssm`, `--key-ssm`, C19's console password twins) needs a
            // profile's ssm_helper, so it parses under one
            if argv.iter().any(|a| crate::secrets::is_ssm_flag(a)) {
                let name = match (console, c.authority) {
                    (true, _) => "con",
                    (false, Authority::Cluster) => "clu",
                    (false, _) => "lab",
                };
                let full = prefixed(&[
                    "--profile",
                    name,
                    "--token-file",
                    "/var/tmp/nv-stxctl-example.token",
                ]);
                return match profile::parse(&full, &profiles.env())? {
                    Invocation::Remote(_) if !console => Ok(()),
                    Invocation::Console(_) if console => Ok(()),
                    _ => Err("parsed at another authority".to_owned()),
                };
            }
            let full = if console {
                prefixed(&CONSOLE_PREFIX)
            } else {
                prefixed(&NODE_PREFIX)
            };
            match profile::parse(&full, &no_env)? {
                Invocation::Remote(_) if !console => Ok(()),
                Invocation::Console(_) if console => Ok(()),
                _ => Err("parsed at another authority".to_owned()),
            }
        }
        Transport::Local(_) | Transport::S3 | Transport::None => {
            if c.words.first() == Some(&"profile") {
                return match profile::parse(argv, &profiles.env())? {
                    Invocation::List { .. } | Invocation::Show { .. } => Ok(()),
                    _ => Err("not a profile verb".to_owned()),
                };
            }
            let (_, r) = local_family(argv).ok_or("no family of main claims it")?;
            r
        }
    }
}

/// ALLOW: every printed example of every command parses through its family's real parser.
#[test]
fn every_example_parses() {
    let profiles = ProfileDir::new("examples");
    let mut bad = Vec::new();
    for c in COMMANDS {
        for ex in c.printed_examples() {
            if let Err(e) = parse(c, &ex, &profiles) {
                bad.push(format!("{}: {ex:?}: {e}", c.id));
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// ALLOW: each optional, unconditional argument the table declares is accepted on top of the first example (the
/// parser takes every option the table names).
#[test]
fn every_optional_argument_parses() {
    let profiles = ProfileDir::new("optional");
    let mut bad = Vec::new();
    for c in COMMANDS {
        let base = c.printed_examples().remove(0);
        for a in c.args.iter().filter(|a| !a.required && !a.conditional) {
            if a.flag.is_some_and(|f| base.contains(&f)) {
                continue;
            }
            // an optional positional only on the synthesized example (an explicit one may already hold it)
            if a.kind == ArgKind::Positional && !c.examples.is_empty() {
                continue;
            }
            let mut argv = base.clone();
            push_arg(&mut argv, a);
            if let Err(e) = parse(c, &argv, &profiles) {
                bad.push(format!("{}: {argv:?}: {e}", c.id));
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// DENY: an option the table does not declare is refused by the parser, so a parsed example proves only declared
/// options (spot check over every command: `--no-such-option`).
#[test]
fn an_undeclared_option_is_refused() {
    let profiles = ProfileDir::new("undeclared");
    let mut accepted = Vec::new();
    for c in COMMANDS.iter().filter(|c| c.id != "schema") {
        let mut argv = c.printed_examples().remove(0);
        argv.extend(["--no-such-option", "x"]);
        if parse(c, &argv, &profiles).is_ok() {
            accepted.push(c.id);
        }
    }
    assert!(accepted.is_empty(), "{accepted:?}");
}

/// `base` then `tail`.
fn with<'a>(base: &[&'a str], tail: &[&'a str]) -> Vec<&'a str> {
    base.iter().chain(tail).copied().collect()
}

/// DENY (S2.19 slice 1c): the console and S3 parsers lex on the table, so each refuses a flag its row declares when it
/// is misshapen, on top of the command's first example: an option with no value, an option that does not repeat given
/// twice, a switch given twice, a value attached to a switch, and a switch's value as an argument of its own. Each is
/// refused with the lexer's message (a once-only flag the console family repeats, by its verb's parser), and never
/// accepted.
#[test]
fn a_misshapen_declared_flag_is_refused() {
    let profiles = ProfileDir::new("misshapen");
    let mut accepted = Vec::new();
    let lexed = COMMANDS
        .iter()
        .filter(|c| matches!(c.transport, Transport::Console | Transport::S3));
    for c in lexed {
        let base = c.printed_examples().remove(0);
        for a in c.args {
            let Some(flag) = a.flag else {
                continue;
            };
            let attached = format!("{flag}=x");
            let mut cases: Vec<(Vec<&str>, &str)> = Vec::new();
            match a.kind {
                ArgKind::Option => {
                    cases.push((with(&base, &[flag]), "needs a value"));
                    if !a.repeat {
                        let tail: &[&str] = if base.contains(&flag) {
                            &[flag, "x"]
                        } else {
                            &[flag, "x", flag, "x"]
                        };
                        cases.push((with(&base, tail), "given twice"));
                    }
                }
                ArgKind::Switch => {
                    cases.push((with(&base, &[flag, flag]), "given twice"));
                    cases.push((with(&base, &[&attached]), "(the value is not shown)"));
                    // the value is a word the verb does not take: any refusal
                    if !base.contains(&flag) {
                        cases.push((with(&base, &[flag, "x"]), ""));
                    }
                }
                ArgKind::Positional | ArgKind::Attached => {}
            }
            for (argv, want) in cases {
                match parse(c, &argv, &profiles) {
                    Err(e) if e.contains(want) => {}
                    r => accepted.push(format!("{}: {argv:?}: {r:?}", c.id)),
                }
            }
        }
    }
    assert!(accepted.is_empty(), "{accepted:#?}");
}

/// Every conditional argument appears in one of its command's explicit examples, so each is parsed once.
#[test]
fn every_conditional_argument_is_in_an_example() {
    let mut bad = Vec::new();
    for c in COMMANDS {
        for a in c.args.iter().filter(|a| a.conditional) {
            let seen = match a.flag {
                Some(f) => c.examples.iter().any(|e| e.contains(&f)),
                // a conditional positional: an example longer than the words and the required positionals
                None => c.examples.iter().any(|e| {
                    let required = c
                        .args
                        .iter()
                        .filter(|x| x.kind == ArgKind::Positional && x.required)
                        .count();
                    e.iter().filter(|w| !w.starts_with("--")).count()
                        > c.words.len().saturating_add(required)
                }),
            };
            if !seen {
                bad.push(format!("{}: {:?}", c.id, a.flag.or(a.value)));
            }
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// The leading command words of a usage fragment.
fn words_of(s: &str) -> Vec<String> {
    s.split_whitespace()
        .take_while(|t| {
            t.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
                && t.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        .map(str::to_owned)
        .collect()
}

/// Every `--option` a usage fragment names.
fn flags_of(s: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut rest = s;
    while let Some(at) = rest.find("--") {
        let tail = rest.get(at.saturating_add(2)..).unwrap_or("");
        let name: String = tail
            .chars()
            .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
            .collect();
        if name.bytes().next().is_some_and(|b| b.is_ascii_lowercase()) {
            out.insert(format!("--{name}"));
        }
        rest = tail;
    }
    out
}

/// The commands of a usage text whose lines name `nv-stxctl <words> …`.
fn cli_usage(text: &str) -> Vec<(Vec<String>, BTreeSet<String>)> {
    text.lines()
        .flat_map(|l| l.split("nv-stxctl ").skip(1))
        .map(|frag| (words_of(frag), flags_of(frag)))
        .collect()
}

/// The commands of the remote grammar's usage text: one per line after `commands:`, alternative commands split on
/// ` | ` (an alternative with no command words is an option choice of the one before it), a trailing `   (…)` note
/// dropped.
fn remote_usage(text: &str) -> Vec<(Vec<String>, BTreeSet<String>)> {
    let mut out: Vec<(Vec<String>, BTreeSet<String>)> = Vec::new();
    for l in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("usage:") && !l.starts_with('('))
        .map(|l| l.strip_prefix("commands:").unwrap_or(l).trim())
        .map(|l| l.split("   (").next().unwrap_or(l))
    {
        let mut line: Vec<(Vec<String>, BTreeSet<String>)> = Vec::new();
        for frag in l.split(" | ") {
            match (words_of(frag), line.last_mut()) {
                (w, Some(last)) if w.is_empty() => last.1.extend(flags_of(frag)),
                (w, _) => line.push((w, flags_of(frag))),
            }
        }
        out.extend(line);
    }
    out
}

/// The commands of a console sub-command's text, `<prefix> serves `<verb> …`, `…` and `…``.
fn serves_usage(text: &str) -> Vec<(Vec<String>, BTreeSet<String>)> {
    let (prefix, rest) = text.split_once(" serves ").unwrap_or(("", text));
    let prefix = words_of(prefix);
    rest.split('`')
        .skip(1)
        .step_by(2)
        .map(|frag| {
            let mut w = prefix.clone();
            w.extend(words_of(frag));
            (w, flags_of(frag))
        })
        .collect()
}

/// Every command a usage text names is in the table, and every option it shows for that command is declared (or is
/// its transport's).
#[test]
fn usage_texts_name_only_table_commands_and_options() {
    let mut named = remote_usage(crate::remote::USAGE);
    for t in [
        crate::local::USAGE,
        crate::development::USAGE,
        crate::core_update::USAGE,
        crate::reprovision::USAGE,
        crate::recovery::USAGE,
        crate::explain::USAGE,
        crate::traces::USAGE,
        crate::package::USAGE,
        crate::s3::USAGE,
        crate::s3::identity::USAGE,
        crate::s3::folder::USAGE,
        crate::s3::bucket::USAGE,
        crate::s3::admin_b::USAGE,
    ] {
        named.extend(cli_usage(t));
    }
    for t in crate::console::SUB_USAGES {
        named.extend(serves_usage(t));
    }
    assert!(named.len() > 100, "the usage texts parsed to {named:?}");
    let mut bad = Vec::new();
    for (words, flags) in &named {
        let fits = COMMANDS.iter().any(|c| {
            c.words == words.as_slice()
                && flags.iter().all(|f| {
                    c.args.iter().any(|a| a.flag == Some(f.as_str()))
                        || (matches!(c.transport, Transport::Mgmt | Transport::Console)
                            && TRANSPORT_OPTIONS.contains(&f.as_str()))
                })
        });
        if !fits {
            bad.push(format!("{words:?} {flags:?}"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// The table is well formed: unique IDs that start with their words, known value forms, no option twice, required
/// positionals before optional ones, every value form used, and each value form's example non-empty.
#[test]
fn the_table_is_well_formed() {
    let mut bad = Vec::new();
    let mut ids = BTreeSet::new();
    let values: BTreeMap<&str, &super::Value> = VALUES.iter().map(|v| (v.name, v)).collect();
    if values.len() != VALUES.len() {
        bad.push("a value form is listed twice".to_owned());
    }
    let mut used = BTreeSet::new();
    for c in COMMANDS {
        if !ids.insert(c.id) {
            bad.push(format!("{}: listed twice", c.id));
        }
        if !c.id.starts_with(&c.words.join(".")) || c.words.is_empty() {
            bad.push(format!("{}: the ID does not start with its words", c.id));
        }
        if c.summary.is_empty() {
            bad.push(format!("{}: no summary", c.id));
        }
        let mut flags = BTreeSet::new();
        let mut optional_seen = false;
        for a in c.args {
            if let Some(f) = a.flag {
                if !flags.insert(f) || !f.starts_with("--") {
                    bad.push(format!("{}: {f} twice or malformed", c.id));
                }
            } else if a.kind == ArgKind::Positional {
                if a.required && optional_seen {
                    bad.push(format!("{}: a required positional after an optional", c.id));
                }
                optional_seen |= !a.required;
            }
            match a.value {
                Some(v) if values.contains_key(v) => {
                    used.insert(v);
                }
                Some(v) => bad.push(format!("{}: unknown value form {v}", c.id)),
                None if a.kind != ArgKind::Switch => {
                    bad.push(format!("{}: {:?} takes no value", c.id, a.flag));
                }
                None => {}
            }
        }
    }
    // the transports' own options use these
    used.extend([
        "profile",
        "authority_node",
        "authority_console",
        "https_endpoint",
        "pin",
    ]);
    for v in VALUES {
        if v.example.is_empty() || v.description.is_empty() {
            bad.push(format!("value {}: empty", v.name));
        }
        if !used.contains(v.name) {
            bad.push(format!("value {}: unused", v.name));
        }
    }
    // same words twice only for commands at different authorities (S4.21: `logout` at node and cluster authority) or
    // with different options (login)
    let mut by_words: BTreeMap<(&[&str], &str), Vec<&Command>> = BTreeMap::new();
    for c in COMMANDS {
        by_words
            .entry((c.words, c.transport.name()))
            .or_default()
            .push(c);
    }
    for ((words, _), cs) in by_words.into_iter().filter(|(_, v)| v.len() > 1) {
        let distinct = cs
            .iter()
            .enumerate()
            .all(|(i, a)| cs[i + 1..].iter().all(|b| a.authority != b.authority));
        if words != ["login"] && !distinct {
            let ids: Vec<&str> = cs.iter().map(|c| c.id).collect();
            bad.push(format!(
                "{words:?}: {ids:?} share their words, transport and authority"
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// No argument carries a secret: each secret input names a 0600 file or a descriptor (SEAM-17 INV-MGT-37), and no
/// option is a bare secret.
#[test]
fn no_argument_takes_a_secret_value() {
    let secret_sources = [
        "--password-file",
        "--password-ssm",
        "--password-fd",
        "--key-file",
        "--key-ssm",
        "--token-file",
        "--token-ssm",
        "--credentials",
        "--credentials-ssm",
        "--lock-token-file",
        "--lock-token-ssm",
        "--share-fd",
    ];
    let forbidden = [
        "--password",
        "--token",
        "--secret",
        "--key",
        "--private-key",
        "--share",
    ];
    let secret = |v: Option<&str>| VALUES.iter().any(|x| Some(x.name) == v && x.secret_source);
    let mut bad = Vec::new();
    for c in COMMANDS {
        for a in c.args {
            let f = a.flag.unwrap_or("");
            if secret_sources.contains(&f) && !secret(a.value) {
                bad.push(format!("{}: {f} is not a secret source", c.id));
            }
            if forbidden.contains(&f) {
                bad.push(format!("{}: {f} would take a secret on argv", c.id));
            }
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
    assert!(secret(Some("secret_file")) && secret(Some("secret_fd")));
}

/// `RESULT_SCHEMAS` is the route registry's `response_schema` column, row for row.
#[test]
fn result_schemas_equal_the_registry() {
    let doc: Json = serde_json::from_str(contract::REGISTRY).unwrap();
    let registry: BTreeMap<String, String> = doc["routes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| {
            Some((
                r["operation"].as_str()?.to_owned(),
                r["response_schema"].as_str()?.to_owned(),
            ))
        })
        .collect();
    let table: BTreeMap<String, String> = RESULT_SCHEMAS
        .iter()
        .map(|(o, s)| ((*o).to_owned(), (*s).to_owned()))
        .collect();
    assert_eq!(table.len(), RESULT_SCHEMAS.len(), "an operation twice");
    assert_eq!(table, registry);
    let show = COMMANDS.iter().find(|c| c.id == "node.show").unwrap();
    assert_eq!(
        show.result_schema().as_deref(),
        Some("components.v1.json#/components/schemas/NodeView")
    );
    let family = COMMANDS.iter().find(|c| c.id == "backup.status").unwrap();
    assert_eq!(family.result_schema(), None);
}

/// A node command's registry operations are exactly `remote::CLI_CALLS`'s rows for its words, which
/// `cli_calls_resolve_to_their_operations` proves against the requests the commands build. The generic `api get` and
/// `api call` rows are examples, not mappings; the exempt commands' calls are proven elsewhere.
#[test]
fn node_commands_agree_with_cli_calls() {
    // keypair login: remote/login/keypair_tests.rs; the family verbs: remote/family/tests.rs
    const EXEMPT: [&str; 6] = [
        "api.get",
        "api.call",
        "login.keypair",
        "backup.status",
        "billing.status",
        "platform.status",
    ];
    let mut calls: BTreeMap<Vec<&str>, BTreeSet<&str>> = BTreeMap::new();
    for (cmd, op) in crate::remote::CLI_CALLS {
        let words: Vec<&str> = cmd.split_whitespace().collect();
        if words.starts_with(&["api", "get"]) || words.starts_with(&["api", "call"]) {
            continue;
        }
        calls.entry(words).or_default().insert(op);
    }
    let mut table: BTreeMap<Vec<&str>, BTreeSet<&str>> = BTreeMap::new();
    for c in COMMANDS
        .iter()
        .filter(|c| c.transport == Transport::Mgmt && !EXEMPT.contains(&c.id))
    {
        let ops = c.ops.iter().filter_map(|o| match o {
            Op::Registry(id) => Some(*id),
            _ => None,
        });
        table.entry(c.words.to_vec()).or_default().extend(ops);
    }
    assert_eq!(table, calls);
}

/// ALLOW: the contract holds over the real sources: every registry, dev, local and `SERVED` operation has a command
/// or a reasoned allowlist entry, never both, and every command's operation exists.
#[test]
fn the_contract_holds() {
    let served = Served::real().unwrap();
    assert!(!served.registry.is_empty() && !served.dev.is_empty());
    assert!(!served.local.is_empty() && !served.s3.is_empty());
    let found = contract::check(&served, COMMANDS, ALLOWLIST);
    assert!(found.is_empty(), "{found:#?}");
}

/// The allowlist's reasons, for the record: what each later slice removes.
#[test]
fn the_allowlist_has_a_reason_per_entry() {
    let mut by: BTreeMap<String, usize> = BTreeMap::new();
    for a in ALLOWLIST {
        assert!(!a.why.trim().is_empty(), "{}", a.op);
        *by.entry(format!("{:?}/{:?}", a.source, a.reason))
            .or_default() += 1;
    }
    let s3_data = by.get("S3/S3DataPlane").copied().unwrap_or(0);
    assert!(s3_data > 0, "{by:?}");
}

/// The real sources' texts, for the bite tests.
fn served_with(registry: &str, dev: &str, local: &[&str], lb: &str) -> Served {
    Served::from_sources(registry, dev, local, lb).unwrap()
}

/// DENY: a registry row with neither a command nor an allowlist entry fails the contract; an entry with a reason
/// clears it.
#[test]
fn an_extra_registry_route_fails_the_contract() {
    let mut doc: Json = serde_json::from_str(contract::REGISTRY).unwrap();
    doc["routes"].as_array_mut().unwrap().push(json!({
        "operation": "system.bite.extra",
        "path_template": "/v1/system/bite"
    }));
    let served = served_with(
        &doc.to_string(),
        contract::DEV_OPENAPI,
        &contract::LOCAL_SOURCES,
        contract::LB_PIPELINE,
    );
    assert_eq!(
        contract::check(&served, COMMANDS, ALLOWLIST),
        ["uncovered: Registry system.bite.extra has no command and no allowlist entry"]
    );
    let mut allow = ALLOWLIST.to_vec();
    allow.push(Allow {
        source: Source::Registry,
        op: "system.bite.extra",
        reason: Reason::ServiceOnly,
        until: None,
        why: "a fixture row",
    });
    assert_eq!(
        contract::check(&served, COMMANDS, &allow),
        Vec::<String>::new()
    );
}

/// DENY: a dev operation with no command fails the contract.
#[test]
fn an_extra_dev_operation_fails_the_contract() {
    let mut doc: Json = serde_json::from_str(contract::DEV_OPENAPI).unwrap();
    doc["paths"]["/dev/v1/bite"] = json!({"get": {"operationId": "dev.bite.get"}});
    let served = served_with(
        contract::REGISTRY,
        &doc.to_string(),
        &contract::LOCAL_SOURCES,
        contract::LB_PIPELINE,
    );
    assert_eq!(
        contract::check(&served, COMMANDS, ALLOWLIST),
        ["uncovered: Dev dev.bite.get has no command and no allowlist entry"]
    );
}

/// DENY: a local path constant with no `transport: local` command fails the contract (D7).
#[test]
fn an_extra_local_path_fails_the_contract() {
    let mut local = contract::LOCAL_SOURCES.to_vec();
    local.push("pub(crate) const BITE_PATH: &str = \"/local/v1/bite\";\n");
    let served = served_with(
        contract::REGISTRY,
        contract::DEV_OPENAPI,
        &local,
        contract::LB_PIPELINE,
    );
    assert_eq!(
        contract::check(&served, COMMANDS, ALLOWLIST),
        ["uncovered: Local /local/v1/bite has no command and no allowlist entry"]
    );
}

/// `SERVED` with one more entry inserted, its declared length set to `bump` more than it was.
fn lb_with_extra(bump: usize) -> String {
    const HEAD: &str = "pub(crate) const SERVED: [S3OperationId; ";
    let at = contract::LB_PIPELINE.find(HEAD).unwrap() + HEAD.len();
    let rest = &contract::LB_PIPELINE[at..];
    let (len, _) = rest.split_once(']').unwrap();
    let n: usize = len.parse().unwrap();
    contract::LB_PIPELINE.replacen(
        &format!("{HEAD}{n}] = ["),
        &format!("{HEAD}{}] = [\n    S3OperationId::BiteExtra,", n + bump),
        1,
    )
}

/// DENY: an lb `SERVED` entry with no command fails the contract; an entry the declared length does not count fails to
/// read at all.
#[test]
fn an_extra_served_s3_operation_fails_the_contract() {
    let served = served_with(
        contract::REGISTRY,
        contract::DEV_OPENAPI,
        &contract::LOCAL_SOURCES,
        &lb_with_extra(1),
    );
    assert_eq!(
        contract::check(&served, COMMANDS, ALLOWLIST),
        ["uncovered: S3 BiteExtra has no command and no allowlist entry"]
    );
    let miscounted = Served::from_sources(
        contract::REGISTRY,
        contract::DEV_OPENAPI,
        &contract::LOCAL_SOURCES,
        &lb_with_extra(0),
    );
    assert!(miscounted.unwrap_err().contains("SERVED declares"));
}

/// DENY: an allowlist entry needs a reason, a live operation, a slice when pending, and no command; and is listed once.
#[test]
fn a_bad_allowlist_entry_fails_the_contract() {
    let served = Served::real().unwrap();
    let entry = |op, reason, until, why| Allow {
        source: Source::Registry,
        op,
        reason,
        until,
        why,
    };
    let cases = [
        (
            entry("system.bite.missing", Reason::ServiceOnly, None, "x"),
            "allowlist: Registry system.bite.missing is not an operation of its source",
        ),
        (
            entry("operations.get", Reason::ApiCallOnly, None, "x"),
            "allowlist: Registry operations.get has a command now: remove its entry",
        ),
    ];
    for (extra, want) in cases {
        let mut allow = ALLOWLIST.to_vec();
        allow.push(extra);
        assert_eq!(contract::check(&served, COMMANDS, &allow), [want]);
    }
    // an existing entry with its reason emptied, its slice dropped, or listed twice. Since S2.19's test-clock row typed
    // the last two pending dev operations no entry is pending_slice, so the first entry is made one (a later slice's
    // entry for a served operation) before its slice is dropped
    let first = ALLOWLIST
        .iter()
        .position(|a| a.reason == Reason::PendingSlice)
        .unwrap_or(0);
    let mut allow = ALLOWLIST.to_vec();
    allow[first].reason = Reason::PendingSlice;
    allow[first].why = " ";
    allow[first].until = None;
    allow.push(ALLOWLIST[first]);
    let found = contract::check(&served, COMMANDS, &allow);
    assert_eq!(found.len(), 3, "{found:#?}");
    assert!(found.iter().any(|f| f.ends_with("has no reason")));
    assert!(found.iter().any(|f| f.ends_with("names no slice")));
    assert!(found.iter().any(|f| f.ends_with("is listed twice")));
}

/// DENY: a command naming an operation its source does not have, or over the wrong transport, fails the contract; and
/// a command removed leaves its operations uncovered.
#[test]
fn a_bad_command_fails_the_contract() {
    let served = Served::real().unwrap();
    let mut commands = COMMANDS.to_vec();
    let mut bogus = *COMMANDS.iter().find(|c| c.id == "health.show").unwrap();
    bogus.id = "health.bite";
    bogus.ops = &[Op::Registry("system.bite.missing"), Op::S3("GetObject")];
    commands.push(bogus);
    let found = contract::check(&served, &commands, ALLOWLIST);
    assert_eq!(
        found,
        [
            "allowlist: S3 GetObject has a command now: remove its entry",
            "command health.bite: Registry system.bite.missing is not an operation of its source",
            "command health.bite: a s3 operation over transport agent.mgmt",
        ]
    );
    // S2.19 slice 9: `operations.get` is also the poll of the three installation verbs' `--wait`, so every command
    // reaching it goes, and each of their operations is left uncovered
    let gone = [
        "operations.show",
        "plugins.install",
        "plugins.installations.set-state",
        "plugins.installations.revoke",
    ];
    let without: Vec<Command> = COMMANDS
        .iter()
        .filter(|c| !gone.contains(&c.id))
        .copied()
        .collect();
    let mut found = contract::check(&served, &without, ALLOWLIST);
    found.sort();
    assert_eq!(
        found,
        [
            "uncovered: Registry operations.get has no command and no allowlist entry",
            "uncovered: Registry system.plugin_installations.create has no command and no allowlist entry",
            "uncovered: Registry system.plugin_installations.revoke has no command and no allowlist entry",
            "uncovered: Registry system.plugin_installations.update has no command and no allowlist entry",
        ]
    );
}

/// S2.19's test-clock row (SEAM-06 test-clock slice (c)): the dev OpenAPI's two test-clock operations are typed as
/// `console dev sessions test-clock get|set`, over the console. ALLOW: each has exactly that command and no allowlist
/// entry. DENY: their old pending-slice entries back on the allowlist fail the contract ("has a command now"), and the
/// two commands removed leave both operations uncovered.
#[test]
fn the_test_clock_operations_have_their_console_commands() {
    let served = Served::real().unwrap();
    let ops = [
        (
            "dev.sessions.cards.test_clock.get",
            "console.dev.sessions.test-clock.get",
        ),
        (
            "dev.sessions.cards.test_clock.set",
            "console.dev.sessions.test-clock.set",
        ),
    ];
    for (op, id) in ops {
        assert!(served.dev.contains(op), "{op} is a dev OpenAPI operation");
        let typed: Vec<&str> = COMMANDS
            .iter()
            .filter(|c| c.ops.contains(&Op::Dev(op)))
            .map(|c| c.id)
            .collect();
        assert_eq!(typed, [id], "{op}");
        let c = COMMANDS.iter().find(|c| c.id == id).unwrap();
        assert_eq!(c.transport, Transport::Console, "{id}");
        assert!(
            !ALLOWLIST
                .iter()
                .any(|a| a.source == Source::Dev && a.op == op),
            "{op} has a command: no allowlist entry"
        );
    }
    let mut allow = ALLOWLIST.to_vec();
    for (op, _) in ops {
        allow.push(Allow {
            source: Source::Dev,
            op,
            reason: Reason::PendingSlice,
            until: Some("a later slice"),
            why: "a /dev/v1 operation with no console dev verb yet",
        });
    }
    assert_eq!(
        contract::check(&served, COMMANDS, &allow),
        [
            "allowlist: Dev dev.sessions.cards.test_clock.get has a command now: remove its entry",
            "allowlist: Dev dev.sessions.cards.test_clock.set has a command now: remove its entry",
        ]
    );
    let without: Vec<Command> = COMMANDS
        .iter()
        .filter(|c| !ops.iter().any(|(_, id)| *id == c.id))
        .copied()
        .collect();
    assert_eq!(
        contract::check(&served, &without, ALLOWLIST),
        [
            "uncovered: Dev dev.sessions.cards.test_clock.get has no command and no allowlist entry",
            "uncovered: Dev dev.sessions.cards.test_clock.set has no command and no allowlist entry",
        ]
    );
}

/// `schema` prints one JSON document, `schema` member first, the same bytes every time, every command once by ID.
#[test]
fn schema_prints_one_deterministic_document() {
    let run = || {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = cli(&["schema"], &mut out, &mut err);
        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
        assert!(err.is_empty());
        String::from_utf8(out).unwrap()
    };
    let text = run();
    assert_eq!(text, run());
    assert_eq!(text, format!("{}\n", schema_json()));
    assert!(
        text.starts_with(&format!("{{\n  \"schema\": \"{SCHEMA_ID}\",\n")),
        "{}",
        &text[..80]
    );
    let doc: Json = serde_json::from_str(&text).unwrap();
    let top: Vec<&str> = doc
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    // S2.19 slice 2 adds the output modes, the envelope and error JSON Schemas and the exit table
    assert_eq!(
        BTreeSet::from_iter(top),
        BTreeSet::from([
            "schema",
            "transports",
            "values",
            "output_modes",
            "envelope_schema",
            "error_schema",
            "exit_codes",
            "commands"
        ])
    );
    let commands = doc["commands"].as_array().unwrap();
    assert_eq!(commands.len(), COMMANDS.len());
    let ids: Vec<&str> = commands.iter().map(|c| c["id"].as_str().unwrap()).collect();
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(ids, sorted, "commands by ID, each once");
    let members = [
        "id",
        "words",
        "summary",
        "authority",
        "transport",
        "socket",
        "operations",
        "result_schema",
        "args",
        "examples",
        // S2.19 slice 3
        "exits",
    ];
    // every command's own exit is a row of SEAM-20 §3.26's table, as `schema` prints it
    let table: BTreeSet<u64> = doc["exit_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["code"].as_u64().unwrap())
        .collect();
    for c in commands {
        for e in c["exits"].as_array().unwrap() {
            assert!(
                table.contains(&e["code"].as_u64().unwrap()),
                "{}: {e}",
                c["id"]
            );
            assert!(!e["when"].as_str().unwrap().is_empty(), "{}", c["id"]);
        }
    }
    for c in commands {
        let keys: BTreeSet<&str> = c.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, BTreeSet::from(members), "{}", c["id"]);
        let transport = c["transport"].as_str().unwrap();
        assert!(
            ["agent.mgmt", "local", "console", "s3", "none"].contains(&transport),
            "{transport}"
        );
        assert_eq!(c["socket"].is_null(), transport != "local", "{}", c["id"]);
        assert!(!c["examples"].as_array().unwrap().is_empty());
    }
    let transports: Vec<&str> = doc["transports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["id"].as_str().unwrap())
        .collect();
    assert_eq!(transports, ["agent.mgmt", "console", "local", "s3", "none"]);
}

/// The printed entry of one command, pinned member by member (the snapshot of the entry shape).
#[test]
fn schema_entry_is_pinned() {
    let doc: Json = serde_json::from_str(&schema_json()).unwrap();
    let entry = |id: &str| {
        doc["commands"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .cloned()
            .unwrap()
    };
    assert_eq!(
        entry("operations.show"),
        json!({
            "id": "operations.show",
            "words": ["operations", "show"],
            "summary": "One operation; --wait polls until it is terminal (a limit reached first exits 17).",
            "authority": "node",
            "transport": "agent.mgmt",
            "socket": null,
            "operations": [{"source": "registry", "id": "operations.get"}],
            "result_schema": "components.v1.json#/components/schemas/Operation",
            "args": [
                {"name": "op_id", "kind": "positional", "value": "op_id", "required": true, "repeat": false,
                 "conditional": false, "secret_source": false},
                {"name": "--wait", "kind": "attached", "value": "wait_seconds", "required": false,
                 "repeat": false, "conditional": false, "secret_source": false}
            ],
            "examples": [["operations", "show", "op_00000000000000000000000001"]],
            "exits": [
                {"code": 0, "when": "read; with --wait, succeeded"},
                {"code": 2, "when": "--wait above 3600 s or below 1 s"},
                {"code": 13, "when": "--wait: cancelled"},
                {"code": 17, "when": "--wait: still not terminal at the limit (awaiting_reconciliation included); \
        result is the last view and error.state its state"}
            ]
        })
    );
    // S2.19 slice 3: the declarative apply lists --dry-run, its read, validate and write, and its own exits
    let apply = entry("system.observability.apply");
    assert!(
        apply["args"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["name"] == "--dry-run" && a["kind"] == "switch")
    );
    assert_eq!(
        apply["operations"],
        json!([
            {"source": "registry", "id": "system.observability.config.get"},
            {"source": "registry", "id": "system.observability.config.validate"},
            {"source": "registry", "id": "system.observability.config.update"}
        ])
    );
    let codes: Vec<u64> = apply["exits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["code"].as_u64().unwrap())
        .collect();
    assert_eq!(codes, [0, 2, 6, 12, 13]);
    assert_eq!(
        entry("system.observability.get")["operations"],
        json!([{"source": "registry", "id": "system.observability.config.get"}])
    );
    let claim_info = entry("node.claim-info");
    assert_eq!(claim_info["transport"], "local");
    assert_eq!(claim_info["socket"], "agent.mgmt.local");
    assert_eq!(
        claim_info["operations"],
        json!([{"source": "local", "id": "/local/v1/node/claim-info"}])
    );
    let create = entry("accounts.create");
    let password = create["args"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "--password-file")
        .unwrap();
    assert_eq!(password["secret_source"], true);
    assert_eq!(entry("grant.create")["operations"][0]["source"], "s3");
    assert_eq!(
        entry("console.dev.runs.submit")["operations"][0]["source"],
        "dev"
    );
}

/// DENY: `schema` with any argument but exactly `--format skill-index` is a usage error with nothing on stdout; it
/// never reads a profile or connects. ALLOW: `schema --format skill-index` prints the skill index, exit 0 (S2.19 slice
/// 3; until then `schema` took no argument at all, and this test was `schema_takes_no_arguments`).
#[test]
fn schema_takes_only_the_skill_index_format() {
    for argv in [
        &["schema", "--endpoint", "https://node.example"][..],
        &["schema", "--profile", "lab"],
        &["schema", "extra"],
        &["schema", "--format"],
        &["schema", "--format", "json"],
        &["schema", "--format", "skill-index", "extra"],
        &[
            "schema",
            "--format",
            "skill-index",
            "--format",
            "skill-index",
        ],
        &["schema", "--format=skill-index"],
        &["schema", "extra", "--format", "skill-index"],
        &["schema", "skill-index"],
    ] {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(cli(argv, &mut out, &mut err), 2, "{argv:?}");
        assert!(out.is_empty(), "{argv:?}");
        assert!(
            String::from_utf8(err)
                .unwrap()
                .contains("schema takes no arguments but --format skill-index"),
            "{argv:?}"
        );
        assert!(super::parse_schema(argv).is_err(), "{argv:?}");
    }
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(
        cli(&["schema", "--format", "skill-index"], &mut out, &mut err),
        0
    );
    assert!(err.is_empty());
    assert_eq!(String::from_utf8(out).unwrap(), super::skill_index());
    assert!(super::is_schema(&["schema", "x"]) && !super::is_schema(&["health", "show"]));
}

/// The table helpers the tests use build what the table says.
#[test]
fn push_arg_writes_each_kind() {
    let mut argv = vec!["x"];
    push_arg(&mut argv, &Arg::pos("op_id"));
    push_arg(&mut argv, &Arg::opt("--if-match", "generation"));
    push_arg(&mut argv, &Arg::switch("--retry"));
    push_arg(&mut argv, &Arg::attached("--wait", "wait_seconds"));
    assert_eq!(
        argv,
        [
            "x",
            "op_00000000000000000000000001",
            "--if-match",
            "1",
            "--retry",
            "--wait"
        ]
    );
}
