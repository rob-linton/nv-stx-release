//! `nv-stxctl schema --format skill-index` (S2.19 slice 3, plan §4): the command index of the nv-stxctl Claude Code
//! skill, `.claude/skills/nv-stxctl/references/commands.md`, between its `<!-- generated:commands -->` markers.
//!
//! - It is printed from [`COMMANDS`], the table the parsers lex argv against and `schema` prints, so the index cannot
//!   name a command or an option the CLI does not have. `commands/skill_tests.rs` fails when the skill's copy differs
//!   from this output by one byte.
//! - Markdown, deterministic: one section per authority and transport, in a fixed order; in each, one line per command,
//!   sorted by its words and then its ID: the words, each argument with its value kind (a [`VALUES`] name; `schema`
//!   describes each), and the command's one-line summary.
//! - Notation: `<v>` a required positional, `[<v>]` an optional one, `[<v>...]` trailing ones; `--f <v>` a required
//!   option, `[--f <v>]` an optional or conditional one, `...` after it repeatable; `[--f]` a switch; `[--f[=<v>]]` an
//!   attached value.
//!
//! [`VALUES`]: super::VALUES

use std::fmt::Write as _;

use super::{Arg, ArgKind, Authority, COMMANDS, Command, Transport};

/// Whether a section holds a command.
type Holds = fn(&Command) -> bool;

/// The sections, in their printed order: a heading and which commands it holds.
const SECTIONS: [(&str, Holds); 6] = [
    ("Node authority (`agent.mgmt`)", |c| {
        c.authority == Authority::Node && c.transport == Transport::Mgmt
    }),
    (
        "Cluster authority (`--authority cluster`, `agent.mgmt.cluster`)",
        |c| c.authority == Authority::Cluster,
    ),
    ("Console authority (`--authority console`)", |c| {
        c.authority == Authority::Console
    }),
    ("Local sockets (on the card)", |c| {
        matches!(c.transport, Transport::Local(_))
    }),
    ("S3 (SigV4 to the node's lb)", |c| {
        c.authority == Authority::S3
    }),
    ("Offline (no connection)", |c| {
        c.authority == Authority::None
    }),
];

/// One argument in the index's notation.
fn arg(a: &Arg) -> String {
    let value = a.value.unwrap_or("");
    let optional = !a.required || a.conditional;
    let more = if a.repeat { "..." } else { "" };
    match (a.kind, a.flag) {
        (ArgKind::Positional, _) if a.repeat => format!("[<{value}>...]"),
        (ArgKind::Positional, _) if optional => format!("[<{value}>]"),
        (ArgKind::Positional, _) => format!("<{value}>"),
        (ArgKind::Option, Some(f)) if optional => format!("[{f} <{value}>]{more}"),
        (ArgKind::Option, Some(f)) => format!("{f} <{value}>{more}"),
        (ArgKind::Switch, Some(f)) => format!("[{f}]"),
        (ArgKind::Attached, Some(f)) => format!("[{f}[=<{value}>]]"),
        (_, None) => format!("<{value}>"),
    }
}

/// One command's line: `` - `words args`: summary``.
fn line(c: &Command) -> String {
    let mut usage = c.words.join(" ");
    for a in c.args {
        usage.push(' ');
        usage.push_str(&arg(a));
    }
    format!("- `{usage}`: {}\n", c.summary)
}

/// The index, as `nv-stxctl schema --format skill-index` prints it (ending in a newline).
pub(crate) fn skill_index() -> String {
    let mut out = String::new();
    for (i, (heading, holds)) in SECTIONS.iter().enumerate() {
        let mut cs: Vec<&Command> = COMMANDS.iter().filter(|c| holds(c)).collect();
        cs.sort_by(|a, b| a.words.cmp(b.words).then(a.id.cmp(b.id)));
        if i > 0 {
            out.push('\n');
        }
        // writing to a String cannot fail
        let _ = writeln!(out, "### {heading} ({})\n", cs.len());
        for c in cs {
            out.push_str(&line(c));
        }
    }
    out
}
