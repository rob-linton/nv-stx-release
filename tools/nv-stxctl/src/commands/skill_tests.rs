//! The nv-stxctl Claude Code skill's tests (S2.19 slice 3, plan §4 "How it stays true"). They read the skill's files
//! with `include_str!`, so an edit to the skill or to the CLI that makes the skill false fails `cargo test -p
//! nv-stxctl`.
//!
//! - **Drift.** The command index between the `<!-- generated:commands -->` markers of `references/commands.md` is
//!   byte for byte what `nv-stxctl schema --format skill-index` prints ([`super::skill_index`]). The plan put this check
//!   under `cargo xtask codegen --check`, but xtask cannot link nv-stxctl (a binary crate, no library target), so this
//!   test is the drift check instead.
//! - **Commands.** Every `nv-stxctl …` line in a ```` ```sh ```` fence of `SKILL.md` and `references/recipes.md` is a
//!   [`COMMANDS`] entry (the longest words that match) with its required arguments, a declared number of positionals,
//!   and only the options that entry declares or that its transport's grammar takes (`--output` everywhere; the node
//!   and console connection options for those transports).
//! - **Exit codes.** `SKILL.md`'s exit table has exactly the rows of `schemas/errors/cli-exit-codes.v1.toml` (SEAM-20
//!   §3.26, the independent source), each with the TOML's meaning and the CLI's agent action ([`crate::agent::hint`]).
//!
//! Each check has a DENY twin that feeds it a broken copy and asserts it fails.

use std::collections::BTreeMap;

use super::{Arg, ArgKind, Authority, COMMANDS, CONSOLE_OPTIONS, Command, NODE_OPTIONS, Transport};

/// The skill's router.
const SKILL: &str = include_str!("../../../../.claude/skills/nv-stxctl/SKILL.md");
/// The recipes.
const RECIPES: &str = include_str!("../../../../.claude/skills/nv-stxctl/references/recipes.md");
/// The generated command index.
const INDEX: &str = include_str!("../../../../.claude/skills/nv-stxctl/references/commands.md");

/// The generated region's opening marker (a line of its own).
const BEGIN: &str = "<!-- generated:commands -->\n";
/// Its closing marker.
const END: &str = "<!-- /generated:commands -->";
/// How to repair a stale index.
const REGENERATE: &str = "regenerate it with `nv-stxctl --output raw schema --format skill-index` and paste the \
                          output between the <!-- generated:commands --> and <!-- /generated:commands --> markers of \
                          .claude/skills/nv-stxctl/references/commands.md";

// ---------------------------------------------------------------------------------------------------------------
// drift
// ---------------------------------------------------------------------------------------------------------------

/// The text between the markers of `doc`: exactly one of each, the opening one first.
fn generated_region(doc: &str) -> Result<&str, String> {
    if doc.matches(BEGIN).count() != 1 || doc.matches(END).count() != 1 {
        return Err(format!(
            "commands.md must hold exactly one `{}` line and one `{END}`",
            BEGIN.trim_end()
        ));
    }
    let start = doc.find(BEGIN).unwrap_or(0).saturating_add(BEGIN.len());
    let end = doc.find(END).unwrap_or(0);
    doc.get(start..end)
        .ok_or_else(|| format!("`{END}` comes before `{}`", BEGIN.trim_end()))
}

/// Whether `doc`'s generated region is `generated`; the error names the first line that differs.
fn drift(doc: &str, generated: &str) -> Result<(), String> {
    let region = generated_region(doc)?;
    if region == generated {
        return Ok(());
    }
    let (mut have, mut want) = (region.lines(), generated.lines());
    let mut n = 0usize;
    loop {
        n = n.saturating_add(1);
        match (have.next(), want.next()) {
            (Some(h), Some(w)) if h == w => {}
            (h, w) => {
                return Err(format!(
                    "the skill's command index is stale at its line {n}:\n  skill:     {h:?}\n  generated: {w:?}\n\
                     {REGENERATE}"
                ));
            }
        }
    }
}

/// The skill's command index is what `schema --format skill-index` prints, byte for byte.
#[test]
fn the_skill_index_is_generated() {
    if let Err(e) = drift(INDEX, &super::skill_index()) {
        panic!("{e}");
    }
}

/// DENY: a stale index (a line dropped, a summary changed, a marker lost) fails the drift check.
#[test]
fn a_stale_skill_index_fails_the_drift_check() {
    let generated = super::skill_index();
    let doc = format!("# x\n\n{BEGIN}{generated}{END}\n");
    assert_eq!(drift(&doc, &generated), Ok(()));
    let first = generated.lines().find(|l| l.starts_with("- `")).unwrap();
    let dropped = doc.replacen(&format!("{first}\n"), "", 1);
    assert!(
        drift(&dropped, &generated)
            .unwrap_err()
            .contains(REGENERATE)
    );
    let edited = doc.replacen(first, &format!("{first} (edited)"), 1);
    assert!(drift(&edited, &generated).is_err());
    assert!(drift(&doc.replace(END, ""), &generated).is_err());
    let trailing = doc.replacen(END, &format!("\n{END}"), 1);
    assert!(drift(&trailing, &generated).is_err());
}

/// The index lists every command exactly once, under one heading each, with its words first.
#[test]
fn the_skill_index_lists_every_command_once() {
    let index = super::skill_index();
    let lines: Vec<&str> = index.lines().filter(|l| l.starts_with("- `")).collect();
    assert_eq!(lines.len(), COMMANDS.len());
    for c in COMMANDS {
        let usage = format!("- `{}", c.words.join(" "));
        let summary = format!(": {}", c.summary);
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with(&usage) && l.ends_with(&summary)),
            "{}",
            c.id
        );
    }
    let headings: usize = index
        .lines()
        .filter_map(|l| l.strip_prefix("### "))
        .map(|h| {
            let count = h
                .rsplit_once('(')
                .map_or("", |(_, n)| n.trim_end_matches(')'));
            count.parse::<usize>().unwrap()
        })
        .sum();
    assert_eq!(
        headings,
        COMMANDS.len(),
        "each command under exactly one heading"
    );
    assert_eq!(index, super::skill_index(), "deterministic");
}

// ---------------------------------------------------------------------------------------------------------------
// commands
// ---------------------------------------------------------------------------------------------------------------

/// The lines inside ```` ```sh ```` fences, continuation lines (`\` at the end) joined.
fn sh_lines(doc: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut fenced = false;
    let mut pending = String::new();
    for l in doc.lines() {
        let t = l.trim();
        if !fenced {
            fenced = t == "```sh";
            continue;
        }
        if t == "```" {
            fenced = false;
            continue;
        }
        pending.push_str(t.strip_suffix('\\').unwrap_or(t));
        if t.ends_with('\\') {
            pending.push(' ');
        } else {
            out.push(std::mem::take(&mut pending));
        }
    }
    out
}

/// A shell line's words up to its first operator, redirection or comment (single and double quotes grouped, without
/// their quotes).
fn shell_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut started = false;
    for ch in line.chars() {
        match (quote, ch) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => word.push(c),
            (None, '\'' | '"') => {
                quote = Some(ch);
                started = true;
            }
            (None, c) if c.is_whitespace() => {
                if started || !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
                started = false;
            }
            (None, c) => word.push(c),
        }
    }
    if started || !word.is_empty() {
        words.push(word);
    }
    let stop = |w: &String| {
        ["|", "||", "&&", ";", "&"].contains(&w.as_str())
            || w.starts_with('#')
            || w.trim_start_matches(|c: char| c.is_ascii_digit())
                .starts_with(['<', '>'])
    };
    words.into_iter().take_while(|w| !stop(w)).collect()
}

/// The argv after `nv-stxctl` of a fenced line that runs it (after an optional `sudo`).
fn nv_stxctl_argv(line: &str) -> Option<Vec<String>> {
    let mut w = shell_words(line);
    if w.first().is_some_and(|f| f == "sudo") {
        w.remove(0);
    }
    (w.first().map(String::as_str) == Some("nv-stxctl")).then(|| w.split_off(1))
}

/// The options `c`'s transport takes besides its own: `--output` for every command (`main` takes it off), and the
/// connection options of the node and console grammars.
fn transport_options(c: &Command) -> Vec<Arg> {
    let mut out = vec![Arg::opt("--output", "output")];
    match c.transport {
        Transport::Mgmt => out.extend_from_slice(NODE_OPTIONS),
        Transport::Console => out.extend_from_slice(CONSOLE_OPTIONS),
        Transport::Local(_) | Transport::S3 | Transport::None => {}
    }
    out
}

/// `argv` as `c`: Ok, or how far its words matched and why it does not fit.
fn fits(c: &Command, argv: &[String]) -> Result<(), (usize, String)> {
    let own: BTreeMap<&str, &Arg> = c.args.iter().filter_map(|a| Some((a.flag?, a))).collect();
    let common = transport_options(c);
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    let mut plain: Vec<&str> = Vec::new();
    let mut it = argv.iter();
    let mut problems = Vec::new();
    while let Some(a) = it.next() {
        if !a.starts_with("--") {
            plain.push(a);
            continue;
        }
        let (name, attached) = a
            .split_once('=')
            .map_or((a.as_str(), None), |(n, v)| (n, Some(v)));
        let Some(arg) = own
            .get(name)
            .copied()
            .or_else(|| common.iter().find(|x| x.flag == Some(name)))
        else {
            problems.push(format!("{name} is not declared"));
            continue;
        };
        let count = seen.entry(arg.flag.unwrap_or(name)).or_default();
        *count = count.saturating_add(1);
        if *count > 1 && !arg.repeat {
            problems.push(format!("{name} given twice"));
        }
        match (arg.kind, attached) {
            (ArgKind::Option, None) => {
                if it.next().is_none_or(|v| v.starts_with("--")) {
                    problems.push(format!("{name} needs a value"));
                }
            }
            (ArgKind::Option | ArgKind::Switch, Some(_)) => {
                problems.push(format!("{name} takes no =value"));
            }
            (ArgKind::Attached, Some("")) => problems.push(format!("{name}= is empty")),
            _ => {}
        }
    }
    let matched = c
        .words
        .iter()
        .zip(&plain)
        .take_while(|(w, p)| *w == *p)
        .count();
    if matched < c.words.len() {
        return Err((matched, format!("not `{}`", c.words.join(" "))));
    }
    let positionals: Vec<&Arg> = c
        .args
        .iter()
        .filter(|a| a.kind == ArgKind::Positional)
        .collect();
    let given = plain.len().saturating_sub(c.words.len());
    let least = positionals
        .iter()
        .filter(|a| a.required && !a.conditional)
        .count();
    let most = if positionals.iter().any(|a| a.repeat) {
        usize::MAX
    } else {
        positionals.len()
    };
    if given < least || given > most {
        problems.push(format!(
            "{given} positional argument(s); `{}` takes {least}..={}",
            c.id,
            if most == usize::MAX {
                "n".to_owned()
            } else {
                most.to_string()
            }
        ));
    }
    for a in c.args.iter().filter(|a| a.required && !a.conditional) {
        if let Some(f) = a.flag
            && !seen.contains_key(f)
        {
            problems.push(format!("{f} is required"));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err((matched, problems.join("; ")))
    }
}

/// The command a skill line runs: the one with the longest words that fits, at the authority `--authority` names
/// (node, S3, local and offline without it).
fn resolve(argv: &[String]) -> Result<&'static Command, String> {
    let named = argv
        .windows(2)
        .find(|w| w[0] == "--authority")
        .map(|w| w[1].as_str());
    let at = |c: &Command| match named {
        Some("console") => c.authority == Authority::Console,
        Some("cluster") => c.authority == Authority::Cluster,
        _ => !matches!(c.authority, Authority::Console | Authority::Cluster),
    };
    let mut best: Option<&'static Command> = None;
    let mut closest: Option<(usize, String)> = None;
    for c in COMMANDS.iter().filter(|c| at(c)) {
        match fits(c, argv) {
            Ok(()) if best.is_none_or(|b| c.words.len() > b.words.len()) => best = Some(c),
            Ok(()) => {}
            Err((matched, why))
                if matched > 0 && closest.as_ref().is_none_or(|(m, _)| matched > *m) =>
            {
                closest = Some((matched, format!("{}: {why}", c.id)));
            }
            Err(_) => {}
        }
    }
    best.ok_or_else(|| {
        closest.map_or_else(
            || "no command of the table has these words".to_owned(),
            |(_, why)| why,
        )
    })
}

/// The `nv-stxctl` lines of `doc`'s sh fences that do not resolve, with why.
fn unresolved(doc: &str) -> (usize, Vec<String>) {
    let mut checked = 0usize;
    let mut bad = Vec::new();
    for line in sh_lines(doc) {
        let Some(argv) = nv_stxctl_argv(&line) else {
            continue;
        };
        checked = checked.saturating_add(1);
        if let Err(e) = resolve(&argv) {
            bad.push(format!("{line}\n    -> {e}"));
        }
    }
    (checked, bad)
}

/// Every `nv-stxctl` line in the skill's and the recipes' sh fences is a table command with declared options.
#[test]
fn skill_command_lines_resolve_to_the_table() {
    for (name, doc, least) in [
        ("SKILL.md", SKILL, 5usize),
        ("references/recipes.md", RECIPES, 30),
    ] {
        let (checked, bad) = unresolved(doc);
        assert!(
            checked >= least,
            "{name}: only {checked} nv-stxctl lines in sh fences were found"
        );
        assert!(bad.is_empty(), "{name}:\n{}", bad.join("\n"));
    }
}

/// DENY: a made-up verb, an undeclared or misused option, a missing required argument, a positional too many, and a
/// console verb without `--authority console` each fail the line check; the real forms pass.
#[test]
fn a_wrong_skill_command_line_fails_the_line_check() {
    let check = |line: &str| resolve(&nv_stxctl_argv(line).unwrap());
    for ok in [
        "nv-stxctl operations show op_00000000000000000000000001 --wait=600",
        "sudo nv-stxctl recovery status --output json",
        "nv-stxctl --profile lab login --username admin --password-ssm /nottracked/example/password",
        "nv-stxctl --authority console console devices list | jq .result",
        "nv-stxctl --output raw schema --format skill-index > /tmp/index.md",
    ] {
        assert!(check(ok).is_ok(), "{ok}: {:?}", check(ok));
    }
    assert_eq!(
        check("nv-stxctl --authority cluster login --username admin --password-file /var/tmp/p")
            .map(|c| c.authority),
        Ok(Authority::Cluster)
    );
    for bad in [
        "nv-stxctl plugins frobnicate sha256:00",
        "nv-stxctl health show --no-such-option",
        "nv-stxctl operations show",
        "nv-stxctl operations show op_00000000000000000000000001 op_00000000000000000000000002",
        "nv-stxctl operations show op_00000000000000000000000001 --wait 600",
        "nv-stxctl login --username admin --password secret",
        "nv-stxctl console devices list",
        "nv-stxctl system observability apply --dry-run",
        "nv-stxctl upgrades show op_00000000000000000000000001 --wait=600",
        "sudo nv-stxctl --profile lab recovery status",
    ] {
        assert!(
            check(bad).is_err(),
            "{bad} resolved to {:?}",
            check(bad).map(|c| c.id)
        );
    }
    let (checked, bad) = unresolved("```sh\nnv-stxctl health show\nnv-stxctl health frob\n```\n");
    assert_eq!((checked, bad.len()), (2, 1));
    let (checked, _) = unresolved("```text\nnv-stxctl health frob\n```\n");
    assert_eq!(checked, 0, "only sh fences are checked");
}

// ---------------------------------------------------------------------------------------------------------------
// exit codes
// ---------------------------------------------------------------------------------------------------------------

/// The rows of the markdown table under the header that starts `| Exit |`: (code, meaning, action).
fn exit_table(doc: &str) -> Vec<(String, String, String)> {
    doc.lines()
        .skip_while(|l| !l.starts_with("| Exit |"))
        .skip(2)
        .take_while(|l| l.starts_with('|'))
        .map(|l| {
            let cells: Vec<&str> = l
                .trim()
                .trim_matches('|')
                .split('|')
                .map(str::trim)
                .collect();
            let cell = |i: usize| cells.get(i).copied().unwrap_or("").to_owned();
            (cell(0), cell(1), cell(2))
        })
        .collect()
}

/// SEAM-20 §3.26's exit table, read from the TOML (not through the CLI's reader): (code, meaning, the CLI's action).
fn toml_exits() -> Vec<(String, String, String)> {
    let t: toml::Table = toml::from_str(crate::agent::EXIT_TOML).unwrap();
    t["exit"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            let code = r["code"].as_integer().unwrap();
            (
                code.to_string(),
                r["meaning"].as_str().unwrap().to_owned(),
                crate::agent::hint(u8::try_from(code).unwrap()).to_owned(),
            )
        })
        .collect()
}

/// Where the skill's exit table differs from the TOML's.
fn exit_diff(doc: &str) -> Vec<String> {
    let have = exit_table(doc);
    let want = toml_exits();
    let mut bad = Vec::new();
    if have.iter().map(|r| &r.0).collect::<Vec<_>>()
        != want.iter().map(|r| &r.0).collect::<Vec<_>>()
    {
        bad.push(format!(
            "codes {:?}, the TOML's {:?}",
            have.iter().map(|r| &r.0).collect::<Vec<_>>(),
            want.iter().map(|r| &r.0).collect::<Vec<_>>()
        ));
    }
    for (h, w) in have.iter().zip(&want) {
        if h != w {
            bad.push(format!("skill {h:?}\n  want  {w:?}"));
        }
    }
    bad
}

/// `SKILL.md`'s exit table is SEAM-20 §3.26's, code for code, with the TOML's meanings and the CLI's actions.
#[test]
fn the_skill_exit_table_is_the_toml() {
    assert!(toml_exits().len() >= 17);
    let bad = exit_diff(SKILL);
    assert!(
        bad.is_empty(),
        "SKILL.md's `| Exit | Meaning | Agent action |` table must equal schemas/errors/cli-exit-codes.v1.toml \
         (meaning) and agent::HINTS (action):\n{}",
        bad.join("\n")
    );
}

/// DENY: a dropped row, an invented code and a changed meaning each fail the exit-table check.
#[test]
fn a_wrong_skill_exit_table_fails() {
    let good: String =
        std::iter::once("| Exit | Meaning | Agent action |\n|---:|---|---|\n".to_owned())
            .chain(
                toml_exits()
                    .iter()
                    .map(|(c, m, a)| format!("| {c} | {m} | {a} |\n")),
            )
            .collect();
    assert!(exit_diff(&good).is_empty(), "{:?}", exit_diff(&good));
    let dropped: String = good
        .lines()
        .filter(|l| !l.starts_with("| 12 |"))
        .map(|l| format!("{l}\n"))
        .collect();
    assert!(!exit_diff(&dropped).is_empty());
    let invented = format!("{good}| 16 | No data | retry |\n");
    assert!(!exit_diff(&invented).is_empty());
    let renamed = good.replacen("| Conflict |", "| Conflicted |", 1);
    assert_ne!(renamed, good);
    assert!(!exit_diff(&renamed).is_empty());
    assert!(!exit_diff("no table here").is_empty());
}
