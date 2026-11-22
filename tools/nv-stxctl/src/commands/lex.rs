//! The node, console and S3 grammars, lexed from the command table (S2.19 slices 1b and 1c; plan
//! `PLANS/implementation/notes/S2.19-agent-cli.md` §3, D8).
//!
//! [`Grammar::node`] takes every flag the `agent.mgmt` rows of [`COMMANDS`] declare (node and cluster authority), with
//! the connection options the caller adds, and [`lex`] splits argv on it: the command words, and each flag with its
//! value. [`Grammar::console`] does the same for the console rows (slice 1c). A flag no row of the family declares is
//! an unknown option, so an option a verb gains is accepted only once its row declares it. Which verb an option
//! belongs to is still the family parser's check (`remote::parse_argv_with`, `console::parse_argv_with`).
//!
//! [`Grammar::s3`] is one S3 verb's own row (slice 1c): each S3 parser knows its verb before it reads a flag, so it
//! accepts exactly the flags that verb's row declares, the connection options included.

use super::{ArgKind, COMMANDS, Command, Transport};

/// Options a layer above the node parser takes off argv before it runs (`profile::parse`): never node options here.
const CONSUMED_ABOVE: &[&str] = &["--authority", "--profile"];

/// How a flag is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shape {
    /// `--flag <value>`: two arguments; `repeat` when it may be given more than once.
    Value { repeat: bool },
    /// `--flag`: no value.
    Switch,
    /// `--flag` or `--flag=<value>`: one argument (the whole argument is what [`Lexed::one`] gives).
    Attached,
    /// A value in one command and a switch in another (`racks watch --count <n>`, `search --count`): the next argument
    /// is its value only when it is a non-empty decimal.
    DecimalOrSwitch,
}

impl Shape {
    /// The shape of a flag two rows declare as `self` and `other`; `None` when no single shape lexes both.
    fn merge(self, other: Self) -> Option<Self> {
        match (self, other) {
            (a, b) if a == b => Some(a),
            // one row takes it once and another repeats it: lexed as repeatable (see [`Grammar::widened`])
            (Self::Value { .. }, Self::Value { .. }) => Some(Self::Value { repeat: true }),
            (Self::Attached, Self::Switch) | (Self::Switch, Self::Attached) => Some(Self::Attached),
            (Self::Value { repeat: false }, Self::Switch | Self::DecimalOrSwitch)
            | (Self::Switch | Self::DecimalOrSwitch, Self::Value { repeat: false }) => {
                Some(Self::DecimalOrSwitch)
            }
            _ => None,
        }
    }
}

/// The flags a parser accepts and how each is written.
#[derive(Debug)]
pub(crate) struct Grammar {
    flags: Vec<(&'static str, Shape)>,
    /// Flags two rows declare in shapes no single shape lexes (kept at the first row's shape); empty on a sound table.
    conflicts: Vec<&'static str>,
    /// Flags one row takes once and another repeats: the family lexes them as repeatable and the verb's own parser
    /// holds the once (S2.19 slice 1c: the console's `--card` and `--fingerprint`).
    widened: Vec<&'static str>,
    /// The refusal of a flag the grammar does not have.
    unknown: fn(&str) -> String,
}

impl Grammar {
    /// The node grammar: every flag of the `agent.mgmt` rows, then `globals`.
    pub(crate) fn node(globals: &[(&'static str, Shape)]) -> Self {
        Self::rows(|c| c.transport == Transport::Mgmt, globals)
    }

    /// The console grammar (S2.19 slice 1c): every flag of the console rows, then `globals`; a flag it does not have
    /// does not apply at console authority.
    pub(crate) fn console(globals: &[(&'static str, Shape)]) -> Self {
        Self {
            unknown: |a| format!("{a} does not apply at console authority"),
            ..Self::rows(|c| c.transport == Transport::Console, globals)
        }
    }

    /// One S3 verb's grammar (S2.19 slice 1c): the flags of the S3 row whose words are `words`, connection options
    /// included (every S3 row declares its own); a flag it does not have is an unknown argument.
    pub(crate) fn s3(words: &[&str]) -> Self {
        Self {
            unknown: |a| format!("unknown argument {a}"),
            ..Self::rows(|c| c.transport == Transport::S3 && c.words == words, &[])
        }
    }

    /// Every flag of the rows `pick` takes, in the shape they declare, then `globals`.
    fn rows(pick: impl Fn(&Command) -> bool, globals: &[(&'static str, Shape)]) -> Self {
        let mut g = Self {
            flags: Vec::new(),
            conflicts: Vec::new(),
            widened: Vec::new(),
            unknown: |a| format!("unknown option {a}"),
        };
        for arg in COMMANDS.iter().filter(|c| pick(c)).flat_map(|c| c.args) {
            let Some(flag) = arg.flag.filter(|f| !CONSUMED_ABOVE.contains(f)) else {
                continue;
            };
            let shape = match arg.kind {
                ArgKind::Positional => continue,
                ArgKind::Option => Shape::Value { repeat: arg.repeat },
                ArgKind::Switch => Shape::Switch,
                ArgKind::Attached => Shape::Attached,
            };
            g.add(flag, shape);
        }
        for &(flag, shape) in globals {
            g.add(flag, shape);
        }
        g
    }

    fn add(&mut self, flag: &'static str, shape: Shape) {
        match self.flags.iter_mut().find(|(f, _)| *f == flag) {
            None => self.flags.push((flag, shape)),
            Some((_, have)) => match have.merge(shape) {
                Some(s) => {
                    if matches!((*have, shape), (Shape::Value { repeat: a }, Shape::Value { repeat: b }) if a != b)
                        && !self.widened.contains(&flag)
                    {
                        self.widened.push(flag);
                    }
                    *have = s;
                }
                None => self.conflicts.push(flag),
            },
        }
    }

    /// The shape of `flag`, if the grammar has it.
    pub(crate) fn shape(&self, flag: &str) -> Option<Shape> {
        self.flags.iter().find(|(f, _)| *f == flag).map(|(_, s)| *s)
    }

    /// Every flag with its shape.
    #[cfg(test)]
    pub(crate) fn flags(&self) -> &[(&'static str, Shape)] {
        &self.flags
    }

    /// Flags declared in shapes no single shape lexes.
    #[cfg(test)]
    pub(crate) fn conflicts(&self) -> &[&'static str] {
        &self.conflicts
    }

    /// Flags one row takes once and another repeats.
    #[cfg(test)]
    pub(crate) fn widened(&self) -> &[&'static str] {
        &self.widened
    }
}

/// Argv split on a grammar: the words in order, and each flag given with its value.
#[derive(Debug)]
pub(crate) struct Lexed<'a> {
    /// The arguments that are neither a flag nor a flag's value, in order.
    pub(crate) words: Vec<&'a str>,
    given: Vec<(&'static str, Option<&'a str>)>,
    grammar: Grammar,
}

impl<'a> Lexed<'a> {
    /// The value of a `Value` flag (its first, for a repeatable one), the whole argument of an `Attached` one, or the
    /// decimal of a `DecimalOrSwitch` one.
    pub(crate) fn one(&self, flag: &str) -> Option<&'a str> {
        self.check(flag);
        self.given
            .iter()
            .find(|(f, _)| *f == flag)
            .and_then(|(_, v)| *v)
    }

    /// Every value of a repeatable flag, in order.
    pub(crate) fn all(&self, flag: &str) -> Vec<&'a str> {
        self.check(flag);
        self.given
            .iter()
            .filter(|(f, _)| *f == flag)
            .filter_map(|(_, v)| *v)
            .collect()
    }

    /// Whether a `Switch` flag, or a `DecimalOrSwitch` one without a value, was given.
    pub(crate) fn on(&self, flag: &str) -> bool {
        self.check(flag);
        self.given.iter().any(|(f, v)| *f == flag && v.is_none())
    }

    /// Whether the grammar has `flag`: an S3 parser reads a flag some of its verbs take only after asking.
    pub(crate) fn declares(&self, flag: &str) -> bool {
        self.grammar.shape(flag).is_some()
    }

    /// Every flag given whose name `pick` takes, with its value, in argv order (the console's `devices set` and `dev`
    /// flag lists, which their verbs' parsers read in that order).
    pub(crate) fn given_in(
        &self,
        pick: impl Fn(&str) -> bool,
    ) -> Vec<(&'static str, Option<&'a str>)> {
        self.given
            .iter()
            .filter(|&&(f, _)| pick(f))
            .copied()
            .collect()
    }

    /// A parser reads only flags its grammar has: a misspelt read would otherwise be silently absent.
    fn check(&self, flag: &str) {
        debug_assert!(
            self.grammar.shape(flag).is_some(),
            "{flag} is not in the grammar"
        );
    }
}

/// Splits `argv` on `grammar`. Each argument starting `--` is, in this order: an `Attached` flag (`--flag` or
/// `--flag=…`); refused with `refuse`'s message; refused as `--flag=value` (the value is never echoed); a flag of the
/// grammar; otherwise refused with the grammar's unknown-flag message. Every other argument is a word.
///
/// # Errors
/// A usage message: a refused, unknown or valueless option, or one not repeatable given twice.
pub(crate) fn lex<'a>(
    argv: &[&'a str],
    grammar: Grammar,
    refuse: impl Fn(&str) -> Option<String>,
) -> Result<Lexed<'a>, String> {
    let (mut words, mut given) = (Vec::new(), Vec::<(&'static str, Option<&'a str>)>::new());
    let mut it = argv.iter();
    while let Some(&a) = it.next() {
        if !a.starts_with("--") {
            words.push(a);
            continue;
        }
        let attached = grammar.flags.iter().find(|(f, s)| {
            *s == Shape::Attached
                && (a == *f || a.strip_prefix(*f).is_some_and(|r| r.starts_with('=')))
        });
        let (flag, value) = if let Some(&(flag, _)) = attached {
            (flag, Some(a))
        } else {
            if let Some(msg) = refuse(a) {
                return Err(msg);
            }
            if a.contains('=') {
                return Err(format!(
                    "{}=…: an option and its value are two arguments (the value is not shown)",
                    a.split('=').next().unwrap_or("--")
                ));
            }
            let Some(&(flag, shape)) = grammar.flags.iter().find(|(f, _)| *f == a) else {
                return Err((grammar.unknown)(a));
            };
            let value = match shape {
                Shape::Value { .. } => Some(
                    it.next()
                        .copied()
                        .filter(|v| !v.is_empty())
                        .ok_or_else(|| format!("{a} needs a value"))?,
                ),
                Shape::Switch => None,
                Shape::DecimalOrSwitch => {
                    let v = it
                        .as_slice()
                        .first()
                        .copied()
                        .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()));
                    if v.is_some() {
                        it.next();
                    }
                    v
                }
                Shape::Attached => Some(a),
            };
            (flag, value)
        };
        let repeat = grammar.shape(flag) == Some(Shape::Value { repeat: true });
        if !repeat
            && given
                .iter()
                .any(|(f, v)| *f == flag && v.is_some() == value.is_some())
        {
            return Err(format!("{flag} given twice"));
        }
        given.push((flag, value));
    }
    Ok(Lexed {
        words,
        given,
        grammar,
    })
}

#[cfg(test)]
mod tests {
    use super::{CONSUMED_ABOVE, Grammar, Shape, lex};
    use crate::commands::{ArgKind, COMMANDS, Command, Transport};

    fn none(_: &str) -> Option<String> {
        None
    }

    /// The table declares each node flag in one shape, apart from the one decimal-or-switch flag (`--count`); a new
    /// conflict (an option in one row and a switch in another, or repeatable in one and not another) fails here and
    /// needs a lexing decision.
    #[test]
    fn the_node_grammar_has_one_shape_per_flag() {
        let g = Grammar::node(&[]);
        assert_eq!(g.conflicts(), &[] as &[&str]);
        assert_eq!(
            g.widened(),
            &[] as &[&str],
            "every node flag repeats in all rows or none"
        );
        let either: Vec<_> = g
            .flags()
            .iter()
            .filter(|(_, s)| *s == Shape::DecimalOrSwitch)
            .map(|(f, _)| *f)
            .collect();
        assert_eq!(either, ["--count"]);
        assert_eq!(g.shape("--wait"), Some(Shape::Attached));
        assert_eq!(g.shape("--facet"), Some(Shape::Value { repeat: true }));
        assert_eq!(g.shape("--retry"), Some(Shape::Switch));
        assert_eq!(
            g.shape("--authority"),
            None,
            "taken off argv by profile::parse"
        );
    }

    #[test]
    fn lex_splits_words_values_switches_and_attached() {
        let g = Grammar::node(&[("--endpoint", Shape::Value { repeat: false })]);
        let argv = [
            "search",
            "--endpoint",
            "https://h:1",
            "--facet",
            "a",
            "--count",
            "--facet",
            "b",
            "--wait=5",
        ];
        let lx = lex(&argv, g, none).unwrap();
        assert_eq!(lx.words, ["search"]);
        assert_eq!(lx.one("--endpoint"), Some("https://h:1"));
        assert_eq!(lx.all("--facet"), ["a", "b"]);
        assert!(lx.on("--count"));
        assert_eq!(lx.one("--count"), None);
        assert_eq!(lx.one("--wait"), Some("--wait=5"));
        let lx = lex(
            &["racks", "watch", "--count", "3", "--wait"],
            Grammar::node(&[]),
            none,
        )
        .unwrap();
        assert_eq!((lx.one("--count"), lx.on("--count")), (Some("3"), false));
        assert_eq!(lx.one("--wait"), Some("--wait"));
        // a word after the decimal-or-switch flag stays a word
        let lx = lex(&["--count", "search"], Grammar::node(&[]), none).unwrap();
        assert_eq!(
            (lx.words.as_slice(), lx.on("--count")),
            (["search"].as_slice(), true)
        );
    }

    #[test]
    fn lex_refuses_unknown_valueless_twice_attached_values_and_refused_flags() {
        let g = || Grammar::node(&[]);
        let err = |argv: &[&str]| {
            lex(argv, g(), |a| {
                (a == "--secret").then(|| "no secrets".to_owned())
            })
            .unwrap_err()
        };
        assert_eq!(err(&["--nope"]), "unknown option --nope");
        assert_eq!(err(&["--tenant"]), "--tenant needs a value");
        assert_eq!(err(&["--tenant", ""]), "--tenant needs a value");
        assert_eq!(
            err(&["--tenant", "a", "--tenant", "b"]),
            "--tenant given twice"
        );
        assert_eq!(err(&["--retry", "--retry"]), "--retry given twice");
        assert_eq!(err(&["--wait", "--wait=3"]), "--wait given twice");
        assert_eq!(
            err(&["--count", "1", "--count", "2"]),
            "--count given twice"
        );
        assert_eq!(err(&["--secret"]), "no secrets");
        let e = err(&["--tenant=hidden-value"]);
        assert!(
            e.starts_with("--tenant=…") && !e.contains("hidden-value"),
            "{e}"
        );
        // a value and a switch of the decimal-or-switch flag are two things, as before 1b
        assert!(lex(&["--count", "2", "--count"], g(), none).is_ok());
    }

    /// The grammar a row's family lexes it with: its family's for node and console rows, its own for an S3 row.
    fn family_of(c: &Command) -> Option<Grammar> {
        match c.transport {
            Transport::Mgmt => Some(Grammar::node(&[])),
            Transport::Console => Some(Grammar::console(&[])),
            Transport::S3 => Some(Grammar::s3(c.words)),
            Transport::Local(_) | Transport::None => None,
        }
    }

    /// S2.19 slice 1c: the console rows declare each flag in one shape; `--card` and `--fingerprint` are taken once by
    /// one verb and repeated by another (`dev os-actions report` and `dev sessions create`, `authorizations approve`
    /// and `grants create`), so the family lexes them as repeatable and those verbs' parsers hold the once.
    #[test]
    fn the_console_grammar_has_one_shape_per_flag() {
        let g = Grammar::console(&[]);
        assert_eq!(g.conflicts(), &[] as &[&str]);
        let mut widened = g.widened().to_vec();
        widened.sort_unstable();
        assert_eq!(widened, ["--card", "--fingerprint"]);
        assert_eq!(g.shape("--card"), Some(Shape::Value { repeat: true }));
        assert_eq!(g.shape("--wait"), Some(Shape::Attached));
        assert_eq!(g.shape("--dry-run"), Some(Shape::Switch));
        assert_eq!(g.shape("--label"), Some(Shape::Value { repeat: true }));
        assert_eq!(g.shape("--username"), Some(Shape::Value { repeat: false }));
        assert!(
            g.flags().iter().all(|(_, s)| *s != Shape::DecimalOrSwitch),
            "no console flag is a value in one verb and a switch in another"
        );
        // the connection options are the parser's globals, never a row's; a node's MK pin is no console option
        for f in [
            "--endpoint",
            "--pin",
            "--ca-file",
            "--authority",
            "--profile",
        ] {
            assert_eq!(g.shape(f), None, "{f}");
        }
    }

    /// S2.19 slice 1c: each S3 verb lexes on its own row, which declares its connection options itself.
    #[test]
    fn each_s3_verb_has_its_own_grammar() {
        let rows: Vec<_> = COMMANDS
            .iter()
            .filter(|c| c.transport == Transport::S3)
            .collect();
        assert!(rows.len() >= 30, "{}", rows.len());
        for c in rows {
            let g = Grammar::s3(c.words);
            assert_eq!(g.conflicts(), &[] as &[&str], "{}", c.id);
            assert_eq!(g.widened(), &[] as &[&str], "{}", c.id);
            let declared = c.args.iter().filter(|a| a.flag.is_some()).count();
            assert_eq!(
                g.flags().len(),
                declared,
                "{}: one row, each flag once",
                c.id
            );
            for f in [
                "--endpoint",
                "--sni",
                "--ca",
                "--credentials",
                "--credentials-ssm",
            ] {
                assert!(g.shape(f).is_some(), "{}: {f}", c.id);
            }
        }
        assert_eq!(
            Grammar::s3(&["s3", "bucket", "create"]).shape("--object-lock"),
            Some(Shape::Switch)
        );
        assert_eq!(
            Grammar::s3(&["s3", "bucket", "list"]).shape("--object-lock"),
            None
        );
        assert_eq!(Grammar::s3(&["grant", "revoke"]).shape("--output"), None);
        assert!(Grammar::s3(&["s3", "no-such-verb"]).flags().is_empty());
    }

    /// Every flag every node, console and S3 row declares is in the grammar its family lexes it with, in a shape that
    /// lexes the row's form: a row's flag dropped from its grammar, or lexed in another shape, fails here.
    #[test]
    fn every_row_flag_is_in_its_grammar() {
        let mut bad = Vec::new();
        for c in COMMANDS {
            let Some(g) = family_of(c) else {
                continue;
            };
            for a in c.args {
                let Some(flag) = a.flag.filter(|f| !CONSUMED_ABOVE.contains(f)) else {
                    continue;
                };
                let ok = match (a.kind, g.shape(flag)) {
                    (ArgKind::Option, Some(Shape::Value { repeat })) => repeat || !a.repeat,
                    (ArgKind::Option, Some(Shape::DecimalOrSwitch)) => !a.repeat,
                    (
                        ArgKind::Switch,
                        Some(Shape::Switch | Shape::Attached | Shape::DecimalOrSwitch),
                    )
                    | (ArgKind::Attached, Some(Shape::Attached)) => true,
                    _ => false,
                };
                if !ok {
                    bad.push(format!(
                        "{}: {flag} {:?} lexed as {:?}",
                        c.id,
                        a.kind,
                        g.shape(flag)
                    ));
                }
            }
        }
        assert!(bad.is_empty(), "{bad:#?}");
    }

    /// DENY: the console grammar refuses an undeclared option with the console's message, a value attached to a
    /// switch, a missing or empty value, and a flag that does not repeat given twice; ALLOW: it splits a declared form
    /// and takes a widened flag more than once.
    #[test]
    fn the_console_grammar_refuses_what_no_console_row_declares() {
        let g = || Grammar::console(&[("--endpoint", Shape::Value { repeat: false })]);
        let err = |argv: &[&str]| lex(argv, g(), none).unwrap_err();
        assert_eq!(
            err(&["--nope", "x"]),
            "--nope does not apply at console authority"
        );
        // `--secret-out` is a node and S3 option, never a console one
        assert_eq!(
            err(&["--secret-out", "/tmp/x"]),
            "--secret-out does not apply at console authority"
        );
        let e = err(&["--dry-run=yes"]);
        assert!(e.starts_with("--dry-run=…") && !e.contains("yes"), "{e}");
        assert_eq!(err(&["--username"]), "--username needs a value");
        assert_eq!(err(&["--username", ""]), "--username needs a value");
        assert_eq!(
            err(&["--username", "a", "--username", "b"]),
            "--username given twice"
        );
        assert_eq!(err(&["--dry-run", "--dry-run"]), "--dry-run given twice");
        assert_eq!(
            err(&["--no-labels", "--no-labels"]),
            "--no-labels given twice"
        );
        assert_eq!(
            err(&["--endpoint", "a", "--endpoint", "b"]),
            "--endpoint given twice"
        );
        let lx = lex(
            &[
                "console",
                "dev",
                "os-actions",
                "report",
                "--card",
                "nd_a",
                "--card",
                "nd_b",
                "--wait=5",
                "--label",
                "a=1",
                "--no-groups",
                "--label",
                "b=2",
            ],
            g(),
            none,
        )
        .unwrap();
        assert_eq!(lx.words, ["console", "dev", "os-actions", "report"]);
        assert_eq!(lx.all("--card"), ["nd_a", "nd_b"]);
        assert_eq!(lx.one("--wait"), Some("--wait=5"));
        assert_eq!(
            lx.given_in(|f| matches!(f, "--label" | "--no-groups")),
            [
                ("--label", Some("a=1")),
                ("--no-groups", None),
                ("--label", Some("b=2"))
            ]
        );
        // a value after a switch is a word: the verb's parser refuses it
        let lx = lex(&["--dry-run", "yes"], g(), none).unwrap();
        assert_eq!(
            (lx.words.as_slice(), lx.on("--dry-run")),
            (["yes"].as_slice(), true)
        );
    }

    /// DENY: an S3 verb's grammar refuses another verb's flag, a value attached to a switch, a missing value and a
    /// repeat; ALLOW: it lexes its own flags.
    #[test]
    fn an_s3_grammar_refuses_what_its_row_does_not_declare() {
        let create = || Grammar::s3(&["s3", "bucket", "create"]);
        let err = |argv: &[&str]| lex(argv, create(), none).unwrap_err();
        assert_eq!(err(&["--file", "p.json"]), "unknown argument --file");
        assert_eq!(err(&["--dry-run"]), "unknown argument --dry-run");
        let e = err(&["--object-lock=yes"]);
        assert!(
            e.starts_with("--object-lock=…") && !e.contains("yes"),
            "{e}"
        );
        assert_eq!(err(&["--sni"]), "--sni needs a value");
        assert_eq!(
            err(&["--object-lock", "--object-lock"]),
            "--object-lock given twice"
        );
        assert_eq!(err(&["--sni", "a", "--sni", "b"]), "--sni given twice");
        let lx = lex(
            &["photos", "--object-lock", "--sni", "s3.example"],
            create(),
            none,
        )
        .unwrap();
        assert_eq!(lx.words, ["photos"]);
        assert!(lx.on("--object-lock"));
        assert_eq!(lx.one("--sni"), Some("s3.example"));
        assert!(lx.declares("--object-lock") && !lx.declares("--file"));
    }
}
