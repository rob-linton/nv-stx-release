//! The node grammar, lexed from the command table (S2.19 slice 1b; plan
//! `PLANS/implementation/notes/S2.19-agent-cli.md` §3, D8).
//!
//! [`Grammar::node`] takes every flag the `agent.mgmt` rows of [`COMMANDS`] declare (node and cluster authority), with
//! the connection options the caller adds, and [`lex`] splits argv on it: the command words, and each flag with its
//! value. A flag no row declares is an unknown option, so an option a verb gains is accepted only once its row
//! declares it. Which verb an option belongs to is still the parser's check (`remote::parse_argv_with`).

use super::{ArgKind, COMMANDS, Transport};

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
            (Self::Value { .. }, Self::Value { .. }) => None,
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
}

impl Grammar {
    /// The node grammar: every flag of the `agent.mgmt` rows, then `globals`.
    pub(crate) fn node(globals: &[(&'static str, Shape)]) -> Self {
        let mut g = Self {
            flags: Vec::new(),
            conflicts: Vec::new(),
        };
        let rows = COMMANDS.iter().filter(|c| c.transport == Transport::Mgmt);
        for arg in rows.flat_map(|c| c.args) {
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
                Some(s) => *have = s,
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
/// grammar; otherwise an unknown option. Every other argument is a word.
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
                return Err(format!("unknown option {a}"));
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
    use super::{Grammar, Shape, lex};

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
}
