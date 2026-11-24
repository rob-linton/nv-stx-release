//! EX-D0-07, product half of "no compiler or build hook on the card" (`PLANS/implementation/DEV-0-REAL-FOUNDATION.md`
//! :165; SEAM-19 INV-DEP-10). `evidence/verification/dev0-exit.md:30` states by hand that "the helper, agent and
//! extension install paths exec only fixed absolute programs". This test turns that statement into a pinned table.
//!
//! The scanner walks the production source of `nv-stx-agent` (the agent and `nv-stx-helper`), `nv-stx-extension` and
//! `nv-stx-package`. It drops comments, string and char literal contents, test files (`tests.rs`, `*_tests.rs`,
//! `tests_*.rs`, anything under a `tests/` directory) and every item under `#[cfg(test)]`, then finds each exec
//! primitive: `Command::new(`, an `execv*`, `fexecve` or `posix_spawn*` call, a `SYS_execve*` syscall number, and the
//! helper's own runners `run_bounded(` and `run_bounded_env(` (a call to one is an exec site whose argv its caller
//! fixes, so a new caller is a new site).
//!
//! `EXPECTED` pins every site with the programs it can run, resolved by reading the code. The checks:
//! - (a) the scanned sites equal the table, so an added, moved or removed site fails and names its `file:line`;
//! - (b) every host program is an absolute path whose name is no compiler, linker, build tool, Rust toolchain, shell or
//!   script interpreter (`DENY`);
//! - (c) every program the table names through a `const` equals that const's literal in its file;
//! - (d) independently of the table, no production string literal names a `DENY` program by absolute path.
//!
//! What it does not prove: that the card image has no toolchain (the card half, step 09 of DCR-01c), or what a host
//! program itself runs (dpkg's maintainer scripts: the core `.deb` has none, `crates/nv-stx-package/tests/
//! core_deb_identity.rs`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test target; SEAM-01 §3.11

// SEAM-19 INV-DEP-10: no compiler or build hook on the card (EX-D0-07 product half)

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// The production trees scanned, relative to the workspace root.
const ROOTS: [&str; 3] = [
    "services/nv-stx-agent/src",
    "crates/nv-stx-extension/src",
    "crates/nv-stx-package/src",
];

/// Programs no production exec site may run: compilers, linkers, assemblers, build tools, the Rust toolchain, shells
/// and script interpreters.
const DENY: [&str; 21] = [
    "cc", "gcc", "g++", "c++", "clang", "clang++", "ld", "ld.bfd", "ld.gold", "as", "make",
    "cmake", "ninja", "cargo", "rustc", "sh", "bash", "dash", "python", "python3", "perl",
];

/// What an exec site can run.
#[derive(Debug)]
enum Prog {
    /// A host program, by the absolute path `path`, which is the literal of `const <name>: &str` in `file`.
    Const {
        file: &'static str,
        name: &'static str,
        path: &'static str,
    },
    /// The verified release's own prebuilt entrypoint, exec'd through the broker's fd (not a host program).
    ReleaseEntrypoint,
    /// The match is a syscall number in a table and execs nothing.
    NoExec,
}

/// One pinned production exec site: `count` matches of `primitive` in `file`.
#[derive(Debug)]
struct Site {
    file: &'static str,
    primitive: &'static str,
    count: usize,
    programs: &'static [Prog],
    why: &'static str,
}

const CORE_LAYOUT: &str = "crates/nv-stx-config/src/core_layout.rs";
const CORE_UPDATE: &str = "services/nv-stx-agent/src/bin/nv-stx-helper/core_update.rs";
const UNIT_CONTROL: &str = "services/nv-stx-agent/src/bin/nv-stx-helper/unit_control.rs";

const SYSUSERS: Prog = Prog::Const {
    file: CORE_LAYOUT,
    name: "SYSTEMD_SYSUSERS",
    path: "/usr/bin/systemd-sysusers",
};
const TMPFILES: Prog = Prog::Const {
    file: CORE_LAYOUT,
    name: "SYSTEMD_TMPFILES",
    path: "/usr/bin/systemd-tmpfiles",
};
const GETENT: Prog = Prog::Const {
    file: CORE_LAYOUT,
    name: "GETENT",
    path: "/usr/bin/getent",
};
const DPKG: Prog = Prog::Const {
    file: CORE_UPDATE,
    name: "DPKG",
    path: "/usr/bin/dpkg",
};
const UPDATE_SYSTEMCTL: Prog = Prog::Const {
    file: CORE_UPDATE,
    name: "SYSTEMCTL",
    path: "/usr/bin/systemctl",
};
const HELPER_SYSTEMCTL: Prog = Prog::Const {
    file: UNIT_CONTROL,
    name: "SYSTEMCTL",
    path: "/usr/bin/systemctl",
};

/// Every production exec site on main.
const EXPECTED: &[Site] = &[
    Site {
        file: "services/nv-stx-agent/src/bin/nv-stx-helper/prepare.rs",
        primitive: "Command::new",
        count: 1,
        programs: &[
            SYSUSERS,
            TMPFILES,
            GETENT,
            DPKG,
            UPDATE_SYSTEMCTL,
            HELPER_SYSTEMCTL,
        ],
        why: "run_bounded_env, the helper's one child runner: env_clear, no shell, program = argv[0], which every \
              caller fixes from a const; each caller is pinned below as a run_bounded/run_bounded_env row",
    },
    Site {
        file: "services/nv-stx-agent/src/bin/nv-stx-helper/prepare.rs",
        primitive: "run_bounded",
        count: 1,
        programs: &[SYSUSERS, TMPFILES, GETENT],
        why: "SystemExec::run: prepare's Call::argv, the four fixed argvs (systemd-sysusers, systemd-tmpfiles, getent x2)",
    },
    Site {
        file: "services/nv-stx-agent/src/bin/nv-stx-helper/prepare.rs",
        primitive: "run_bounded_env",
        count: 1,
        programs: &[],
        why: "run_bounded forwards its argv with an empty environment; its callers are the run_bounded rows",
    },
    Site {
        file: CORE_UPDATE,
        primitive: "run_bounded_env",
        count: 3,
        programs: &[DPKG, UPDATE_SYSTEMCTL],
        why: "core update: dpkg --install <the verified core .deb>, systemctl daemon-reload, systemctl restart the agent",
    },
    Site {
        file: "services/nv-stx-agent/src/bin/nv-stx-helper/dev_dump.rs",
        primitive: "run_bounded",
        count: 3,
        programs: &[HELPER_SYSTEMCTL],
        why: "dev_dump: systemctl show, daemon-reload and start of the dump writer unit (unit_control's SYSTEMCTL)",
    },
    Site {
        file: "services/nv-stx-agent/src/bin/nv-stx-helper/dev_dump.rs",
        primitive: "Command::new",
        count: 1,
        programs: &[Prog::Const {
            file: "services/nv-stx-agent/src/bin/nv-stx-helper/dev_dump.rs",
            name: "PERF",
            path: "/usr/bin/perf",
        }],
        why: "the development profile writer: perf record on the target, env_clear with a fixed PATH",
    },
    Site {
        file: UNIT_CONTROL,
        primitive: "run_bounded",
        count: 1,
        programs: &[HELPER_SYSTEMCTL, SYSUSERS, TMPFILES],
        why: "SystemSystemctl::run: unit_control's Call::argv, systemctl verbs on compiled unit names, \
              systemd-sysusers on the installed release's fixed sysusers path and systemd-tmpfiles --create on a \
              role release's fixed tmpfiles path",
    },
    Site {
        file: "services/nv-stx-agent/src/footprint/host.rs",
        primitive: "Command::new",
        count: 1,
        programs: &[Prog::Const {
            file: "services/nv-stx-agent/src/footprint/host.rs",
            name: "SYSTEMCTL",
            path: "/usr/bin/systemctl",
        }],
        why: "the agent's footprint source: systemctl show -p <props> -- <unit>, env_clear",
    },
    Site {
        file: "services/nv-stx-agent/src/mgmt/package/meta_first.rs",
        primitive: "Command::new",
        count: 1,
        programs: &[Prog::Const {
            file: "services/nv-stx-agent/src/mgmt/package/meta_first.rs",
            name: "SYSTEMCTL",
            path: "/usr/bin/systemctl",
        }],
        why: "TPR first install, the service-upgrade view's member_enabled: systemctl is-enabled -- <compiled member \
              unit>, env_clear, killed after 2 s (the /bin/sh stand-ins are #[cfg(test)])",
    },
    Site {
        file: "crates/nv-stx-extension/src/sandbox/unit_launch/worker_ctl.rs",
        primitive: "Command::new",
        count: 1,
        programs: &[Prog::Const {
            file: "crates/nv-stx-extension/src/sandbox/unit_launch/worker_ctl.rs",
            name: "SYSTEMCTL",
            path: "/usr/bin/systemctl",
        }],
        why: "worker_ctl::run (S4.23 task 5, the root nv-stx-worker-ctl helper): systemctl --no-ask-password \
              start|stop|kill <slot unit> after decide(); serve is the one production caller (the /bin/sh stand-in \
              is #[cfg(test)])",
    },
    Site {
        file: "crates/nv-stx-extension/src/sandbox/spawn.rs",
        primitive: "SYS_execveat",
        count: 1,
        programs: &[Prog::ReleaseEntrypoint],
        why: "sys_execveat: the sandboxed worker execs the verified release entrypoint (not a host program) by fd with \
              AT_EMPTY_PATH",
    },
    Site {
        file: "crates/nv-stx-extension/src/sandbox/seccomp.rs",
        primitive: "SYS_execveat",
        count: 1,
        programs: &[Prog::NoExec],
        why: "the seccomp syscall-name to number map: names execveat's number for the worker filter, runs nothing",
    },
];

// ---- the scanner -------------------------------------------------------------------------------------------------

fn blank(c: char) -> char {
    if c == '\n' { '\n' } else { ' ' }
}

fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The source with comments blanked and, when `keep_strings` is false, string and char literal contents blanked too.
/// Every char maps to one char, so positions and line numbers are kept.
fn strip(c: &[char], keep_strings: bool) -> Vec<char> {
    let n = c.len();
    let at = |i: usize| c.get(i).copied().unwrap_or('\0');
    let lit = |ch: char| if keep_strings { ch } else { blank(ch) };
    let mut o = Vec::with_capacity(n);
    let mut i = 0;
    while i < n {
        let ch = c[i];
        let prev_ident = i > 0 && is_ident(c[i - 1]);
        if ch == '/' && at(i + 1) == '/' {
            while i < n && c[i] != '\n' {
                o.push(' ');
                i += 1;
            }
            continue;
        }
        if ch == '/' && at(i + 1) == '*' {
            let mut depth = 0usize;
            loop {
                if i >= n {
                    break;
                }
                if c[i] == '/' && at(i + 1) == '*' {
                    depth += 1;
                    o.extend([' ', ' ']);
                    i += 2;
                } else if c[i] == '*' && at(i + 1) == '/' {
                    depth -= 1;
                    o.extend([' ', ' ']);
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    o.push(blank(c[i]));
                    i += 1;
                }
            }
            continue;
        }
        // raw strings: r"..", r#".."#, br"..", cr".."
        if !prev_ident && (ch == 'r' || ((ch == 'b' || ch == 'c') && at(i + 1) == 'r')) {
            let mut j = if ch == 'r' { i + 1 } else { i + 2 };
            let mut hashes = 0;
            while at(j) == '#' {
                hashes += 1;
                j += 1;
            }
            if at(j) == '"' {
                o.extend(&c[i..=j]);
                i = j + 1;
                while i < n {
                    if c[i] == '"' && (1..=hashes).all(|k| at(i + k) == '#') {
                        o.extend(&c[i..=i + hashes]);
                        i += hashes + 1;
                        break;
                    }
                    o.push(lit(c[i]));
                    i += 1;
                }
                continue;
            }
        }
        if ch == '"' {
            o.push('"');
            i += 1;
            while i < n {
                if c[i] == '\\' {
                    o.push(lit(c[i]));
                    if i + 1 < n {
                        o.push(lit(c[i + 1]));
                    }
                    i += 2;
                    continue;
                }
                if c[i] == '"' {
                    o.push('"');
                    i += 1;
                    break;
                }
                o.push(lit(c[i]));
                i += 1;
            }
            continue;
        }
        if ch == '\'' {
            if at(i + 1) == '\\' {
                // an escaped char literal: '\n', '\'', '\u{..}'
                o.push('\'');
                o.push(lit(c[i + 1]));
                i += 2;
                if i < n {
                    o.push(lit(c[i]));
                    i += 1;
                }
                while i < n && c[i] != '\'' {
                    o.push(lit(c[i]));
                    i += 1;
                }
                if i < n {
                    o.push('\'');
                    i += 1;
                }
                continue;
            }
            if at(i + 2) == '\'' {
                o.extend(['\'', lit(c[i + 1]), '\'']);
                i += 3;
                continue;
            }
            // a lifetime or a label
        }
        o.push(ch);
        i += 1;
    }
    o
}

/// The `[start, end)` ranges of every item under `#[cfg(test)]`, found in comment- and literal-free `code`: from the
/// attribute to the item's `;` or the brace that closes its first block (at `()`/`[]` depth 0).
fn cfg_test_ranges(code: &[char]) -> Vec<(usize, usize)> {
    let pat: Vec<char> = "#[cfg(test)]".chars().collect();
    let n = code.len();
    let mut ranges = Vec::new();
    let mut i = 0;
    while i + pat.len() <= n {
        if code[i..i + pat.len()] != pat[..] {
            i += 1;
            continue;
        }
        let start = i;
        let mut j = i + pat.len();
        let mut depth = 0i64;
        let end = loop {
            if j >= n {
                break n;
            }
            match code[j] {
                '(' | '[' => depth += 1,
                ')' | ']' => depth -= 1,
                ';' if depth == 0 => break j + 1,
                // a test-only struct field, enum variant or initialiser ends at its `,`, or at the `}` that closes the
                // enclosing item; the skip never runs on into the next item (pilot review H1: it hid whole impls)
                ',' if depth == 0 => break j + 1,
                '}' if depth == 0 => break j,
                '{' if depth == 0 => {
                    let mut braces = 0i64;
                    while j < n {
                        match code[j] {
                            '{' => braces += 1,
                            '}' => braces -= 1,
                            _ => {}
                        }
                        j += 1;
                        if braces == 0 {
                            break;
                        }
                    }
                    break j;
                }
                _ => {}
            }
            j += 1;
        };
        ranges.push((start, end));
        i = end;
    }
    ranges
}

fn drop_ranges(mut text: Vec<char>, ranges: &[(usize, usize)]) -> String {
    for &(s, e) in ranges {
        if let Some(span) = text.get_mut(s..e) {
            for c in span {
                *c = blank(*c);
            }
        }
    }
    text.into_iter().collect()
}

/// A source file's production text: `(code, with_strings)`, both without comments or `#[cfg(test)]` items; `code` has
/// its literal contents blanked too. A file under `#![cfg(test)]` has none.
fn production(src: &str) -> (String, String) {
    let chars: Vec<char> = src.chars().collect();
    let code = strip(&chars, false);
    let ranges = cfg_test_ranges(&code);
    let code_s: String = code.iter().collect();
    if code_s.contains("#![cfg(test)]") {
        return (String::new(), String::new());
    }
    (
        drop_ranges(code, &ranges),
        drop_ranges(strip(&chars, true), &ranges),
    )
}

/// Every exec primitive in one source text: `(1-based line, primitive)`.
fn scan_source(src: &str) -> Vec<(usize, String)> {
    let (code, _) = production(src);
    let mut hits = Vec::new();
    for (ln, line) in code.lines().enumerate() {
        for _ in line.match_indices("Command::new(") {
            hits.push((ln + 1, "Command::new".to_owned()));
        }
        let chars: Vec<char> = line.chars().collect();
        let mut prev_tok = String::new();
        let mut i = 0;
        while i < chars.len() {
            if !is_ident(chars[i]) {
                i += 1;
                continue;
            }
            let s = i;
            while i < chars.len() && is_ident(chars[i]) {
                i += 1;
            }
            let tok: String = chars[s..i].iter().collect();
            let called = chars[i..].iter().find(|c| !c.is_whitespace()) == Some(&'(');
            let exec = tok.starts_with("execv")
                || tok.starts_with("fexecve")
                || tok.starts_with("posix_spawn")
                || tok.contains("SYS_execve");
            let runner =
                (tok == "run_bounded" || tok == "run_bounded_env") && called && prev_tok != "fn";
            if exec || runner {
                hits.push((ln + 1, tok.clone()));
            }
            prev_tok = tok;
        }
    }
    hits
}

/// Absolute paths in production string literals whose program is in `DENY`.
fn denied_literals(src: &str) -> Vec<(usize, String)> {
    let (_, text) = production(src);
    let mut found = Vec::new();
    for (ln, line) in text.lines().enumerate() {
        for lit in line.split('"').skip(1).step_by(2) {
            if lit.starts_with('/') && denied(lit) {
                found.push((ln + 1, lit.to_owned()));
            }
        }
    }
    found
}

/// The program's name, with or without a version suffix (`gcc-13`, `python3.12`) and with or without a target-triple
/// prefix (`x86_64-linux-gnu-gcc`), is in `DENY`.
fn denied(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    let t = base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let unversioned = t.strip_suffix('-').unwrap_or(t);
    let last = |s: &'_ str| s.rsplit('-').next().unwrap_or(s).to_owned();
    [
        base.to_owned(),
        unversioned.to_owned(),
        last(base),
        last(unversioned),
    ]
    .iter()
    .any(|s| DENY.contains(&s.as_str()))
}

fn is_test_file(p: &Path) -> bool {
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let stem = name.strip_suffix(".rs").unwrap_or(name);
    name == "tests.rs" || stem.ends_with("_tests") || stem.starts_with("tests_")
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("harness: read {}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "tests") {
                continue;
            }
            walk(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") && !is_test_file(&p) {
            out.push(p);
        }
    }
}

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The production files of `ROOTS`, as `(path relative to the workspace, text)`.
fn production_files() -> Vec<(String, String)> {
    let ws = workspace();
    let mut files = Vec::new();
    for root in ROOTS {
        let dir = ws.join(root);
        assert!(
            dir.is_dir(),
            "harness: {} is not a directory",
            dir.display()
        );
        let mut paths = Vec::new();
        walk(&dir, &mut paths);
        for p in paths {
            let rel = format!("{root}/{}", p.strip_prefix(&dir).unwrap().display());
            files.push((rel, fs::read_to_string(&p).unwrap()));
        }
    }
    files
}

type Found = BTreeMap<(String, String), Vec<usize>>;

fn scan_files(files: &[(String, String)]) -> Found {
    let mut found = Found::new();
    for (rel, text) in files {
        for (ln, prim) in scan_source(text) {
            found.entry((rel.clone(), prim)).or_default().push(ln);
        }
    }
    found
}

/// (a): the scanned sites against the table.
fn site_errors(found: &Found, expected: &[Site]) -> Vec<String> {
    let mut errors = Vec::new();
    let pinned: BTreeMap<(String, String), &Site> = expected
        .iter()
        .map(|s| ((s.file.to_owned(), s.primitive.to_owned()), s))
        .collect();
    for ((file, prim), lines) in found {
        let at = lines
            .iter()
            .map(|l| format!("{file}:{l}"))
            .collect::<Vec<_>>()
            .join(", ");
        match pinned.get(&(file.clone(), prim.clone())) {
            None => errors.push(format!(
                "unpinned exec site `{prim}` at {at}: review which programs it can run (no compiler, build tool or \
                 shell, EX-D0-07) and add a row to EXPECTED"
            )),
            Some(s) if s.count != lines.len() => errors.push(format!(
                "`{prim}` at {at}: {} site(s), EXPECTED pins {}: review the added or removed site and update its row",
                lines.len(),
                s.count
            )),
            Some(_) => {}
        }
    }
    for s in expected {
        if !found.contains_key(&(s.file.to_owned(), s.primitive.to_owned())) {
            errors.push(format!(
                "stale EXPECTED row: no `{}` in {} any more; remove or move the row",
                s.primitive, s.file
            ));
        }
    }
    errors
}

/// (b): every host program is absolute and not in `DENY`.
fn program_errors(expected: &[Site]) -> Vec<String> {
    let mut errors = Vec::new();
    for s in expected {
        assert!(!s.why.is_empty(), "{s:?}: a row says why");
        for p in s.programs {
            if let Prog::Const { path, .. } = p {
                if !path.starts_with('/') {
                    errors.push(format!("{}: `{path}` is not an absolute path", s.file));
                }
                if denied(path) {
                    errors.push(format!(
                        "{}: `{path}` is a compiler, build tool or shell: a product finding (EX-D0-07), never an \
                         allowlist entry",
                        s.file
                    ));
                }
            }
        }
    }
    errors
}

/// (c): each named const's literal in its file equals the table's program.
fn const_errors(expected: &[Site]) -> Vec<String> {
    let ws = workspace();
    let mut errors = Vec::new();
    for s in expected {
        for p in s.programs {
            let Prog::Const { file, name, path } = p else {
                continue;
            };
            let text = fs::read_to_string(ws.join(file)).unwrap();
            let decl = format!("const {name}: &str = \"");
            let lits: Vec<&str> = text
                .lines()
                .filter_map(|l| {
                    l.split_once(&decl)
                        .map(|(_, rest)| rest.split('"').next().unwrap_or(""))
                })
                .collect();
            if lits != [*path] {
                errors.push(format!(
                    "{file}: `const {name}` is {lits:?}, EXPECTED says `{path}`"
                ));
            }
        }
    }
    errors
}

// ---- the tests ---------------------------------------------------------------------------------------------------

/// ALLOW: the real tree's exec sites are exactly the pinned ones, each running only fixed absolute, non-toolchain
/// programs or the verified release entrypoint.
#[test]
fn exec_sites_on_main_run_only_pinned_non_toolchain_programs() {
    let files = production_files();
    // harness health: the walk saw the trees and the scanner finds the sites it must
    assert!(
        files.len() > 50,
        "harness: only {} production files",
        files.len()
    );
    let found = scan_files(&files);
    assert!(
        !found.is_empty(),
        "harness: the scanner found no exec site at all"
    );

    let mut errors = site_errors(&found, EXPECTED);
    errors.extend(program_errors(EXPECTED));
    errors.extend(const_errors(EXPECTED));
    for (rel, text) in &files {
        for (ln, lit) in denied_literals(text) {
            errors.push(format!(
                "{rel}:{ln}: production literal `{lit}` names a compiler, build tool or shell (EX-D0-07)"
            ));
        }
    }
    assert!(
        errors.is_empty(),
        "EX-D0-07 exec sites:\n{}",
        errors.join("\n")
    );
}

/// DENY: a new exec site, even of an allowed program, fails until a row pins it.
#[test]
fn a_new_exec_site_is_refused_until_pinned() {
    let mut files = production_files();
    let new = "services/nv-stx-agent/src/new_site.rs";
    files.push((
        new.to_owned(),
        "fn f() {\n    let _ = std::process::Command::new(\"/usr/bin/systemctl\").status();\n}\n"
            .to_owned(),
    ));
    let errors = site_errors(&scan_files(&files), EXPECTED);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].contains("unpinned exec site `Command::new`"),
        "{errors:?}"
    );
    assert!(errors[0].contains(&format!("{new}:2")), "{errors:?}");

    // a second site in a pinned file is refused too
    let mut files = production_files();
    let host = files
        .iter_mut()
        .find(|(rel, _)| rel == "services/nv-stx-agent/src/footprint/host.rs")
        .unwrap();
    host.1
        .push_str("\nfn g() { let _ = Command::new(SYSTEMCTL).status(); }\n");
    let errors = site_errors(&scan_files(&files), EXPECTED);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].contains("2 site(s), EXPECTED pins 1"),
        "{errors:?}"
    );
}

/// DENY: a toolchain program is refused, through a table row and as a production literal.
#[test]
fn a_toolchain_program_is_refused() {
    let src = "fn f() {\n    let _ = Command::new(\"/usr/bin/gcc\").status();\n}\n";
    assert_eq!(scan_source(src), [(2, "Command::new".to_owned())]);
    assert_eq!(denied_literals(src), [(2, "/usr/bin/gcc".to_owned())]);

    let row = |path: &'static str| -> Vec<Site> {
        vec![Site {
            file: "x.rs",
            primitive: "Command::new",
            count: 1,
            programs: Box::leak(Box::new([Prog::Const {
                file: "x.rs",
                name: "X",
                path,
            }])),
            why: "synthetic",
        }]
    };
    for bad in [
        "/usr/bin/gcc",
        "/bin/sh",
        "/usr/bin/cargo",
        "/usr/bin/x86_64-linux-gnu-gcc-13",
        "/usr/bin/python3.12",
    ] {
        let errors = program_errors(&row(bad));
        assert_eq!(errors.len(), 1, "{bad}: {errors:?}");
        assert!(
            errors[0].contains("compiler, build tool or shell"),
            "{errors:?}"
        );
    }
    // a program by name only is refused as well
    assert!(program_errors(&row("systemctl"))[0].contains("not an absolute path"));
    // the pinned host programs pass
    assert!(program_errors(&row("/usr/bin/systemctl")).is_empty());
}

/// A site inside a `#[cfg(test)]` item is not production; the same site outside one is.
#[test]
fn a_cfg_test_block_is_not_production() {
    let site = "Command::new(\"/usr/bin/gcc\")";
    let tests = format!(
        "fn prod() {{}}\n#[cfg(test)]\n#[allow(clippy::unwrap_used)]\nmod t {{\n    const BRACE: char = '{{';\n    \
         fn f() {{ let _ = {site}; }}\n}}\n"
    );
    assert!(scan_source(&tests).is_empty(), "{:?}", scan_source(&tests));
    assert!(denied_literals(&tests).is_empty());

    let prod = tests.replace("#[cfg(test)]", "");
    assert_eq!(scan_source(&prod), [(6, "Command::new".to_owned())]);

    // comments and string contents name no site
    let quiet = "// Command::new(x)\n/* execve( */ fn f() { let s = \"posix_spawn(\"; }\n";
    assert!(scan_source(quiet).is_empty(), "{:?}", scan_source(quiet));
}

/// DENY (pilot review H1): a `#[cfg(test)]` on one struct field or enum variant hides only that field or variant, never
/// the production `impl` after it.
#[test]
fn a_cfg_test_field_or_variant_hides_nothing_after_it() {
    let field = "struct S {\n    a: u8,\n    #[cfg(test)]\n    hook: Option<u8>,\n    b: u8,\n}\n\
                 impl S {\n    fn run() { let _ = Command::new(\"/usr/bin/x\"); }\n}\n";
    assert_eq!(scan_source(field), [(8, "Command::new".to_owned())]);
    let last_field =
        "struct S {\n    #[cfg(test)]\n    hook: u8\n}\nfn run() { let _ = Command::new(P); }\n";
    assert_eq!(scan_source(last_field), [(5, "Command::new".to_owned())]);
    let variant = "enum E {\n    Real,\n    #[cfg(test)]\n    Fixed(Vec<u8>),\n}\n\
                   impl E {\n    fn run() { let _ = Command::new(\"/usr/bin/x\"); }\n}\n";
    assert_eq!(scan_source(variant), [(7, "Command::new".to_owned())]);
}
