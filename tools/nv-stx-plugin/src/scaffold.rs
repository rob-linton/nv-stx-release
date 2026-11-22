//! `nv-stx-plugin new <name> --template rust-multi-hook` (WP-D1-06 task 1, slice 1).
//!
//! [`render`] turns a plugin name into the project's files, from template bytes compiled into the tool, and touches
//! nothing. [`write_project`] writes them into a fresh temporary sibling directory and renames it into place, so a
//! failure leaves no partial project. The template is the one the workspace builds as the SDK example
//! `template_rust_multi_hook`, so its hook names are checked by the SDK macro's catalogue at compile time (SEAM-16
//! §3.9); this module keeps no catalogue of its own.
//!
//! Generated: `Cargo.toml`, `rust-toolchain.toml`, `src/main.rs`, the author manifest `nv-stx-plugin.toml`
//! (SEAM-16 §3.4.1) and the empty configuration descriptor `config.schema.json` (INV-EXT-45).
//!
//! Slice 2: with `--sdk-path`, the SDK dependency takes the in-repo path form, and [`lock_project`] writes the
//! committed `Cargo.lock` offline before the final rename. The lock is checked against the checkout's root lockfile
//! ([`SdkPath`], [`check_lock`]), and a missing oracle is a refusal. Not generated yet:
//! - hook fixtures: generated unit tests in the template, agreed in principle by nv-stx3 and pending nv-stx6;
//! - a scenario stub: deferred by the SEAM-01 owner until a `scenario.v1` schema exists.
//!
//! See `PLANS/implementation/notes/WP-D1-06-task1-plugin-new{,-slice2}.md`.

use crate::failure::Failure;
use nv_stx_errors::ErrorKind;
use nv_stx_package::assemble::CONFIGLESS_SCHEMA;
use std::path::{Path, PathBuf};

/// The default template (`new` without `--template`).
pub(crate) const TEMPLATE: &str = "rust-multi-hook";
/// The async processing worker template: one `object.committed` observer, CP-008's starting point (WP-D2-01 task 2).
pub(crate) const ASYNC_WORKER: &str = "async-worker";
/// The SDK version the generated `Cargo.toml` pins (`nv-stx-plugin-sdk = "=<this>"`); a test keeps it equal to the
/// SDK crate's own version.
pub(crate) const SDK_VERSION: &str = "0.1.0";

/// The PDK's toolchain pin, the bytes `new` writes for every template; also the pin `pack --build-only` checks a
/// project against (CT-WS-14 parity).
pub(crate) const TOOLCHAIN: &[u8] =
    include_bytes!("../templates/rust-multi-hook/rust-toolchain.toml");

/// One template compiled into the tool: its `Cargo.toml` template and `src/main.rs`, whose `plugin!` entry carries
/// the template's own name until `render` gives it the plugin's.
struct Template {
    name: &'static str,
    cargo: &'static str,
    main_rs: &'static str,
}

impl Template {
    fn entry(&self) -> String {
        format!("plugin!(\"{}\"", self.name)
    }
}

/// Every template `new --template` accepts, the default first.
const TEMPLATES: [Template; 2] = [
    Template {
        name: TEMPLATE,
        cargo: include_str!("../templates/rust-multi-hook/Cargo.toml.tmpl"),
        main_rs: include_str!("../templates/rust-multi-hook/src/main.rs"),
    },
    Template {
        name: ASYNC_WORKER,
        cargo: include_str!("../templates/async-worker/Cargo.toml.tmpl"),
        main_rs: include_str!("../templates/async-worker/src/main.rs"),
    },
];

/// The hooks that are async observers (SEAM-16 §3.9.1, the SDK macro's `OBSERVERS`): they never gate, so the author
/// manifest lists them as optional.
const OBSERVER_HOOKS: [&str; 1] = ["object.committed"];

/// Rust keywords (strict and reserved) plus names Cargo refuses for a package.
const RESERVED: &[&str] = &[
    "abstract",
    "as",
    "async",
    "await",
    "become",
    "box",
    "break",
    "const",
    "continue",
    "crate",
    "do",
    "dyn",
    "else",
    "enum",
    "extern",
    "false",
    "final",
    "fn",
    "for",
    "gen",
    "if",
    "impl",
    "in",
    "let",
    "loop",
    "macro",
    "match",
    "mod",
    "move",
    "mut",
    "override",
    "priv",
    "pub",
    "ref",
    "return",
    "self",
    "static",
    "struct",
    "super",
    "trait",
    "true",
    "try",
    "type",
    "typeof",
    "unsafe",
    "unsized",
    "use",
    "virtual",
    "where",
    "while",
    "yield",
    "test",
    "core",
    "std",
    "alloc",
    "proc_macro",
    "proc-macro",
];

/// `^[a-z][a-z0-9-]{0,63}$`, not reserved: SEAM-19 §3.14's `name` rule, narrowed because Cargo refuses a package name
/// that starts with a digit.
pub(crate) fn check_name(name: &str) -> Result<(), Failure> {
    let ok_shape = name.len() <= 64
        && name.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !ok_shape {
        return Err(Failure::usage(format!(
            "plugin name {name:?} must match [a-z][a-z0-9-]{{0,63}} (lowercase, digits and '-', starting with a letter)"
        )));
    }
    if RESERVED.contains(&name) {
        return Err(Failure::usage(format!(
            "plugin name {name:?} is a Rust keyword or a name Cargo reserves"
        )));
    }
    Ok(())
}

/// The `#[hook("…")]` names in the template source, in order. A name outside `^[a-z]+(\.[a-z-]+)+$`, or no hook at
/// all, is a tool bug and is refused; whether a name is catalogued is the SDK macro's check, not this one's.
pub(crate) fn template_hooks(src: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for line in src.lines() {
        let Some(rest) = line.trim().strip_prefix("#[hook(\"") else {
            continue;
        };
        let name = rest
            .strip_suffix("\")]")
            .ok_or_else(|| format!("unexpected hook attribute {line:?}"))?;
        let mut parts = name.split('.');
        let first_ok = parts
            .next()
            .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_lowercase()));
        let rest_ok: Vec<bool> = parts
            .map(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'))
            .collect();
        if !first_ok || rest_ok.is_empty() || rest_ok.contains(&false) {
            return Err(format!("unexpected hook name {name:?} in the template"));
        }
        out.push(name.to_owned());
    }
    if out.is_empty() {
        return Err("the template declares no #[hook]".into());
    }
    Ok(out)
}

fn author_manifest(name: &str, hooks: &[String]) -> String {
    let mut s = format!(
        "# Author manifest (SEAM-16 §3.4.1), generated by `nv-stx-plugin new`; `nv-stx-plugin pack` derives the full\n\
         # manifest.json from it. Edit it as the plugin grows.\n\
         [package]\n\
         name      = \"{name}\"\n\
         version   = \"0.1.0\"\n\
         publisher = \"dev-local\"        # a registered publisher handle for a signed release (SEAM-19 §3.14)\n\
         class     = \"bucket-plugin\"\n\
         sdk-abi   = \"1\"                # nvwk/1\n\
         entry     = \"bin/{name}\"\n\
         \n\
         # Every hook src/main.rs implements. `bundle` and `required` are this template's defaults for metadata\n\
         # gates, not SEAM-16 rules: choose them per hook.\n\
         [hooks]\n"
    );
    for h in hooks {
        if OBSERVER_HOOKS.contains(&h.as_str()) {
            s.push_str(&format!(
                "\"{h}\" = {{ bundle = \"observe\", required = false }}\n"
            ));
        } else {
            s.push_str(&format!(
                "\"{h}\" = {{ bundle = \"core\", required = true }}\n"
            ));
        }
    }
    s.push_str(
        "\n# Capabilities gate host methods (SEAM-16 §3.14). The template's hooks read only the context they are\n\
         # given, so they request none; add one only when the code calls the host method it gates.\n\
         [capabilities]\n\
         request = []\n",
    );
    s
}

/// The SDK crates a generated project may reach by path (`--sdk-path`); every other locked package must come from a
/// registry and match the root lock (slice 2).
const SDK_CRATES: [&str; 3] = [
    "nv-stx-plugin-sdk",
    "nv-stx-plugin-sdk-rt",
    "nv-stx-plugin-sdk-macros",
];

/// A checked `--sdk-path`: the canonical SDK directory of an nv-stx checkout and that checkout's root lockfile, the
/// independent oracle the generated `Cargo.lock` is compared with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SdkPath {
    pub(crate) dir: PathBuf,
    pub(crate) root_lock: PathBuf,
}

impl SdkPath {
    /// Fails closed on every missing piece: the directory must canonicalize, hold the `nv-stx-plugin-sdk` manifest of
    /// version `SDK_VERSION`, and sit two levels below a `[workspace]` root that lists `crates/nv-stx-plugin-sdk` and
    /// has a `Cargo.lock`. A missing oracle is a refusal, never a skipped check.
    pub(crate) fn check(dir: &Path) -> Result<SdkPath, Failure> {
        let dir = std::fs::canonicalize(dir).map_err(|e| {
            let f = Failure::io(dir, &e);
            Failure::new(f.kind, format!("--sdk-path {}", f.detail))
        })?;
        let s = dir.to_string_lossy();
        if s.chars().any(|c| c == '"' || c == '\\' || c.is_control()) {
            return Err(Failure::usage(format!(
                "--sdk-path {s:?} cannot be written into a TOML string as is"
            )));
        }
        let manifest = std::fs::read_to_string(dir.join("Cargo.toml"))
            .map_err(|e| Failure::io(&dir.join("Cargo.toml"), &e))?;
        let field = |key: &str| {
            manifest
                .lines()
                .skip_while(|l| l.trim() != "[package]")
                .skip(1)
                .take_while(|l| !l.trim_start().starts_with('['))
                .find(|l| l.split('=').next().map(str::trim) == Some(key))
                .and_then(|l| l.split('"').nth(1).map(str::to_owned))
        };
        if field("name").as_deref() != Some("nv-stx-plugin-sdk")
            || field("version").as_deref() != Some(SDK_VERSION)
        {
            return Err(Failure::invalid(format!(
                "{} is not the nv-stx-plugin-sdk {SDK_VERSION} manifest",
                dir.join("Cargo.toml").display()
            )));
        }
        let root = dir.parent().and_then(Path::parent).ok_or_else(|| {
            Failure::new(
                ErrorKind::NotFound,
                format!("{} has no workspace root two levels up", dir.display()),
            )
        })?;
        let root_manifest = std::fs::read_to_string(root.join("Cargo.toml")).map_err(|e| {
            let f = Failure::io(&root.join("Cargo.toml"), &e);
            Failure::new(f.kind, format!("workspace root {}", f.detail))
        })?;
        if !root_manifest.lines().any(|l| l.trim() == "[workspace]")
            || !root_manifest.contains("\"crates/nv-stx-plugin-sdk\"")
        {
            return Err(Failure::invalid(format!(
                "{} is not the nv-stx workspace that builds the SDK",
                root.join("Cargo.toml").display()
            )));
        }
        let root_lock = root.join("Cargo.lock");
        if !root_lock.is_file() {
            return Err(Failure::new(
                ErrorKind::NotFound,
                format!(
                    "{} is missing: the lockfile oracle is required",
                    root_lock.display()
                ),
            ));
        }
        Ok(SdkPath { dir, root_lock })
    }
}

/// One `[[package]]` of a Cargo lockfile (format v4): name, version, and the `source`/`checksum` a registry package has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LockPkg {
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) source: Option<String>,
    pub(crate) checksum: Option<String>,
}

/// A strict line parser for the lockfile v4 shape Cargo writes; any other structure is refused, so the lock check
/// fails closed instead of passing on a file it did not understand.
pub(crate) fn parse_lock(text: &str) -> Result<Vec<LockPkg>, String> {
    let mut out: Vec<LockPkg> = Vec::new();
    let (mut cur, mut in_deps, mut seen_version_header) = (None::<LockPkg>, false, false);
    let quoted = |l: &str| -> Result<String, String> {
        let v = l.split_once('=').map(|(_, v)| v.trim()).unwrap_or("");
        v.strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .map(str::to_owned)
            .ok_or_else(|| format!("unexpected lockfile line {l:?}"))
    };
    for raw in text.lines() {
        let l = raw.trim();
        if in_deps {
            if l == "]" {
                in_deps = false;
            } else if !(l.starts_with('"') && l.ends_with("\",")) {
                return Err(format!("unexpected dependency line {raw:?}"));
            }
            continue;
        }
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if l == "[[package]]" {
            if let Some(p) = cur.take() {
                out.push(p);
            }
            cur = Some(LockPkg {
                name: String::new(),
                version: String::new(),
                source: None,
                checksum: None,
            });
            continue;
        }
        let key = l.split('=').next().map(str::trim).unwrap_or("");
        match (cur.as_mut(), key) {
            (None, "version") if l == "version = 4" => seen_version_header = true,
            (Some(p), "name") => p.name = quoted(l)?,
            (Some(p), "version") => p.version = quoted(l)?,
            (Some(p), "source") => p.source = Some(quoted(l)?),
            (Some(p), "checksum") => p.checksum = Some(quoted(l)?),
            (Some(_), "dependencies") if l == "dependencies = [" => in_deps = true,
            (Some(_), "dependencies") if l == "dependencies = []" => {}
            _ => return Err(format!("unexpected lockfile line {raw:?}")),
        }
    }
    if let Some(p) = cur.take() {
        out.push(p);
    }
    if !seen_version_header
        || in_deps
        || out.is_empty()
        || out
            .iter()
            .any(|p| p.name.is_empty() || p.version.is_empty())
    {
        return Err("not a complete lockfile v4".into());
    }
    Ok(out)
}

/// Every registry package of `new` must appear in `root` with the same (name, version) and checksum; a package without
/// a source may only be the project itself or an SDK crate.
pub(crate) fn check_lock(new: &[LockPkg], root: &[LockPkg], project: &str) -> Result<(), String> {
    for p in new {
        if p.source.is_none() {
            if p.name != project && !SDK_CRATES.contains(&p.name.as_str()) {
                return Err(format!(
                    "{} {} is a path package outside the SDK",
                    p.name, p.version
                ));
            }
            continue;
        }
        let pinned = root
            .iter()
            .find(|r| r.name == p.name && r.version == p.version);
        match pinned {
            Some(r) if r.checksum == p.checksum && r.source == p.source => {}
            Some(_) => {
                return Err(format!(
                    "{} {}: checksum or source differs from the root lock",
                    p.name, p.version
                ));
            }
            None => {
                return Err(format!(
                    "{} {} is not in the root lock (the offline cache resolved another version; update the cache or \
                     the root lock)",
                    p.name, p.version
                ));
            }
        }
    }
    Ok(())
}

/// Runs `cargo generate-lockfile --offline` in the not-yet-renamed project and checks the result against the root
/// lock. Run before the final rename, so a failure leaves no project.
pub(crate) fn lock_project(project_dir: &Path, name: &str, sdk: &SdkPath) -> Result<(), Failure> {
    // cargo, the toolchain or the offline registry cache missing is a dependency the tool needs, not bad input
    let unavailable = |d: String| Failure::new(ErrorKind::DependencyUnavailable, d);
    let out = std::process::Command::new("cargo")
        .args(["generate-lockfile", "--offline", "--manifest-path"])
        .arg(project_dir.join("Cargo.toml"))
        .env_remove("CARGO_TARGET_DIR")
        .output()
        .map_err(|e| unavailable(format!("cargo generate-lockfile could not run: {e}")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let tail: String = err
            .chars()
            .rev()
            .take(1200)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        return Err(unavailable(format!(
            "cargo generate-lockfile --offline failed: {}",
            tail.trim()
        )));
    }
    let read = |p: &Path| std::fs::read_to_string(p).map_err(|e| Failure::io(p, &e));
    // the lockfile cargo just wrote is the tool's own output; the root lock is the checkout's input
    let new = parse_lock(&read(&project_dir.join("Cargo.lock"))?).map_err(Failure::internal)?;
    let root = parse_lock(&read(&sdk.root_lock)?).map_err(Failure::invalid)?;
    check_lock(&new, &root, name).map_err(Failure::invalid)
}

/// The project's files for `name`, as (relative path, bytes). Pure: nothing is read from or written to disk. With
/// `sdk`, the SDK dependency takes the in-repo path form that `plugins/*` use.
pub(crate) fn render(
    name: &str,
    template: &str,
    sdk: Option<&SdkPath>,
) -> Result<Vec<(PathBuf, Vec<u8>)>, Failure> {
    check_name(name)?;
    let Some(t) = TEMPLATES.iter().find(|t| t.name == template) else {
        let names: Vec<&str> = TEMPLATES.iter().map(|t| t.name).collect();
        return Err(Failure::new(
            ErrorKind::UnsupportedFeature,
            format!(
                "unknown template {template:?} (available: {})",
                names.join(", ")
            ),
        ));
    };
    render_template(t, name, sdk)
}

/// The crates a rendered `Cargo.toml` may depend on: the two a plugin names (SEAM-01 INV-WS-17, the purity gate's
/// `PLUGIN_DIRECT`).
const RENDER_DEPS: [&str; 2] = ["nv-stx-plugin-sdk", "nv-stx-plugin-sdk-macros"];

/// Every dependency a `Cargo.toml` declares, in any table (`[dependencies]`, `[build-dependencies]`,
/// `[dev-dependencies]` and their `[target.*]` forms), as (table, crate); `Err` when the text is not TOML.
fn declared_deps(cargo: &str) -> Result<Vec<(String, String)>, String> {
    let v: toml::Value = toml::from_str(cargo).map_err(|e| e.to_string())?;
    const TABLES: [&str; 3] = ["dependencies", "build-dependencies", "dev-dependencies"];
    let mut out = Vec::new();
    let mut take = |at: &toml::Value, prefix: &str| {
        for table in TABLES {
            if let Some(deps) = at.get(table).and_then(toml::Value::as_table) {
                for (name, spec) in deps {
                    // a renamed dependency names its crate in `package`
                    let krate = spec
                        .get("package")
                        .and_then(toml::Value::as_str)
                        .unwrap_or(name);
                    out.push((format!("{prefix}{table}"), krate.to_owned()));
                }
            }
        }
    };
    take(&v, "");
    if let Some(targets) = v.get("target").and_then(toml::Value::as_table) {
        for (cfg, at) in targets {
            take(at, &format!("target.{cfg}."));
        }
    }
    Ok(out)
}

/// `render` for one template. Also refuses, as a tool fault, a template whose rendered `Cargo.toml` depends on any
/// crate but the SDK (XO, 12 Nov 2026: the render's dependency set is the SDK only, whatever a template says).
fn render_template(
    t: &Template,
    name: &str,
    sdk: Option<&SdkPath>,
) -> Result<Vec<(PathBuf, Vec<u8>)>, Failure> {
    // the template is compiled into the tool: a template that does not fit is a tool fault
    let entry = t.entry();
    if t.main_rs.matches(entry.as_str()).count() != 1 {
        return Err(Failure::internal(
            "the template's plugin! entry name is not where the tool expects it",
        ));
    }
    let hooks = template_hooks(t.main_rs).map_err(Failure::internal)?;
    let registry_dep = "nv-stx-plugin-sdk = \"={{sdk_version}}\"";
    if t.cargo.matches(registry_dep).count() != 1 {
        return Err(Failure::internal(
            "the Cargo.toml template's SDK dependency is not where the tool expects it",
        ));
    }
    let dep = match sdk {
        None => format!("nv-stx-plugin-sdk = \"={SDK_VERSION}\""),
        Some(s) => format!(
            "nv-stx-plugin-sdk = {{ path = \"{}\", version = \"={SDK_VERSION}\" }}",
            s.dir.display()
        ),
    };
    let cargo = t
        .cargo
        .replace(registry_dep, &dep)
        .replace("{{name}}", name)
        .replace("{{sdk_version}}", SDK_VERSION);
    if cargo.contains("{{") {
        return Err(Failure::internal(
            "the Cargo.toml template has a placeholder the tool does not fill",
        ));
    }
    let deps = declared_deps(&cargo)
        .map_err(|e| Failure::internal(format!("the rendered Cargo.toml is not TOML: {e}")))?;
    if let Some((table, krate)) = deps
        .iter()
        .find(|(_, k)| !RENDER_DEPS.contains(&k.as_str()))
    {
        return Err(Failure::internal(format!(
            "the {} template's Cargo.toml declares {krate} in [{table}]; a plugin depends only on the SDK \
             (INV-WS-17)",
            t.name
        )));
    }
    let main_rs = t
        .main_rs
        .replace(entry.as_str(), &format!("plugin!(\"{name}\""));
    Ok(vec![
        (PathBuf::from("Cargo.toml"), cargo.into_bytes()),
        (PathBuf::from("rust-toolchain.toml"), TOOLCHAIN.to_vec()),
        (PathBuf::from("src/main.rs"), main_rs.into_bytes()),
        (
            PathBuf::from("nv-stx-plugin.toml"),
            author_manifest(name, &hooks).into_bytes(),
        ),
        (
            PathBuf::from("config.schema.json"),
            CONFIGLESS_SCHEMA.to_vec(),
        ),
    ])
}

/// Q3 (SEAM-01/19 owner ruling, 2 November 2026): a new project becomes a git repository with one commit, so that
/// `pack` can describe what it builds by a 40-hex revision. Writes `.gitignore` (`/target/`), then `git init`,
/// `git add -A` and `git commit`. Never invents an author identity: if git is missing or has no identity, the
/// project stays as written and the returned note tells the author what to run (`pack` refuses it until then).
pub(crate) fn git_init(dir: &Path, name: &str) -> Result<(), String> {
    std::fs::write(dir.join(".gitignore"), "/target/\n")
        .map_err(|e| format!("could not write .gitignore: {e}"))?;
    let run = |args: &[&str]| {
        std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
    };
    let step = |args: &[&str], what: &str| -> Result<(), String> {
        match run(args) {
            Ok(o) if o.status.success() => Ok(()),
            Ok(o) => Err(format!(
                "{what} failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            )),
            Err(e) => Err(format!("{what} failed: git is not available ({e})")),
        }
    };
    step(&["init", "-q", "-b", "main"], "git init")?;
    step(&["add", "-A"], "git add")?;
    step(
        &["commit", "-q", "-m", &format!("nv-stx-plugin new {name}")],
        "git commit (set `git config user.name` and `user.email`, then run `git commit` in the project)",
    )
}

/// Writes `files` as `<parent>/<name>/`, refusing an existing target. The files go to a fresh temporary sibling
/// first; `before_rename` runs on it (the lockfile step), then it is renamed into place. On any error the temporary
/// directory is removed.
pub(crate) fn write_project(
    parent: &Path,
    name: &str,
    files: &[(PathBuf, Vec<u8>)],
    before_rename: impl FnOnce(&Path) -> Result<(), Failure>,
) -> Result<PathBuf, Failure> {
    check_name(name)?;
    let target = parent.join(name);
    if target.exists() {
        return Err(Failure::new(
            ErrorKind::AlreadyExists,
            format!("{} already exists", target.display()),
        ));
    }
    let tmp = parent.join(format!(".{name}.tmp-{}", std::process::id()));
    // a missing `--dir` surfaces here as NotFound
    std::fs::create_dir(&tmp).map_err(|e| Failure::io(&tmp, &e))?;
    let written = (|| -> Result<(), Failure> {
        // every file goes under the temporary directory this call created, so only the tool's own writes can fail
        // here: an I/O fault, never a missing input
        let ours = |p: &Path, e: std::io::Error| Failure::internal(format!("{}: {e}", p.display()));
        for (rel, bytes) in files {
            let p = tmp.join(rel);
            if let Some(dir) = p.parent() {
                std::fs::create_dir_all(dir).map_err(|e| ours(dir, e))?;
            }
            std::fs::write(&p, bytes).map_err(|e| ours(&p, e))?;
        }
        before_rename(&tmp)?;
        // a target that appeared since the check: rename fails on a non-empty directory (nothing of it is lost) and
        // replaces only an empty one
        std::fs::rename(&tmp, &target).map_err(|e| ours(&target, e))
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_dir_all(&tmp); // best effort; the error below is what is reported
        return Err(e);
    }
    Ok(target)
}

/// Where `new` puts a project: standalone (its own lockfile, toolchain pin and git repository), or as a member of the
/// cargo workspace whose root is `--dir`, such as the first-party `plugins/` (WP-D2-01 task 2; SEAM-01 §3.1,
/// OD-WS-05 (a): one lockfile and one pin for every member).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Placement {
    Standalone,
    Member { workspace: PathBuf, sdk: SdkPath },
}

/// The cargo workspace that encloses `dir`: the nearest of `dir` and its ancestors whose `Cargo.toml` has a
/// `[workspace]` table.
fn enclosing_workspace(dir: &Path) -> Option<PathBuf> {
    dir.ancestors()
        .find(|d| {
            std::fs::read_to_string(d.join("Cargo.toml"))
                .ok()
                .and_then(|t| toml::from_str::<toml::Value>(&t).ok())
                .is_some_and(|v| v.get("workspace").is_some())
        })
        .map(Path::to_path_buf)
}

/// Decides the placement before anything is written. Outside every workspace the project is standalone, as before.
/// Inside one, it becomes a member only when `--dir` is that workspace's root, the SDK comes by path (`--sdk-path`)
/// and the workspace is not the nv-stx root workspace (a plugin is never its member, SEAM-01 §3.1, INV-WS-17); every
/// other case is refused with what to run instead, never written into a directory cargo will not build.
pub(crate) fn placement(parent: &Path, sdk: Option<&SdkPath>) -> Result<Placement, Failure> {
    let Ok(canon) = std::fs::canonicalize(parent) else {
        // a missing `--dir` is reported by `write_project`, as before
        return Ok(Placement::Standalone);
    };
    let Some(workspace) = enclosing_workspace(&canon) else {
        return Ok(Placement::Standalone);
    };
    if workspace != canon {
        return Err(Failure::usage(format!(
            "{} is inside the cargo workspace {} but is not its root: pass --dir {} to add a member, or a \
             directory outside every workspace",
            canon.display(),
            workspace.display(),
            workspace.display()
        )));
    }
    let Some(sdk) = sdk else {
        return Err(Failure::usage(format!(
            "{} is a cargo workspace: its new member takes the SDK by path, so pass --sdk-path <nv-stx \
             checkout>/crates/nv-stx-plugin-sdk",
            workspace.display()
        )));
    };
    if sdk.root_lock.parent() == Some(workspace.as_path()) {
        return Err(Failure::usage(format!(
            "{} is the nv-stx root workspace, which never has a plugin member (SEAM-01 §3.1); use its plugins/ \
             workspace",
            workspace.display()
        )));
    }
    Ok(Placement::Member {
        workspace,
        sdk: sdk.clone(),
    })
}

/// `to` relative to the directory `from`; both absolute.
fn relative(from: &Path, to: &Path) -> PathBuf {
    let (f, t): (Vec<_>, Vec<_>) = (from.components().collect(), to.components().collect());
    let common = f.iter().zip(&t).take_while(|(a, b)| a == b).count();
    let mut out = PathBuf::new();
    for _ in common..f.len() {
        out.push("..");
    }
    for c in &t[common..] {
        out.push(c);
    }
    out
}

/// What a member takes from its workspace instead of from the template: each `[workspace.package]` key the template
/// sets and `[workspace.lints]`, so the workspace's stricter lints are never silently dropped; and, when the
/// workspace is the SDK checkout's own `plugins/`, the crate metadata every first-party package carries (SEAM-01
/// §3.8, INV-WS-30: `xtask check-seams` loads the nested workspace and refuses a member without it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Inherit {
    pub(crate) edition: bool,
    pub(crate) rust_version: bool,
    pub(crate) lints: bool,
    pub(crate) first_party: bool,
}

impl Inherit {
    /// Read from the canonical workspace root `ws` (as `placement` returns it).
    pub(crate) fn of(ws: &Path, sdk: &SdkPath) -> Result<Inherit, Failure> {
        let p = ws.join("Cargo.toml");
        let text = std::fs::read_to_string(&p).map_err(|e| Failure::io(&p, &e))?;
        let v: toml::Value =
            toml::from_str(&text).map_err(|e| Failure::invalid(format!("{}: {e}", p.display())))?;
        let w = v.get("workspace");
        let pkg = |k: &str| {
            w.and_then(|w| w.get("package"))
                .and_then(|p| p.get(k))
                .is_some()
        };
        Ok(Inherit {
            edition: pkg("edition"),
            rust_version: pkg("rust-version"),
            lints: w.and_then(|w| w.get("lints")).is_some(),
            first_party: sdk.root_lock.parent().map(|r| r.join("plugins")).as_deref() == Some(ws),
        })
    }
}

/// The crate metadata of a first-party plugin (SEAM-01 §3.8, `crate-metadata.v1`): the block
/// `plugins/cp-007-validator` carries, without its `cp` (a new member has no CP number until one is assigned).
pub(crate) const FIRST_PARTY_METADATA: &str = "
[package.metadata.nv-stx]
seams-owned    = []
seams-consumed = [\"SEAM-16\"]
layer          = \"plugin\"
role           = \"plugin\"
unsafe-policy  = \"forbid\"
unsafe-modules = []
targets        = [\"card\"]
owner          = \"framework\"
link-mode      = \"process\"
";

/// The member form of the template's `Cargo.toml` text up to (without) `[profile.release]`: the inherited
/// `[package]` keys become `<key>.workspace = true`, the `[lints.*]` tables become `[lints] workspace = true`, and a
/// first-party member gains its crate metadata. Each rewrite must find exactly what it replaces, or the template has
/// changed under the tool and nothing is written.
fn member_manifest(head: &str, inherit: Inherit) -> Result<String, Failure> {
    let changed = |what: &str| {
        Failure::internal(format!(
            "the Cargo.toml template's {what} is not where expected"
        ))
    };
    let mut out = String::new();
    let mut section = "";
    let mut lints_at = None;
    let (mut edition, mut rust_version) = (false, false);
    for line in head.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            section = t;
            if inherit.lints && t.starts_with("[lints") && lints_at.is_none() {
                lints_at = Some(out.len());
            }
        }
        let key = line.split('=').next().map(str::trim);
        if section == "[package]" && inherit.edition && key == Some("edition") {
            out.push_str("edition.workspace = true\n");
            edition = true;
        } else if section == "[package]" && inherit.rust_version && key == Some("rust-version") {
            out.push_str("rust-version.workspace = true\n");
            rust_version = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if edition != inherit.edition {
        return Err(changed("[package] edition"));
    }
    if rust_version != inherit.rust_version {
        return Err(changed("[package] rust-version"));
    }
    if inherit.lints {
        let at = lints_at.ok_or_else(|| changed("[lints.*]"))?;
        // only `[lints.*]` tables may follow: everything from the first one on is replaced
        if out[at..]
            .lines()
            .any(|l| l.trim().starts_with('[') && !l.trim().starts_with("[lints"))
        {
            return Err(changed("[lints.*]"));
        }
        out.truncate(at);
        out.push_str("[lints]\nworkspace = true\n");
    }
    if inherit.first_party {
        out.push_str(FIRST_PARTY_METADATA);
    }
    Ok(out)
}

/// A member's files: the standalone render without the toolchain pin (the workspace's is the one, OD-WS-05 (a)) and
/// without `[profile.release]` (cargo reads profiles only at the workspace root), with the SDK path relative to the
/// project, so the committed manifest builds from any checkout, and with what `inherit` names taken from the
/// workspace.
pub(crate) fn as_member(
    files: Vec<(PathBuf, Vec<u8>)>,
    project: &Path,
    sdk: &SdkPath,
    inherit: Inherit,
) -> Result<Vec<(PathBuf, Vec<u8>)>, Failure> {
    let abs = format!("path = \"{}\"", sdk.dir.display());
    let rel = relative(project, &sdk.dir);
    let rel = rel
        .to_str()
        .filter(|s| !s.chars().any(|c| c == '"' || c == '\\' || c.is_control()))
        .ok_or_else(|| {
            Failure::usage("the SDK path relative to the project is not a plain TOML string")
        })?;
    let mut out = Vec::new();
    for (p, bytes) in files {
        if p == Path::new("rust-toolchain.toml") {
            continue;
        }
        if p == Path::new("Cargo.toml") {
            let text = String::from_utf8(bytes)
                .map_err(|_| Failure::internal("Cargo.toml is not UTF-8"))?;
            let cut = text
                .find("\n[profile.release]\n")
                .filter(|_| text.matches("\n[profile.release]\n").count() == 1)
                .ok_or_else(|| {
                    Failure::internal(
                        "the Cargo.toml template's [profile.release] is not where expected",
                    )
                })?;
            if text[cut + 1..].matches("\n[").count() != 0 || text.matches(&abs).count() != 1 {
                return Err(Failure::internal(
                    "the Cargo.toml template does not end with [profile.release] or lacks the SDK path",
                ));
            }
            let member = member_manifest(&text[..=cut], inherit)?
                .replace(&abs, &format!("path = \"{rel}\""));
            out.push((p, member.into_bytes()));
            continue;
        }
        out.push((p, bytes));
    }
    Ok(out)
}

/// `manifest` with `rel` appended to its `[workspace] members`. The edit is textual so comments and layout survive,
/// and the result is re-parsed: unless the members are exactly the old ones plus `rel`, the edit is refused and the
/// author adds the line by hand.
pub(crate) fn add_member(manifest: &str, rel: &str) -> Result<String, String> {
    let members = |t: &str| -> Option<Vec<String>> {
        let v: toml::Value = toml::from_str(t).ok()?;
        v.get("workspace")?
            .get("members")?
            .as_array()?
            .iter()
            .map(|m| m.as_str().map(str::to_owned))
            .collect()
    };
    let old = members(manifest).ok_or("the [workspace] table has no members list")?;
    if old.iter().any(|m| m.trim_end_matches('/') == rel) {
        return Err(format!("{rel} is already a workspace member"));
    }
    let key = "members = [";
    if manifest.matches(key).count() != 1 {
        return Err(format!("expected one `{key}` line"));
    }
    let open = manifest
        .find(key)
        .map(|i| i + key.len())
        .ok_or("no members list")?;
    let close = open
        + manifest[open..]
            .find(']')
            .ok_or("the members list is not closed")?;
    let body = &manifest[open..close];
    // multi-line: a new line before the closing bracket's line; single line: before the bracket. The previous entry
    // may or may not end in a comma, so the edit is tried without one, then with one, and only a result whose
    // members are exactly the old ones plus `rel` is kept (a comma never lands inside a comment unnoticed)
    let (at, head) = if body.contains('\n') {
        let line = open + body.rfind('\n').map_or(0, |i| i + 1);
        (line, manifest[..line].trim_end())
    } else {
        (close, manifest[..close].trim_end())
    };
    let mut want = old;
    want.push(rel.to_owned());
    for sep in ["", ","] {
        let out = if body.contains('\n') {
            format!("{head}{sep}\n  \"{rel}\",\n{}", &manifest[at..])
        } else {
            let sep = if sep.is_empty() { "" } else { ", " };
            format!("{head}{sep}\"{rel}\"{}", &manifest[at..])
        };
        if members(&out).as_ref() == Some(&want) {
            return Ok(out);
        }
    }
    Err("the members list is not in a form the tool can extend; add the member by hand".into())
}

/// Makes the written `project` a member of `ws`: appends it to the workspace's `members`, then lets cargo add it to
/// the workspace lockfile offline (`cargo metadata` resolves only what is missing and moves no existing pin). Every
/// package the lockfile gained is checked against the checkout's root lock, as a standalone lockfile is. On any
/// failure the workspace manifest and lockfile are put back byte for byte; the caller removes the project.
pub(crate) fn join_workspace(ws: &Path, name: &str, sdk: &SdkPath) -> Result<(), Failure> {
    let unavailable = |d: String| Failure::new(ErrorKind::DependencyUnavailable, d);
    let (manifest_path, lock_path) = (ws.join("Cargo.toml"), ws.join("Cargo.lock"));
    let manifest =
        std::fs::read_to_string(&manifest_path).map_err(|e| Failure::io(&manifest_path, &e))?;
    let lock = std::fs::read_to_string(&lock_path).ok();
    let restore = || {
        let _ = std::fs::write(&manifest_path, &manifest);
        match &lock {
            Some(l) => {
                let _ = std::fs::write(&lock_path, l);
            }
            None => {
                let _ = std::fs::remove_file(&lock_path);
            }
        }
    };
    let joined = add_member(&manifest, name)
        .map_err(|e| Failure::invalid(format!("{}: {e}", manifest_path.display())))?;
    std::fs::write(&manifest_path, joined).map_err(|e| Failure::io(&manifest_path, &e))?;
    let result = (|| -> Result<(), Failure> {
        let out = std::process::Command::new("cargo")
            .args([
                "metadata",
                "--offline",
                "--format-version",
                "1",
                "--manifest-path",
            ])
            .arg(&manifest_path)
            .current_dir(ws)
            .env_remove("CARGO_TARGET_DIR")
            .stdout(std::process::Stdio::null())
            .output()
            .map_err(|e| unavailable(format!("cargo metadata could not run: {e}")))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let start = err.len().saturating_sub(1200);
            return Err(unavailable(format!(
                "cargo metadata --offline failed: {}",
                err.get(start..).unwrap_or(&err).trim()
            )));
        }
        let read = |p: &Path| std::fs::read_to_string(p).map_err(|e| Failure::io(p, &e));
        let new = parse_lock(&read(&lock_path)?).map_err(Failure::internal)?;
        let old = match &lock {
            Some(l) => parse_lock(l).map_err(Failure::invalid)?,
            None => Vec::new(),
        };
        let added: Vec<LockPkg> = new.into_iter().filter(|p| !old.contains(p)).collect();
        let root = parse_lock(&read(&sdk.root_lock)?).map_err(Failure::invalid)?;
        check_lock(&added, &root, name).map_err(Failure::invalid)
    })();
    if result.is_err() {
        restore();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file<'a>(files: &'a [(PathBuf, Vec<u8>)], name: &str) -> &'a str {
        let (_, b) = files.iter().find(|(p, _)| p == Path::new(name)).unwrap();
        std::str::from_utf8(b).unwrap()
    }

    /// WP-D2-01 task 2 ("keep the generated manifest and descriptor; do not hand-write what the template generates"):
    /// the first-party CP-007 validator's descriptor is byte for byte what `new` renders for its name, and its author
    /// manifest keeps every rendered line, in order. WP-D2-08's observe-committed feature grows the manifest past the
    /// render (a hook, two capabilities, two metrics: MKT §11 "selected hooks and requested capabilities" are the
    /// author's), so additions sit between the rendered lines. Its source is the author's (WP-D2-08 grows the
    /// template's hook bodies into CP-007's schema check and adds the observer), so it is held to the template's hooks
    /// (every `#[hook(…)]` the render declares is still declared) and to its own manifest (every hook it declares is a
    /// `[hooks]` key there). Its `Cargo.toml` and toolchain pin are the nested workspace's shape (SEAM-01 §3.1), not
    /// compared.
    #[test]
    fn the_cp007_validator_is_what_the_template_renders() {
        let name = "nv-stx-cp-007-validator";
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins/cp-007-validator");
        let f = render(name, TEMPLATE, None).unwrap();
        let read = |rel: &str| String::from_utf8(std::fs::read(dir.join(rel)).unwrap()).unwrap();
        assert_eq!(
            read("config.schema.json"),
            file(&f, "config.schema.json"),
            "plugins/cp-007-validator/config.schema.json differs from the template's render"
        );
        let manifest = read("nv-stx-plugin.toml");
        let mut rest = manifest.lines();
        for line in file(&f, "nv-stx-plugin.toml").lines() {
            assert!(
                rest.any(|l| l == line),
                "plugins/cp-007-validator/nv-stx-plugin.toml lost or reordered the rendered line {line:?}"
            );
        }
        let source = std::fs::read_to_string(dir.join("src/main.rs")).unwrap();
        let hooks = |text: &str| -> std::collections::BTreeSet<String> {
            text.lines()
                .map(str::trim)
                .filter(|l| l.starts_with("#[hook("))
                .map(str::to_owned)
                .collect()
        };
        let rendered = hooks(file(&f, "src/main.rs"));
        assert!(!rendered.is_empty(), "harness: the template declares hooks");
        let declared = hooks(&source);
        // none of the template's hooks dropped
        assert!(
            declared.is_superset(&rendered),
            "plugins/cp-007-validator/src/main.rs dropped a template hook: {rendered:?} not all in {declared:?}"
        );
        // and none the manifest does not list
        let listed: toml::Table = toml::from_str(&manifest).unwrap();
        let listed = listed["hooks"].as_table().unwrap();
        for attr in &declared {
            let hook = attr
                .trim_start_matches("#[hook(\"")
                .trim_end_matches("\")]");
            assert!(
                listed.contains_key(hook),
                "plugins/cp-007-validator/src/main.rs declares {hook:?}, which nv-stx-plugin.toml does not list"
            );
        }
    }

    /// WP-D2-01 task 2, CP-008: `plugins/cp-008-derived-output` is the `async-worker` template's render for its
    /// package name: the descriptor byte for byte, and the author manifest keeps every rendered line, in order. WP-D2-09
    /// (S3.9) grows the manifest past the render (the `derived.create` capability is the author's, MKT §11) and the
    /// source into the derived output, so the source is held to the template's hooks (every `#[hook(…)]` the render
    /// declares is still declared) and to its own manifest (every hook it declares is a `[hooks]` key there), as
    /// CP-007's is. Its `Cargo.toml` and pin are the nested workspace's shape (SEAM-01 §3.1), not compared.
    #[test]
    fn the_cp008_derived_output_is_what_the_async_worker_template_renders() {
        let name = "nv-stx-cp-008-derived-output";
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins/cp-008-derived-output");
        let f = render(name, ASYNC_WORKER, None).unwrap();
        let read = |rel: &str| String::from_utf8(std::fs::read(dir.join(rel)).unwrap()).unwrap();
        assert_eq!(
            read("config.schema.json"),
            file(&f, "config.schema.json"),
            "plugins/cp-008-derived-output/config.schema.json differs from the async-worker template's render"
        );
        let manifest = read("nv-stx-plugin.toml");
        let mut rest = manifest.lines();
        for line in file(&f, "nv-stx-plugin.toml").lines() {
            assert!(
                rest.any(|l| l == line),
                "plugins/cp-008-derived-output/nv-stx-plugin.toml lost or reordered the rendered line {line:?}"
            );
        }
        let hooks = |text: &str| -> std::collections::BTreeSet<String> {
            text.lines()
                .map(str::trim)
                .filter(|l| l.starts_with("#[hook("))
                .map(str::to_owned)
                .collect()
        };
        let rendered = hooks(file(&f, "src/main.rs"));
        assert!(!rendered.is_empty(), "harness: the template declares hooks");
        let declared = hooks(&read("src/main.rs"));
        assert!(
            declared.is_superset(&rendered),
            "plugins/cp-008-derived-output/src/main.rs dropped a template hook: {rendered:?} not all in {declared:?}"
        );
        let listed: toml::Table = toml::from_str(&manifest).unwrap();
        let listed = listed["hooks"].as_table().unwrap();
        for attr in &declared {
            let hook = attr
                .trim_start_matches("#[hook(\"")
                .trim_end_matches("\")]");
            assert!(
                listed.contains_key(hook),
                "plugins/cp-008-derived-output/src/main.rs declares {hook:?}, which nv-stx-plugin.toml does not list"
            );
        }
    }

    /// The `async-worker` template: the same five files as the default, one `object.committed` observer listed as
    /// optional in its own bundle, no capability, the plugin's name in `plugin!` and the shared toolchain pin. The
    /// expected manifest line is written by hand from SEAM-16 §3.10.4 (async optional), not computed by the code.
    #[test]
    fn the_async_worker_template_renders_an_optional_observer() {
        let f = render("demo-derive", ASYNC_WORKER, None).unwrap();
        let names: Vec<_> = f
            .iter()
            .map(|(p, _)| p.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            [
                "Cargo.toml",
                "rust-toolchain.toml",
                "src/main.rs",
                "nv-stx-plugin.toml",
                "config.schema.json"
            ]
        );
        assert_eq!(
            template_hooks(TEMPLATES[1].main_rs).unwrap(),
            ["object.committed"]
        );
        let m = file(&f, "nv-stx-plugin.toml");
        assert!(
            m.contains("\n\"object.committed\" = { bundle = \"observe\", required = false }\n")
        );
        assert!(!m.contains("required = true"));
        assert!(m.contains("name      = \"demo-derive\""));
        assert!(m.contains("request = []"));
        let main = file(&f, "src/main.rs");
        assert!(main.contains("nv_stx_plugin_sdk::plugin!(\"demo-derive\", derive_on_commit);"));
        assert!(!main.contains("\"async-worker\""));
        assert!(main.contains("#![forbid(unsafe_code)]"));
        let cargo = file(&f, "Cargo.toml");
        assert!(
            cargo.contains("name = \"demo-derive\"")
                && cargo.contains("nv-stx-plugin-sdk = \"=0.1.0\"")
        );
        assert_eq!(f[1].1, TOOLCHAIN);
        assert_eq!(
            f[1].1,
            std::fs::read(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/templates/async-worker/rust-toolchain.toml"
            ))
            .unwrap()
        );
        assert_eq!(f[4].1, CONFIGLESS_SCHEMA);
        // the default template is unchanged by the second one
        let d = render("demo-derive", TEMPLATE, None).unwrap();
        assert!(
            file(&d, "nv-stx-plugin.toml")
                .contains("\"put.admit\" = { bundle = \"core\", required = true }")
        );
    }

    /// The render's dependency set is the SDK only (XO, 12 Nov 2026). ALLOW: every template, in the registry and the
    /// path form, renders a `Cargo.toml` whose only dependency is nv-stx-plugin-sdk. DENY (falsification): a template
    /// whose `Cargo.toml` adds nv-stx-kernel (normal), nv-stx-types (build), nv-stx-testkit (a target-specific dev
    /// edge) or a renamed internal crate is refused as a tool fault, and nothing is rendered.
    #[test]
    fn the_render_depends_only_on_the_sdk_and_refuses_a_template_that_does_not() {
        let sdk = SdkPath {
            dir: PathBuf::from("/x/crates/nv-stx-plugin-sdk"),
            root_lock: PathBuf::from("/x/Cargo.lock"),
        };
        for t in &TEMPLATES {
            for form in [None, Some(&sdk)] {
                let f = render("demo-deps", t.name, form).unwrap();
                let deps = declared_deps(file(&f, "Cargo.toml")).unwrap();
                assert_eq!(
                    deps,
                    [("dependencies".to_owned(), "nv-stx-plugin-sdk".to_owned())],
                    "{}",
                    t.name
                );
            }
        }
        let base = TEMPLATES[1].cargo;
        for (extra, krate, table) in [
            (
                "\n[dependencies.nv-stx-kernel]\npath = \"../k\"\n",
                "nv-stx-kernel",
                "dependencies",
            ),
            (
                "\n[build-dependencies]\nnv-stx-types = { path = \"../t\" }\n",
                "nv-stx-types",
                "build-dependencies",
            ),
            (
                "\n[target.'cfg(unix)'.dev-dependencies]\nnv-stx-testkit = { path = \"../tk\" }\n",
                "nv-stx-testkit",
                "target.cfg(unix).dev-dependencies",
            ),
            (
                "\n[build-dependencies]\nsdk-ish = { package = \"nv-stx-types\", path = \"../t\" }\n",
                "nv-stx-types",
                "build-dependencies",
            ),
        ] {
            let cargo: &'static str = Box::leak(format!("{base}{extra}").into_boxed_str());
            let bad = Template {
                name: ASYNC_WORKER,
                cargo,
                main_rs: TEMPLATES[1].main_rs,
            };
            let e = render_template(&bad, "demo-deps", None).unwrap_err();
            assert_eq!(e.kind, ErrorKind::Internal, "{krate}");
            assert!(
                e.detail.contains(&format!("declares {krate} in [{table}]")),
                "{krate}: {}",
                e.detail
            );
        }
    }

    #[test]
    fn renders_the_five_files_from_the_template() {
        let f = render("demo-check", TEMPLATE, None).unwrap();
        let names: Vec<_> = f
            .iter()
            .map(|(p, _)| p.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            [
                "Cargo.toml",
                "rust-toolchain.toml",
                "src/main.rs",
                "nv-stx-plugin.toml",
                "config.schema.json"
            ]
        );
        let cargo = file(&f, "Cargo.toml");
        assert!(cargo.contains("name = \"demo-check\""));
        assert!(cargo.contains(&format!("nv-stx-plugin-sdk = \"={SDK_VERSION}\"")));
        assert!(!cargo.contains("{{"));
        let main = file(&f, "src/main.rs");
        assert!(main.contains("#![forbid(unsafe_code)]"));
        assert!(main.contains("plugin!(\"demo-check\", require_dataset_id, hide_embargoed);"));
        assert!(!main.contains("rust-multi-hook\""));
        // slice 3: the generated project carries the template's paired author unit tests (never integration evidence)
        assert!(main.contains("mod author_unit_tests"));
        for t in [
            "unit_put_admit_continue_with_dataset_id",
            "unit_put_admit_deny_without_dataset_id",
            "unit_put_admit_deny_with_empty_dataset_id",
            "unit_head_admit_continue_without_embargo",
            "unit_head_admit_continue_when_embargo_false",
            "unit_head_admit_restrict_when_embargoed",
        ] {
            assert!(main.contains(&format!("fn {t}()")), "{t}");
        }
        // byte copies of what the workspace builds and checks
        assert_eq!(f[1].1, TOOLCHAIN);
        assert_eq!(
            f[1].1,
            std::fs::read(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/templates/rust-multi-hook/rust-toolchain.toml"
            ))
            .unwrap()
        );
        assert_eq!(f[4].1, CONFIGLESS_SCHEMA);
    }

    #[test]
    fn author_manifest_lists_the_template_hooks_and_requests_nothing() {
        let f = render("demo-check", TEMPLATE, None).unwrap();
        let m = file(&f, "nv-stx-plugin.toml");
        // independent oracle: the hooks the template is known to declare
        assert_eq!(
            template_hooks(TEMPLATES[0].main_rs).unwrap(),
            ["put.admit", "head.admit"]
        );
        assert!(m.contains("\"put.admit\" = { bundle = \"core\", required = true }"));
        assert!(m.contains("\"head.admit\" = { bundle = \"core\", required = true }"));
        assert!(m.contains("name      = \"demo-check\""));
        assert!(m.contains("entry     = \"bin/demo-check\""));
        assert!(m.contains("request = []"));
    }

    #[test]
    fn hook_scan_refuses_no_hooks_and_odd_names() {
        assert!(template_hooks("fn main() {}").is_err());
        assert!(template_hooks("#[hook(\"PUT.admit\")]").is_err());
        assert!(template_hooks("#[hook(\"put\")]").is_err());
        assert!(template_hooks("#[hook(\"put.admit\") ]").is_err());
        // paired positive
        assert_eq!(
            template_hooks("  #[hook(\"multipart.part-ready\")]\n").unwrap(),
            ["multipart.part-ready"]
        );
    }

    #[test]
    fn name_rule_refuses_and_accepts() {
        for bad in [
            "9x",
            "Demo",
            "a_b",
            "",
            "a b",
            "../x",
            "fn",
            "test",
            "self",
            &"a".repeat(65),
        ] {
            assert!(check_name(bad).is_err(), "{bad:?}");
            assert!(render(bad, TEMPLATE, None).is_err(), "{bad:?}");
        }
        for good in ["a", "demo-check", "cp-007", &"a".repeat(64)] {
            assert!(check_name(good).is_ok(), "{good:?}");
        }
        assert_eq!(
            render("demo", "c-worker", None).unwrap_err().kind,
            ErrorKind::UnsupportedFeature
        );
        assert_eq!(
            check_name("9x").unwrap_err().kind,
            ErrorKind::InvalidArgument
        );
    }

    #[test]
    fn sdk_version_constant_follows_the_sdk_crate() {
        let sdk = include_str!("../../../crates/nv-stx-plugin-sdk/Cargo.toml");
        let line = sdk
            .lines()
            .find(|l| l.trim_start().starts_with("version"))
            .unwrap();
        let v = line.split('"').nth(1).unwrap();
        assert_eq!(v, SDK_VERSION, "bump scaffold::SDK_VERSION with the SDK");
    }

    #[test]
    fn write_project_is_all_or_nothing() {
        let dir = std::env::temp_dir().join(format!("nvstx-new-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let files = render("demo-check", TEMPLATE, None).unwrap();
        let out = write_project(&dir, "demo-check", &files, |_| Ok(())).unwrap();
        assert_eq!(
            std::fs::read(out.join("config.schema.json")).unwrap(),
            CONFIGLESS_SCHEMA
        );
        assert!(out.join("src/main.rs").is_file());
        // an existing target is refused, and nothing else appears
        let exists = write_project(&dir, "demo-check", &files, |_| Ok(())).unwrap_err();
        assert!(exists.detail.contains("already exists"));
        assert_eq!(exists.kind, ErrorKind::AlreadyExists);
        // a failing write (a file path that is a directory) leaves no target and no temporary directory
        let bad = vec![
            (PathBuf::from("x"), b"1".to_vec()),
            (PathBuf::from("x/y"), b"2".to_vec()),
        ];
        assert!(write_project(&dir, "other", &bad, |_| Ok(())).is_err());
        // a failing lockfile step (before the rename) also leaves nothing
        assert!(
            write_project(&dir, "third", &files, |_| Err(Failure::internal(
                "lock refused"
            )))
            .is_err()
        );
        // a missing parent directory is NotFound (exit 5), not an internal fault
        let missing = write_project(&dir.join("no-such-dir"), "fourth", &files, |_| Ok(()));
        assert_eq!(missing.unwrap_err().kind, ErrorKind::NotFound);
        let left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(left, ["demo-check"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The first packages of the real plugins/Cargo.lock (lockfile v4), plus a path package.
    const LOCK: &str = "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\n\
version = 4\n\n[[package]]\nname = \"anyhow\"\nversion = \"1.0.104\"\n\
source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
checksum = \"aa00000000000000000000000000000000000000000000000000000000000001\"\n\n[[package]]\nname = \"bytes\"\n\
version = \"1.12.1\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
checksum = \"bb00000000000000000000000000000000000000000000000000000000000002\"\n\n[[package]]\n\
name = \"nv-stx-plugin-sdk\"\nversion = \"0.1.0\"\ndependencies = [\n \"bytes\",\n]\n";

    #[test]
    fn parse_lock_reads_v4_and_refuses_other_shapes() {
        let p = parse_lock(LOCK).unwrap();
        assert_eq!(p.len(), 3);
        assert_eq!(
            (p[1].name.as_str(), p[1].version.as_str()),
            ("bytes", "1.12.1")
        );
        assert!(p[2].source.is_none() && p[2].checksum.is_none());
        // the real committed lockfiles parse too
        for f in ["/../../plugins/Cargo.lock", "/../../Cargo.lock"] {
            let text =
                std::fs::read_to_string(format!("{}{f}", env!("CARGO_MANIFEST_DIR"))).unwrap();
            assert!(parse_lock(&text).unwrap().len() > 3, "{f}");
        }
        for bad in [
            "",
            "version = 3\n[[package]]\nname = \"a\"\nversion = \"1\"\n",
            &LOCK.replace(
                "dependencies = [\n \"bytes\",\n]\n",
                "dependencies = [\n \"bytes\",\n",
            ),
            &LOCK.replace("version = \"1.12.1\"", "version = 1"),
            &format!("{LOCK}[patch]\n"),
            &LOCK.replace("name = \"bytes\"\n", ""),
        ] {
            assert!(parse_lock(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn check_lock_requires_root_versions_and_checksums() {
        let root = parse_lock(LOCK).unwrap();
        let mut new = parse_lock(LOCK).unwrap();
        new.push(LockPkg {
            name: "demo-check".into(),
            version: "0.1.0".into(),
            source: None,
            checksum: None,
        });
        assert!(check_lock(&new, &root, "demo-check").is_ok());
        let mut v = new.clone();
        v[1].version = "1.12.2".into();
        assert!(
            check_lock(&v, &root, "demo-check")
                .unwrap_err()
                .contains("not in the root lock")
        );
        let mut c = new.clone();
        c[0].checksum = Some("cc".repeat(32));
        assert!(
            check_lock(&c, &root, "demo-check")
                .unwrap_err()
                .contains("checksum")
        );
        let mut extra = new.clone();
        extra.push(LockPkg {
            name: "evil".into(),
            version: "0.1.0".into(),
            source: None,
            checksum: None,
        });
        assert!(
            check_lock(&extra, &root, "demo-check")
                .unwrap_err()
                .contains("path package")
        );
    }

    fn fake_tree(root_manifest: Option<&str>, lock: bool, sdk_name: &str) -> PathBuf {
        let t = std::env::temp_dir().join(format!(
            "nvstx-sdkpath-{}-{}",
            std::process::id(),
            rand_suffix()
        ));
        let sdk = t.join("crates/nv-stx-plugin-sdk");
        std::fs::create_dir_all(&sdk).unwrap();
        std::fs::write(
            sdk.join("Cargo.toml"),
            format!("[package]\nname = \"{sdk_name}\"\nversion = \"{SDK_VERSION}\"\n"),
        )
        .unwrap();
        if let Some(m) = root_manifest {
            std::fs::write(t.join("Cargo.toml"), m).unwrap();
        }
        if lock {
            std::fs::write(t.join("Cargo.lock"), LOCK).unwrap();
        }
        t
    }

    /// A per-process counter: each fake tree gets its own directory without reading the clock.
    fn rand_suffix() -> u32 {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    #[test]
    fn sdk_path_check_fails_closed_on_each_missing_piece() {
        let ws = "[workspace]\nmembers = [\n  \"crates/nv-stx-plugin-sdk\",\n]\n";
        // PRESERVE: the real repo layout, and a complete fake tree
        let real = SdkPath::check(Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../crates/nv-stx-plugin-sdk"
        )))
        .unwrap();
        assert!(real.root_lock.ends_with("Cargo.lock") && real.root_lock.is_file());
        let ok = fake_tree(Some(ws), true, "nv-stx-plugin-sdk");
        assert!(SdkPath::check(&ok.join("crates/nv-stx-plugin-sdk")).is_ok());
        // DENY: each missing piece
        for (what, t) in [
            (
                "no root manifest",
                fake_tree(None, true, "nv-stx-plugin-sdk"),
            ),
            (
                "no [workspace]",
                fake_tree(Some("[package]\nname = \"x\"\n"), true, "nv-stx-plugin-sdk"),
            ),
            (
                "SDK not listed",
                fake_tree(
                    Some("[workspace]\nmembers = []\n"),
                    true,
                    "nv-stx-plugin-sdk",
                ),
            ),
            (
                "no Cargo.lock",
                fake_tree(Some(ws), false, "nv-stx-plugin-sdk"),
            ),
            ("another crate", fake_tree(Some(ws), true, "serde")),
        ] {
            assert!(
                SdkPath::check(&t.join("crates/nv-stx-plugin-sdk")).is_err(),
                "{what}"
            );
            std::fs::remove_dir_all(&t).unwrap();
        }
        assert_eq!(
            SdkPath::check(Path::new("/nonexistent/nv-stx-plugin-sdk"))
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );
        std::fs::remove_dir_all(&ok).unwrap();
    }

    #[test]
    fn a_lockfile_cargo_cannot_produce_offline_is_dependency_unavailable() {
        // WP-D1-06 task 8: cargo, the toolchain or the offline cache failing is exit 10, never usage or success.
        // A dependency no offline cache holds makes `cargo generate-lockfile --offline` fail without the network.
        let dir = std::env::temp_dir().join(format!("nvstx-lock-unavail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n\
             nvstx-no-such-crate-in-any-cache = \"=9.9.9\"\n",
        )
        .unwrap();
        std::fs::write(dir.join("src/main.rs"), "fn main() {}\n").unwrap();
        let sdk = SdkPath {
            dir: dir.clone(),
            root_lock: dir.join("unused.lock"),
        };
        let err = lock_project(&dir, "probe", &sdk).unwrap_err();
        assert_eq!(err.kind, ErrorKind::DependencyUnavailable, "{err}");
        assert!(err.detail.contains("--offline failed"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn render_takes_the_path_form_only_with_an_sdk_path() {
        let sdk = SdkPath {
            dir: PathBuf::from("/r/crates/nv-stx-plugin-sdk"),
            root_lock: PathBuf::from("/r/Cargo.lock"),
        };
        let with = render("demo-check", TEMPLATE, Some(&sdk)).unwrap();
        let cargo = file(&with, "Cargo.toml");
        assert!(cargo.contains(&format!(
            "nv-stx-plugin-sdk = {{ path = \"/r/crates/nv-stx-plugin-sdk\", version = \"={SDK_VERSION}\" }}"
        )));
        let without = render("demo-check", TEMPLATE, None).unwrap();
        assert!(
            file(&without, "Cargo.toml")
                .contains(&format!("nv-stx-plugin-sdk = \"={SDK_VERSION}\""))
        );
        // only Cargo.toml differs
        assert_eq!(with[1..], without[1..]);
    }

    /// WP-D2-01 task 2: `add_member` appends exactly one member in both list forms and keeps every other byte;
    /// a list it cannot extend exactly, or a name already listed, is refused.
    #[test]
    fn add_member_appends_one_member_or_refuses() {
        // the plugins/ shape: multi-line, trailing comma, a comment above
        let plugins = "# c\n[workspace]\nresolver = \"3\"\nmembers = [\n  \"a\", \"b\",\n  \"c\",   # note\n]\n\n[x]\ny = 1\n";
        let got = add_member(plugins, "probe").unwrap();
        assert_eq!(
            got,
            "# c\n[workspace]\nresolver = \"3\"\nmembers = [\n  \"a\", \"b\",\n  \"c\",   # note\n  \"probe\",\n]\n\n[x]\ny = 1\n"
        );
        // multi-line without a trailing comma, and an empty list
        assert_eq!(
            add_member("[workspace]\nmembers = [\n  \"a\"\n]\n", "p").unwrap(),
            "[workspace]\nmembers = [\n  \"a\",\n  \"p\",\n]\n"
        );
        assert_eq!(
            add_member("[workspace]\nmembers = [\n]\n", "p").unwrap(),
            "[workspace]\nmembers = [\n  \"p\",\n]\n"
        );
        // single line, empty or not
        assert_eq!(
            add_member("[workspace]\nmembers = [\"a\"]\n", "p").unwrap(),
            "[workspace]\nmembers = [\"a\", \"p\"]\n"
        );
        assert_eq!(
            add_member("[workspace]\nmembers = []\n", "p").unwrap(),
            "[workspace]\nmembers = [\"p\"]\n"
        );
        // DENY: already a member, no members list, a list the textual edit would break
        assert!(add_member("[workspace]\nmembers = [\"p/\"]\n", "p").is_err());
        assert!(add_member("[workspace]\nresolver = \"3\"\n", "p").is_err());
        assert!(add_member("[workspace]\nmembers = [\n  \"a\" # no comma\n]\n", "p").is_err());
    }

    /// A member's files: no toolchain pin, no `[profile.release]`, the SDK by a path relative to the project.
    #[test]
    fn a_member_render_drops_the_pin_and_profile_and_takes_a_relative_sdk_path() {
        assert_eq!(
            relative(
                Path::new("/r/plugins/probe"),
                Path::new("/r/crates/nv-stx-plugin-sdk")
            ),
            PathBuf::from("../../crates/nv-stx-plugin-sdk")
        );
        let sdk = SdkPath {
            dir: PathBuf::from("/r/crates/nv-stx-plugin-sdk"),
            root_lock: PathBuf::from("/r/Cargo.lock"),
        };
        let standalone = render("probe", TEMPLATE, Some(&sdk)).unwrap();
        let member = as_member(
            standalone.clone(),
            Path::new("/r/plugins/probe"),
            &sdk,
            Inherit::default(),
        )
        .unwrap();
        let names: Vec<_> = member
            .iter()
            .map(|(p, _)| p.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            [
                "Cargo.toml",
                "src/main.rs",
                "nv-stx-plugin.toml",
                "config.schema.json"
            ]
        );
        let cargo = file(&member, "Cargo.toml");
        assert!(cargo.contains(&format!(
            "nv-stx-plugin-sdk = {{ path = \"../../crates/nv-stx-plugin-sdk\", version = \"={SDK_VERSION}\" }}"
        )));
        assert!(
            !cargo.contains("[profile") && !cargo.contains("/r/crates"),
            "{cargo}"
        );
        assert!(file(&standalone, "Cargo.toml").contains("[profile.release]"));
        // the rest is the standalone render, byte for byte
        for f in ["src/main.rs", "nv-stx-plugin.toml", "config.schema.json"] {
            assert_eq!(file(&member, f), file(&standalone, f));
        }
    }

    /// A member of the checkout's own `plugins/` takes the workspace's edition, rust-version and lints and carries
    /// the first-party crate metadata. The oracle is the checked-in `plugins/cp-007-validator/Cargo.toml`, a member
    /// `xtask check-seams` and `check-layers` pass on every train run: the generated metadata equals its block
    /// without `cp`, and the inherited keys have its exact shape.
    #[test]
    fn a_first_party_member_inherits_the_workspace_and_carries_the_crate_metadata() {
        let sdk = SdkPath {
            dir: PathBuf::from("/r/crates/nv-stx-plugin-sdk"),
            root_lock: PathBuf::from("/r/Cargo.lock"),
        };
        let all = Inherit {
            edition: true,
            rust_version: true,
            lints: true,
            first_party: true,
        };
        let member = as_member(
            render("probe", TEMPLATE, Some(&sdk)).unwrap(),
            Path::new("/r/plugins/probe"),
            &sdk,
            all,
        )
        .unwrap();
        let ours: toml::Value = toml::from_str(file(&member, "Cargo.toml")).unwrap();
        let cp007: toml::Value =
            toml::from_str(include_str!("../../../plugins/cp-007-validator/Cargo.toml")).unwrap();
        let mut want = cp007["package"]["metadata"]["nv-stx"].clone();
        want.as_table_mut().unwrap().remove("cp");
        assert_eq!(ours["package"]["metadata"]["nv-stx"], want);
        for k in ["edition", "rust-version"] {
            assert_eq!(ours["package"][k], cp007["package"][k], "{k}");
        }
        assert_eq!(ours["lints"], cp007["lints"]);
        assert_eq!(ours["package"]["name"].as_str(), Some("probe"));
        assert!(
            ours["dependencies"]["nv-stx-plugin-sdk"]["path"].as_str()
                == Some("../../crates/nv-stx-plugin-sdk")
        );
        // the metadata only in the checkout's own plugins/; each inheritance only where the workspace defines it
        let sdk_dir = std::env::temp_dir().join(format!("nvstx-inherit-{}", rand_suffix()));
        let ws = sdk_dir.join("plugins");
        std::fs::create_dir_all(&ws).unwrap();
        let other = SdkPath {
            dir: sdk_dir.join("crates/nv-stx-plugin-sdk"),
            root_lock: sdk_dir.join("Cargo.lock"),
        };
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = []\n[workspace.package]\nedition = \"2024\"\n[workspace.lints.rust]\nunsafe_code = \"forbid\"\n",
        )
        .unwrap();
        let got = Inherit::of(&ws, &other).unwrap();
        assert_eq!(
            got,
            Inherit {
                edition: true,
                rust_version: false,
                lints: true,
                first_party: true
            }
        );
        let elsewhere = SdkPath {
            dir: PathBuf::from("/elsewhere/crates/nv-stx-plugin-sdk"),
            root_lock: PathBuf::from("/elsewhere/Cargo.lock"),
        };
        assert!(!Inherit::of(&ws, &elsewhere).unwrap().first_party);
        let plain = as_member(
            render("probe", TEMPLATE, Some(&sdk)).unwrap(),
            Path::new("/r/plugins/probe"),
            &sdk,
            Inherit {
                first_party: false,
                rust_version: false,
                ..all
            },
        )
        .unwrap();
        let plain: toml::Value = toml::from_str(file(&plain, "Cargo.toml")).unwrap();
        assert!(plain["package"].get("metadata").is_none());
        assert_eq!(plain["package"]["rust-version"].as_str(), Some("1.98"));
        std::fs::remove_dir_all(&sdk_dir).unwrap();
    }
}
