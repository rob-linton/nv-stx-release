//! S2.19 slice C19: the `-ssm` twins of the console's three password inputs, `console administrators create
//! --password-ssm <name>` and `console me login-credentials set --current-password-ssm <name>` / `--new-password-ssm
//! <name>`, through the console harness of [`super`] and a fake `ssm_helper` script (as `secrets/tests.rs` and the
//! `login --password-ssm` tests use one). Key handling, so each input has its ALLOW half (the helper's value reaches
//! the request body, and nowhere else: not the helper's argv or environment, stdout, stderr or the agent envelope) and
//! its DENY halves (no `ssm_helper`, a failing helper, and both sources given: each exit 2 with nothing sent). Every
//! value here is an obvious fake.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::{Fixture, cli, no_connection, serve_script, write_config, xdg};
use crate::remote::EXIT_USAGE;

const ADMIN_PW: &str = "fake admin \"first\" password 01";
const CURRENT: &str = "fake current password, long 02";
const NEW: &str = "fake brand-new password, long 03";
const CREATED: &str = r#"{"principal_id":"pr_00000000000000000000000001","login":"ops-2","role":"console.read-only","must_change":true}"#;

const P_ADMIN: &str = "/nottracked/lab/console-admin-pw";
const P_CURRENT: &str = "/nottracked/lab/console-current-pw";
const P_NEW: &str = "/nottracked/lab/console-new-pw";
const P_MISSING: &str = "/nottracked/lab/no-such-parameter";

/// An executable `<d>/ssm-helper.sh` standing in for the operator host's `ssm-secrets.py`: it answers `get <name> --out
/// -` for the three parameters above with their values, appends its argv to `<d>/helper.argv` and its whole
/// environment to `<d>/helper.env`, and exits 3 for anything else.
fn helper(d: &Path) -> PathBuf {
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{argv}'\nenv >> '{env}'\n\
         [ \"$1\" = get ] && [ \"$3\" = --out ] && [ \"$4\" = - ] || exit 3\n\
         case \"$2\" in\n\
         {P_ADMIN}) printf '%s\\n' '{ADMIN_PW}' ;;\n\
         {P_CURRENT}) printf '%s\\n' '{CURRENT}' ;;\n\
         {P_NEW}) printf '%s\\n' '{NEW}' ;;\n\
         *) exit 3 ;;\nesac\n",
        argv = d.join("helper.argv").display(),
        env = d.join("helper.env").display(),
    );
    let p = d.join("ssm-helper.sh");
    std::fs::write(&p, script).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
    p
}

/// The profile `admin` (whose token the fixture wrote): the fixture's console, its pin and the fake helper.
fn profile(f: &Fixture) -> PathBuf {
    let h = helper(&f.d);
    write_config(
        &f.d,
        &format!(
            "version = 1\n\n[profiles.admin]\nauthority = \"console\"\nendpoint = \"{}\"\npin = \"{}\"\nssm_helper = \
             \"{}\"\n",
            f.ep,
            crate::console::pin_text(&f.pin),
            h.display()
        ),
    );
    h
}

/// `verb` under the profile `admin`, with `--output <output>`; `agent` runs the whole CLI (`crate::run_cli`), whose
/// envelope is `main`'s.
fn call(f: &Fixture, output: &str, verb: &[&str]) -> (u8, String, String) {
    let mut a = vec!["--profile", "admin", "--output", output];
    a.extend(verb);
    if output != "agent" {
        return cli(&a, &xdg(&f.d));
    }
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::run_cli(Some(&a), &xdg(&f.d), &mut out, &mut err);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

fn admin_create<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    let mut w = vec![
        "console",
        "administrators",
        "create",
        "ops-2",
        "--role",
        "console.read-only",
    ];
    w.extend_from_slice(extra);
    w
}

fn set<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    let mut w = vec!["console", "me", "login-credentials", "set"];
    w.extend_from_slice(extra);
    w
}

/// A 0600 file `name` under `d` holding `text`.
fn secret(d: &Path, name: &str, text: &str) -> String {
    let p = d.join(name);
    std::fs::write(&p, text).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    p.to_str().unwrap().to_owned()
}

fn body_of(got: &[u8]) -> serde_json::Value {
    let text = String::from_utf8(got.to_vec()).unwrap();
    let (_, body) = text.split_once("\r\n\r\n").unwrap();
    serde_json::from_str(body).unwrap()
}

/// None of the three values is in any of `texts`.
fn absent(texts: &[&str]) {
    for t in texts {
        for v in [
            ADMIN_PW,
            CURRENT,
            NEW,
            "fake admin",
            "fake current",
            "fake brand",
        ] {
            assert!(!t.contains(v), "a password leaked: {t}");
        }
    }
}

/// The helper's argv and environment so far: never a value, each argv `get <name> --out -`.
fn helper_saw(f: &Fixture, names: &[&str]) {
    let argv = std::fs::read_to_string(f.d.join("helper.argv")).unwrap();
    let want: String = names
        .iter()
        .map(|n| format!("get\n{n}\n--out\n-\n"))
        .collect();
    assert_eq!(argv, want);
    let env = std::fs::read_to_string(f.d.join("helper.env")).unwrap();
    absent(&[&argv, &env]);
}

/// ALLOW (`--password-ssm` on `console administrators create`): the helper's value (one trailing newline stripped) is
/// the request body's `password`, under table and agent output alike; it is on neither the helper's argv nor its
/// environment, nor stdout, stderr, the request head or the agent envelope.
#[test]
fn administrators_create_password_ssm_reaches_the_body_only() {
    let f = Fixture::new("ssm-admin-allow");
    profile(&f);
    for output in ["table", "agent"] {
        let _ = std::fs::remove_file(f.d.join("helper.argv"));
        let got = serve_script(&f.l, &f.cfg, vec![(201, CREATED)]);
        let (code, out, err) = call(&f, output, &admin_create(&["--password-ssm", P_ADMIN]));
        assert_eq!(code, 0, "{output}: {err}");
        let got = got.recv().unwrap();
        let head = String::from_utf8_lossy(&got)
            .split("\r\n\r\n")
            .next()
            .unwrap()
            .to_owned();
        assert!(
            head.starts_with("POST /v1/system/console-administrators HTTP/1.1\r\n"),
            "{head}"
        );
        assert_eq!(
            body_of(&got),
            serde_json::json!({"login": "ops-2", "password": ADMIN_PW, "role": "console.read-only"})
        );
        absent(&[&out, &err, &head]);
        helper_saw(&f, &[P_ADMIN]);
        if output == "agent" {
            assert!(out.contains("nv-stxctl.v1"), "not an envelope: {out}");
        }
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW (`--current-password-ssm` and `--new-password-ssm`): each helper value is its body member, with both from
/// the helper and with one from the helper beside the other from a file; neither reaches the helper's argv or
/// environment, stdout, stderr or the agent envelope.
#[test]
fn login_credentials_set_password_ssm_twins_reach_the_body_only() {
    let f = Fixture::new("ssm-me-allow");
    profile(&f);
    let cur_file = secret(&f.d, "cur", &format!("{CURRENT}\n"));
    let new_file = secret(&f.d, "new", NEW);
    let cases: [(Vec<&str>, &[&str]); 3] = [
        (
            set(&[
                "--current-password-ssm",
                P_CURRENT,
                "--new-password-ssm",
                P_NEW,
            ]),
            &[P_CURRENT, P_NEW],
        ),
        (
            {
                let mut w = set(&["--current-password-ssm", P_CURRENT]);
                w.extend(["--new-password-file", new_file.as_str()]);
                w
            },
            &[P_CURRENT],
        ),
        (
            {
                let mut w = set(&["--new-password-ssm", P_NEW]);
                w.extend(["--current-password-file", cur_file.as_str()]);
                w
            },
            &[P_NEW],
        ),
    ];
    for (verb, names) in &cases {
        for output in ["table", "agent"] {
            let _ = std::fs::remove_file(f.d.join("helper.argv"));
            let got = serve_script(&f.l, &f.cfg, vec![(204, "")]);
            let (code, out, err) = call(&f, output, verb);
            assert_eq!(code, 0, "{verb:?} {output}: {err}");
            let got = got.recv().unwrap();
            assert_eq!(
                body_of(&got),
                serde_json::json!({"current_password": CURRENT, "new_password": NEW}),
                "{verb:?}"
            );
            let text = String::from_utf8_lossy(&got).into_owned();
            let head = text.split("\r\n\r\n").next().unwrap();
            assert!(
                head.starts_with("POST /v1/me/login-credentials HTTP/1.1\r\n"),
                "{head}"
            );
            absent(&[&out, &err, head]);
            helper_saw(&f, names);
        }
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY, for each of the three inputs: no `ssm_helper` (no profile, the explicit endpoint and pin: as on the card), a
/// helper that fails for the parameter, and the file flag beside its `-ssm` twin. Each exits 2 before any connection,
/// prints nothing on stdout, names the helper or the parameter, and never shows a value.
#[test]
fn each_password_ssm_twin_refuses_no_helper_a_failing_helper_and_two_sources() {
    let f = Fixture::new("ssm-deny");
    let file = secret(&f.d, "pw", &format!("{CURRENT}\n"));
    let other = secret(&f.d, "pw2", NEW);
    let f_s = file.as_str();
    let o_s = other.as_str();
    // the three inputs, each with its flag, the other inputs it needs (from files), and its file twin
    let inputs: [(&str, &str, Vec<&str>); 3] = [
        ("--password-ssm", "--password-file", admin_create(&[])),
        (
            "--current-password-ssm",
            "--current-password-file",
            set(&["--new-password-file"])
                .into_iter()
                .chain([o_s])
                .collect(),
        ),
        (
            "--new-password-ssm",
            "--new-password-file",
            set(&["--current-password-file"])
                .into_iter()
                .chain([o_s])
                .collect(),
        ),
    ];
    for (ssm, file_flag, base) in inputs.iter().map(|(a, b, c)| (*a, *b, c)) {
        fn joined<'a>(base: &[&'a str], extra: &[&'a str]) -> Vec<&'a str> {
            let mut w = base.to_vec();
            w.extend_from_slice(extra);
            w
        }
        // no helper: no profile, so no ssm_helper (the card's case)
        let (code, out, err) = f.call(&f.pin, &joined(base, &[ssm, P_ADMIN]));
        assert_eq!(code, EXIT_USAGE, "{ssm}: {err}");
        assert!(out.is_empty(), "{ssm}: {out}");
        assert!(
            err.contains(&format!("{ssm} needs the profile's ssm_helper")),
            "{ssm}: {err}"
        );
        assert!(no_connection(&f.l), "{ssm}: connected without a helper");
        // both sources, with and without a helper
        let (code, out, err) = f.call(&f.pin, &joined(base, &[ssm, P_ADMIN, file_flag, f_s]));
        assert_eq!(code, EXIT_USAGE, "{ssm}: {err}");
        assert!(
            out.is_empty() && err.contains("not both"),
            "{ssm}: {out} {err}"
        );
        assert!(no_connection(&f.l), "{ssm}: connected with two sources");
        profile(&f);
        let (code, out, err) = call(&f, "table", &joined(base, &[file_flag, f_s, ssm, P_ADMIN]));
        assert_eq!(code, EXIT_USAGE, "{ssm}: {err}");
        assert!(
            out.is_empty() && err.contains("not both"),
            "{ssm}: {out} {err}"
        );
        assert!(no_connection(&f.l), "{ssm}: connected with two sources");
        // a helper that fails for the parameter: named, never a value, nothing sent (agent output: nothing on stdout
        // but the refusal envelope, which carries no value either)
        for output in ["table", "agent"] {
            let (code, out, err) = call(&f, output, &joined(base, &[ssm, P_MISSING]));
            assert_eq!(code, EXIT_USAGE, "{ssm} {output}: {err}");
            assert!(
                format!("{out}{err}").contains(&format!("SSM parameter {P_MISSING}")),
                "{ssm} {output}: {out} {err}"
            );
            if output == "table" {
                assert!(out.is_empty(), "{ssm}: {out}");
            }
            absent(&[&out, &err]);
            assert!(
                no_connection(&f.l),
                "{ssm}: connected after a helper failure"
            );
        }
        std::fs::remove_dir_all(f.d.join("config")).unwrap();
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: the twins on another verb are refused before any connection (exit 2): `--password-ssm` on `set-role` and on
/// `console me`, the `me` twins on `console administrators create`.
#[test]
fn the_ssm_twins_belong_to_their_verbs_only() {
    let f = Fixture::new("ssm-own");
    profile(&f);
    for verb in [
        vec![
            "console",
            "administrators",
            "set-role",
            "pr_00000000000000000000000001",
            "console.admin",
            "--password-ssm",
            P_ADMIN,
        ],
        set(&[
            "--password-ssm",
            P_ADMIN,
            "--new-password-ssm",
            P_NEW,
            "--current-password-ssm",
            P_CURRENT,
        ]),
        admin_create(&["--password-ssm", P_ADMIN, "--new-password-ssm", P_NEW]),
        vec!["console", "me", "show", "--current-password-ssm", P_CURRENT],
        vec!["console", "metrics", "--new-password-ssm", P_NEW],
    ] {
        let (code, out, err) = call(&f, "table", &verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}: {out}");
        assert!(no_connection(&f.l), "{verb:?} connected");
        absent(&[&out, &err]);
    }
    // nothing ran the helper for a refused verb
    assert!(!f.d.join("helper.argv").exists());
    let _ = std::fs::remove_dir_all(&f.d);
}
