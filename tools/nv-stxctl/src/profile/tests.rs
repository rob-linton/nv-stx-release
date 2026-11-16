//! Profiles (S7-R1..R7): the file parser, selection, the token file, authority, local verbs and the profile verbs.
//! The environment is injected (never `std::env`), and the card is `remote::tests::card`, SEAM-13's real chain.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::Permissions;
use std::io::Read as _;
use std::net::TcpListener;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::*;
use crate::remote::tests::card;
use crate::remote::{Command, EXIT_USAGE, load_token};

static N: AtomicU32 = AtomicU32::new(0);

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "nvstxctl-profile-{}-{tag}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// An environment holding only `XDG_CONFIG_HOME=<d>/config` and `XDG_STATE_HOME=<d>/state`.
fn xdg(d: &Path) -> impl Fn(&str) -> Option<OsString> + use<> {
    let (c, s) = (d.join("config"), d.join("state"));
    move |k| match k {
        "XDG_CONFIG_HOME" => Some(c.clone().into_os_string()),
        "XDG_STATE_HOME" => Some(s.clone().into_os_string()),
        _ => None,
    }
}

fn write_config(d: &Path, text: &str) {
    let dir = d.join("config/nv-stxctl");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("config.toml"), text).unwrap();
}

/// `<d>/state/nv-stxctl/<name>.token` holding `nvx1a_secretvalue`, of `mode`.
fn write_token(d: &Path, name: &str, mode: u32) -> PathBuf {
    let dir = d.join("state/nv-stxctl");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(format!("{name}.token"));
    std::fs::write(&p, "nvx1a_secretvalue\n").unwrap();
    std::fs::set_permissions(&p, Permissions::from_mode(mode)).unwrap();
    p
}

/// What `main` does with argv outside the local verbs.
fn cli(argv: &[&str], env: Env<'_>, out: &mut Vec<u8>, err: &mut Vec<u8>) -> u8 {
    match parse(argv, env) {
        Ok(i) => run(&i, &remote::process_owns, out, err),
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            EXIT_USAGE
        }
    }
}

const TWO: &str = r#"version = 1
default_profile = "lab"

[profiles.lab]
authority = "node"
endpoint = "https://10.0.0.5:7443"
ca_file = "/etc/nv-stx/lab-mk.pem"
output = "json"

[profiles.console-1]
authority = "console"
endpoint = "https://console.example"
pin = "sha256:abababababababababababababababababababababababababababababababab"
"#;

/// ALLOW (S7-R1): a valid file with two profiles and a default parses to exactly its values; `version = 1` alone is an
/// empty configuration.
#[test]
fn a_valid_file_with_two_profiles_parses() {
    let c = parse_config(TWO).unwrap();
    assert_eq!(c.default_profile.as_deref(), Some("lab"));
    assert_eq!(c.profiles.len(), 2);
    assert_eq!(
        c.profiles.get("lab"),
        Some(&Profile {
            authority: Authority::Node,
            endpoint: "https://10.0.0.5:7443".into(),
            ca_file: Some("/etc/nv-stx/lab-mk.pem".into()),
            pin: None,
            output: Some(Output::Json),
            ssm_helper: None,
        })
    );
    assert_eq!(
        c.profiles.get("console-1"),
        Some(&Profile {
            authority: Authority::Console,
            endpoint: "https://console.example".into(),
            ca_file: None,
            pin: Some([0xab; 32]),
            output: None,
            ssm_helper: None,
        })
    );
    assert_eq!(parse_config("version = 1\n").unwrap(), Config::default());
}

const P: &str =
    "[profiles.lab]\nauthority = \"node\"\nendpoint = \"https://h:1\"\nca_file = \"/c.pem\"\n";

/// DENY (S7-R1): each refusal names the key, never the value (the value is checked absent from the message).
#[test]
fn a_bad_file_is_refused_naming_the_key_never_the_value() {
    let long = "a".repeat(33);
    let cases: Vec<(String, &str, &str)> = vec![
        (format!("version = 1\ncolour = \"blue-value\"\n{P}"), "unknown key `colour`", "blue-value"),
        (format!("version = 1\n{P}colour = \"blue-value\"\n"), "unknown member `colour` in [profiles.lab]", "blue-value"),
        (
            "version = 1\n[profiles.lab]\nauthority = \"galaxy-value\"\nendpoint = \"https://h:1\"\n".to_owned(),
            "profiles.lab.authority must be node, console or cluster",
            "galaxy-value",
        ),
        (format!("version = 1\n{}", P.replace("lab", "Lab")), "profiles.Lab is not a profile name", "/c.pem"),
        (format!("version = 1\n{}", P.replace("lab", "_lab")), "profiles._lab is not a profile name", "/c.pem"),
        (format!("version = 1\n{}", P.replace("lab", &long)), "is not a profile name", "/c.pem"),
        (
            format!("version = 1\n{}", P.replace("https://h:1", "http://h-value:1")),
            "profiles.lab.endpoint must be an https URL",
            "h-value",
        ),
        (format!("version = 1\ntoken = \"nvx1a_secretvalue\"\n{P}"), "token is refused", "secretvalue"),
        (format!("version = 1\nsecret = \"secretvalue\"\n{P}"), "secret is refused", "secretvalue"),
        (format!("version = 1\n{P}token_file = \"/secretvalue\"\n"), "profiles.lab.token_file is refused", "secretvalue"),
        (format!("version = 1\n{P}password = \"secretvalue\"\n"), "profiles.lab.password is refused", "secretvalue"),
        (format!("version = 2\n{P}"), "version is not supported", "/c.pem"),
        (format!("version = \"1\"\n{P}"), "version is not supported", "/c.pem"),
        (P.to_owned(), "version is required", "/c.pem"),
        (format!("version = 1\n{P}{P}"), "not valid TOML at line", "/c.pem"),
        (format!("version = 1\ndefault_profile = \"other\"\n{P}"), "default_profile names no", "other"),
        (format!("version = 1\ndefault_profile = \"Bad-value\"\n{P}"), "default_profile must be a profile name", "Bad-value"),
        (
            "version = 1\n[profiles.lab]\nauthority = \"node\"\nendpoint = \"https://h:1\"\n".to_owned(),
            "profiles.lab.ca_file is required for authority node",
            "https://h:1",
        ),
        // S2.19 slice 2: agent (the default) and raw join table and json
        (format!("version = 1\n{P}output = \"yaml-value\"\n"), "profiles.lab.output must be agent, table, json or raw", "yaml-value"),
        // S2.19 slice 2 (D3): the SSM helper is an absolute path, so it never depends on the working directory
        (
            format!("version = 1\n{P}ssm_helper = \"bin/ssm-value.py\"\n"),
            "profiles.lab.ssm_helper must be an absolute path",
            "ssm-value",
        ),
        // S7-R1 as amended (review MED-2): the trust anchor never depends on the working directory
        (
            format!("version = 1\n{}", P.replace("/c.pem", "mgmt-ca-value.pem")),
            "profiles.lab.ca_file must be an absolute path",
            "mgmt-ca-value",
        ),
        (
            format!("version = 1\n{}", P.replace("/c.pem", "~/lab-value.pem")),
            "profiles.lab.ca_file must be an absolute path",
            "lab-value",
        ),
    ];
    for (text, needle, value) in cases {
        let e = parse_config(&text).unwrap_err();
        assert!(e.contains(needle), "{text}\n=> {e}");
        assert!(!e.contains(value), "{text}\n=> {e}");
    }
}

/// S7-R2: `--profile`, else `default_profile`; `--endpoint`, `--ca-file`, `--output` and `--token-file` override the
/// profile one by one; an unknown profile is refused.
#[test]
fn selection_by_flag_default_and_explicit_overrides() {
    let d = tmp("sel");
    write_config(
        &d,
        &format!(
            "{TWO}\n[profiles.other]\nauthority = \"node\"\nendpoint = \"https://10.0.0.6\"\nca_file = \"/other.pem\"\n"
        ),
    );
    let env = xdg(&d);
    let remote_of = |argv: &[&str]| match parse(argv, &env).unwrap() {
        Invocation::Remote(r) => r,
        i => panic!("{i:?}"),
    };
    let state = d.join("state/nv-stxctl");

    let r = remote_of(&["health", "show"]);
    assert_eq!(
        (
            r.host.as_str(),
            r.port,
            r.ca_file.as_path(),
            r.token_file.as_deref(),
            r.output,
            &r.command
        ),
        (
            "10.0.0.5",
            7443,
            Path::new("/etc/nv-stx/lab-mk.pem"),
            Some(state.join("lab.token").as_path()),
            Output::Json,
            &Command::HealthShow
        )
    );
    let r = remote_of(&["--profile", "other", "node", "footprint"]);
    assert_eq!(
        (
            r.host.as_str(),
            r.port,
            r.ca_file.as_path(),
            r.token_file.as_deref(),
            r.output,
            &r.command
        ),
        (
            "10.0.0.6",
            443,
            Path::new("/other.pem"),
            Some(state.join("other.token").as_path()),
            // S2.19 slice 2 (D1): a profile without `output` and no flag resolve to `agent`, the default
            Output::Agent,
            &Command::NodeFootprint
        )
    );
    // DENY (S7-R3 as amended, review MED-1): an explicit --endpoint or --ca-file retargets the command, so the
    // default profile's token is NOT sent there (as before profiles existed); the other values still fall back
    let r = remote_of(&["--endpoint", "https://h:9", "health", "show"]);
    assert_eq!(
        (
            r.host.as_str(),
            r.port,
            r.ca_file.as_path(),
            r.output,
            r.token_file.as_deref()
        ),
        (
            "h",
            9,
            Path::new("/etc/nv-stx/lab-mk.pem"),
            Output::Json,
            None
        )
    );
    let r = remote_of(&["--ca-file", "/x.pem", "health", "show"]);
    assert_eq!(
        (
            r.host.as_str(),
            r.ca_file.as_path(),
            r.token_file.as_deref()
        ),
        ("10.0.0.5", Path::new("/x.pem"), None)
    );
    let r = remote_of(&[
        "--endpoint",
        "https://other:9",
        "--ca-file",
        "/b.pem",
        "--profile",
        "other",
        "health",
        "show",
    ]);
    assert_eq!(
        (r.host.as_str(), r.token_file.as_deref()),
        ("other", None),
        "a named profile's token is not sent to another target either"
    );
    // ALLOW: a retargeted command still sends the token its caller names explicitly
    let r = remote_of(&[
        "--endpoint",
        "https://h:9",
        "--token-file",
        "/t",
        "health",
        "show",
    ]);
    assert_eq!(
        (r.host.as_str(), r.token_file.as_deref()),
        ("h", Some(Path::new("/t")))
    );
    let r = remote_of(&["health", "show", "--output", "table"]);
    assert_eq!((r.output, r.host.as_str()), (Output::Table, "10.0.0.5"));
    let r = remote_of(&["--token-file", "/t", "--profile", "other", "health", "show"]);
    assert_eq!(
        (r.token_file.as_deref(), r.host.as_str()),
        (Some(Path::new("/t")), "10.0.0.6")
    );
    // an option's value is never read as a word: `--file profile` stays `trust update`'s file
    let r = remote_of(&[
        "trust",
        "update",
        "--file",
        "profile",
        "--if-match",
        "3",
        "--idempotency-key",
        "abcdefghijklmnop",
    ]);
    assert!(matches!(r.command, Command::TrustUpdate { .. }), "{r:?}");

    let e = parse(&["--profile", "nope", "health", "show"], &env).unwrap_err();
    assert!(e.contains("unknown profile `nope`"), "{e}");
    for bad in [
        &["--profile", "lab", "--profile", "lab", "health", "show"][..],
        &["health", "show", "--profile"],
        &["--profile", "", "health", "show"],
    ] {
        assert!(parse(bad, &env).is_err(), "{bad:?}");
    }
    let _ = std::fs::remove_dir_all(d);
}

/// S7-R2: with no profile file and no `--profile`, the grammar is exactly today's (with or without an environment).
#[test]
fn no_file_and_no_profile_is_todays_grammar() {
    let d = tmp("none");
    let env = xdg(&d);
    let empty = |_: &str| -> Option<OsString> { None };
    let envs: [Env<'_>; 2] = [&env, &empty];
    let argvs: [&[&str]; 5] = [
        &[
            "--endpoint",
            "https://127.0.0.1:7443",
            "--ca-file",
            "/c.pem",
            "health",
            "show",
        ],
        &[
            "--endpoint",
            "https://127.0.0.1:7443",
            "--ca-file",
            "/c.pem",
            "--token-file",
            "/t",
            "--output",
            "json",
            "node",
            "show",
        ],
        &["--endpoint", "https://h:1", "health", "show"],
        &["health", "show"],
        &["--insecure", "health", "show"],
    ];
    for env in envs {
        for a in argvs {
            let got = parse(a, env).map(|i| match i {
                Invocation::Remote(r) => r,
                i => panic!("{i:?}"),
            });
            assert_eq!(got, remote::parse_argv(a), "{a:?}");
        }
        let e = parse(&["--profile", "lab", "health", "show"], env).unwrap_err();
        assert!(e.contains("unknown profile `lab`"), "{e}");
    }
    let _ = std::fs::remove_dir_all(d);
}

/// `--wait[=<seconds>]` through the full grammar `main` uses (WP-D1-14). ALLOW: the bare flag takes no separate value,
/// so placed before the words it never swallows one, and every placement parses as `remote::parse_argv` does. DENY:
/// `profile list --wait` and the flag at console authority are usage errors.
#[test]
fn the_wait_flag_takes_no_value_in_the_profile_grammar() {
    const OP: &str = "op_00000000000000000000000001";
    let empty = |_: &str| -> Option<OsString> { None };
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    for words in [
        &["--wait", "operations", "show", OP][..],
        &["operations", "--wait", "show", OP],
        &["operations", "show", OP, "--wait"],
        &["--wait=7", "operations", "show", OP],
    ] {
        let a = [&g[..], words].concat();
        let got = match parse(&a, &empty) {
            Ok(Invocation::Remote(r)) => r,
            other => panic!("{a:?}: {other:?}"),
        };
        assert_eq!(Ok(got.clone()), remote::parse_argv(&a), "{a:?}");
        assert_eq!(got.command, Command::OperationShow(OP.to_owned()));
        assert!(got.wait.is_some(), "{a:?}");
    }
    assert!(parse(&["profile", "list", "--wait"], &empty).is_err());
    let pin = format!("sha256:{}", "ab".repeat(32));
    let e = parse(
        &[
            "--authority",
            "console",
            "--endpoint",
            "https://h:1",
            "--pin",
            &pin,
            "--wait",
            "console",
            "devices",
            "list",
        ],
        &empty,
    )
    .unwrap_err();
    assert!(e.contains("--wait"), "{e}");
}

/// S7-R3: ALLOW a 0600 (or stricter) regular file the caller owns. DENY 0644, a symlink and another owner (through
/// the injected owner check), each naming the path and never the token.
#[test]
fn the_token_file_must_be_the_callers_0600_regular_file() {
    let d = tmp("tok");
    let me = std::fs::metadata(&d).unwrap().uid();
    let mine = move |m: &std::fs::Metadata| m.uid() == me;
    let other = move |m: &std::fs::Metadata| m.uid() == me.wrapping_add(1);
    let good = write_token(&d, "good", 0o600);
    assert_eq!(load_token(&good, &mine).unwrap(), "nvx1a_secretvalue");
    assert_eq!(
        load_token(&good, &remote::process_owns).unwrap(),
        "nvx1a_secretvalue"
    );
    assert!(load_token(&write_token(&d, "strict", 0o400), &mine).is_ok());

    let wide = write_token(&d, "wide", 0o644);
    let link = d.join("state/nv-stxctl/link.token");
    std::os::unix::fs::symlink(&good, &link).unwrap();
    let cases: [(&PathBuf, &OwnerCheck); 3] = [(&wide, &mine), (&link, &mine), (&good, &other)];
    for (bad, owned) in cases {
        let e = load_token(bad, owned).unwrap_err();
        assert!(e.contains(&bad.display().to_string()), "{e}");
        assert!(!e.contains("secretvalue"), "{e}");
    }
    let e = load_token(&good, &other).unwrap_err();
    assert!(e.contains("is not owned by the caller"), "{e}");
    let _ = std::fs::remove_dir_all(d);
}

/// Serves one connection on `l`: sends the request head back and answers `200 {"status":"pass"}`.
fn serve_once(l: TcpListener, cfg: Arc<ServerConfig>) -> std::sync::mpsc::Receiver<String> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (tcp, _) = l.accept().unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(cfg).unwrap(), tcp);
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if tls.read(&mut b).unwrap_or(0) == 0 {
                return;
            }
            head.push(b[0]);
        }
        let _ = tx.send(String::from_utf8(head).unwrap());
        let body = r#"{"status":"pass"}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = tls.write_all(resp.as_bytes());
        tls.conn.send_close_notify();
        let _ = tls.flush();
    });
    rx
}

/// S7-R4, S7-R8 and S7-R3 through the whole path. DENY: a node verb at console authority (by profile or flag), a node
/// `--ca-file` at console authority, a node verb at `cluster` authority (by profile or flag; S2.14 slice 2 serves only
/// `login` and `api call` of a cluster row there), a flag that differs from the profile's authority
/// and a 0644 profile token exit 2 while a non-blocking listener on the endpoint has no connection to accept. ALLOW:
/// the node profile connects, and its state-directory token is the bearer.
#[test]
fn wrong_authority_verbs_and_cluster_are_refused_before_any_connection_and_node_connects() {
    let d = tmp("auth");
    let (cfg, ca) = card(&d);
    let ca_s = ca.to_str().unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    l.set_nonblocking(true).unwrap();
    let ep_owned = format!("https://127.0.0.1:{port}");
    let ep = ep_owned.as_str();
    write_config(
        &d,
        &format!(
            "version = 1\n\n[profiles.n]\nauthority = \"node\"\nendpoint = \"{ep}\"\nca_file = \"{ca_s}\"\n\n\
             [profiles.c]\nauthority = \"console\"\nendpoint = \"{ep}\"\npin = \"sha256:abababababababababababababababababababababababababababababababab\"\n\n\
             [profiles.k]\nauthority = \"cluster\"\nendpoint = \"{ep}\"\nca_file = \"{ca_s}\"\n"
        ),
    );
    let env = xdg(&d);
    for name in ["c", "k"] {
        write_token(&d, name, 0o600);
    }
    let tok = write_token(&d, "n", 0o644);
    let tok_s = tok.display().to_string();
    let cluster_verb = "at --authority cluster this build serves";
    let node_verb = "node verbs need node authority";
    let cases: [(&[&str], String); 9] = [
        (&["--profile", "c", "health", "show"], node_verb.to_owned()),
        (
            &["--profile", "k", "health", "show"],
            cluster_verb.to_owned(),
        ),
        (
            &["--profile", "c", "--authority", "console", "health", "show"],
            node_verb.to_owned(),
        ),
        (
            &[
                "--authority",
                "console",
                "--endpoint",
                ep,
                "--ca-file",
                ca_s,
                "health",
                "show",
            ],
            "--ca-file pins a node's MK".to_owned(),
        ),
        (
            &[
                "--authority",
                "cluster",
                "--endpoint",
                ep,
                "--ca-file",
                ca_s,
                "health",
                "show",
            ],
            cluster_verb.to_owned(),
        ),
        (
            &["--profile", "n", "--authority", "cluster", "health", "show"],
            "--authority cluster does not match profile n's authority node".to_owned(),
        ),
        (
            &["--profile", "c", "--authority", "node", "health", "show"],
            "--authority node does not match profile c's authority console".to_owned(),
        ),
        (
            &[
                "--authority",
                "galaxy",
                "--endpoint",
                ep,
                "--ca-file",
                ca_s,
                "health",
                "show",
            ],
            "use node, console or cluster".to_owned(),
        ),
        (
            &["--profile", "n", "health", "show"],
            format!("{tok_s} must have mode 0600"),
        ),
    ];
    for (argv, needle) in cases {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = cli(argv, &env, &mut out, &mut err);
        let err_s = String::from_utf8_lossy(&err);
        assert_eq!(code, EXIT_USAGE, "{argv:?}: {err_s}");
        assert!(err_s.contains(&needle), "{argv:?}: {err_s}");
        assert!(out.is_empty() && !err_s.contains("secretvalue"), "{argv:?}");
        // a connection the client made would be waiting in the backlog by now
        let accepted = l.accept();
        assert!(
            matches!(&accepted, Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "{argv:?} connected: {accepted:?}"
        );
    }

    std::fs::set_permissions(&tok, Permissions::from_mode(0o600)).unwrap();
    l.set_nonblocking(false).unwrap();
    let head = serve_once(l, cfg);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = cli(
        &["--profile", "n", "--authority", "node", "health", "show"],
        &env,
        &mut out,
        &mut err,
    );
    let err_s = String::from_utf8_lossy(&err);
    assert_eq!(code, 0, "{err_s}");
    let head = head.recv().unwrap();
    assert!(head.starts_with("GET /v1/health HTTP/1.1\r\n"), "{head}");
    assert!(
        head.contains("\r\nAuthorization: Bearer nvx1a_secretvalue\r\n"),
        "{head}"
    );
    assert!(String::from_utf8_lossy(&out).contains(r#""status":"pass""#));
    assert!(!err_s.contains("secretvalue"), "{err_s}");
    let _ = std::fs::remove_dir_all(d);
}

/// S7-R5: `--profile` on a local verb is refused; the same verbs without it, and remote verbs with it, are not.
#[test]
fn profile_on_a_local_verb_is_refused() {
    for a in [
        &["--profile", "lab", "core", "enable"][..],
        &["core", "disable", "--profile", "lab"],
        &["--profile", "lab", "development", "status"],
        &["development", "enable", "--profile", "lab"],
        &[
            "--profile",
            "lab",
            "trust",
            "reprovision",
            "--file",
            "/p.json",
        ],
        &["--profile", "lab", "node", "claim", "--admin", "root-admin"],
        &["--profile", "lab", "node", "claim-info"],
    ] {
        assert!(profile_on_local(a), "{a:?}");
    }
    for a in [
        &["--profile", "lab", "health", "show"][..],
        &["core", "enable"],
        &["development", "status"],
        &["--profile", "lab", "trust", "show"],
        &["--profile", "lab", "node", "show"],
    ] {
        assert!(!profile_on_local(a), "{a:?}");
    }
}

/// S7-R6: `profile list` and `profile show` output, pinned in both forms; the token's value never appears, only its
/// path and whether it exists.
#[test]
fn profile_list_and_show_are_pinned_and_never_print_the_token() {
    let d = tmp("show");
    let env = xdg(&d);
    let call = |argv: &[&str]| {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = cli(argv, &env, &mut out, &mut err);
        let (o, e) = (
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        );
        assert!(
            !o.contains("secretvalue") && !e.contains("secretvalue"),
            "{argv:?}"
        );
        (code, o)
    };
    // no file: an empty list (S2.19 slice 2: the table is asked for; `agent` is the default)
    assert_eq!(
        call(&["profile", "list", "--output", "table"]),
        (0, "NAME  AUTHORITY  ENDPOINT  DEFAULT\n".to_owned())
    );

    write_config(&d, TWO);
    let tok = write_token(&d, "lab", 0o600).display().to_string();
    let absent = d
        .join("state/nv-stxctl/console-1.token")
        .display()
        .to_string();
    assert_eq!(
        call(&["profile", "list", "--output", "table"]),
        (
            0,
            "NAME       AUTHORITY  ENDPOINT                 DEFAULT\n\
             console-1  console    https://console.example\n\
             lab        node       https://10.0.0.5:7443    *\n"
                .to_owned()
        )
    );
    assert_eq!(
        call(&["profile", "list", "--output", "json"]),
        (
            0,
            "{\"profiles\":[{\"name\":\"console-1\",\"authority\":\"console\",\"endpoint\":\"https://console.example\",\
             \"default\":false},{\"name\":\"lab\",\"authority\":\"node\",\"endpoint\":\"https://10.0.0.5:7443\",\
             \"default\":true}]}\n"
                .to_owned()
        )
    );
    let lab = format!(
        "NAME        lab\n\
         AUTHORITY   node\n\
         ENDPOINT    https://10.0.0.5:7443\n\
         CA-FILE     /etc/nv-stx/lab-mk.pem\n\
         PIN         -\n\
         OUTPUT      json\n\
         DEFAULT     yes\n\
         TOKEN-FILE  {tok}\n\
         TOKEN       present\n"
    );
    assert_eq!(
        call(&["profile", "show", "lab", "--output", "table"]),
        (0, lab.clone())
    );
    assert_eq!(call(&["--output", "table", "profile", "show"]), (0, lab));
    assert_eq!(
        call(&["profile", "show", "console-1", "--output", "table"]),
        (
            0,
            format!(
                "NAME        console-1\n\
                 AUTHORITY   console\n\
                 ENDPOINT    https://console.example\n\
                 CA-FILE     -\n\
                 PIN         sha256:abababababababababababababababababababababababababababababababab\n\
                 OUTPUT      -\n\
                 DEFAULT     no\n\
                 TOKEN-FILE  {absent}\n\
                 TOKEN       absent\n"
            )
        )
    );
    assert_eq!(
        call(&["--output", "json", "profile", "show", "lab"]),
        (
            0,
            format!(
                "{{\"name\":\"lab\",\"authority\":\"node\",\"endpoint\":\"https://10.0.0.5:7443\",\
                 \"ca_file\":\"/etc/nv-stx/lab-mk.pem\",\"pin\":null,\"output\":\"json\",\"default\":true,\
                 \"token_file\":\"{tok}\",\"token_present\":true}}\n"
            )
        )
    );
    for bad in [
        &["profile", "show", "nope"][..],
        &["profile", "list", "--profile", "lab"],
        &["profile", "list", "--endpoint", "https://h:1"],
        &["profile", "list", "--output", "yaml"],
        &["profile"],
        &["profile", "delete", "lab"],
    ] {
        assert_eq!(call(bad).0, EXIT_USAGE, "{bad:?}");
    }
    let _ = std::fs::remove_dir_all(d);
}

/// `--retry` through the full grammar `main` uses (WP-D1-14). ALLOW: the bare flag takes no separate value, so placed
/// before the words it never swallows one, and every placement parses as `remote::parse_argv` does. DENY:
/// `profile list --retry`, a repeated flag and the flag at console authority are usage errors.
#[test]
fn the_retry_flag_takes_no_value_in_the_profile_grammar() {
    let empty = |_: &str| -> Option<OsString> { None };
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let upd = ["--file", "/p.json", "--if-match", "7"];
    for argv in [
        [&["--retry"][..], &g, &["trust", "update"], &upd].concat(),
        [&g[..], &["--retry", "trust", "update"], &upd].concat(),
        [&g[..], &["trust", "--retry", "update"], &upd].concat(),
        [&g[..], &["trust", "update"], &upd, &["--retry"]].concat(),
    ] {
        let got = match parse(&argv, &empty) {
            Ok(Invocation::Remote(r)) => r,
            other => panic!("{argv:?}: {other:?}"),
        };
        assert_eq!(Ok(got.clone()), remote::parse_argv(&argv), "{argv:?}");
        assert!(
            matches!(got.command, Command::TrustUpdate { retry: true, .. }),
            "{argv:?}: {got:?}"
        );
    }
    assert!(parse(&["profile", "list", "--retry"], &empty).is_err());
    let twice = [&g[..], &["--retry", "trust", "--retry", "update"], &upd].concat();
    assert!(parse(&twice, &empty).is_err());
    let pin = format!("sha256:{}", "ab".repeat(32));
    let console = [
        "--authority",
        "console",
        "--endpoint",
        "https://h:1",
        "--pin",
        &pin,
        "--retry",
        "console",
        "devices",
        "list",
    ];
    assert!(parse(&console, &empty).is_err());
}
