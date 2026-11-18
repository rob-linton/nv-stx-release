//! WP-D3-26 task 2: `console packages import-dir <dir>`, `plugins import-dir`'s run over the console's SEAM-17 §3.14.2
//! upload contract, against a scripted `console-tls-v1` double (the card tests' bundle helpers and `serve_full`).

use super::*;
use crate::profile::Invocation;
use crate::remote::tests::{
    IA, IP, UPLOADS, bundle, fresh, header, manifest, nvx, request_line, serve_full, session,
};

/// What one `console packages import-dir` run did.
struct DirRun {
    code: u8,
    summary: Option<serde_json::Value>,
    err: String,
    heads: Vec<String>,
    accepted: u32,
    /// The console's `host:port`, as its `Host` header must name it.
    host: String,
}

/// Runs `console packages import-dir <dir>` with flags only (endpoint, pin, token file) against a console double
/// serving `answers`, one connection each.
fn run_dir(dir: &Path, answers: Vec<(u16, String)>, tag: &str) -> DirRun {
    let d = tmp(tag);
    let (cfg, pin) = console_tls(&d);
    let tok = write_token(&d, "admin");
    let n = answers.len();
    let (port, rx, accepted) = serve_full(cfg, answers);
    let host = format!("127.0.0.1:{port}");
    let ep = format!("https://{host}");
    let p = pin_text(&pin);
    let argv = [
        "--authority",
        "console",
        "--endpoint",
        &ep,
        "--pin",
        &p,
        "--token-file",
        tok.to_str().unwrap(),
        "console",
        "packages",
        "import-dir",
        dir.to_str().unwrap(),
    ];
    let (code, out, err) = cli(&argv, &xdg(&d));
    let mut heads = Vec::new();
    while heads.len() < n {
        let Ok(h) = rx.recv_timeout(std::time::Duration::from_millis(300)) else {
            break;
        };
        heads.push(h);
    }
    let _ = std::fs::remove_dir_all(d);
    DirRun {
        code,
        summary: serde_json::from_str(&out).ok(),
        err,
        heads,
        accepted: accepted.load(Ordering::SeqCst),
        host,
    }
}

/// A completion the console answers 202 with a `failed` session: a production console's precheck refuses an unsigned
/// artifact at step 10 with `CON_UNSIGNED_REJECTED` (nv-stx-console `api/packages.rs`).
fn unsigned(a: &crate::remote::tests::Art, id: &str) -> (u16, String) {
    let mut s = session(a, id, "failed", &[(0, a.size())], 1 << 20);
    s["failure"] = serde_json::json!({
        "code": "CON_UNSIGNED_REJECTED", "step": 10, "detail": "the artifact is not signed",
    });
    (202, s.to_string())
}

/// The grammar: `console packages import-dir <dir>`. DENY: no directory, an extra word and `--resume` are refused
/// before any connection.
#[test]
fn the_console_packages_import_dir_grammar() {
    let f = Fixture::new("idgrammar");
    let p = pin_text(&f.pin);
    let argv = [
        "--authority",
        "console",
        "--endpoint",
        &f.ep,
        "--pin",
        &p,
        "console",
        "packages",
        "import-dir",
        "/b",
    ];
    match parse(&argv, &xdg(&f.d)) {
        Ok(Invocation::Console(c)) => assert_eq!(
            c.command,
            ConsoleCommand::PackagesImportDir {
                dir: PathBuf::from("/b")
            }
        ),
        _ => panic!("console packages import-dir /b did not parse"),
    }
    for (bad, why) in [
        (
            &["console", "packages", "import-dir"][..],
            "console authority serves",
        ),
        (
            &["console", "packages", "import-dir", "/b", "/c"][..],
            "console authority serves",
        ),
        (
            &["console", "packages", "import-dir", "/b", "--resume", IA][..],
            "--resume belongs to `console packages upload` only",
        ),
    ] {
        let (code, _, err) = f.call(&f.pin, bad);
        assert_eq!(code, EXIT_USAGE, "{bad:?}: {err}");
        assert!(err.contains(why), "{bad:?}: {err}");
        assert!(no_connection(&f.l), "{bad:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW: a valid bundle stages the pin `a`, then the profile `p`, at the console's upload route: each a reserve, its
/// one chunk and a complete, with the console's `Host` and the token file's bearer. No trust or installation route is
/// called; the summary has both staged, the envelope not applied (naming the console's trust command) and nothing
/// installed; exit 0.
#[test]
fn console_import_dir_stages_the_pin_then_the_profile_and_installs_nothing() {
    let dir = tmp("cidallow");
    let (a, p) = bundle(&dir);
    let run = run_dir(&dir, [fresh(&a, IA), fresh(&p, IP)].concat(), "allow");
    assert_eq!(run.code, 0, "{}", run.err);
    assert_eq!(run.accepted, 6);
    let lines: Vec<&str> = run.heads.iter().map(|h| request_line(h)).collect();
    assert_eq!(
        lines,
        [
            format!("POST {UPLOADS} HTTP/1.1"),
            format!("PUT {UPLOADS}/{IA}/chunks/0 HTTP/1.1"),
            format!("POST {UPLOADS}/{IA}/complete HTTP/1.1"),
            format!("POST {UPLOADS} HTTP/1.1"),
            format!("PUT {UPLOADS}/{IP}/chunks/0 HTTP/1.1"),
            format!("POST {UPLOADS}/{IP}/complete HTTP/1.1"),
        ]
    );
    for h in &run.heads {
        assert_eq!(header(h, "host"), Some(run.host.as_str()), "{h}");
        assert_eq!(
            header(h, "authorization"),
            Some("Bearer nvx1a_adminsecret"),
            "{h}"
        );
    }
    assert!(
        run.err
            .contains(&format!("console {} (verified: console-tls-v1", run.host)),
        "{}",
        run.err
    );
    let s = run.summary.expect("one JSON summary");
    let arts = s["artifacts"].as_array().unwrap();
    assert_eq!(arts.len(), 2);
    for (got, (art, id)) in arts.iter().zip([(&a, IA), (&p, IP)]) {
        assert_eq!(got["file"], art.file.as_str());
        assert_eq!(got["digest"], art.digest.as_str());
        assert_eq!(got["artifact_kind"], art.kind);
        assert_eq!(got["state"], "staged");
        assert_eq!(got["upload_id"], id);
    }
    assert_eq!(s["profile"]["file"], "p.nvx");
    assert_eq!(s["trust"]["file"], "trust.dsse.json");
    assert_eq!(s["trust"]["applied"], false);
    assert!(
        s["trust"]["reason"]
            .as_str()
            .unwrap()
            .contains("`console trust set --timestamp`")
    );
    assert_eq!(s["installed"], 0);
    assert!(run.err.contains("none installed"), "{}", run.err);
    let _ = std::fs::remove_dir_all(dir);
}

/// DENY (preflight): a stray file, and a pin whose file has another digest, are refused with exit 2 naming the file;
/// the console double (one sentinel answer queued) accepted no connection and nothing is printed on stdout.
#[test]
fn console_import_dir_refuses_a_bad_bundle_before_any_connection() {
    let stray = tmp("cidstray");
    bundle(&stray);
    std::fs::write(stray.join("notes.txt"), b"x").unwrap();
    let mismatch = tmp("cidmismatch");
    bundle(&mismatch);
    let other =
        manifest("plugin", "a", &[]).replace("\"version\":\"1.0.0\"", "\"version\":\"1.0.1\"");
    std::fs::write(mismatch.join("a.nvx"), nvx(&other)).unwrap();
    for (dir, tag, names) in [
        (&stray, "stray", &["notes.txt", "stray"]),
        (&mismatch, "mismatch", &["a.nvx", "digest"]),
    ] {
        let run = run_dir(dir, vec![(200, "{}".to_owned())], tag);
        assert_eq!(
            (run.accepted, run.heads.len()),
            (0, 0),
            "{tag}: the console saw a request: {:?}",
            run.heads
        );
        assert_eq!(run.code, 2, "{tag}: {}", run.err);
        assert!(run.summary.is_none(), "{tag}: a refusal prints no summary");
        for n in names {
            assert!(run.err.contains(n), "{tag}: {n} is not named: {}", run.err);
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// DENY (the console refuses): a production console's precheck refuses the first artifact `CON_UNSIGNED_REJECTED`
/// (a 202 `failed` session at completion): the exit is that upload's own (4, `permission_denied`), `a` failed with
/// the code, the profile not attempted, nothing staged or installed. And when the profile is refused after `a` was
/// staged, the run is partial: exit 15.
#[test]
fn console_import_dir_reports_a_console_refusal_and_a_partial_run() {
    let dir = tmp("cidrefused");
    let (a, p) = bundle(&dir);
    let mut answers: Vec<(u16, String)> = fresh(&a, IA).into_iter().take(2).collect();
    answers.push(unsigned(&a, IA));
    answers.push((200, "{}".to_owned()));
    let run = run_dir(&dir, answers, "refused");
    assert_eq!(run.code, 4, "{}", run.err);
    assert_eq!(run.heads.len(), 3, "the profile is never attempted");
    assert!(
        run.err.contains("failed: CON_UNSIGNED_REJECTED"),
        "{}",
        run.err
    );
    let s = run.summary.unwrap();
    assert_eq!(s["artifacts"][0]["state"], "failed");
    assert_eq!(
        s["artifacts"][0]["problem"]["code"],
        "CON_UNSIGNED_REJECTED"
    );
    assert_eq!(s["artifacts"][0]["exit"], 4);
    assert_eq!(s["artifacts"][1]["state"], "not_attempted");
    assert!(s["artifacts"][1].get("upload_id").is_none());
    assert_eq!(s["installed"], 0);
    assert!(!run.err.contains("none installed"), "{}", run.err);

    let mut answers = fresh(&a, IA);
    answers.extend(fresh(&p, IP).into_iter().take(2));
    answers.push(unsigned(&p, IP));
    let run = run_dir(&dir, answers, "partial");
    assert_eq!(run.code, 15, "{}", run.err);
    assert_eq!(run.heads.len(), 6);
    let s = run.summary.unwrap();
    assert_eq!(s["artifacts"][0]["state"], "staged");
    assert_eq!(s["artifacts"][0]["upload_id"], IA);
    assert_eq!(s["artifacts"][1]["state"], "failed");
    assert_eq!(
        s["artifacts"][1]["problem"]["code"],
        "CON_UNSIGNED_REJECTED"
    );
    assert_eq!(s["installed"], 0);
    let _ = std::fs::remove_dir_all(dir);
}
