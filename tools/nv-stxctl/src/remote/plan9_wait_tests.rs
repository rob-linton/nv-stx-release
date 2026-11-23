//! `--wait[=<seconds>]` on `plugins install`, `plugins installations set-state` and `plugins installations revoke`
//! (S2.19 plan slice 9): the grammar, and runs against the parent module's pinned rustls card double. Each served
//! double keeps every request it receives, head and body, so the verb's request is compared byte for byte with and
//! without `--wait`. The answers are held to `nv-stx-mgmt-api`'s own types (`InstallationAccepted`,
//! `InstallationRevoked`, `Operation`), and the failed exits to the error registry's kinds, so neither oracle is this
//! crate's code. Every token and key here is an obvious fake.

use super::*;

const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRS";
const FINISHED: &str = r#","finished_at":"2026-11-22T00:00:01.000Z""#;

fn digest() -> String {
    format!("sha256:{}", "0a".repeat(32))
}

/// The three verbs' words, each in its smallest valid form under a fixed key (so two runs send the same bytes).
fn install_words() -> Vec<String> {
    [
        "plugins",
        "install",
        &digest(),
        "--instance",
        "cp-023",
        "--idempotency-key",
        KEY,
    ]
    .map(str::to_owned)
    .to_vec()
}

fn set_state_words() -> Vec<String> {
    [
        "plugins",
        "installations",
        "set-state",
        IN,
        "--desired",
        "disabled",
        "--if-match",
        "2",
        "--idempotency-key",
        KEY,
    ]
    .map(str::to_owned)
    .to_vec()
}

fn revoke_words() -> Vec<String> {
    [
        "plugins",
        "installations",
        "revoke",
        IN,
        "--reason",
        "maintenance",
        "--idempotency-key",
        KEY,
    ]
    .map(str::to_owned)
    .to_vec()
}

/// A `plugin_installation` operation on installation [`IN`] in `state`, with `more` (`,"k":v` members) appended.
fn op(state: &str, more: &str) -> String {
    format!(
        r#"{{"id":"{OP}","kind":"plugin_installation","state":"{state}","target":{{"href":"/v1/system/plugin-installations/{IN}"}},"origin":"http_node","cancellable":false,"development_epoch":"1","accepted_at":"2026-11-22T00:00:00.000Z","result_links":[]{more}}}"#
    )
}

/// The §3.9 warning list every installation answer carries.
fn warnings() -> String {
    serde_json::to_string(&serde_json::json!([{
        "code": nv_stx_mgmt_api::installation::PLUGIN_CHANGE_WARNING_CODE,
        "text": nv_stx_mgmt_api::installation::PLUGIN_CHANGE_WARNING_TEXT,
    }]))
    .unwrap()
}

/// `InstallationAccepted`: the create's (no revision) or the PATCH's (with `revision`).
fn accepted(revision: Option<&str>) -> String {
    let rev = revision.map_or_else(String::new, |r| format!(r#","revision":"{r}""#));
    format!(
        r#"{{"installation_id":"{IN}","operation":{},"warnings":{}{rev}}}"#,
        op("queued", ""),
        warnings()
    )
}

/// `InstallationRevoked`: its operation already `succeeded` (the agent's revoke answers so).
fn revoked() -> String {
    format!(
        r#"{{"installation_id":"{IN}","state":"revoked","prior_state":"active","revocation_floor":"2","operation":{},"revision":"4","warnings":{}}}"#,
        op("succeeded", FINISHED),
        warnings()
    )
}

/// Serves one connection per answer, in order: each keeps the whole request (head, then `content-length` body bytes)
/// and answers `(status, body)`.
fn serve_whole(
    cfg: Arc<ServerConfig>,
    answers: Vec<(u16, String)>,
) -> (u16, std::sync::mpsc::Receiver<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for (status, body) in answers {
            let Ok((tcp, _)) = l.accept() else { return };
            let mut tls = StreamOwned::new(ServerConnection::new(Arc::clone(&cfg)).unwrap(), tcp);
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                if tls.read(&mut b).unwrap_or(0) == 0 {
                    return;
                }
                req.push(b[0]);
            }
            let len = String::from_utf8_lossy(&req)
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            let mut payload = vec![0u8; len];
            if tls.read_exact(&mut payload).is_err() {
                return;
            }
            req.extend_from_slice(&payload);
            let _ = tx.send(req);
            let kind = if status < 300 {
                "application/json"
            } else {
                "application/problem+json"
            };
            let resp = format!(
                "HTTP/1.1 {status} X\r\ncontent-type: {kind}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.write_all(resp.as_bytes());
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    });
    (port, rx)
}

/// One run of `words` (plus `wait`, the `--wait` token, when given) parsed by the real grammar against a double that
/// answers `answers`: the exit, stdout, every request received (the port in `Host` replaced by `PORT`, so two runs
/// compare) and stderr.
fn run_verb(
    words: &[String],
    wait: Option<&str>,
    pace: Pace,
    answers: Vec<(u16, String)>,
    tag: &str,
) -> (u8, Vec<u8>, Vec<String>, String) {
    let d = tmp(tag);
    std::fs::create_dir_all(&d).unwrap();
    let (cfg, ca) = card(&d);
    let tok = token_file(&d, "tok", "nvx1a_secretvalue\n", 0o600);
    let n = answers.len();
    let (port, reqs) = serve_whole(cfg, answers);
    let endpoint = format!("https://127.0.0.1:{port}");
    let (ca, tok) = (ca.display().to_string(), tok.display().to_string());
    let mut argv: Vec<&str> = vec![
        "--endpoint",
        &endpoint,
        "--ca-file",
        &ca,
        "--token-file",
        &tok,
        "--output",
        "json",
    ];
    argv.extend(words.iter().map(String::as_str));
    argv.extend(wait);
    let r = parse_argv(&argv).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_paced(&r, &process_owns, pace, &mut out, &mut err);
    let mut seen = Vec::new();
    while seen.len() < n {
        let Ok(q) = reqs.recv_timeout(Duration::from_millis(200)) else {
            break;
        };
        let q = String::from_utf8(q).unwrap();
        assert!(
            q.contains("\r\nAuthorization: Bearer nvx1a_secretvalue\r\n"),
            "same session: {q}"
        );
        seen.push(q.replace(&format!("127.0.0.1:{port}"), "127.0.0.1:PORT"));
    }
    let _ = std::fs::remove_dir_all(d);
    (code, out, seen, String::from_utf8(err).unwrap())
}

fn first_line(q: &str) -> &str {
    q.lines().next().unwrap_or_default()
}

/// The fixtures are the agent's wire shapes: each decodes strictly as `nv-stx-mgmt-api`'s type (`deny_unknown_fields`
/// everywhere), and the operation each names is [`OP`].
#[test]
fn plan9_the_fixtures_are_the_routes_answer_types() {
    use nv_stx_mgmt_api::installation::{InstallationAccepted, InstallationRevoked};
    use nv_stx_mgmt_api::operation::Operation;
    let a: InstallationAccepted = serde_json::from_str(&accepted(None)).unwrap();
    assert_eq!(a.operation.id.to_text(), OP);
    let p: InstallationAccepted = serde_json::from_str(&accepted(Some("3"))).unwrap();
    assert!(p.revision.is_some());
    let v: InstallationRevoked = serde_json::from_str(&revoked()).unwrap();
    assert_eq!(v.operation.id.to_text(), OP);
    for s in ["queued", "running", "cancelling", "cancelled"] {
        let o: Operation = serde_json::from_str(&op(s, "")).unwrap();
        assert_eq!(o.id.to_text(), OP);
    }
    let _: Operation = serde_json::from_str(&op("succeeded", FINISHED)).unwrap();
    let _: Operation = serde_json::from_str(&op(
        "failed",
        &format!(r#"{FINISHED},"error":{{"detail_code":"DEP_ABI_INCOMPATIBLE"}}"#),
    ))
    .unwrap();
    // the registry rows these verbs reach: each 2xx is the route's `plugin_installation` operation
    for name in [
        "system.plugin_installations.create",
        "system.plugin_installations.update",
        "system.plugin_installations.revoke",
    ] {
        let row = nv_stx_mgmt_api::route::ROUTES
            .iter()
            .find(|r| r.operation.0 == name)
            .unwrap();
        assert_eq!(row.async_kind, Some("plugin_installation"), "{name}");
    }
    // and the removal's row names none: `--wait` is not offered there
    let remove = nv_stx_mgmt_api::route::ROUTES
        .iter()
        .find(|r| r.operation.0 == "system.plugin_installations.delete")
        .unwrap();
    assert_eq!(remove.async_kind, None);
}

/// Grammar. ALLOW on each of the three verbs: `--wait` (300 s, `operations show`'s default), `--wait=30`, `--wait=1`
/// and `--wait=3600`, anywhere on the line; the command is the one parsed without the flag, and without it `wait` is
/// `None`. DENY, each a usage error that exits 2 before any connection: `--wait=0`, `--wait=3601`, `--wait=99999`,
/// `--wait=x`, `--wait=`, a separate value, the flag twice, `--wait-timeout-s` (the service upgrade's form), and the
/// flag on verbs that do not take it (`plugins installations remove|show`, `plugins staged delete`, `upgrades start`).
#[test]
fn plan9_wait_grammar() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat());
    let verbs = [install_words(), set_state_words(), revoke_words()];
    for v in &verbs {
        let w: Vec<&str> = v.iter().map(String::as_str).collect();
        let plain = parse(&w).unwrap();
        assert_eq!(plain.wait, None, "{w:?}");
        assert!(accepted_operation_verb(&plain.command), "{w:?}");
        for (flag, want) in [
            ("--wait", 300),
            ("--wait=30", 30),
            ("--wait=1", 1),
            ("--wait=3600", 3600),
        ] {
            for argv in [
                [&w[..], &[flag][..]].concat(),
                [&[flag][..], &w[..]].concat(),
                [&w[..2], &[flag][..], &w[2..]].concat(),
            ] {
                let r = parse(&argv).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
                assert_eq!(r.command, plain.command, "{argv:?}");
                assert_eq!(r.wait, Some(Duration::from_secs(want)), "{argv:?}");
            }
        }
        for bad in [
            &["--wait=0"][..],
            &["--wait=3601"],
            &["--wait=99999"],
            &["--wait=x"],
            &["--wait="],
            &["--wait=+5"],
            &["--wait", "10"],
            &["--wait", "--wait"],
            &["--wait=5", "--wait=5"],
            &["--wait", "--wait-timeout-s", "60"],
            &["--wait-timeout-s", "60"],
        ] {
            let argv = [&w[..], bad].concat();
            assert!(parse(&argv).is_err(), "{argv:?}");
            assert_eq!(cli_exit(&argv), EXIT_USAGE, "{argv:?}");
        }
    }
    let staged = format!("plugins staged delete {}", digest());
    for other in [
        format!("plugins installations remove {IN}"),
        format!("plugins installations show {IN}"),
        staged,
        format!("upgrades start {OP}"),
    ] {
        let w: Vec<&str> = other.split(' ').collect();
        assert!(parse(&w).is_ok(), "{w:?}");
        for flag in ["--wait", "--wait=30"] {
            let argv = [&w[..], &[flag][..]].concat();
            let e = parse(&argv).unwrap_err();
            assert!(e.contains("--wait belongs to"), "{argv:?}: {e}");
            assert_eq!(cli_exit(&argv), EXIT_USAGE, "{argv:?}");
        }
    }
    for verb in [
        "plugins install <sha256:…> [--instance <cp-NNN>] [--expected-generation <n>] [--idempotency-key <key>] \
         [--wait[=<seconds>]]",
        "plugins installations set-state <installation_id> --desired enabled|disabled --if-match <revision> \
         [--idempotency-key <key>] [--wait[=<seconds>]]",
        "plugins installations revoke <installation_id> --reason <text> [--mode drain|cancel] [--idempotency-key \
         <key>] [--wait[=<seconds>]]",
    ] {
        assert!(USAGE.contains(verb), "{verb}");
    }
}

/// The whole CLI's exit on `words` after the connection options (nothing listens on the endpoint: a usage error is
/// refused before any connection).
fn cli_exit(words: &[&str]) -> u8 {
    let g = [
        "--endpoint",
        "https://127.0.0.1:1",
        "--ca-file",
        "/nonexistent-ca.pem",
    ];
    let argv = [&g[..], words].concat();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    crate::run_cli(Some(&argv), &|_: &str| None, &mut out, &mut err)
}

/// ALLOW, served, per verb: without `--wait` the run sends the verb once and prints its answer (exit 0); with `--wait`
/// it sends byte-identical bytes first (head and body; the key given), then `GET /v1/operations/{op_id}` for the
/// operation the answer names, on the same session, until `succeeded`: exit 0, stdout the last operation view only,
/// one stderr line naming the installation and its operation, one per state, and the identity line once. The revoke's
/// operation is already `succeeded` in its answer, so one poll ends it.
#[test]
fn plan9_wait_follows_each_verbs_operation_to_succeeded() {
    let done = op("succeeded", FINISHED);
    let get = format!("GET /v1/operations/{OP} HTTP/1.1");
    for (words, status, answer, line, polls) in [
        (
            install_words(),
            202,
            accepted(None),
            "POST /v1/system/plugin-installations HTTP/1.1".to_owned(),
            vec![op("running", ""), done.clone()],
        ),
        (
            set_state_words(),
            202,
            accepted(Some("3")),
            format!("PATCH /v1/system/plugin-installations/{IN} HTTP/1.1"),
            vec![op("queued", ""), op("running", ""), done.clone()],
        ),
        (
            revoke_words(),
            202,
            revoked(),
            format!("POST /v1/system/plugin-installations/{IN}/revoke HTTP/1.1"),
            vec![done.clone()],
        ),
    ] {
        let tag = words[1..].join("-");
        let (code, out, plain, err) = run_verb(
            &words,
            None,
            FAST,
            vec![(status, answer.clone())],
            &format!("p9-{tag}"),
        );
        assert_eq!(code, 0, "{err}");
        assert_eq!(plain.len(), 1, "{plain:?}");
        assert_eq!(first_line(&plain[0]), line);
        assert_eq!(out, answer.as_bytes(), "{tag}: without --wait, the answer");

        let mut answers = vec![(status, answer.clone())];
        answers.extend(polls.iter().map(|b| (200, b.clone())));
        let (code, out, seen, err) =
            run_verb(&words, Some("--wait"), FAST, answers, &format!("p9w-{tag}"));
        assert_eq!(code, 0, "{tag}: {err}");
        assert_eq!(seen.len(), 1 + polls.len(), "{tag}: {seen:?}");
        assert_eq!(
            seen[0], plain[0],
            "{tag}: the verb's bytes, with and without --wait"
        );
        for q in &seen[1..] {
            assert_eq!(first_line(q), get, "{tag}");
            assert!(
                !q.contains("Idempotency-Key"),
                "{tag}: a poll is a plain GET: {q}"
            );
        }
        assert_eq!(out, done.as_bytes(), "{tag}: stdout is the last view");
        assert_eq!(
            count_lines(&err, &format!("installation {IN}: operation {OP}")),
            1,
            "{err}"
        );
        assert_eq!(
            count_lines(&err, &format!("operation {OP}: succeeded")),
            1,
            "{err}"
        );
        assert_eq!(
            err.lines().filter(|l| l.starts_with("node nd_")).count(),
            1,
            "{tag}: the identity once: {err}"
        );
    }
}

/// A failed operation exits by its `error.detail_code`'s registered kind (effect none), the kinds read from the
/// registry and the numbers written here: `plugins install` with `DEP_ABI_INCOMPATIBLE` (`runtime_abi_incompatible`)
/// 9, and `set-state` with `EXT_PROVIDER_UNAVAILABLE` (`provider_unavailable`) 10. The failed view is stdout and the
/// poll stops there.
#[test]
fn plan9_wait_exits_by_the_failed_operations_code() {
    for (words, answer, name, kind, want) in [
        (
            install_words(),
            accepted(None),
            "DEP_ABI_INCOMPATIBLE",
            ErrorKind::RuntimeAbiIncompatible,
            9,
        ),
        (
            set_state_words(),
            accepted(Some("3")),
            "EXT_PROVIDER_UNAVAILABLE",
            ErrorKind::ProviderUnavailable,
            10,
        ),
    ] {
        assert_eq!(registry::lookup_name(name).map(|e| e.kind()), Some(kind));
        let failed = op(
            "failed",
            &format!(r#"{FINISHED},"error":{{"detail_code":"{name}"}}"#),
        );
        let (code, out, seen, err) = run_verb(
            &words,
            Some("--wait=30"),
            FAST,
            vec![
                (202, answer),
                (200, op("running", "")),
                (200, failed.clone()),
                (200, op("succeeded", FINISHED)),
            ],
            "p9-failed",
        );
        assert_eq!(code, want, "{name}: {err}");
        assert_eq!(seen.len(), 3, "{name}: stops at the failed view");
        assert_eq!(out, failed.as_bytes());
        assert_eq!(
            count_lines(&err, &format!("operation {OP}: failed: {name}")),
            1,
            "{err}"
        );
    }
}

/// A cancelled operation exits 13 (`cancelled`, effect none), never 0: `set-state --wait` through `cancelling`.
#[test]
fn plan9_wait_exits_13_on_cancelled() {
    assert_eq!(exit_code(ErrorKind::Cancelled, Effect::None), Some(13));
    let cancelled = op("cancelled", FINISHED);
    let (code, out, seen, err) = run_verb(
        &set_state_words(),
        Some("--wait"),
        FAST,
        vec![
            (202, accepted(Some("3"))),
            (200, op("cancelling", "")),
            (200, cancelled.clone()),
            (200, op("succeeded", FINISHED)),
        ],
        "p9-cancelled",
    );
    assert_eq!((code, seen.len()), (13, 3), "{err}");
    assert_eq!(out, cancelled.as_bytes());
    assert_eq!(count_lines(&err, &format!("operation {OP}: cancelled")), 1);
}

/// Never terminal within a 1 s limit (SEAM-20 INV-ERR-26): `plugins install --wait=1` exits 17 (`EXIT_ACCEPTED`),
/// never 0, after polling more than once for at least the limit; stdout is the LAST view read (each differs by a member
/// the read tolerates), and stderr says how to read the outcome.
#[test]
fn plan9_wait_limit_exits_17_with_the_last_view() {
    assert_eq!(EXIT_ACCEPTED, 17);
    let pace = Pace {
        first: Duration::from_millis(5),
        cap: Duration::from_millis(50),
    };
    let views: Vec<String> = (0..400)
        .map(|i| op("running", &format!(r#","poll":{i}"#)))
        .collect();
    let mut answers = vec![(202, accepted(None))];
    answers.extend(views.iter().map(|b| (200, b.clone())));
    let start = Instant::now();
    let (code, out, seen, err) = run_verb(
        &install_words(),
        Some("--wait=1"),
        pace,
        answers,
        "p9-limit",
    );
    let took = start.elapsed();
    assert_eq!(code, 17, "{err}");
    assert!(took >= Duration::from_secs(1), "{took:?}");
    let polls = seen.len() - 1;
    assert!(polls > 1, "{polls}");
    assert_eq!(out, views[polls - 1].as_bytes(), "the last view read");
    assert_eq!(
        count_lines(
            &err,
            &format!(
                "operation {OP}: still running after 1 s; `operations show {OP}` reads the outcome"
            )
        ),
        1,
        "{err}"
    );
}

/// After the verb's 2xx, a poll that gets no answer (the double has stopped listening) exits 17, never 13: the verb was
/// accepted, so "nothing done" would be false. A refused verb (412) is not waited on: it exits by its problem (6)
/// after the one request, with the replay line.
#[test]
fn plan9_no_poll_answer_exits_17_and_a_refusal_is_not_waited_on() {
    let (code, out, seen, err) = run_verb(
        &revoke_words(),
        Some("--wait"),
        FAST,
        vec![(202, revoked())],
        "p9-lost",
    );
    assert_eq!((code, seen.len()), (17, 1), "{err}");
    assert!(out.is_empty(), "no view read");
    assert_eq!(
        count_lines(
            &err,
            &format!("operation {OP}: accepted, outcome not read; `operations show {OP}` reads it")
        ),
        1,
        "{err}"
    );

    let problem = "{\"type\":\"urn:nv-stx:problem:revision_conflict\",\"title\":\"Revision conflict\",\"status\":412,\
\"code\":\"revision_conflict\",\"detail\":\"The revision is not current.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
    let (code, out, seen, err) = run_verb(
        &set_state_words(),
        Some("--wait"),
        FAST,
        vec![(412, problem.to_owned()), (200, op("succeeded", FINISHED))],
        "p9-412",
    );
    assert_eq!((code, seen.len()), (6, 1), "{err}");
    assert_eq!(out, problem.as_bytes());
    assert!(err.contains("HTTP 412"), "{err}");
    assert!(err.contains(&format!("--idempotency-key {KEY}")), "{err}");
}

/// INV-MGT-21 under `--wait` (the verb's 2xx body is not printed, so its warnings would be lost). ALLOW, per verb: the
/// answer's `plugin_change_compatibility` warning (the MVP §20 L1456 text, from `nv-stx-mgmt-api`, not this crate) is
/// on stderr exactly once as `warning <code>: <text>`, before the first poll's state line, and the same text is in the
/// answer the run without `--wait` prints. DENY: an answer with no warnings writes no warning line, and a control
/// character in a warning's text is escaped, never written raw.
#[test]
fn plan9_wait_writes_the_verbs_warnings_to_stderr_before_polling() {
    use nv_stx_mgmt_api::installation::{PLUGIN_CHANGE_WARNING_CODE, PLUGIN_CHANGE_WARNING_TEXT};
    let want = format!("warning {PLUGIN_CHANGE_WARNING_CODE}: {PLUGIN_CHANGE_WARNING_TEXT}");
    let done = op("succeeded", FINISHED);
    for (words, answer) in [
        (install_words(), accepted(None)),
        (set_state_words(), accepted(Some("3"))),
        (revoke_words(), revoked()),
    ] {
        let tag = words[1..].join("-");
        let (_, out, _, _) = run_verb(
            &words,
            None,
            FAST,
            vec![(202, answer.clone())],
            &format!("p9n-{tag}"),
        );
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains(PLUGIN_CHANGE_WARNING_TEXT),
            "{tag}: the answer without --wait carries the text"
        );
        let (code, _, _, err) = run_verb(
            &words,
            Some("--wait"),
            FAST,
            vec![(202, answer), (200, done.clone())],
            &format!("p9ww-{tag}"),
        );
        assert_eq!(code, 0, "{tag}: {err}");
        let lines: Vec<&str> = err.lines().collect();
        let at = lines.iter().position(|l| *l == want);
        assert_eq!(
            lines.iter().filter(|l| **l == want).count(),
            1,
            "{tag}: {err}"
        );
        let state = lines
            .iter()
            .position(|l| l.starts_with(&format!("operation {OP}: ")));
        assert!(
            at.is_some() && state.is_some() && at < state,
            "{tag}: the warning precedes the poll: {err}"
        );
    }
    // DENY: no warnings in the answer, no warning line; a control character is escaped
    let bare = format!(
        r#"{{"installation_id":"{IN}","operation":{}}}"#,
        op("queued", "")
    );
    let (code, _, _, err) = run_verb(
        &install_words(),
        Some("--wait"),
        FAST,
        vec![(202, bare), (200, done.clone())],
        "p9w-bare",
    );
    assert_eq!(code, 0, "{err}");
    assert!(!err.lines().any(|l| l.starts_with("warning ")), "{err}");
    let hostile = format!(
        r#"{{"installation_id":"{IN}","operation":{},"warnings":[{{"code":"{PLUGIN_CHANGE_WARNING_CODE}","text":"a\u001b[2Jb"}}]}}"#,
        op("queued", "")
    );
    let (code, _, _, err) = run_verb(
        &install_words(),
        Some("--wait"),
        FAST,
        vec![(202, hostile), (200, done)],
        "p9w-ctl",
    );
    assert_eq!(code, 0, "{err}");
    assert!(!err.contains('\u{1b}'), "{err:?}");
    assert!(
        err.contains(&format!(
            "warning {PLUGIN_CHANGE_WARNING_CODE}: a\\u{{1b}}[2Jb"
        )),
        "{err:?}"
    );
}
