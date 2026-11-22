//! S2.19 slice 16: `system time-policy show|set`, `bucket integrity show|set` and `namespace backup-policies
//! create|show|verify`, the seven cluster-authority verbs. Parsing and the requests they build (each held to its
//! registry row and to the agent's own If-Match rule), the refusals, the authority gate (nothing is sent at node
//! authority, a listener confirms it), the runs over the pinned TLS fixture of `remote::racks::tests` with the exact
//! bytes and headers, and the bounds held equal to the rows. Every token here is an obvious fake.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::ErrorKind;

use nv_stx_mgmt_api::route::{self, BodyKind, IdempotencyRule, Method, ROUTES, RevisionRule};

use super::*;
use crate::remote::{
    BACKUP_POLICY_MAX_BYTES, BACKUP_VERIFY_MAX_BYTES, BUCKET_INTEGRITY_MAX_BYTES, EXIT_INTEGRITY,
    EXIT_USAGE, TIME_POLICY_MAX_BYTES, get_target, installation_request,
};

const BK: &str = "bk_00000000000000000000000001";
const BP: &str = "bp_00000000000000000000000001";
const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRS";
/// A P-256 SubjectPublicKeyInfo in base64 (the curve's generator point: public, nobody's key).
const ANCHOR: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9Q==";

/// The agent's reading of the time policy's `If-Match` (`services/nv-stx-agent/src/mgmt/cluster_dispatch.rs`
/// `outer_request_acting`: `create_only` for `cluster_dispatch_system.rs` `is_system_write_row`, which names
/// `system.time_policy.update`): `"0"` or `"r0"` expects no policy, otherwise `revision_of`.
fn agent_time_policy_if_match(tag: &str) -> Option<u64> {
    if matches!(tag, "\"0\"" | "\"r0\"") {
        Some(0)
    } else {
        agent_revision_of(tag)
    }
}

/// The registry row of `operation` (the generated route table, an independent source).
fn row(operation: &str) -> &'static route::RouteSpec {
    ROUTES
        .iter()
        .find(|r| r.operation.0 == operation)
        .unwrap_or_else(|| panic!("no row {operation}"))
}

/// The operation `method path` resolves to through the route table.
fn op(m: Method, p: &str) -> &'static str {
    route::resolve(m.as_str(), p)
        .map(|(row, _)| row.operation.0)
        .unwrap_or("unresolved")
}

fn parse(w: &[&str]) -> Result<Command, String> {
    parse_argv(&node_argv(w)).map(|r| r.command)
}

/// The seven verbs, each one valid invocation (files named, never read at parse).
fn verbs() -> [Vec<&'static str>; 7] {
    [
        vec!["system", "time-policy", "show"],
        vec![
            "system",
            "time-policy",
            "set",
            "--file",
            "/t.json",
            "--if-match",
            "0",
        ],
        vec![
            "bucket",
            "integrity",
            "show",
            "--namespace",
            NS,
            "--bucket-id",
            BK,
        ],
        vec![
            "bucket",
            "integrity",
            "set",
            "--namespace",
            NS,
            "--bucket-id",
            BK,
            "--file",
            "/i.json",
            "--if-match",
            "2",
        ],
        vec![
            "namespace",
            "backup-policies",
            "create",
            "--namespace",
            NS,
            "--file",
            "/b.json",
        ],
        vec![
            "namespace",
            "backup-policies",
            "show",
            "--namespace",
            NS,
            BP,
        ],
        vec![
            "namespace",
            "backup-policies",
            "verify",
            "--namespace",
            NS,
            BP,
            "--seq",
            "7",
            "--trust-anchor",
            ANCHOR,
        ],
    ]
}

/// S2.19 slice 16, ALLOW: the seven verbs parse to their commands (the caller's key or none) and each builds exactly
/// its request, resolved through the route table to its own row: the reads `GET` their paths; `system time-policy set`
/// `PATCH`es with `If-Match: "r0"` or `"r<n>"`, which the agent's rule for that row reads back as the same generation;
/// `bucket integrity set` `PUT`s with `"r<n>"`, which `revision_of` reads back; the create `POST`s with no `If-Match`;
/// the file bodies are the caller's (read at run, so `None` here); the verify `POST`s `{"seq", "trust_anchor"}` with no
/// `If-Match`. The rows say which of them read a key and a tag, and the commands agree.
#[test]
fn s219_slice16_the_verbs_parse_and_build_their_requests() {
    let [
        show_tp,
        set_tp,
        show_bi,
        set_bi,
        create_bp,
        show_bp,
        verify_bp,
    ] = verbs().map(|w| parse(&w).unwrap());
    assert_eq!(show_tp, Command::TimePolicyShow);
    assert_eq!(
        set_tp,
        Command::TimePolicySet {
            file: PathBuf::from("/t.json"),
            if_match: 0,
            key: None,
        }
    );
    assert_eq!(
        show_bi,
        Command::BucketIntegrityShow {
            namespace: NS.to_owned(),
            bucket_id: BK.to_owned(),
        }
    );
    assert_eq!(
        set_bi,
        Command::BucketIntegritySet {
            namespace: NS.to_owned(),
            bucket_id: BK.to_owned(),
            file: PathBuf::from("/i.json"),
            if_match: 2,
            key: None,
        }
    );
    assert_eq!(
        create_bp,
        Command::BackupPolicyCreate {
            namespace: NS.to_owned(),
            file: PathBuf::from("/b.json"),
            key: None,
        }
    );
    assert_eq!(
        show_bp,
        Command::BackupPolicyShow {
            namespace: NS.to_owned(),
            policy: BP.to_owned(),
        }
    );
    assert_eq!(
        verify_bp,
        Command::BackupPolicyVerify {
            namespace: NS.to_owned(),
            policy: BP.to_owned(),
            seq: 7,
            trust_anchor: ANCHOR.to_owned(),
        }
    );
    // the caller's key is kept on each write
    for mut w in [verbs()[1].clone(), verbs()[3].clone(), verbs()[4].clone()] {
        w.extend(["--idempotency-key", KEY]);
        let key = match parse(&w).unwrap() {
            Command::TimePolicySet { key, .. }
            | Command::BucketIntegritySet { key, .. }
            | Command::BackupPolicyCreate { key, .. } => key,
            c => panic!("{c:?}"),
        };
        assert_eq!(key.as_deref(), Some(KEY), "{w:?}");
    }
    // the reads
    let base = format!("/v1/namespaces/{NS}");
    for (c, path, operation) in [
        (
            &show_tp,
            "/v1/system/time-policy".to_owned(),
            "system.time_policy.get",
        ),
        (
            &show_bi,
            format!("{base}/buckets/{BK}/integrity"),
            "namespaces.buckets.integrity.get",
        ),
        (
            &show_bp,
            format!("{base}/backup-policies/{BP}"),
            "namespaces.backup_policies.get",
        ),
    ] {
        let target = get_target(c).unwrap();
        assert_eq!(target, path);
        assert_eq!(op(Method::Get, &target), operation);
        assert!(installation_request(c).is_none(), "{c:?}");
    }
    // the time policy set: generation 0 and n, each as the agent reads it
    let (m, p, im, b, replay) = installation_request(&set_tp).unwrap();
    assert_eq!(
        (m, p.as_str(), im.as_deref(), b),
        (
            Method::Patch,
            "/v1/system/time-policy",
            Some("\"r0\""),
            None
        )
    );
    assert_eq!(op(m, &p), "system.time_policy.update");
    assert_eq!(agent_time_policy_if_match(im.as_deref().unwrap()), Some(0));
    assert_eq!(replay, "system time-policy set --file /t.json --if-match 0");
    let mut w = verbs()[1].clone();
    w[6] = "17";
    let (_, _, im, _, _) = installation_request(&parse(&w).unwrap()).unwrap();
    assert_eq!(im.as_deref(), Some("\"r17\""));
    assert_eq!(agent_time_policy_if_match(im.as_deref().unwrap()), Some(17));
    // the bucket integrity set
    let (m, p, im, b, replay) = installation_request(&set_bi).unwrap();
    assert_eq!(
        (m, p.clone(), im.as_deref(), b),
        (
            Method::Put,
            format!("{base}/buckets/{BK}/integrity"),
            Some("\"r2\""),
            None
        )
    );
    assert_eq!(op(m, &p), "namespaces.buckets.integrity.update");
    assert_eq!(agent_revision_of(im.as_deref().unwrap()), Some(2));
    assert_eq!(
        replay,
        format!(
            "bucket integrity set --namespace {NS} --bucket-id {BK} --file /i.json --if-match 2"
        )
    );
    // the backup policy create
    let (m, p, im, b, replay) = installation_request(&create_bp).unwrap();
    assert_eq!(
        (m, p.clone(), im, b),
        (Method::Post, format!("{base}/backup-policies"), None, None)
    );
    assert_eq!(op(m, &p), "namespaces.backup_policies.create");
    assert_eq!(
        replay,
        format!("namespace backup-policies create --namespace {NS} --file /b.json")
    );
    // the verify: exact body bytes, no tag
    let (m, p, im, b, replay) = installation_request(&verify_bp).unwrap();
    assert_eq!(
        (m, p.clone(), im),
        (
            Method::Post,
            format!("{base}/backup-policies/{BP}/verify"),
            None
        )
    );
    assert_eq!(op(m, &p), "namespaces.backup_policies.verify");
    assert_eq!(
        String::from_utf8(b.unwrap()).unwrap(),
        format!("{{\"seq\":\"7\",\"trust_anchor\":\"{ANCHOR}\"}}")
    );
    assert!(!replay.contains(ANCHOR), "{replay}");
    // the rows: the two sets need If-Match, the three writes a key, the verify and the create neither tag
    for (operation, revision, idempotency) in [
        (
            "system.time_policy.update",
            RevisionRule::IfMatchRequired,
            true,
        ),
        (
            "namespaces.buckets.integrity.update",
            RevisionRule::IfMatchRequired,
            true,
        ),
        (
            "namespaces.backup_policies.create",
            RevisionRule::None,
            true,
        ),
        (
            "namespaces.backup_policies.verify",
            RevisionRule::None,
            false,
        ),
    ] {
        let r = row(operation);
        assert_eq!(r.revision, revision, "{operation}");
        assert_eq!(
            matches!(r.idempotency, IdempotencyRule::Required),
            idempotency,
            "{operation}"
        );
        if !idempotency {
            assert!(
                matches!(r.idempotency, IdempotencyRule::NotApplicable),
                "{operation}"
            );
        }
    }
    // each of the seven is a cluster-only row
    for (c, operation) in [
        ("system time-policy show", "system.time_policy.get"),
        ("system time-policy set", "system.time_policy.update"),
        ("bucket integrity show", "namespaces.buckets.integrity.get"),
        (
            "bucket integrity set",
            "namespaces.buckets.integrity.update",
        ),
        (
            "namespace backup-policies create",
            "namespaces.backup_policies.create",
        ),
        (
            "namespace backup-policies show",
            "namespaces.backup_policies.get",
        ),
        (
            "namespace backup-policies verify",
            "namespaces.backup_policies.verify",
        ),
    ] {
        assert!(
            crate::remote::CLI_CALLS.contains(&(c, operation)),
            "{c} {operation}"
        );
        let a = row(operation).authorities;
        assert!(a.cluster && !a.node, "{operation}: {a:?}");
    }
}

/// S2.19 slice 16, DENY, nothing built: malformed or path-shaped IDs (and an ID of another kind), a time policy
/// generation or integrity revision outside each rule (the integrity row has no "no record" form: 0 is refused), a seq
/// or trust anchor outside `BackupPolicyVerify`'s form, missing options, and each verb's options on another verb.
#[test]
fn s219_slice16_refusals_bad_ids_missing_options_and_option_ownership() {
    let path_ns = format!("{NS}/x");
    let path_bk = format!("{BK}/x");
    let path_bp = format!("{BP}/x");
    let short_anchor = &ANCHOR[..120];
    let bad_char_anchor = format!("{}*{}", &ANCHOR[..10], &ANCHOR[11..]);
    let no_pad_anchor = format!("{}AA", &ANCHOR[..122]);
    let cases: Vec<(&str, Vec<&str>)> = vec![
        // IDs
        (
            "integrity ns",
            vec![
                "bucket",
                "integrity",
                "show",
                "--namespace",
                "ns_nope",
                "--bucket-id",
                BK,
            ],
        ),
        (
            "integrity path-shaped ns",
            vec![
                "bucket",
                "integrity",
                "show",
                "--namespace",
                &path_ns,
                "--bucket-id",
                BK,
            ],
        ),
        (
            "integrity bucket",
            vec![
                "bucket",
                "integrity",
                "show",
                "--namespace",
                NS,
                "--bucket-id",
                "bk_nope",
            ],
        ),
        (
            "integrity path-shaped bucket",
            vec![
                "bucket",
                "integrity",
                "show",
                "--namespace",
                NS,
                "--bucket-id",
                &path_bk,
            ],
        ),
        (
            "integrity bucket kind",
            vec![
                "bucket",
                "integrity",
                "show",
                "--namespace",
                NS,
                "--bucket-id",
                BP,
            ],
        ),
        (
            "policy",
            vec![
                "namespace",
                "backup-policies",
                "show",
                "--namespace",
                NS,
                "bp_nope",
            ],
        ),
        (
            "path-shaped policy",
            vec![
                "namespace",
                "backup-policies",
                "show",
                "--namespace",
                NS,
                &path_bp,
            ],
        ),
        (
            "policy kind",
            vec![
                "namespace",
                "backup-policies",
                "show",
                "--namespace",
                NS,
                BK,
            ],
        ),
        (
            "create ns",
            vec![
                "namespace",
                "backup-policies",
                "create",
                "--namespace",
                "x",
                "--file",
                "/b",
            ],
        ),
        // revisions
        (
            "tp r2",
            vec![
                "system",
                "time-policy",
                "set",
                "--file",
                "/t",
                "--if-match",
                "r2",
            ],
        ),
        (
            "tp 00",
            vec![
                "system",
                "time-policy",
                "set",
                "--file",
                "/t",
                "--if-match",
                "00",
            ],
        ),
        (
            "tp 02",
            vec![
                "system",
                "time-policy",
                "set",
                "--file",
                "/t",
                "--if-match",
                "02",
            ],
        ),
        (
            "tp -1",
            vec![
                "system",
                "time-policy",
                "set",
                "--file",
                "/t",
                "--if-match",
                "-1",
            ],
        ),
        (
            "bi 0",
            vec![
                "bucket",
                "integrity",
                "set",
                "--namespace",
                NS,
                "--bucket-id",
                BK,
                "--file",
                "/i",
                "--if-match",
                "0",
            ],
        ),
        (
            "bi r2",
            vec![
                "bucket",
                "integrity",
                "set",
                "--namespace",
                NS,
                "--bucket-id",
                BK,
                "--file",
                "/i",
                "--if-match",
                "r2",
            ],
        ),
        // verify body
        (
            "seq 07",
            vec![
                "namespace",
                "backup-policies",
                "verify",
                "--namespace",
                NS,
                BP,
                "--seq",
                "07",
                "--trust-anchor",
                ANCHOR,
            ],
        ),
        (
            "seq over u64",
            vec![
                "namespace",
                "backup-policies",
                "verify",
                "--namespace",
                NS,
                BP,
                "--seq",
                "18446744073709551616",
                "--trust-anchor",
                ANCHOR,
            ],
        ),
        (
            "seq -1",
            vec![
                "namespace",
                "backup-policies",
                "verify",
                "--namespace",
                NS,
                BP,
                "--seq",
                "-1",
                "--trust-anchor",
                ANCHOR,
            ],
        ),
        (
            "short anchor",
            vec![
                "namespace",
                "backup-policies",
                "verify",
                "--namespace",
                NS,
                BP,
                "--seq",
                "7",
                "--trust-anchor",
                short_anchor,
            ],
        ),
        (
            "anchor char",
            vec![
                "namespace",
                "backup-policies",
                "verify",
                "--namespace",
                NS,
                BP,
                "--seq",
                "7",
                "--trust-anchor",
                &bad_char_anchor,
            ],
        ),
        (
            "anchor padding",
            vec![
                "namespace",
                "backup-policies",
                "verify",
                "--namespace",
                NS,
                BP,
                "--seq",
                "7",
                "--trust-anchor",
                &no_pad_anchor,
            ],
        ),
        // missing options
        (
            "tp no file",
            vec!["system", "time-policy", "set", "--if-match", "1"],
        ),
        (
            "tp no if-match",
            vec!["system", "time-policy", "set", "--file", "/t"],
        ),
        (
            "bi no namespace",
            vec!["bucket", "integrity", "show", "--bucket-id", BK],
        ),
        (
            "bi no bucket",
            vec!["bucket", "integrity", "show", "--namespace", NS],
        ),
        (
            "bi no if-match",
            vec![
                "bucket",
                "integrity",
                "set",
                "--namespace",
                NS,
                "--bucket-id",
                BK,
                "--file",
                "/i",
            ],
        ),
        (
            "bi no file",
            vec![
                "bucket",
                "integrity",
                "set",
                "--namespace",
                NS,
                "--bucket-id",
                BK,
                "--if-match",
                "1",
            ],
        ),
        (
            "create no file",
            vec!["namespace", "backup-policies", "create", "--namespace", NS],
        ),
        (
            "create no namespace",
            vec!["namespace", "backup-policies", "create", "--file", "/b"],
        ),
        (
            "show no policy",
            vec!["namespace", "backup-policies", "show", "--namespace", NS],
        ),
        (
            "show no namespace",
            vec!["namespace", "backup-policies", "show", BP],
        ),
        (
            "verify no seq",
            vec![
                "namespace",
                "backup-policies",
                "verify",
                "--namespace",
                NS,
                BP,
                "--trust-anchor",
                ANCHOR,
            ],
        ),
        (
            "verify no anchor",
            vec![
                "namespace",
                "backup-policies",
                "verify",
                "--namespace",
                NS,
                BP,
                "--seq",
                "7",
            ],
        ),
        // ownership
        (
            "tp show --if-match",
            vec!["system", "time-policy", "show", "--if-match", "1"],
        ),
        (
            "tp set --namespace",
            vec![
                "system",
                "time-policy",
                "set",
                "--file",
                "/t",
                "--if-match",
                "1",
                "--namespace",
                NS,
            ],
        ),
        (
            "bi show --file",
            vec![
                "bucket",
                "integrity",
                "show",
                "--namespace",
                NS,
                "--bucket-id",
                BK,
                "--file",
                "/i",
            ],
        ),
        (
            "bi show --idempotency-key",
            vec![
                "bucket",
                "integrity",
                "show",
                "--namespace",
                NS,
                "--bucket-id",
                BK,
                "--idempotency-key",
                KEY,
            ],
        ),
        (
            "create --if-match",
            vec![
                "namespace",
                "backup-policies",
                "create",
                "--namespace",
                NS,
                "--file",
                "/b",
                "--if-match",
                "1",
            ],
        ),
        (
            "create --bucket-id",
            vec![
                "namespace",
                "backup-policies",
                "create",
                "--namespace",
                NS,
                "--file",
                "/b",
                "--bucket-id",
                BK,
            ],
        ),
        (
            "verify --idempotency-key",
            vec![
                "namespace",
                "backup-policies",
                "verify",
                "--namespace",
                NS,
                BP,
                "--seq",
                "7",
                "--trust-anchor",
                ANCHOR,
                "--idempotency-key",
                KEY,
            ],
        ),
        (
            "verify --file",
            vec![
                "namespace",
                "backup-policies",
                "verify",
                "--namespace",
                NS,
                BP,
                "--seq",
                "7",
                "--trust-anchor",
                ANCHOR,
                "--file",
                "/v",
            ],
        ),
        (
            "show --seq",
            vec![
                "namespace",
                "backup-policies",
                "show",
                "--namespace",
                NS,
                BP,
                "--seq",
                "7",
            ],
        ),
        (
            "--seq elsewhere",
            vec!["metrics", "--namespace", NS, "--seq", "7"],
        ),
        (
            "--trust-anchor elsewhere",
            vec!["system", "time-policy", "show", "--trust-anchor", ANCHOR],
        ),
        (
            "--bucket-id on the backup policy show",
            vec![
                "namespace",
                "backup-policies",
                "show",
                "--namespace",
                NS,
                BP,
                "--bucket-id",
                BK,
            ],
        ),
    ];
    for (why, w) in &cases {
        let r = parse(w);
        assert!(r.is_err(), "{why}: {w:?} parsed to {r:?}");
    }
    // the ownership texts name the new verbs
    let e = parse(
        &cases
            .iter()
            .find(|(w, _)| *w == "--seq elsewhere")
            .unwrap()
            .1,
    )
    .unwrap_err();
    assert_eq!(
        e,
        "--seq and --trust-anchor belong to `namespace backup-policies verify` and `namespace restores create` only"
    );
    let e = parse(&["system", "time-policy", "show", "--if-match", "1"]).unwrap_err();
    // the --if-match clause (up to its first " only") names both new verbs; other slices' verbs share the list
    let if_match = e
        .strip_prefix("--if-match belongs to ")
        .and_then(|s| s.split(" only").next())
        .unwrap_or_else(|| panic!("{e}"));
    assert!(
        if_match.contains("`system time-policy set`")
            && if_match.contains("`bucket integrity set`"),
        "{e}"
    );
    let e = parse(
        &cases
            .iter()
            .find(|(w, _)| *w == "create --bucket-id")
            .unwrap()
            .1,
    )
    .unwrap_err();
    // the --bucket-id list is shared with slice 15 (plugin bindings): the whole message names both
    assert!(
        e.contains(
            "--bucket-id belongs to `index list`, `bucket versions`, `bucket show`, `bucket integrity show|set`, `bucket \
             ownership transfer` and the `bucket plugin-bindings` verbs only"
        ),
        "{e}"
    );
    let e = parse(&[
        "system",
        "time-policy",
        "set",
        "--if-match",
        "x",
        "--file",
        "/t",
    ])
    .unwrap_err();
    assert!(e.contains("is not a time policy generation"), "{e}");
}

/// One verb at cluster authority against a listener that serves `response` over the pinned TLS fixture and keeps the
/// whole request (head and its `Content-Length` body): the exit, stdout, stderr, the head and the body.
fn run_full(words: &[&str], response: Vec<u8>) -> (u8, String, String, String, Vec<u8>) {
    let d = tmp("s16");
    let (cfg, ca) = card(&d);
    let tok = token_file(&d);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let Ok((tcp, _)) = l.accept() else { return };
        let mut tls = rustls::StreamOwned::new(ServerConnection::new(cfg).unwrap(), tcp);
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if tls.read(&mut b).unwrap_or(0) == 0 {
                return;
            }
            head.push(b[0]);
        }
        let head = String::from_utf8(head).unwrap();
        let len = head
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .map_or(0, |n| n.trim().parse::<usize>().unwrap());
        let mut body = vec![0u8; len];
        tls.read_exact(&mut body).unwrap();
        let _ = tx.send((head, body));
        let _ = tls.write_all(&response);
        tls.conn.send_close_notify();
        let _ = tls.flush();
    });
    let ep = format!("https://127.0.0.1:{port}");
    let mut argv = vec![
        "--authority",
        "cluster",
        "--endpoint",
        &ep,
        "--ca-file",
        ca.to_str().unwrap(),
        "--token-file",
        tok.to_str().unwrap(),
        "--output",
        "json",
    ];
    argv.extend_from_slice(words);
    let Ok(Invocation::Remote(r)) = profile::parse(&argv, &no_env) else {
        panic!("{argv:?} did not parse");
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_with(&r, &|_| true, &mut out, &mut err);
    let (head, body) = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .unwrap_or_default();
    let _ = std::fs::remove_dir_all(d);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
        head,
        body,
    )
}

/// A plain TCP listener that must see no connection: its endpoint, and a check that nothing connected.
fn silent_listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let ep = format!("https://127.0.0.1:{}", l.local_addr().unwrap().port());
    (l, ep)
}

fn assert_nothing_connected(l: &TcpListener, why: &str) {
    match l.accept() {
        Err(e) if e.kind() == ErrorKind::WouldBlock => {}
        Ok(_) => panic!("{why}: a connection reached the listener"),
        Err(e) => panic!("{why}: {e}"),
    }
}

/// S2.19 slice 16, DENY (SEAM-17 INV-MGT-03): each of the seven verbs at node authority, through the whole CLI
/// (`run_cli`, a token file and the node's CA as a node call would have), exits 2 naming the cluster route, and the
/// listener at its endpoint sees no connection: nothing is sent.
#[test]
fn s219_slice16_deny_all_seven_refused_at_node_authority_nothing_sent() {
    let d = tmp("s16-deny");
    let (_, ca) = card(&d);
    let tok = token_file(&d);
    for w in verbs() {
        let (l, ep) = silent_listener();
        let mut argv = vec![
            "--endpoint",
            &ep,
            "--ca-file",
            ca.to_str().unwrap(),
            "--token-file",
            tok.to_str().unwrap(),
        ];
        argv.extend_from_slice(&w);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = crate::run_cli(Some(&argv), &no_env, &mut out, &mut err);
        let all = format!(
            "{}{}",
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap()
        );
        assert_eq!(code, EXIT_USAGE, "{w:?}: {all}");
        assert!(all.contains("is a cluster-authority route"), "{w:?}: {all}");
        assert_nothing_connected(&l, &w.join(" "));
        // the profile grammar refuses it the same way
        let e = profile::parse(&node_argv(&w), &no_env).err().unwrap();
        assert!(e.contains("is a cluster-authority route"), "{w:?}: {e}");
    }
    let _ = std::fs::remove_dir_all(d);
}

/// S2.19 slice 16, ALLOW: each of the seven verbs at `--authority cluster` parses to its remote command and is served:
/// one request reaches the cluster listener with the verb's method and path and the bearer in the header, and a 200
/// exits 0.
#[test]
fn s219_slice16_allow_all_seven_served_at_cluster_authority() {
    let d = tmp("s16-allow");
    let (tp, bi, bp) = (d.join("t.json"), d.join("i.json"), d.join("b.json"));
    std::fs::write(&tp, b"{}").unwrap();
    std::fs::write(&bi, br#"{"require_whole_sha256":true}"#).unwrap();
    std::fs::write(&bp, b"{}").unwrap();
    let base = format!("/v1/namespaces/{NS}");
    let expect = [
        "GET /v1/system/time-policy".to_owned(),
        "PATCH /v1/system/time-policy".to_owned(),
        format!("GET {base}/buckets/{BK}/integrity"),
        format!("PUT {base}/buckets/{BK}/integrity"),
        format!("POST {base}/backup-policies"),
        format!("GET {base}/backup-policies/{BP}"),
        format!("POST {base}/backup-policies/{BP}/verify"),
    ];
    let files = [
        ("/t.json", tp.to_str().unwrap()),
        ("/i.json", bi.to_str().unwrap()),
        ("/b.json", bp.to_str().unwrap()),
    ];
    for (w, line) in verbs().into_iter().zip(expect) {
        let w: Vec<&str> = w
            .into_iter()
            .map(|a| files.iter().find(|(k, _)| *k == a).map_or(a, |(_, v)| *v))
            .collect();
        let mut v = node_argv(&["--authority", "cluster"]);
        v.extend_from_slice(&w);
        assert!(
            matches!(profile::parse(&v, &no_env), Ok(Invocation::Remote(_))),
            "{w:?}: {:?}",
            profile::parse(&v, &no_env).err()
        );
        // the verify's answer is a verify answer: it exits 0 only on `"verified": true` (the XO's MAJOR ruling)
        let answer = if w.get(2) == Some(&"verify") {
            "{\"verified\":true,\"refused\":[]}"
        } else {
            "{\"ok\":true}"
        };
        let (code, out, err, head, _) = run_full(&w, json_response(200, answer));
        assert_eq!(code, 0, "{w:?}: {err}");
        assert_eq!(out.trim_end(), answer, "{w:?}");
        assert!(
            head.starts_with(&format!("{line} HTTP/1.1\r\n")),
            "{w:?}: {head}"
        );
        assert!(
            head.contains(&format!("Authorization: Bearer {TOKEN}\r\n")),
            "{head}"
        );
    }
    let _ = std::fs::remove_dir_all(d);
}

/// S2.19 slice 16, end to end over the pinned TLS fixture at cluster authority, exact bytes and headers. ALLOW: the
/// time policy set sends the file's bytes exactly with `If-Match: "r0"`, the caller's `Idempotency-Key` and a JSON
/// `Content-Length`; the integrity set sends `If-Match: "r4"` and a generated key; the create sends no `If-Match`; the
/// verify sends its typed body exactly and neither a key nor a tag; a show sends no body and no key. DENY: a 403 problem
/// (`AUZ_DENIED`: not the system super-admin) exits 4 and names the key to replay with.
#[test]
fn s219_slice16_end_to_end_over_tls_exact_bytes_headers_and_a_4xx_exit() {
    const DENIED: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"T\",\"status\":403,\
\"code\":\"permission_denied\",\"detail_code\":\"AUZ_DENIED\",\"detail\":\"d\",\
\"request_id\":\"rq_00000000000000000000000001\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
    let d = tmp("s16-e2e");
    let f = d.join("policy.json");
    // not canonical JSON on purpose: the bytes go as they are, never re-encoded
    let doc = b"{ \"sources\": [],\n  \"hardening\": \"strict\" }\n";
    std::fs::write(&f, doc).unwrap();
    let fp = f.to_str().unwrap();
    let set_tp = [
        "system",
        "time-policy",
        "set",
        "--file",
        fp,
        "--if-match",
        "0",
        "--idempotency-key",
        KEY,
    ];
    let (code, _, err, head, body) = run_full(&set_tp, json_response(200, "{}"));
    assert_eq!(code, 0, "{err}");
    assert!(
        head.starts_with("PATCH /v1/system/time-policy HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(head.contains("If-Match: \"r0\"\r\n"), "{head}");
    assert!(
        head.contains(&format!("Idempotency-Key: {KEY}\r\n")),
        "{head}"
    );
    assert!(
        head.contains("Content-Type: application/json\r\n"),
        "{head}"
    );
    assert!(
        head.contains(&format!("Content-Length: {}\r\n", doc.len())),
        "{head}"
    );
    assert_eq!(body, doc);
    // the integrity set: the revision's ETag, a generated key
    let integrity = br#"{"require_whole_sha256":false}"#;
    std::fs::write(&f, integrity).unwrap();
    let set_bi = [
        "bucket",
        "integrity",
        "set",
        "--namespace",
        NS,
        "--bucket-id",
        BK,
        "--file",
        fp,
        "--if-match",
        "4",
    ];
    let (code, _, err, head, body) = run_full(&set_bi, json_response(200, "{}"));
    assert_eq!(code, 0, "{err}");
    assert!(
        head.starts_with(&format!(
            "PUT /v1/namespaces/{NS}/buckets/{BK}/integrity HTTP/1.1\r\n"
        )),
        "{head}"
    );
    assert!(head.contains("If-Match: \"r4\"\r\n"), "{head}");
    let sent_key = head
        .lines()
        .find_map(|l| l.strip_prefix("Idempotency-Key: "))
        .unwrap();
    assert!(
        nv_stx_mgmt_api::package::idempotency(sent_key).is_ok(),
        "{sent_key}"
    );
    assert_eq!(body, integrity);
    // the create: no If-Match
    let create = br#"{"destination":{"kind":"development_loopback","bucket":"bkp","prefix":""},"interval_s":300,"verify_every_s":1}"#;
    std::fs::write(&f, create).unwrap();
    let create_w = [
        "namespace",
        "backup-policies",
        "create",
        "--namespace",
        NS,
        "--file",
        fp,
    ];
    let (code, _, err, head, body) = run_full(&create_w, json_response(201, "{}"));
    assert_eq!(code, 0, "{err}");
    assert!(
        head.starts_with(&format!(
            "POST /v1/namespaces/{NS}/backup-policies HTTP/1.1\r\n"
        )),
        "{head}"
    );
    assert!(!head.contains("If-Match"), "{head}");
    assert!(head.contains("Idempotency-Key: "), "{head}");
    assert_eq!(body, create);
    // the verify: the typed body exactly, no key, no tag
    let verify = verbs()[6].clone();
    let (code, _, err, head, body) = run_full(
        &verify,
        json_response(200, r#"{"verified":true,"refused":[]}"#),
    );
    assert_eq!(code, 0, "{err}");
    let want = format!("{{\"seq\":\"7\",\"trust_anchor\":\"{ANCHOR}\"}}");
    assert_eq!(String::from_utf8(body).unwrap(), want);
    assert!(
        head.contains(&format!("Content-Length: {}\r\n", want.len())),
        "{head}"
    );
    assert!(
        !head.contains("If-Match") && !head.contains("Idempotency-Key"),
        "{head}"
    );
    // a show: no body, no key
    let (code, _, err, head, body) = run_full(&verbs()[0], json_response(200, "{}"));
    assert_eq!(code, 0, "{err}");
    assert!(
        !head.contains("Idempotency-Key") && !head.contains("Content-Length"),
        "{head}"
    );
    assert!(body.is_empty());
    // DENY: a 403 exits 4 and names the key to replay with
    std::fs::write(&f, doc).unwrap();
    let (code, out, err, head, _) = run_full(&set_tp, json_response(403, DENIED));
    assert!(head.starts_with("PATCH "), "{head}");
    assert_eq!(code, 4, "{out} {err}");
    assert!(
        out.contains("AUZ_DENIED") || err.contains("HTTP 403"),
        "{out} {err}"
    );
    assert!(err.contains(&format!("idempotency key: {KEY}")), "{err}");
    let _ = std::fs::remove_dir_all(d);
}

/// S2.19 slice 16, DENY before any connection: each file verb's file one byte over its row's bound, and a file that
/// cannot be read, exit 2 and the listener sees nothing. ALLOW at the edge: a file of exactly the bound is sent whole.
#[test]
fn s219_slice16_oversize_and_unreadable_files_are_refused_before_any_connection() {
    let d = tmp("s16-big");
    let (_, ca) = card(&d);
    let tok = token_file(&d);
    let f = d.join("big.json");
    let fp = f.to_str().unwrap().to_owned();
    let missing = d.join("absent.json").to_str().unwrap().to_owned();
    let run_at = |ep: &str, w: &[&str]| -> (u8, String) {
        let mut argv = vec![
            "--authority",
            "cluster",
            "--endpoint",
            ep,
            "--ca-file",
            ca.to_str().unwrap(),
            "--token-file",
            tok.to_str().unwrap(),
        ];
        argv.extend_from_slice(w);
        let Ok(Invocation::Remote(r)) = profile::parse(&argv, &no_env) else {
            panic!("{argv:?} did not parse");
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_with(&r, &|_| true, &mut out, &mut err);
        (code, String::from_utf8(err).unwrap())
    };
    let file_verbs = |p: &str| -> [(Vec<String>, usize); 3] {
        let s = |v: &[&str]| v.iter().map(|a| (*a).to_owned()).collect::<Vec<String>>();
        [
            (
                s(&[
                    "system",
                    "time-policy",
                    "set",
                    "--file",
                    p,
                    "--if-match",
                    "3",
                ]),
                TIME_POLICY_MAX_BYTES,
            ),
            (
                s(&[
                    "bucket",
                    "integrity",
                    "set",
                    "--namespace",
                    NS,
                    "--bucket-id",
                    BK,
                    "--file",
                    p,
                    "--if-match",
                    "3",
                ]),
                BUCKET_INTEGRITY_MAX_BYTES,
            ),
            (
                s(&[
                    "namespace",
                    "backup-policies",
                    "create",
                    "--namespace",
                    NS,
                    "--file",
                    p,
                ]),
                BACKUP_POLICY_MAX_BYTES,
            ),
        ]
    };
    for (w, max) in file_verbs(&fp) {
        let w: Vec<&str> = w.iter().map(String::as_str).collect();
        std::fs::write(&f, vec![b' '; max + 1]).unwrap();
        let (l, ep) = silent_listener();
        let (code, err) = run_at(&ep, &w);
        assert_eq!(code, EXIT_USAGE, "{w:?}: {err}");
        assert!(err.contains(&format!("takes at most {max}")), "{err}");
        assert_nothing_connected(&l, &w.join(" "));
        // ALLOW at the edge: exactly the bound goes whole
        std::fs::write(&f, vec![b' '; max]).unwrap();
        let (code, _, err, head, body) = run_full(&w, json_response(200, "{}"));
        assert_eq!(code, 0, "{w:?}: {err}");
        assert!(
            head.contains(&format!("Content-Length: {max}\r\n")),
            "{head}"
        );
        assert_eq!(body.len(), max);
    }
    for (w, _) in file_verbs(&missing) {
        let w: Vec<&str> = w.iter().map(String::as_str).collect();
        let (l, ep) = silent_listener();
        let (code, err) = run_at(&ep, &w);
        assert_eq!(code, EXIT_USAGE, "{w:?}: {err}");
        assert!(err.contains("cannot read"), "{err}");
        assert_nothing_connected(&l, &w.join(" "));
    }
    let _ = std::fs::remove_dir_all(d);
}

/// S2.19 slice 16: each bound a file is held to is its registry row's `max_bytes` (the route table, an independent
/// source), and the largest verify body nv-stxctl builds (the largest u64 seq, a full anchor) fits the verify row's.
#[test]
fn s219_slice16_the_bounds_are_the_rows() {
    for (operation, max) in [
        ("system.time_policy.update", TIME_POLICY_MAX_BYTES),
        (
            "namespaces.buckets.integrity.update",
            BUCKET_INTEGRITY_MAX_BYTES,
        ),
        ("namespaces.backup_policies.create", BACKUP_POLICY_MAX_BYTES),
        ("namespaces.backup_policies.verify", BACKUP_VERIFY_MAX_BYTES),
    ] {
        assert_eq!(
            row(operation).body,
            BodyKind::Json {
                max_bytes: u32::try_from(max).unwrap()
            },
            "{operation}"
        );
    }
    let largest = Command::BackupPolicyVerify {
        namespace: NS.to_owned(),
        policy: BP.to_owned(),
        seq: u64::MAX,
        trust_anchor: ANCHOR.to_owned(),
    };
    let (_, _, _, body, _) = installation_request(&largest).unwrap();
    let n = body.unwrap().len();
    assert_eq!(n, 172);
    assert!(n <= BACKUP_VERIFY_MAX_BYTES, "{n}");
}

/// XO ruling (MAJOR, 21 November 2026): a backup verification that did not verify never reads as success to a script.
/// `"verified": true` exits 0; `"verified": false` is the integrity exit 14, and so is an answer that does not say
/// `true` (absent, not a bool), fail closed. The body is still printed either way.
#[test]
fn s219_slice16_verify_exits_14_unless_the_answer_says_verified_true() {
    let verify = verbs()[6].clone();
    let (code, out, err, _, _) = run_full(
        &verify,
        json_response(200, r#"{"verified":true,"refused":[]}"#),
    );
    assert_eq!(code, 0, "verified:true is success: {err}");
    assert!(out.contains("\"verified\":true"), "{out}");
    let (code, out, err, _, _) = run_full(
        &verify,
        json_response(200, r#"{"verified":false,"refused":["sig"]}"#),
    );
    assert_eq!(
        code, EXIT_INTEGRITY,
        "verified:false is the integrity exit: {out} {err}"
    );
    assert_eq!(EXIT_INTEGRITY, 14);
    assert!(
        out.contains("\"verified\":false"),
        "the answer is still printed: {out}"
    );
    assert!(err.contains("backup verification failed"), "{err}");
    for body in [r#"{"refused":[]}"#, r#"{"verified":"true"}"#, "not json"] {
        let (code, _, err, _, _) = run_full(&verify, json_response(200, body));
        assert_eq!(code, EXIT_INTEGRITY, "{body}: {err}");
    }
}
