//! `s3 principal|lock|object …` (S2.19 plan slice 5): the 10 parsers and their refusals, the built bodies, the request
//! shapes against SigV4 values the bed's oracle produced, the answer classifier, and round trips per family against
//! `grant`'s in-process TLS server (SEAM-13 `mgmt` issuance, built independently of the client code), whose handler
//! re-derives each request's signature from the bytes it received. Security both halves per family: a refused case
//! (403 → 4) and an allowed one; the new principal's secret only in its 0600 out-file; a lock token only where the
//! command returns it. A child of the `grant` tests, so it shares their server and files.

use crate::s3::admin_b::{
    AdminCall, AdminOp, LOCK_TOKEN_LEN, Mode, Outcome, REASON_MAX, Retention, body_of, classify,
    is_reason, is_retain_until, legal_hold_body, load_lock_token, parse_argv,
    request as admin_request, retention_body, run as run_admin,
};

use super::*;

const EMPTY_SHA: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const PRINCIPAL: &str = "pr_0000000000000000000000000z";
/// A new principal's credential as CP-021 renders it (`NX` + 18; 40 base64 characters). Never a real one.
const NEW_AKID: &str = "NXAAAAAAAAAAAAAAAAAB";
const NEW_SECRET: &str = "c2VjcmV0LW5ldmVyLXByaW50ZWQtYW55d2hlcmUx";
/// A stand-in 280-character lock token (base64url); the client never opens one.
fn token() -> String {
    "a1-_".repeat(70)
}
const VERSION: &str = "100000000000000000000000001";
const KEY: &str = "docs/a b+\u{e9}.txt";

// The two built bodies, typed here from CP-021's documented forms (`parse_legal_hold` / GetObjectLegalHold's rendering,
// `parse_retention` / `render_retention`), never produced by the code under test.
const LEGAL_HOLD_ON: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><LegalHold \
xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Status>ON</Status></LegalHold>";
const RETENTION_GOV: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Retention \
xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Mode>GOVERNANCE</Mode>\
<RetainUntilDate>2027-01-31T00:00:00Z</RetainUntilDate></Retention>";
const RETENTION_CLEAR: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Retention \
xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"></Retention>";

// Produced once by the bed's SigV4 oracle (tests/benchmarks/d36-raw-s3/t1/bed/s3obj.py), never by the code under test:
//   python3 -I -c 'import sys, hashlib; sys.path.insert(0,"tests/benchmarks/d36-raw-s3/t1/bed"); import s3obj
//   S="wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"; D="20261109T120000Z"; E=hashlib.sha256(b"").hexdigest()
//   H="s3.grant.test:9443"; T="a1-_"*70; V="1"+"0"*25+"1"; K="/photos/docs/a b+é.txt"
//   def h(p, **x):
//       d={"host":H,"x-amz-date":D,"x-amz-content-sha256":p}; d.update(x); return d
//   def sg(m,path,q,hd,p): print(s3obj.sign(m,path,q,hd,p,"AKIDEXAMPLE",S,"us-east-1","s3",D)[0])
//   sg("POST","/",[("x-nv-stx-principals","")],h(E),E)
//   sg("POST",K,[("x-nv-stx-lock-acquire","")],h(E),E)
//   sg("POST",K,[("x-nv-stx-lock-heartbeat","")],h(E,**{"x-nv-stx-lock-token":T}),E)
//   sg("POST",K,[("x-nv-stx-lock-break","")],h(E,**{"x-nv-stx-lock-expected-counter":"7",
//                                                     "x-nv-stx-lock-reason":"holder lost"}),E)
//   P=hashlib.sha256(LH).hexdigest(); print(P)          # LH, R: the two body constants above, as bytes
//   sg("PUT","/photos/docs/report.pdf",[("legal-hold",""),("versionId",V)],h(P),P)
//   P=hashlib.sha256(R).hexdigest(); print(P)
//   sg("PUT","/photos/docs/report.pdf",[("retention","")],h(P,**{"x-amz-bypass-governance-retention":"true"}),P)
//   sg("GET","/photos/docs/report.pdf",[("retention",""),("versionId","null")],h(E),E)
//   print(s3obj.uri_encode_path(K))'
const SIG_HEAD: &str =
    "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261109/us-east-1/s3/aws4_request, ";
const ORACLE_PRINCIPAL: &str = "SignedHeaders=host;x-amz-content-sha256;x-amz-date, \
Signature=bb19031f9dfc0b3363aa8dd1a426157e929df6cd296dd00bfc403576ee3fb9ab";
const ORACLE_ACQUIRE: &str = "SignedHeaders=host;x-amz-content-sha256;x-amz-date, \
Signature=6567df75ce21ec2687bcfcd3494506223e11a61c9e000d10fda8cfacc0177c57";
const ORACLE_HEARTBEAT: &str = "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-nv-stx-lock-token, \
Signature=fb996b4f3e82e1eebfdbfde36549e2869549ca8c4ca4b874f59957826ff60bbb";
const ORACLE_BREAK: &str = "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-nv-stx-lock-expected-counter;\
x-nv-stx-lock-reason, Signature=d9b52aa51cf61de847433254e9cee38f9af97f8b80f9bea34392693a8870d36d";
const LEGAL_HOLD_SHA: &str = "297c7f3759c59e7467315024ebd80ad83fe8499b24889bf500a536fb2f433046";
const ORACLE_LEGAL_HOLD_PUT: &str = "SignedHeaders=host;x-amz-content-sha256;x-amz-date, \
Signature=056381f72280547322fe8b71e9ec2138d11d11f2e18fdf1f7fa1f0b79bc87b37";
const RETENTION_SHA: &str = "f20a1eff295177b502f0530e95c147fd27a079302d2df16e7e18322220367ceb";
const ORACLE_RETENTION_PUT: &str = "SignedHeaders=host;x-amz-bypass-governance-retention;x-amz-content-sha256;x-amz-date, \
Signature=849c2608db46edbe10d917cb2f8c894b9e3014a6152803c24e53d3ecfb96e38b";
const ORACLE_RETENTION_GET: &str = "SignedHeaders=host;x-amz-content-sha256;x-amz-date, \
Signature=0d6ac4e29a3a741bf9b6cbadd4056b8e96da13bf5ceb44717ddf618dc616abfc";
const ENCODED_KEY_PATH: &str = "/photos/docs/a%20b%2B%C3%A9.txt";

const CONN: [&str; 8] = [
    "--endpoint",
    "127.0.0.1:9443",
    "--sni",
    NAME,
    "--ca",
    "ca.pem",
    "--credentials",
    "creds",
];

fn argv(words: &[&str], rest: &[&str]) -> Vec<String> {
    ["s3"]
        .iter()
        .chain(words)
        .chain(rest)
        .chain(&CONN)
        .map(|s| (*s).to_owned())
        .collect()
}

fn parse(a: &[String]) -> Result<AdminCall, String> {
    parse_argv(&a.iter().map(String::as_str).collect::<Vec<_>>())
}

fn call(op: AdminOp, key: Option<&str>, port: u16, ca: PathBuf, creds: PathBuf) -> AdminCall {
    AdminCall {
        host: "127.0.0.1".to_owned(),
        port,
        sni: NAME.to_owned(),
        ca,
        credentials: creds.into(),
        target: key.map(|k| ("photos".to_owned(), k.to_owned())),
        op,
        json: false,
    }
}

fn offline(op: AdminOp, key: Option<&str>) -> AdminCall {
    call(op, key, 9443, "ca.pem".into(), "creds".into())
}

fn run_call(c: &AdminCall) -> (u8, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_admin(c, &|_| true, &mut out, &mut err);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// The head (as text) and the body bytes of a built request.
fn split(req: &[u8]) -> (String, Vec<u8>) {
    let at = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    (
        String::from_utf8(req[..at].to_vec()).unwrap(),
        req[at..].to_vec(),
    )
}

fn retention_gov() -> Retention {
    Retention {
        mode: Mode::Governance,
        until: "2027-01-31T00:00:00Z".to_owned(),
    }
}

/// ALLOW: each of the 10 verbs' good forms parses to its operation (no file is read, nothing is sent), the bucket and
/// key positionals anywhere among the options, `--output json` on any.
#[test]
fn s219_plan5_each_of_the_ten_verbs_parses() {
    let cases: Vec<(Vec<String>, AdminOp, Option<&str>)> = vec![
        (
            argv(&["principal", "create"], &["--secret-out", "new.creds"]),
            AdminOp::PrincipalCreate {
                secret_out: "new.creds".into(),
            },
            None,
        ),
        (
            argv(&["lock", "acquire", "photos", KEY], &[]),
            AdminOp::LockAcquire { token_out: None },
            Some(KEY),
        ),
        (
            argv(
                &["lock", "acquire"],
                &["--lock-token-out", "t.out", "photos", KEY],
            ),
            AdminOp::LockAcquire {
                token_out: Some("t.out".into()),
            },
            Some(KEY),
        ),
        (
            argv(
                &["lock", "heartbeat", "photos"],
                &["--lock-token-file", "t", KEY],
            ),
            AdminOp::LockHeartbeat {
                token_file: "t".into(),
            },
            Some(KEY),
        ),
        (
            argv(
                &["lock", "release", "photos", KEY],
                &["--lock-token-file", "t"],
            ),
            AdminOp::LockRelease {
                token_file: "t".into(),
            },
            Some(KEY),
        ),
        (
            argv(
                &["lock", "reconcile", "photos", KEY],
                &["--lock-token-file", "t", "--lock-token-out", "n"],
            ),
            AdminOp::LockReconcile {
                token_file: "t".into(),
                token_out: Some("n".into()),
            },
            Some(KEY),
        ),
        (
            argv(
                &["lock", "break", "photos", KEY],
                &["--expected-counter", "7", "--reason", "holder lost"],
            ),
            AdminOp::LockBreak {
                expected_counter: 7,
                reason: "holder lost".to_owned(),
            },
            Some(KEY),
        ),
        (
            argv(&["object", "legal-hold", "get", "photos", KEY], &[]),
            AdminOp::LegalHoldGet { version: None },
            Some(KEY),
        ),
        (
            argv(
                &["object", "legal-hold", "put", "photos", KEY],
                &["--status", "OFF", "--version-id", "null"],
            ),
            AdminOp::LegalHoldPut {
                on: false,
                version: Some("null".to_owned()),
            },
            Some(KEY),
        ),
        (
            argv(
                &["object", "retention", "get", "photos", KEY],
                &["--version-id", VERSION],
            ),
            AdminOp::RetentionGet {
                version: Some(VERSION.to_owned()),
            },
            Some(KEY),
        ),
        (
            argv(
                &["object", "retention", "put", "photos", KEY],
                &["--mode", "GOVERNANCE", "--until", "2027-01-31T00:00:00Z"],
            ),
            AdminOp::RetentionPut {
                retention: Some(retention_gov()),
                bypass: false,
                version: None,
            },
            Some(KEY),
        ),
        (
            argv(
                &["object", "retention", "put", "photos", KEY],
                &["--clear", "--bypass-governance"],
            ),
            AdminOp::RetentionPut {
                retention: None,
                bypass: true,
                version: None,
            },
            Some(KEY),
        ),
    ];
    for (a, op, key) in cases {
        let c = parse(&a).unwrap_or_else(|e| panic!("{a:?}: {e}"));
        assert_eq!(c, offline(op, key), "{a:?}");
    }
    let mut a = argv(&["lock", "acquire", "photos", "k"], &[]);
    a.extend(["--output".to_owned(), "json".to_owned()]);
    assert!(parse(&a).unwrap().json);
    // a key of exactly 1,024 bytes, and one of multi-byte UTF-8
    let long = "k".repeat(1_024);
    assert!(
        parse(&argv(
            &["object", "legal-hold", "get", "photos", &long],
            &[]
        ))
        .is_ok()
    );
}

/// DENY: every refusal is a usage error before anything is read or sent, and no message echoes the bucket, the key or
/// the reason.
#[test]
fn s219_plan5_parse_refuses_bad_forms() {
    let long_key = "k".repeat(1_025);
    let long_reason = "r".repeat(REASON_MAX + 1);
    let bad: Vec<Vec<String>> = vec![
        // the bucket and key: SEAM-02's rules, exactly two positionals, none on principal create
        argv(&["lock", "acquire", "Bad_Bucket", "k"], &[]),
        argv(&["lock", "acquire", "photos"], &[]),
        argv(&["lock", "acquire", "photos", "k", "extra"], &[]),
        argv(&["lock", "acquire", "photos", &long_key], &[]),
        argv(&["lock", "acquire", "photos", ""], &[]),
        argv(
            &["principal", "create", "photos"],
            &["--secret-out", "new.creds"],
        ),
        // required options
        argv(&["principal", "create"], &[]),
        argv(&["lock", "heartbeat", "photos", "k"], &[]),
        argv(&["lock", "release", "photos", "k"], &[]),
        argv(&["lock", "reconcile", "photos", "k"], &[]),
        argv(&["lock", "break", "photos", "k"], &["--reason", "x"]),
        argv(
            &["lock", "break", "photos", "k"],
            &["--expected-counter", "7"],
        ),
        argv(&["object", "legal-hold", "put", "photos", "k"], &[]),
        argv(&["object", "retention", "put", "photos", "k"], &[]),
        // a counter that is not canonical or not at least 1
        argv(
            &["lock", "break", "photos", "k"],
            &["--expected-counter", "0", "--reason", "x"],
        ),
        argv(
            &["lock", "break", "photos", "k"],
            &["--expected-counter", "07", "--reason", "x"],
        ),
        argv(
            &["lock", "break", "photos", "k"],
            &["--expected-counter", "+7", "--reason", "x"],
        ),
        argv(
            &["lock", "break", "photos", "k"],
            &[
                "--expected-counter",
                "18446744073709551616",
                "--reason",
                "x",
            ],
        ),
        // a reason CP-021 or SigV4 would change or refuse
        argv(
            &["lock", "break", "photos", "k"],
            &["--expected-counter", "7", "--reason", ""],
        ),
        argv(
            &["lock", "break", "photos", "k"],
            &["--expected-counter", "7", "--reason", " spaced-reason"],
        ),
        argv(
            &["lock", "break", "photos", "k"],
            &["--expected-counter", "7", "--reason", "two  spaces"],
        ),
        argv(
            &["lock", "break", "photos", "k"],
            &["--expected-counter", "7", "--reason", "tab\there"],
        ),
        argv(
            &["lock", "break", "photos", "k"],
            &["--expected-counter", "7", "--reason", &long_reason],
        ),
        // status, mode, until, clear
        argv(
            &["object", "legal-hold", "put", "photos", "k"],
            &["--status", "on"],
        ),
        argv(
            &["object", "retention", "put", "photos", "k"],
            &["--mode", "governance", "--until", "2027-01-31T00:00:00Z"],
        ),
        argv(
            &["object", "retention", "put", "photos", "k"],
            &["--mode", "GOVERNANCE"],
        ),
        argv(
            &["object", "retention", "put", "photos", "k"],
            &["--until", "2027-01-31T00:00:00Z"],
        ),
        argv(
            &["object", "retention", "put", "photos", "k"],
            &[
                "--mode",
                "GOVERNANCE",
                "--until",
                "2027-01-31T00:00:00Z",
                "--clear",
            ],
        ),
        argv(
            &["object", "retention", "put", "photos", "k"],
            &[
                "--mode",
                "COMPLIANCE",
                "--until",
                "2027-01-31T00:00:00+00:00",
            ],
        ),
        // a version ID that is not SEAM-02's canonical text
        argv(
            &["object", "retention", "get", "photos", "k"],
            &["--version-id", "NULL"],
        ),
        argv(
            &["object", "retention", "get", "photos", "k"],
            &["--version-id", "1abc"],
        ),
        // option ownership, repetition, verbs, output
        argv(
            &["lock", "acquire", "photos", "k"],
            &["--lock-token-file", "t"],
        ),
        argv(
            &["lock", "heartbeat", "photos", "k"],
            &["--version-id", "null"],
        ),
        argv(
            &["object", "legal-hold", "get", "photos", "k"],
            &["--bypass-governance"],
        ),
        argv(
            &["principal", "create"],
            &["--secret-out", "a", "--secret-out", "b"],
        ),
        argv(&["lock", "steal", "photos", "k"], &[]),
        argv(&["object", "tagging", "get", "photos", "k"], &[]),
        argv(&["lock", "acquire", "photos", "k"], &["--output", "yaml"]),
    ];
    for a in bad {
        let e = parse(&a).expect_err(&format!("{a:?} parsed"));
        for secret in [
            "Bad_Bucket",
            "two  spaces",
            " spaced-reason",
            "tab\there",
            "extra",
        ] {
            if a.iter().any(|x| x == secret) {
                assert!(
                    !e.contains(secret),
                    "{a:?}: the message echoes {secret:?}: {e}"
                );
            }
        }
    }
    assert!(!is_admin_b_word("bucket"));
}

fn is_admin_b_word(w: &str) -> bool {
    crate::s3::admin_b::is_admin_b(&["s3", w, "x"])
}

/// ALLOW: RFC 3339 UTC instants CP-021's `parse_retain_until` takes (with 1 to 9 fraction digits, a leap day). DENY: an
/// offset, no zone, lower case, no seconds, 10 fraction digits, an empty fraction, 29 February of a common year, hour 24,
/// a year before 1970.
#[test]
fn s219_plan5_retain_until_is_cp021s_form() {
    for good in [
        "2027-01-31T00:00:00Z",
        "1970-01-01T00:00:00Z",
        "2028-02-29T23:59:59.1Z",
        "2030-01-02T03:04:05.123456789Z",
    ] {
        assert!(is_retain_until(good), "{good}");
    }
    for bad in [
        "2027-01-31T00:00:00+00:00",
        "2027-01-31T00:00:00",
        "2027-01-31t00:00:00z",
        "2027-01-31T00:00Z",
        "2030-01-02T03:04:05.1234567891Z",
        "2030-01-02T03:04:05.Z",
        "2027-02-29T00:00:00Z",
        "2027-01-31T24:00:00Z",
        "1969-12-31T23:59:59Z",
        "",
    ] {
        assert!(!is_retain_until(bad), "{bad}");
    }
    assert!(is_reason("holder lost") && is_reason(&"r".repeat(REASON_MAX)));
    assert!(!is_reason("trailing ") && !is_reason("\u{e9}"));
}

/// The built bodies are byte for byte CP-021's forms (typed above, never produced by the code under test).
#[test]
fn s219_plan5_built_bodies_are_cp021_forms() {
    assert_eq!(legal_hold_body(true), LEGAL_HOLD_ON.as_bytes());
    assert_eq!(
        legal_hold_body(false),
        LEGAL_HOLD_ON.replace(">ON<", ">OFF<").as_bytes()
    );
    assert_eq!(
        retention_body(Some(&retention_gov())),
        RETENTION_GOV.as_bytes()
    );
    assert_eq!(retention_body(None), RETENTION_CLEAR.as_bytes());
    assert!(body_of(&AdminOp::LockAcquire { token_out: None }).is_empty());
}

/// The request shape of the operation families: method, path (the key percent-encoded once, `/` kept) and query, the
/// signed headers with their values on the wire, the payload digest and the body; each carries the bed oracle's exact
/// `Authorization`. The token is sent only on the operations that present one.
#[test]
fn s219_plan5_request_shapes_and_sigv4_match_the_oracle() {
    let t = Secret::new(token());
    let ver = |v: &str| Some(v.to_owned());
    // (call, token, request line, payload, oracle tail, extra header lines, body)
    type Case = (
        AdminCall,
        bool,
        String,
        &'static str,
        &'static str,
        Vec<String>,
        Vec<u8>,
    );
    let cases: Vec<Case> = vec![
        (
            offline(
                AdminOp::PrincipalCreate {
                    secret_out: "x".into(),
                },
                None,
            ),
            false,
            "POST /?x-nv-stx-principals= HTTP/1.1".to_owned(),
            EMPTY_SHA,
            ORACLE_PRINCIPAL,
            vec![],
            vec![],
        ),
        (
            offline(AdminOp::LockAcquire { token_out: None }, Some(KEY)),
            false,
            format!("POST {ENCODED_KEY_PATH}?x-nv-stx-lock-acquire= HTTP/1.1"),
            EMPTY_SHA,
            ORACLE_ACQUIRE,
            vec![],
            vec![],
        ),
        (
            offline(
                AdminOp::LockHeartbeat {
                    token_file: "t".into(),
                },
                Some(KEY),
            ),
            true,
            format!("POST {ENCODED_KEY_PATH}?x-nv-stx-lock-heartbeat= HTTP/1.1"),
            EMPTY_SHA,
            ORACLE_HEARTBEAT,
            vec![format!("x-nv-stx-lock-token: {}", token())],
            vec![],
        ),
        (
            offline(
                AdminOp::LockBreak {
                    expected_counter: 7,
                    reason: "holder lost".to_owned(),
                },
                Some(KEY),
            ),
            false,
            format!("POST {ENCODED_KEY_PATH}?x-nv-stx-lock-break= HTTP/1.1"),
            EMPTY_SHA,
            ORACLE_BREAK,
            vec![
                "x-nv-stx-lock-expected-counter: 7".to_owned(),
                "x-nv-stx-lock-reason: holder lost".to_owned(),
            ],
            vec![],
        ),
        (
            offline(
                AdminOp::LegalHoldPut {
                    on: true,
                    version: ver(VERSION),
                },
                Some("docs/report.pdf"),
            ),
            false,
            format!("PUT /photos/docs/report.pdf?legal-hold=&versionId={VERSION} HTTP/1.1"),
            LEGAL_HOLD_SHA,
            ORACLE_LEGAL_HOLD_PUT,
            vec!["Content-Type: application/xml".to_owned()],
            LEGAL_HOLD_ON.as_bytes().to_vec(),
        ),
        (
            offline(
                AdminOp::RetentionPut {
                    retention: Some(retention_gov()),
                    bypass: true,
                    version: None,
                },
                Some("docs/report.pdf"),
            ),
            false,
            "PUT /photos/docs/report.pdf?retention= HTTP/1.1".to_owned(),
            RETENTION_SHA,
            ORACLE_RETENTION_PUT,
            vec![
                "x-amz-bypass-governance-retention: true".to_owned(),
                "Content-Type: application/xml".to_owned(),
            ],
            RETENTION_GOV.as_bytes().to_vec(),
        ),
        (
            offline(
                AdminOp::RetentionGet {
                    version: ver("null"),
                },
                Some("docs/report.pdf"),
            ),
            false,
            "GET /photos/docs/report.pdf?retention=&versionId=null HTTP/1.1".to_owned(),
            EMPTY_SHA,
            ORACLE_RETENTION_GET,
            vec![],
            vec![],
        ),
    ];
    for (c, with_token, line, payload, oracle, extra, body) in cases {
        let built = body_of(&c.op);
        assert_eq!(built, body, "{line}");
        let req = admin_request(&c, &creds(), DATE, &built, with_token.then_some(&t));
        let (head, sent) = split(&req);
        assert_eq!(sent, body, "{line}");
        assert!(head.starts_with(&format!("{line}\r\n")), "{head}");
        assert_eq!(
            header(&head, "Authorization").map(str::to_owned),
            Some(format!("{SIG_HEAD}{oracle}")),
            "{line}"
        );
        assert_eq!(header(&head, "Host"), Some("s3.grant.test:9443"));
        assert_eq!(header(&head, "x-amz-date"), Some(DATE));
        assert_eq!(header(&head, "x-amz-content-sha256"), Some(payload));
        assert_eq!(
            header(&head, "Content-Length").map(str::to_owned),
            Some(body.len().to_string())
        );
        for x in &extra {
            assert!(head.contains(&format!("\r\n{x}\r\n")), "{line}: {x}");
        }
        assert_eq!(head.contains("x-nv-stx-lock-token"), with_token, "{line}");
        assert!(!head.contains(SECRET), "{line}");
    }
}

fn with(status: u16, headers: &[(&str, &str)], body: &str) -> Answer {
    Answer {
        status,
        error_code: headers
            .iter()
            .find(|(n, _)| *n == "x-nv-stx-error-code")
            .map(|(_, v)| (*v).to_owned()),
        body: body.as_bytes().to_vec(),
        headers: headers
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect(),
    }
}

fn created_doc(principal: &str, akid: &str, secret: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><CreateTenantPrincipalResult><Principal>{principal}</Principal>\
         <AccessKeyId>{akid}</AccessKeyId><SecretAccessKey>{secret}</SecretAccessKey></CreateTenantPrincipalResult>"
    )
}

pub(crate) fn lock_doc(state: &str, token: Option<&str>) -> String {
    let t = token.map_or_else(String::new, |t| format!("<LockToken>{t}</LockToken>"));
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><WriterLockResult><State>{state}</State>\
         <FencingCounter>7</FencingCounter><NamespaceEpoch>3</NamespaceEpoch><HeartbeatSeq>0</HeartbeatSeq>{t}\
         </WriterLockResult>"
    )
}

fn retention_doc(mode: &str, until: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Retention xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Mode>{mode}</Mode><RetainUntilDate>{until}</RetainUntilDate></Retention>"
    )
}

/// ALLOW and DENY over each answer form: CreateTenantPrincipal's result, each lock operation's `WriterLockResult` (the
/// state it leaves, a token exactly on acquire and reconcile), the `LegalHold` and `Retention` documents, the puts' empty
/// `200`; and every form's refusal: an answer outside it is never printed (a read's exit 1, a mutation's 12), a
/// principal's or lock's unregistered 5xx is 12 while a put's is 10, `SlowDown` 11, the statuses by `grant`'s table, a
/// registered code by its kind. No refusal line carries a secret or a token.
#[test]
fn s219_plan5_the_classifier_maps_answers() {
    let create = AdminOp::PrincipalCreate {
        secret_out: "x".into(),
    };
    let acquire = AdminOp::LockAcquire { token_out: None };
    let heartbeat = AdminOp::LockHeartbeat {
        token_file: "t".into(),
    };
    let release = AdminOp::LockRelease {
        token_file: "t".into(),
    };
    let reconcile = AdminOp::LockReconcile {
        token_file: "t".into(),
        token_out: None,
    };
    let brk = AdminOp::LockBreak {
        expected_counter: 7,
        reason: "r".to_owned(),
    };
    let hold_get = AdminOp::LegalHoldGet { version: None };
    let hold_put = AdminOp::LegalHoldPut {
        on: true,
        version: None,
    };
    let ret_get = AdminOp::RetentionGet { version: None };
    let ret_put = AdminOp::RetentionPut {
        retention: None,
        bypass: false,
        version: None,
    };
    let t = token();

    // ALLOW: the principal
    match classify(
        &create,
        &with(200, &[], &created_doc(PRINCIPAL, NEW_AKID, NEW_SECRET)),
    ) {
        Ok(Outcome::Created(c)) => {
            assert_eq!(
                (c.principal.as_str(), c.access_key_id.as_str()),
                (PRINCIPAL, NEW_AKID)
            );
            assert_eq!(c.secret.as_str(), NEW_SECRET);
            assert!(!format!("{c:?}").contains(NEW_SECRET));
        }
        other => panic!("{other:?}"),
    }
    // DENY: a principal result outside its form may mean the principal exists: 12, and the line never holds the secret
    for bad in [
        created_doc("gt_0123456789abcdefghjkmnpqrs", NEW_AKID, NEW_SECRET),
        created_doc(PRINCIPAL, "XXAAAAAAAAAAAAAAAAAB", NEW_SECRET),
        created_doc(PRINCIPAL, NEW_AKID, "bad<secret"),
        created_doc(PRINCIPAL, NEW_AKID, NEW_SECRET) + "x",
        String::new(),
    ] {
        let (code, line) = classify(&create, &with(200, &[], &bad)).unwrap_err();
        assert_eq!(code, 12, "{bad}");
        assert!(!line.contains(NEW_SECRET), "{line}");
    }
    let (code, _) = classify(
        &create,
        &with(201, &[], &created_doc(PRINCIPAL, NEW_AKID, NEW_SECRET)),
    )
    .unwrap_err();
    assert_eq!(code, 12);

    // ALLOW: each lock operation's form
    for (op, state, tok) in [
        (&acquire, "active", Some(t.as_str())),
        (&heartbeat, "active", None),
        (&release, "released", None),
        (&reconcile, "active", Some(t.as_str())),
        (&brk, "released", None),
    ] {
        match classify(op, &with(200, &[], &lock_doc(state, tok))) {
            Ok(Outcome::Lock(l)) => {
                assert_eq!(
                    (
                        l.state,
                        l.fencing_counter,
                        l.namespace_epoch,
                        l.heartbeat_seq
                    ),
                    (state, 7, 3, 0)
                );
                assert_eq!(
                    l.token.as_ref().map(|s| s.expose().to_owned()),
                    tok.map(str::to_owned)
                );
                assert!(!format!("{l:?}").contains(&t));
            }
            other => panic!("{op:?}: {other:?}"),
        }
    }
    // DENY: a lock answer outside its operation's form: 12, the token never in the line
    let short = "a".repeat(LOCK_TOKEN_LEN - 1);
    for (op, body) in [
        (&acquire, lock_doc("active", None)),
        (&acquire, lock_doc("released", Some(&t))),
        (&acquire, lock_doc("active", Some(&short))),
        (&heartbeat, lock_doc("active", Some(&t))),
        (&release, lock_doc("active", None)),
        (&brk, lock_doc("active", None)),
        (&reconcile, lock_doc("active", None)),
        (
            &acquire,
            lock_doc("active", Some(&t)).replace("<HeartbeatSeq>0", "<HeartbeatSeq>00"),
        ),
    ] {
        let (code, line) = classify(op, &with(200, &[], &body)).unwrap_err();
        assert_eq!(code, 12, "{op:?}: {body}");
        assert!(!line.contains(&t), "{line}");
    }

    // ALLOW: the documents and the puts
    for (doc, on) in [
        (LEGAL_HOLD_ON.to_owned(), true),
        (
            "<LegalHold><Status>OFF</Status></LegalHold>".to_owned(),
            false,
        ),
    ] {
        assert!(matches!(
            classify(&hold_get, &with(200, &[], &doc)),
            Ok(Outcome::LegalHold(x)) if x == on
        ));
    }
    match classify(
        &ret_get,
        &with(
            200,
            &[],
            &retention_doc("COMPLIANCE", "2030-01-02T03:04:05.678Z"),
        ),
    ) {
        Ok(Outcome::Retention { mode, until }) => {
            assert_eq!(
                (mode, until.as_str()),
                (Mode::Compliance, "2030-01-02T03:04:05.678Z")
            );
        }
        other => panic!("{other:?}"),
    }
    for op in [&hold_put, &ret_put] {
        assert!(matches!(
            classify(op, &with(200, &[], "")),
            Ok(Outcome::Done)
        ));
    }
    // DENY: a read outside its form is 1; a put's is 12
    for (op, body) in [
        (
            &hold_get,
            "<LegalHold><Status>on</Status></LegalHold>".to_owned(),
        ),
        (&hold_get, LEGAL_HOLD_ON.to_owned() + "<x/>"),
        (&ret_get, retention_doc("LEGAL", "2030-01-02T03:04:05Z")),
        (
            &ret_get,
            retention_doc("GOVERNANCE", "2030-01-02 03:04:05Z"),
        ),
    ] {
        assert_eq!(
            classify(op, &with(200, &[], &body)).unwrap_err().0,
            1,
            "{body}"
        );
    }
    assert_eq!(classify(&hold_put, &with(200, &[], "x")).unwrap_err().0, 12);
    assert_eq!(classify(&ret_put, &with(204, &[], "")).unwrap_err().0, 12);
    assert_eq!(classify(&hold_get, &with(204, &[], "")).unwrap_err().0, 1);

    // refusals: the status table, registered codes, 5xx by idempotence, SlowDown
    let denied = "<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>";
    for op in [&create, &acquire, &hold_put, &ret_get] {
        assert_eq!(
            classify(op, &with(403, &[], denied)).unwrap_err(),
            (4, "HTTP 403, Code AccessDenied".to_owned()),
            "{op:?}"
        );
    }
    assert_eq!(
        classify(
            &ret_get,
            &with(
                404,
                &[],
                "<Error><Code>NoSuchObjectLockConfiguration</Code></Error>"
            )
        )
        .unwrap_err()
        .0,
        5
    );
    assert_eq!(
        classify(
            &acquire,
            &with(503, &[("x-nv-stx-error-code", "LK_LOCK_HELD")], "")
        )
        .unwrap_err(),
        (6, "HTTP 503, x-nv-stx-error-code LK_LOCK_HELD".to_owned())
    );
    assert_eq!(
        classify(
            &heartbeat,
            &with(400, &[("x-nv-stx-error-code", "LK_TOKEN_INVALID")], "")
        )
        .unwrap_err()
        .0,
        2
    );
    for op in [&create, &acquire, &heartbeat, &release, &reconcile, &brk] {
        assert_eq!(
            classify(op, &with(500, &[], "")).unwrap_err().0,
            12,
            "{op:?}"
        );
        assert_eq!(
            classify(op, &with(502, &[], "")).unwrap_err().0,
            12,
            "{op:?}"
        );
    }
    for op in [&hold_put, &ret_put, &hold_get, &ret_get] {
        assert_eq!(
            classify(op, &with(500, &[], "")).unwrap_err().0,
            10,
            "{op:?}"
        );
    }
    let slow = "<Error><Code>SlowDown</Code></Error>";
    assert_eq!(classify(&acquire, &with(503, &[], slow)).unwrap_err().0, 11);
    assert_eq!(classify(&hold_put, &with(501, &[], "")).unwrap_err().0, 9);
    // the body's other text is never echoed
    let (_, line) = classify(
        &acquire,
        &with(
            403,
            &[],
            &format!("<Error><Code>AccessDenied</Code><Message>{t}</Message></Error>"),
        ),
    )
    .unwrap_err();
    assert!(!line.contains(&t), "{line}");
}

/// ALLOW: a 0600 file the caller owns holding one token (a trailing newline allowed). DENY: a group-readable file, a
/// short or long token, a token with a character outside base64url, two lines; no message holds the file's text.
#[test]
fn s219_plan5_a_lock_token_file_is_private_and_well_formed() {
    let d = tmp("admin-b-token");
    let write = |name: &str, text: &str, mode: u32| {
        let p = d.join(name);
        std::fs::write(&p, text).unwrap();
        std::fs::set_permissions(&p, Permissions::from_mode(mode)).unwrap();
        p
    };
    let t = token();
    for (name, text) in [("plain", t.clone()), ("newline", format!("{t}\n"))] {
        let got = load_lock_token(&write(name, &text, 0o600), &|_| true).unwrap();
        assert_eq!(got.expose(), t);
    }
    let e = load_lock_token(&write("open", &t, 0o640), &|_| true).unwrap_err();
    assert!(e.contains("0600") && !e.contains(&t), "{e}");
    for (name, text) in [
        ("short", t[1..].to_owned()),
        ("long", format!("{t}a")),
        ("plus", format!("+{}", &t[1..])),
        ("two", format!("{t}\n{t}\n")),
    ] {
        let e = load_lock_token(&write(name, &text, 0o600), &|_| true).unwrap_err();
        assert!(!e.contains(&t[..40]), "{name}: {e}");
    }
    assert!(load_lock_token(&write("owner", &t, 0o600), &|_| false).is_err());
}

/// Serves one connection on `l`: the client's head and the `Content-Length` bytes after it (empty when the handshake
/// failed), answering `resp` to a complete request; `None` closes without an answer.
pub(crate) fn serve(
    l: &TcpListener,
    cfg: &Arc<ServerConfig>,
    resp: Option<Vec<u8>>,
) -> Receiver<(String, Vec<u8>)> {
    let (tx, rx) = std::sync::mpsc::channel();
    let l = l.try_clone().unwrap();
    let cfg = Arc::clone(cfg);
    std::thread::spawn(move || {
        let (tcp, _) = l.accept().unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(cfg).unwrap(), tcp);
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match tls.read(&mut b) {
                Ok(1) => head.push(b[0]),
                _ => {
                    let _ = tx.send((String::from_utf8_lossy(&head).into_owned(), Vec::new()));
                    return;
                }
            }
        }
        let head = String::from_utf8(head).unwrap();
        let len: usize = header(&head, "Content-Length").unwrap().parse().unwrap();
        let mut body = vec![0u8; len];
        tls.read_exact(&mut body).unwrap();
        if let Some(resp) = resp {
            let _ = tls.write_all(&resp);
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
        let _ = tx.send((head, body));
    });
    rx
}

pub(crate) fn reply(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Option<Vec<u8>> {
    let mut r = format!("HTTP/1.1 {status}\r\n");
    for (n, v) in headers {
        r.push_str(&format!("{n}: {v}\r\n"));
    }
    r.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    let mut r = r.into_bytes();
    r.extend_from_slice(body);
    Some(r)
}

/// Percent-decodes `s` once (the server's single decoding of the path).
fn decode_once(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

/// The server's check of a received request: the payload digest is the body's SHA-256, and the signature re-derived
/// from the bytes on the wire (method, the path decoded once, query, the headers `SignedHeaders` names, as received)
/// equals the one sent, so what was signed is what was sent. Returns the request line and the signed header names.
fn verify_sigv4(head: &str, body: &[u8]) -> (String, String) {
    verify_sigv4_with(head, body, &creds())
}

/// [`verify_sigv4`] with the caller's credential `creds` (S2.19 slice 2: the one an SSM helper served).
pub(crate) fn verify_sigv4_with(head: &str, body: &[u8], creds: &Credentials) -> (String, String) {
    let line = head.split("\r\n").next().unwrap().to_owned();
    let mut parts = line.split(' ');
    let method = parts.next().unwrap();
    let target = parts.next().unwrap();
    let (raw_path, query) = target.split_once('?').unwrap_or((target, ""));
    let path = decode_once(raw_path);
    assert!(!query.contains('%'), "{query}");
    let query: Vec<(&str, &str)> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split_once('=').unwrap_or((p, "")))
        .collect();
    let auth = header(head, "Authorization").unwrap();
    let signed = auth
        .split("SignedHeaders=")
        .nth(1)
        .unwrap()
        .split(',')
        .next()
        .unwrap()
        .to_owned();
    let received: Vec<(String, String)> = head
        .split("\r\n")
        .skip(1)
        .filter_map(|l| l.split_once(": "))
        .map(|(n, v)| (n.to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let headers: Vec<(&str, &str)> = signed
        .split(';')
        .map(|n| {
            let v = received.iter().find(|(r, _)| r == n).unwrap();
            (n, v.1.as_str())
        })
        .collect();
    let payload = header(head, "x-amz-content-sha256").unwrap();
    assert_eq!(payload, sha256_hex(body));
    let date = header(head, "x-amz-date").unwrap();
    let again = sign_v4(
        &ToSign {
            method,
            path: &path,
            query: &query,
            headers: &headers,
            payload_sha256: payload,
        },
        creds,
        "us-east-1",
        "s3",
        date,
    );
    assert_eq!(auth, again);
    // every x-nv-stx-* or bypass header on the wire is signed (SEAM-07 INV-S3-25)
    for (n, _) in &received {
        if n.starts_with("x-nv-stx-") || n == "x-amz-bypass-governance-retention" {
            assert!(signed.split(';').any(|s| s == n), "{n} unsigned");
        }
    }
    (line, signed)
}

/// What the server saw: the request line, the signed header names, the body.
type Seen = (String, String, Vec<u8>);
/// A run's exit, stdout and stderr.
type Ran = (u8, String, String);

struct Bed {
    dir: PathBuf,
    cfg: Arc<ServerConfig>,
    ca: PathBuf,
    creds: PathBuf,
    l: TcpListener,
    port: u16,
}

fn bed(tag: &str) -> Bed {
    let d = tmp(tag);
    let (cfg, ca) = server(&d);
    let creds = write_creds(&d, 0o600);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    Bed {
        dir: d,
        cfg,
        ca,
        creds,
        l,
        port,
    }
}

impl Bed {
    fn call(&self, op: AdminOp, key: Option<&str>) -> AdminCall {
        call(op, key, self.port, self.ca.clone(), self.creds.clone())
    }

    /// One verified round trip: `resp` served, `c` run; the request line, the signed header names and the body sent,
    /// and the run's result. Nothing printed holds the caller's secret or a signature.
    fn round(&self, c: &AdminCall, resp: Option<Vec<u8>>) -> (Seen, Ran) {
        let seen = serve(&self.l, &self.cfg, resp);
        let r = run_call(c);
        let (head, body) = seen.recv().unwrap();
        let (line, signed) = verify_sigv4(&head, &body);
        for text in [&r.1, &r.2] {
            assert!(
                !text.contains(SECRET) && !text.contains("Signature="),
                "{text}"
            );
        }
        ((line, signed, body), r)
    }

    /// Nothing reached the listener.
    fn nothing_sent(&self) {
        self.l.set_nonblocking(true).unwrap();
        assert_eq!(
            self.l.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        self.l.set_nonblocking(false).unwrap();
    }

    /// A 0600 token file holding `t`.
    fn token_file(&self, t: &str) -> PathBuf {
        let p = self
            .dir
            .join(format!("token-{}", N.fetch_add(1, Ordering::Relaxed)));
        std::fs::write(&p, t).unwrap();
        std::fs::set_permissions(&p, Permissions::from_mode(0o600)).unwrap();
        p
    }
}

const DENIED: &[u8] = b"<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>";

/// The principal family over verified TLS. ALLOW: create sends the signed `POST /?x-nv-stx-principals`, prints the
/// principal and its access key ID only, and writes the credential to the new 0600 `--secret-out` file in the
/// `--credentials` form (it loads as one); the secret is nowhere on stdout or stderr. DENY: a non-owner's create
/// answered 403 exits 4 with one line, nothing on stdout, and the reserved file removed; an existing `--secret-out` is
/// refused (2) before anything is sent and is left untouched; a lost answer is 12 and leaves no file.
#[test]
fn s219_plan5_principal_round_trip_over_verified_tls() {
    let t = bed("admin-b-principal");
    let out_file = t.dir.join("new.creds");
    let mut c = t.call(
        AdminOp::PrincipalCreate {
            secret_out: out_file.clone(),
        },
        None,
    );
    let doc = created_doc(PRINCIPAL, NEW_AKID, NEW_SECRET);
    let ((line, _, body), (code, out, err)) = t.round(
        &c,
        reply(
            "200 OK",
            &[
                ("Content-Type", "application/xml"),
                ("Cache-Control", "no-store"),
            ],
            doc.as_bytes(),
        ),
    );
    assert_eq!(line, "POST /?x-nv-stx-principals= HTTP/1.1");
    assert!(body.is_empty());
    assert_eq!(
        (code, out.as_str()),
        (0, format!("{PRINCIPAL}\t{NEW_AKID}\n").as_str()),
        "{err}"
    );
    assert!(!out.contains(NEW_SECRET) && !err.contains(NEW_SECRET));
    let meta = std::fs::metadata(&out_file).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        std::fs::read_to_string(&out_file).unwrap(),
        format!("access_key_id={NEW_AKID}\nsecret_access_key={NEW_SECRET}\n")
    );
    let loaded = load_credentials(&out_file, &|_| true).unwrap();
    assert_eq!(
        (loaded.access_key_id.as_str(), loaded.secret.expose()),
        (NEW_AKID, NEW_SECRET)
    );
    // --output json: the identifiers and the file, never the secret
    let json_file = t.dir.join("new2.creds");
    c.op = AdminOp::PrincipalCreate {
        secret_out: json_file.clone(),
    };
    c.json = true;
    let (_, (code, out, _)) = t.round(&c, reply("200 OK", &[], doc.as_bytes()));
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(
        v,
        serde_json::json!({
            "principal": PRINCIPAL,
            "access_key_id": NEW_AKID,
            "secret_out": json_file.display().to_string(),
        })
    );
    // DENY: 403, the file not left behind
    let denied_file = t.dir.join("denied.creds");
    c.op = AdminOp::PrincipalCreate {
        secret_out: denied_file.clone(),
    };
    c.json = false;
    let (_, (code, out, err)) = t.round(&c, reply("403 Forbidden", &[], DENIED));
    assert_eq!((code, out.as_str()), (4, ""));
    assert_eq!(
        err,
        "nv-stxctl: principal create: HTTP 403, Code AccessDenied\n"
    );
    assert!(std::fs::symlink_metadata(&denied_file).is_err());
    // DENY: an existing --secret-out (the first create's file) is refused before anything is sent, and kept
    c.op = AdminOp::PrincipalCreate {
        secret_out: out_file.clone(),
    };
    let (code, out, err) = run_call(&c);
    assert_eq!((code, out.as_str()), (2, ""), "{err}");
    t.nothing_sent();
    assert!(
        std::fs::read_to_string(&out_file)
            .unwrap()
            .contains(NEW_AKID)
    );
    // a lost answer: 12 (the principal may exist), no file
    let lost_file = t.dir.join("lost.creds");
    c.op = AdminOp::PrincipalCreate {
        secret_out: lost_file.clone(),
    };
    let (_, (code, out, _)) = t.round(&c, None);
    assert_eq!((code, out.as_str()), (12, ""));
    assert!(std::fs::symlink_metadata(&lost_file).is_err());
}

/// The lock family over verified TLS. ALLOW: acquire prints the lock and its token (the documented result); with
/// `--lock-token-out` the token goes only to that new 0600 file, which heartbeat and release then present, signed, as
/// `x-nv-stx-lock-token`; reconcile presents the old token and prints the new; break signs its counter and reason.
/// DENY: an acquire answered `LK_LOCK_HELD` exits 6; a heartbeat refused 403 exits 4 and its stderr never holds the
/// token; a lost acquire is 12 and leaves no token file.
#[test]
fn s219_plan5_lock_round_trip_over_verified_tls() {
    let t = bed("admin-b-lock");
    let tok = token();
    let acquire = t.call(AdminOp::LockAcquire { token_out: None }, Some(KEY));
    let ((line, signed, body), (code, out, err)) = t.round(
        &acquire,
        reply("200 OK", &[], lock_doc("active", Some(&tok)).as_bytes()),
    );
    assert_eq!(
        line,
        format!("POST {ENCODED_KEY_PATH}?x-nv-stx-lock-acquire= HTTP/1.1")
    );
    assert_eq!(signed, "host;x-amz-content-sha256;x-amz-date");
    assert!(body.is_empty());
    assert_eq!(
        (code, out),
        (0, format!("active\t7\t3\t0\t{tok}\n")),
        "{err}"
    );
    // --lock-token-out: the token only in the file
    let token_out = t.dir.join("lock.token");
    let acquire_out = t.call(
        AdminOp::LockAcquire {
            token_out: Some(token_out.clone()),
        },
        Some(KEY),
    );
    let (_, (code, out, _)) = t.round(
        &acquire_out,
        reply("200 OK", &[], lock_doc("active", Some(&tok)).as_bytes()),
    );
    assert_eq!((code, out.as_str()), (0, "active\t7\t3\t0\n"));
    assert_eq!(
        std::fs::metadata(&token_out).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::read_to_string(&token_out).unwrap(),
        format!("{tok}\n")
    );
    // the file is what --lock-token-file reads: heartbeat and release present it, signed
    for (op, state, verb) in [
        (
            AdminOp::LockHeartbeat {
                token_file: token_out.clone().into(),
            },
            "active",
            "heartbeat",
        ),
        (
            AdminOp::LockRelease {
                token_file: token_out.clone().into(),
            },
            "released",
            "release",
        ),
    ] {
        let seen = serve(
            &t.l,
            &t.cfg,
            reply("200 OK", &[], lock_doc(state, None).as_bytes()),
        );
        let (code, out, err) = run_call(&t.call(op, Some(KEY)));
        let (head, body) = seen.recv().unwrap();
        let (line, signed) = verify_sigv4(&head, &body);
        assert_eq!(
            line,
            format!("POST {ENCODED_KEY_PATH}?x-nv-stx-lock-{verb}= HTTP/1.1")
        );
        assert!(signed.contains("x-nv-stx-lock-token"), "{signed}");
        assert_eq!(header(&head, "x-nv-stx-lock-token"), Some(tok.as_str()));
        assert_eq!((code, out), (0, format!("{state}\t7\t3\t0\n")), "{err}");
    }
    // reconcile: the old token presented, the new one printed (JSON)
    let new_tok = "b2_-".repeat(70);
    let mut reconcile = t.call(
        AdminOp::LockReconcile {
            token_file: t.token_file(&tok).into(),
            token_out: None,
        },
        Some(KEY),
    );
    reconcile.json = true;
    let seen = serve(
        &t.l,
        &t.cfg,
        reply("200 OK", &[], lock_doc("active", Some(&new_tok)).as_bytes()),
    );
    let (code, out, _) = run_call(&reconcile);
    let (head, body) = seen.recv().unwrap();
    verify_sigv4(&head, &body);
    assert_eq!(header(&head, "x-nv-stx-lock-token"), Some(tok.as_str()));
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(
        v,
        serde_json::json!({"state": "active", "fencing_counter": 7, "namespace_epoch": 3, "heartbeat_seq": 0,
                           "lock_token": new_tok})
    );
    // break: counter and reason signed
    let brk = t.call(
        AdminOp::LockBreak {
            expected_counter: 7,
            reason: "holder lost".to_owned(),
        },
        Some(KEY),
    );
    let ((line, signed, _), (code, out, _)) = t.round(
        &brk,
        reply("200 OK", &[], lock_doc("released", None).as_bytes()),
    );
    assert_eq!(
        line,
        format!("POST {ENCODED_KEY_PATH}?x-nv-stx-lock-break= HTTP/1.1")
    );
    assert_eq!(
        signed,
        "host;x-amz-content-sha256;x-amz-date;x-nv-stx-lock-expected-counter;x-nv-stx-lock-reason"
    );
    assert_eq!((code, out.as_str()), (0, "released\t7\t3\t0\n"));
    // DENY: held elsewhere (6); a heartbeat refused (4), the token in no line
    let (_, (code, out, _)) = t.round(
        &acquire,
        reply(
            "503 Service Unavailable",
            &[("x-nv-stx-error-code", "LK_LOCK_HELD")],
            b"",
        ),
    );
    assert_eq!((code, out.as_str()), (6, ""));
    let heartbeat = t.call(
        AdminOp::LockHeartbeat {
            token_file: t.token_file(&tok).into(),
        },
        Some(KEY),
    );
    let (_, (code, out, err)) = t.round(&heartbeat, reply("403 Forbidden", &[], DENIED));
    assert_eq!((code, out.as_str()), (4, ""));
    assert!(!err.contains(&tok), "{err}");
    // a lost acquire: 12, and its reserved token file removed
    let lost = t.dir.join("lost.token");
    let (_, (code, _, _)) = t.round(
        &t.call(
            AdminOp::LockAcquire {
                token_out: Some(lost.clone()),
            },
            Some(KEY),
        ),
        None,
    );
    assert_eq!(code, 12);
    assert!(std::fs::symlink_metadata(&lost).is_err());
    // a malformed token file is refused before anything is sent
    let bad = t.call(
        AdminOp::LockRelease {
            token_file: t.token_file("short").into(),
        },
        Some(KEY),
    );
    let (code, _, err) = run_call(&bad);
    assert_eq!(code, 2, "{err}");
    t.nothing_sent();
}

/// The object Object Lock family over verified TLS. ALLOW: legal-hold put sends CP-021's `LegalHold` for the named
/// version and prints nothing on `200`; get prints `ON`; retention put sends the `Retention` with the bypass header
/// signed; get prints the mode and date (JSON too). DENY: a legal-hold put refused 403 exits 4; a retention get on a
/// version with none, `404 NoSuchObjectLockConfiguration`, exits 5; a lost retention get is 13 (nothing changed) and a
/// lost put 12.
#[test]
fn s219_plan5_object_lock_round_trip_over_verified_tls() {
    let t = bed("admin-b-object");
    let key = "docs/report.pdf";
    let put = t.call(
        AdminOp::LegalHoldPut {
            on: true,
            version: Some(VERSION.to_owned()),
        },
        Some(key),
    );
    let ((line, _, body), (code, out, err)) = t.round(&put, reply("200 OK", &[], b""));
    assert_eq!(
        line,
        format!("PUT /photos/{key}?legal-hold=&versionId={VERSION} HTTP/1.1")
    );
    assert_eq!(body, LEGAL_HOLD_ON.as_bytes());
    assert_eq!((code, out.as_str()), (0, ""), "{err}");
    let get = t.call(AdminOp::LegalHoldGet { version: None }, Some(key));
    let ((line, _, _), (code, out, _)) = t.round(
        &get,
        reply(
            "200 OK",
            &[("Content-Type", "application/xml")],
            LEGAL_HOLD_ON.as_bytes(),
        ),
    );
    assert_eq!(line, format!("GET /photos/{key}?legal-hold= HTTP/1.1"));
    assert_eq!((code, out.as_str()), (0, "ON\n"));
    let rput = t.call(
        AdminOp::RetentionPut {
            retention: Some(retention_gov()),
            bypass: true,
            version: None,
        },
        Some(key),
    );
    let ((line, signed, body), (code, out, _)) = t.round(&rput, reply("200 OK", &[], b""));
    assert_eq!(line, format!("PUT /photos/{key}?retention= HTTP/1.1"));
    assert!(
        signed.contains("x-amz-bypass-governance-retention"),
        "{signed}"
    );
    assert_eq!(body, RETENTION_GOV.as_bytes());
    assert_eq!((code, out.as_str()), (0, ""));
    let mut rget = t.call(
        AdminOp::RetentionGet {
            version: Some("null".to_owned()),
        },
        Some(key),
    );
    let doc = retention_doc("COMPLIANCE", "2030-01-02T03:04:05.678Z");
    let ((line, _, _), (code, out, _)) = t.round(&rget, reply("200 OK", &[], doc.as_bytes()));
    assert_eq!(
        line,
        format!("GET /photos/{key}?retention=&versionId=null HTTP/1.1")
    );
    assert_eq!(
        (code, out.as_str()),
        (0, "COMPLIANCE\t2030-01-02T03:04:05.678Z\n")
    );
    rget.json = true;
    let (_, (code, out, _)) = t.round(&rget, reply("200 OK", &[], doc.as_bytes()));
    assert_eq!(code, 0);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(out.trim()).unwrap(),
        serde_json::json!({"mode": "COMPLIANCE", "retain_until": "2030-01-02T03:04:05.678Z"})
    );
    rget.json = false;
    // DENY
    let (_, (code, out, err)) = t.round(&put, reply("403 Forbidden", &[], DENIED));
    assert_eq!((code, out.as_str()), (4, ""));
    assert_eq!(
        err,
        "nv-stxctl: object legal-hold put: HTTP 403, Code AccessDenied\n"
    );
    let (_, (code, _, _)) = t.round(
        &rget,
        reply(
            "404 Not Found",
            &[],
            b"<Error><Code>NoSuchObjectLockConfiguration</Code></Error>",
        ),
    );
    assert_eq!(code, 5);
    let (_, (code, _, _)) = t.round(&rget, None);
    assert_eq!(code, 13);
    let (_, (code, _, _)) = t.round(&rput, None);
    assert_eq!(code, 12);
}

/// No argument, output or envelope carries a credential: through `main`'s whole CLI (the default `agent` envelope and
/// `--output table`), the caller's secret, its access key ID and every signature part are on neither stdout nor stderr;
/// the new principal's secret is in neither, nor in the envelope, only in its 0600 file; a refused heartbeat's envelope
/// and stderr never hold the presented token.
#[test]
fn s219_plan5_secrets_never_reach_stdout_stderr_or_the_envelope() {
    let t = bed("admin-b-envelope");
    let ca = t.ca.display().to_string();
    let creds_file = t.creds.display().to_string();
    let endpoint = format!("127.0.0.1:{}", t.port);
    let tok = token();
    let token_file = t.token_file(&tok).display().to_string();
    let secret_out = t.dir.join("env.creds");
    let secret_out_s = secret_out.display().to_string();
    let base = |words: &[&str], extra: &[&str]| -> Vec<String> {
        ["s3"]
            .iter()
            .chain(words)
            .chain(extra)
            .map(|s| (*s).to_owned())
            .chain(
                [
                    "--endpoint",
                    &endpoint,
                    "--sni",
                    NAME,
                    "--ca",
                    &ca,
                    "--credentials",
                    &creds_file,
                ]
                .map(str::to_owned),
            )
            .collect()
    };
    fn no_env(_: &str) -> Option<std::ffi::OsString> {
        None
    }
    let created = created_doc(PRINCIPAL, NEW_AKID, NEW_SECRET);
    // (argv, the server's answer, the exit, agent envelope expected)
    type Run = (Vec<String>, Option<Vec<u8>>, u8, bool);
    let runs: Vec<Run> = vec![
        (
            base(&["principal", "create"], &["--secret-out", &secret_out_s]),
            reply("200 OK", &[], created.as_bytes()),
            0,
            true,
        ),
        (
            base(
                &["lock", "heartbeat", "photos", "k"],
                &["--lock-token-file", &token_file],
            ),
            reply("403 Forbidden", &[], DENIED),
            4,
            true,
        ),
        (
            base(
                &["lock", "heartbeat", "photos", "k"],
                &["--lock-token-file", &token_file, "--output", "table"],
            ),
            reply("403 Forbidden", &[], DENIED),
            4,
            false,
        ),
        (
            base(&["object", "legal-hold", "get", "photos", "k"], &[]),
            reply("200 OK", &[], LEGAL_HOLD_ON.as_bytes()),
            0,
            true,
        ),
    ];
    for (a, resp, exit, agent) in runs {
        let seen = serve(&t.l, &t.cfg, resp);
        let argv: Vec<&str> = a.iter().map(String::as_str).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = crate::run_cli(Some(&argv), &no_env, &mut out, &mut err);
        let (head, body) = seen.recv().unwrap();
        verify_sigv4(&head, &body);
        let (out, err) = (
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        );
        assert_eq!(code, exit, "{a:?}: {out} {err}");
        for text in [&out, &err] {
            for secret in [
                SECRET,
                AKID,
                NEW_SECRET,
                tok.as_str(),
                "Signature=",
                "AWS4-HMAC-SHA256",
                "Credential=",
            ] {
                assert!(!text.contains(secret), "{a:?} printed {secret}: {text}");
            }
        }
        if agent {
            let env: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
            assert_eq!(env["ok"], exit == 0);
            assert_eq!(env["authority"], "s3");
            assert_eq!(env["endpoint"], format!("https://127.0.0.1:{}", t.port));
            if a[1] == "principal" {
                assert_eq!(env["operation"], "CreateTenantPrincipal");
                assert_eq!(env["result"]["principal"], PRINCIPAL);
                assert_eq!(env["result"]["access_key_id"], NEW_AKID);
                assert_eq!(env["result"]["secret_out"], secret_out_s);
            } else if a[1] == "lock" {
                assert_eq!(env["operation"], "WriterLockHeartbeat");
                assert_eq!(env["http_status"], 403);
            } else {
                assert_eq!(env["operation"], "GetObjectLegalHold");
                assert_eq!(env["result"]["status"], "ON");
            }
        }
    }
    // the secret is in its 0600 file only
    assert_eq!(
        std::fs::metadata(&secret_out).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        std::fs::read_to_string(&secret_out)
            .unwrap()
            .contains(NEW_SECRET)
    );
}
