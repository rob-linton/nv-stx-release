//! `s3 bucket …` (S2.19 plan slice 4): the 12 parsers and their refusals, the bounded body files, the request shapes
//! against SigV4 values the bed's oracle produced, the answer classifier, and round trips per operation family against
//! `grant`'s in-process TLS server (SEAM-13 `mgmt` issuance, built independently of the client code), whose handler
//! re-derives each request's signature from the bytes it received. A child of the `grant` tests, so it shares their
//! server and files.

use crate::s3::bucket::{
    BucketCall, BucketOp, Entry, LIMITS_MAX, Mode, Outcome, POLICY_MAX, Period, Retention,
    Versioning, classify, object_lock_body, parse_argv, read_body_file, request as bucket_request,
    run as run_bucket, versioning_body,
};

use super::*;

const POLICY: &[u8] = br#"{"Version":"2012-10-17","Statement":[]}"#;
const LIMITS: &[u8] = br#"{"unset":["requests.per_second"]}"#;
const EMPTY_SHA: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const PRINCIPAL: &str = "pr_0000000000000000000000000z";

// The two built bodies, typed here from CP-021's documented forms (`parse_versioning`, `render_object_lock_configuration`),
// never produced by the code under test.
const VERSIONING_SUSPENDED: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><VersioningConfiguration \
xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Status>Suspended</Status></VersioningConfiguration>";
const OBJECT_LOCK_COMPLIANCE_2Y: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ObjectLockConfiguration \
xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention>\
<Mode>COMPLIANCE</Mode><Years>2</Years></DefaultRetention></Rule></ObjectLockConfiguration>";

// Produced once by the bed's SigV4 oracle (tests/benchmarks/d36-raw-s3/t1/bed/s3obj.py), never by the code under test:
//   python3 -I -c 'import sys, hashlib; sys.path.insert(0,"tests/benchmarks/d36-raw-s3/t1/bed"); import s3obj
//   S="wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"; D="20261109T120000Z"; E=hashlib.sha256(b"").hexdigest()
//   H="s3.grant.test:9443"
//   P=b"{\"Version\":\"2012-10-17\",\"Statement\":[]}"; PP=hashlib.sha256(P).hexdigest()
//   L=b"{\"unset\":[\"requests.per_second\"]}"; LP=hashlib.sha256(L).hexdigest()
//   def h(p, **x):
//       d={"host":H,"x-amz-date":D,"x-amz-content-sha256":p}; d.update(x); return d
//   print(s3obj.sign("GET","/",[],h(E),E,"AKIDEXAMPLE",S,"us-east-1","s3",D)[0])
//   print(s3obj.sign("PUT","/photos",[],h(E,**{"x-amz-bucket-object-lock-enabled":"true"}),E,"AKIDEXAMPLE",S,
//                    "us-east-1","s3",D)[0])
//   print(PP, s3obj.sign("PUT","/photos",[("policy","")],h(PP),PP,"AKIDEXAMPLE",S,"us-east-1","s3",D)[0])
//   print(LP, s3obj.sign("PUT","/photos",[("x-nv-stx-limits","")],h(LP,**{"if-match":"\"lim-3\""}),LP,
//                        "AKIDEXAMPLE",S,"us-east-1","s3",D)[0])'
// and, with V and O the two body constants above as bytes, for q in ("versioning", "object-lock"):
//   p=hashlib.sha256(b).hexdigest(); print(p, s3obj.sign("PUT","/photos",[(q,"")],h(p),p,"AKIDEXAMPLE",S,"us-east-1",
//                                                        "s3",D)[0])
const SIG_HEAD: &str =
    "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261109/us-east-1/s3/aws4_request, ";
const ORACLE_LIST: &str = "SignedHeaders=host;x-amz-content-sha256;x-amz-date, \
Signature=8105a3061359ed9e21234aebbe67f0e8acd5bb8f75365a721408aa15310a3f46";
const ORACLE_CREATE_LOCKED: &str = "SignedHeaders=host;x-amz-bucket-object-lock-enabled;x-amz-content-sha256;x-amz-date, \
Signature=09da791f11bc89abbf6c264ef338e6dcf01d8c42eebe29986c0156f49d808731";
const POLICY_SHA: &str = "8f907b489532ad56fb7c52f3acc89b27680ed51296bf03984ce78d2b7b96076a";
const ORACLE_POLICY_PUT: &str = "SignedHeaders=host;x-amz-content-sha256;x-amz-date, \
Signature=14d7894b7ad4fb9ff6fb0544e90e7be1fcd5bad6225e5529e09520012375e4a0";
const LIMITS_SHA: &str = "0fa027a8775939e5bebb05adf3146e908b3da2e4d61caaaaf78b6dd4ac61ae96";
const ORACLE_LIMITS_PUT: &str = "SignedHeaders=host;if-match;x-amz-content-sha256;x-amz-date, \
Signature=a420866e03d1252f2978ef50b9ce8a45389364f68083922d940a5f313d41978a";
const VERSIONING_SHA: &str = "441ca51d0b6b5f618b91a07cc4d9e85b3c17eca563942818eee3c0ee3498e696";
const ORACLE_VERSIONING_PUT: &str = "SignedHeaders=host;x-amz-content-sha256;x-amz-date, \
Signature=1c07cbe5cd90d83d4490fc1ac6c133b1057289cf036e1816be104a217a010730";
const OBJECT_LOCK_SHA: &str = "d9c15a1d0372c869522fcad56320b1abf609b73873af2323f468042ca4519559";
const ORACLE_OBJECT_LOCK_PUT: &str = "SignedHeaders=host;x-amz-content-sha256;x-amz-date, \
Signature=5e867d1ebd02fe42b8908d47614e99c1b9c58d3d4da3e02270365e5f9412e438";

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
    ["s3", "bucket"]
        .iter()
        .chain(words)
        .chain(rest)
        .chain(&CONN)
        .map(|s| (*s).to_owned())
        .collect()
}

fn parse(a: &[String]) -> Result<BucketCall, String> {
    parse_argv(&a.iter().map(String::as_str).collect::<Vec<_>>())
}

fn call(op: BucketOp, bucket: Option<&str>, port: u16, ca: PathBuf, creds: PathBuf) -> BucketCall {
    BucketCall {
        host: "127.0.0.1".to_owned(),
        port,
        sni: NAME.to_owned(),
        ca,
        credentials: creds.into(),
        bucket: bucket.map(str::to_owned),
        op,
        json: false,
    }
}

fn offline(op: BucketOp, bucket: Option<&str>) -> BucketCall {
    call(op, bucket, 9443, "ca.pem".into(), "creds".into())
}

fn run_call(c: &BucketCall) -> (u8, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_bucket(c, &|_| true, &mut out, &mut err);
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

/// ALLOW: each of the 12 verbs' good forms parses to its operation (no file is read, nothing is sent), the bucket a
/// positional anywhere among the options, `--output json` on any.
#[test]
fn s219_plan4_each_of_the_twelve_verbs_parses() {
    let p = |w: &[&str], rest: &[&str]| parse(&argv(w, rest)).unwrap();
    let c = p(&["list"], &[]);
    assert_eq!((c.op, c.bucket), (BucketOp::List, None));
    assert_eq!(
        p(&["create"], &["photos"]),
        offline(BucketOp::Create { object_lock: false }, Some("photos"))
    );
    assert_eq!(
        p(&["create"], &["--object-lock", "photos"]).op,
        BucketOp::Create { object_lock: true }
    );
    let verbs: [(&[&str], BucketOp); 6] = [
        (&["delete"], BucketOp::Delete),
        (&["policy", "get"], BucketOp::PolicyGet),
        (&["policy", "delete"], BucketOp::PolicyDelete),
        (&["versioning", "get"], BucketOp::VersioningGet),
        (&["object-lock", "get"], BucketOp::ObjectLockGet),
        (&["limits", "get"], BucketOp::LimitsGet),
    ];
    for (words, op) in verbs {
        let c = p(words, &["photos"]);
        assert_eq!(
            (c.op, c.bucket.as_deref()),
            (op, Some("photos")),
            "{words:?}"
        );
    }
    assert_eq!(
        p(&["policy", "put"], &["--file", "p.json", "photos"]).op,
        BucketOp::PolicyPut {
            file: "p.json".into()
        }
    );
    for (s, want) in [
        ("Enabled", Versioning::Enabled),
        ("Suspended", Versioning::Suspended),
    ] {
        assert_eq!(
            p(&["versioning", "put"], &["photos", "--status", s]).op,
            BucketOp::VersioningPut { status: want }
        );
    }
    assert_eq!(
        p(&["object-lock", "put"], &["photos"]).op,
        BucketOp::ObjectLockPut { retention: None }
    );
    assert_eq!(
        p(
            &["object-lock", "put"],
            &["photos", "--mode", "GOVERNANCE", "--days", "36500"]
        )
        .op,
        BucketOp::ObjectLockPut {
            retention: Some(Retention {
                mode: Mode::Governance,
                period: Period::Days(36_500)
            })
        }
    );
    assert_eq!(
        p(
            &["object-lock", "put"],
            &["photos", "--years", "100", "--mode", "COMPLIANCE"]
        )
        .op,
        BucketOp::ObjectLockPut {
            retention: Some(Retention {
                mode: Mode::Compliance,
                period: Period::Years(100)
            })
        }
    );
    for g in ["0", "1", "18446744073709551615"] {
        assert_eq!(
            p(
                &["limits", "put"],
                &["photos", "--file", "l.json", "--if-match", g]
            )
            .op,
            BucketOp::LimitsPut {
                file: "l.json".into(),
                if_match: g.parse().unwrap()
            }
        );
    }
    assert!(p(&["limits", "get"], &["photos", "--output", "json"]).json);
    // the longest and shortest names the rule takes
    for good in ["abc", &"a".repeat(63), "my.bucket-1"] {
        assert!(parse(&argv(&["delete"], &[good])).is_ok(), "{good}");
    }
}

/// DENY: every refusal is a usage error before anything is read or sent: bad bucket names (SEAM-02's rule), no bucket,
/// two buckets, a bucket on `list`; a missing `--file`, `--status` or `--if-match`; a bad status, mode, period or
/// generation; a mode without a period, a period without a mode, both periods; an option of another verb (option
/// ownership); a repeated option; an unknown verb; a bad output.
#[test]
fn s219_plan4_parse_refuses_bad_forms() {
    let deny = |w: &[&str], rest: &[&str], why: &str| {
        let e = parse(&argv(w, rest)).unwrap_err();
        assert!(e.contains(why), "{w:?} {rest:?}: {e}");
    };
    for bad in [
        "Photos",
        "ab",
        &"a".repeat(64),
        "192.168.1.1",
        "a..b",
        "a.-b",
        "-ab",
        "ab-",
        "a_b",
        "",
    ] {
        deny(&["delete"], &[bad], "not a valid bucket name");
        // the name is never echoed
        let e = parse(&argv(&["policy", "get"], &[bad])).unwrap_err();
        assert!(bad.is_empty() || !e.contains(bad), "{e}");
    }
    deny(&["create"], &[], "the bucket name is required");
    deny(&["limits", "get"], &[], "the bucket name is required");
    deny(&["delete"], &["photos", "videos"], "takes one bucket name");
    deny(&["list"], &["photos"], "takes no bucket name");
    deny(&["policy", "put"], &["photos"], "--file is required");
    deny(&["versioning", "put"], &["photos"], "--status is required");
    deny(
        &["limits", "put"],
        &["photos", "--if-match", "1"],
        "--file is required",
    );
    deny(
        &["limits", "put"],
        &["photos", "--file", "l.json"],
        "--if-match is required",
    );
    // S2.19 slice 1c: an empty value is refused by the table lexer, as a missing one
    for (s, why) in [
        ("enabled", "--status must be"),
        ("ENABLED", "--status must be"),
        ("Disabled", "--status must be"),
        ("", "--status needs a value"),
    ] {
        deny(&["versioning", "put"], &["photos", "--status", s], why);
    }
    deny(
        &["object-lock", "put"],
        &["photos", "--mode", "governance", "--days", "1"],
        "--mode must be",
    );
    for d in ["0", "36501", "030", "-1", "1.5", ""] {
        // S2.19 slice 1c: an empty value is refused by the table lexer, as a missing one
        let why = if d.is_empty() {
            "--days needs a value"
        } else {
            "--days must be"
        };
        deny(
            &["object-lock", "put"],
            &["photos", "--mode", "GOVERNANCE", "--days", d],
            why,
        );
    }
    for y in ["0", "101", "01"] {
        deny(
            &["object-lock", "put"],
            &["photos", "--mode", "COMPLIANCE", "--years", y],
            "--years must be",
        );
    }
    for rest in [
        &["photos", "--mode", "GOVERNANCE"][..],
        &["photos", "--days", "1"],
        &["photos", "--years", "1"],
        &[
            "photos",
            "--mode",
            "GOVERNANCE",
            "--days",
            "1",
            "--years",
            "1",
        ],
    ] {
        deny(
            &["object-lock", "put"],
            rest,
            "exactly one of --days or --years",
        );
    }
    for g in ["01", "-1", "x", "\"lim-1\"", "18446744073709551616", ""] {
        // S2.19 slice 1c: an empty value is refused by the table lexer, as a missing one
        let why = if g.is_empty() {
            "--if-match needs a value"
        } else {
            "--if-match must be"
        };
        deny(
            &["limits", "put"],
            &["photos", "--file", "l.json", "--if-match", g],
            why,
        );
    }
    // option ownership: each verb takes only its own options
    let foreign: &[(&[&str], &[&str])] = &[
        (&["delete"], &["photos", "--file", "x"]),
        (&["delete"], &["photos", "--object-lock"]),
        (&["list"], &["--object-lock"]),
        (&["create"], &["photos", "--status", "Enabled"]),
        (&["create"], &["photos", "--bucket", "photos"]),
        (
            &["policy", "put"],
            &["photos", "--file", "x", "--if-match", "1"],
        ),
        (&["policy", "get"], &["photos", "--file", "x"]),
        (
            &["versioning", "put"],
            &["photos", "--status", "Enabled", "--file", "x"],
        ),
        (&["versioning", "get"], &["photos", "--status", "Enabled"]),
        (&["object-lock", "get"], &["photos", "--mode", "GOVERNANCE"]),
        (&["object-lock", "put"], &["photos", "--file", "x"]),
        (&["limits", "get"], &["photos", "--if-match", "1"]),
        (
            &["limits", "put"],
            &["photos", "--file", "x", "--if-match", "1", "--days", "1"],
        ),
    ];
    for (w, rest) in foreign {
        deny(w, rest, "unknown argument");
    }
    deny(
        &["policy", "put"],
        &["photos", "--file", "a", "--file", "b"],
        "given twice",
    );
    deny(
        &["create"],
        &["photos", "--object-lock", "--object-lock"],
        "given twice",
    );
    let mut a = argv(&["policy", "put"], &["photos"]);
    a.push("--file".to_owned());
    assert!(parse(&a).unwrap_err().contains("--file needs a value"));
    deny(
        &["delete"],
        &["photos", "--output", "yaml"],
        "--output must be",
    );
    for words in [
        &["policy", "list"][..],
        &["versioning", "delete"],
        &["object-lock", "delete"],
        &["limits", "delete"],
        &["show"],
        &[],
    ] {
        let e = parse(&argv(words, &["photos"])).unwrap_err();
        assert!(e.starts_with("s3 bucket takes"), "{words:?}: {e}");
    }
    // a missing connection option and a bad endpoint or SNI
    let mut a = argv(&["delete"], &["photos"]);
    a.truncate(a.len() - 2);
    assert!(parse(&a).unwrap_err().contains("--credentials is required"));
    let mut a = argv(&["delete"], &["photos"]);
    a[5] = "127.0.0.1".to_owned();
    assert!(parse(&a).unwrap_err().contains("--endpoint"));
    let mut a = argv(&["delete"], &["photos"]);
    a[7] = "127.0.0.1".to_owned();
    assert!(parse(&a).unwrap_err().contains("--sni"));
}

/// ALLOW: a body file of exactly the bound is read whole. DENY: one byte over it (policy 20,480, limits 4,096), an empty
/// file, a directory and a missing file are refused (exit 2) before any connection: nothing reaches the listener.
#[test]
fn s219_plan4_body_files_are_bounded_before_any_connection() {
    let d = tmp("bkt-files");
    let at = |name: &str, len: usize| {
        let p = d.join(name);
        std::fs::write(&p, vec![b' '; len]).unwrap();
        p
    };
    assert_eq!(
        read_body_file(&at("p-max", POLICY_MAX), POLICY_MAX)
            .unwrap()
            .len(),
        20_480
    );
    assert_eq!(
        read_body_file(&at("l-max", LIMITS_MAX), LIMITS_MAX)
            .unwrap()
            .len(),
        4_096
    );
    let over_policy = at("p-over", POLICY_MAX + 1);
    let over_limits = at("l-over", LIMITS_MAX + 1);
    let refused = [
        (over_policy.clone(), POLICY_MAX),
        (over_limits.clone(), LIMITS_MAX),
        (at("empty", 0), POLICY_MAX),
        (d.clone(), POLICY_MAX),
        (d.join("missing"), LIMITS_MAX),
    ];
    for (p, max) in &refused {
        let e = read_body_file(p, *max).unwrap_err();
        assert!(e.contains(&p.display().to_string()), "{e}");
    }

    let (_, ca) = server(&d);
    let creds_file = write_creds(&d, 0o600);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let port = l.local_addr().unwrap().port();
    for op in [
        BucketOp::PolicyPut {
            file: over_policy.clone(),
        },
        BucketOp::LimitsPut {
            file: over_limits.clone(),
            if_match: 0,
        },
        BucketOp::PolicyPut {
            file: d.join("missing"),
        },
    ] {
        let (code, out, err) = run_call(&call(
            op,
            Some("photos"),
            port,
            ca.clone(),
            creds_file.clone(),
        ));
        assert_eq!((code, out.as_str()), (2, ""), "{err}");
        assert!(
            err.contains("bytes") || err.contains("cannot read"),
            "{err}"
        );
        assert!(matches!(
            l.accept().map(drop).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        ));
    }
}

/// The two built bodies are byte for byte CP-021's forms (typed above, never produced by the code under test).
#[test]
fn s219_plan4_built_bodies_are_cp021_forms() {
    assert_eq!(
        versioning_body(Versioning::Suspended),
        VERSIONING_SUSPENDED.as_bytes()
    );
    assert_eq!(
        versioning_body(Versioning::Enabled),
        VERSIONING_SUSPENDED
            .replace("Suspended", "Enabled")
            .as_bytes()
    );
    assert_eq!(
        object_lock_body(Some(Retention {
            mode: Mode::Compliance,
            period: Period::Years(2)
        })),
        OBJECT_LOCK_COMPLIANCE_2Y.as_bytes()
    );
    assert_eq!(
        object_lock_body(Some(Retention {
            mode: Mode::Governance,
            period: Period::Days(30)
        })),
        OBJECT_LOCK_COMPLIANCE_2Y
            .replace("COMPLIANCE", "GOVERNANCE")
            .replace("<Years>2</Years>", "<Days>30</Days>")
            .as_bytes()
    );
    assert_eq!(
        object_lock_body(None),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ObjectLockConfiguration \
         xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><ObjectLockEnabled>Enabled</ObjectLockEnabled>\
         </ObjectLockConfiguration>"
            .as_bytes()
    );
}

/// One request-shape case: the operation, the bucket, the body, the request line, the content type, the payload digest,
/// the oracle's `Authorization` tail if any, and the signed headers.
struct Shape(
    BucketOp,
    Option<&'static str>,
    Vec<u8>,
    &'static str,
    Option<&'static str>,
    &'static str,
    Option<&'static str>,
    &'static str,
);

/// The request shape of each of the 12 operations: method, path and query, the signed headers, the payload digest and
/// the body bytes; the six with a body or an extra signed header carry the bed oracle's exact `Authorization`.
#[test]
fn s219_plan4_request_shapes_and_sigv4_match_the_oracle() {
    // (op, bucket, body, request line, content type, payload sha, the oracle's Authorization tail if any, signed headers)
    let plain = "host;x-amz-content-sha256;x-amz-date";
    let cases: Vec<Shape> = vec![
        Shape(
            BucketOp::List,
            None,
            vec![],
            "GET / HTTP/1.1",
            None,
            EMPTY_SHA,
            Some(ORACLE_LIST),
            plain,
        ),
        Shape(
            BucketOp::Create { object_lock: true },
            Some("photos"),
            vec![],
            "PUT /photos HTTP/1.1",
            None,
            EMPTY_SHA,
            Some(ORACLE_CREATE_LOCKED),
            "host;x-amz-bucket-object-lock-enabled;x-amz-content-sha256;x-amz-date",
        ),
        Shape(
            BucketOp::Create { object_lock: false },
            Some("photos"),
            vec![],
            "PUT /photos HTTP/1.1",
            None,
            EMPTY_SHA,
            None,
            plain,
        ),
        Shape(
            BucketOp::Delete,
            Some("photos"),
            vec![],
            "DELETE /photos HTTP/1.1",
            None,
            EMPTY_SHA,
            None,
            plain,
        ),
        Shape(
            BucketOp::PolicyGet,
            Some("photos"),
            vec![],
            "GET /photos?policy= HTTP/1.1",
            None,
            EMPTY_SHA,
            None,
            plain,
        ),
        Shape(
            BucketOp::PolicyPut {
                file: "unused".into(),
            },
            Some("photos"),
            POLICY.to_vec(),
            "PUT /photos?policy= HTTP/1.1",
            Some("application/json"),
            POLICY_SHA,
            Some(ORACLE_POLICY_PUT),
            plain,
        ),
        Shape(
            BucketOp::PolicyDelete,
            Some("photos"),
            vec![],
            "DELETE /photos?policy= HTTP/1.1",
            None,
            EMPTY_SHA,
            None,
            plain,
        ),
        Shape(
            BucketOp::VersioningGet,
            Some("photos"),
            vec![],
            "GET /photos?versioning= HTTP/1.1",
            None,
            EMPTY_SHA,
            None,
            plain,
        ),
        Shape(
            BucketOp::VersioningPut {
                status: Versioning::Suspended,
            },
            Some("photos"),
            VERSIONING_SUSPENDED.as_bytes().to_vec(),
            "PUT /photos?versioning= HTTP/1.1",
            Some("application/xml"),
            VERSIONING_SHA,
            Some(ORACLE_VERSIONING_PUT),
            plain,
        ),
        Shape(
            BucketOp::ObjectLockGet,
            Some("photos"),
            vec![],
            "GET /photos?object-lock= HTTP/1.1",
            None,
            EMPTY_SHA,
            None,
            plain,
        ),
        Shape(
            BucketOp::ObjectLockPut {
                retention: Some(Retention {
                    mode: Mode::Compliance,
                    period: Period::Years(2),
                }),
            },
            Some("photos"),
            OBJECT_LOCK_COMPLIANCE_2Y.as_bytes().to_vec(),
            "PUT /photos?object-lock= HTTP/1.1",
            Some("application/xml"),
            OBJECT_LOCK_SHA,
            Some(ORACLE_OBJECT_LOCK_PUT),
            plain,
        ),
        Shape(
            BucketOp::LimitsGet,
            Some("photos"),
            vec![],
            "GET /photos?x-nv-stx-limits= HTTP/1.1",
            None,
            EMPTY_SHA,
            None,
            plain,
        ),
        Shape(
            BucketOp::LimitsPut {
                file: "unused".into(),
                if_match: 3,
            },
            Some("photos"),
            LIMITS.to_vec(),
            "PUT /photos?x-nv-stx-limits= HTTP/1.1",
            Some("application/json"),
            LIMITS_SHA,
            Some(ORACLE_LIMITS_PUT),
            "host;if-match;x-amz-content-sha256;x-amz-date",
        ),
    ];
    assert_eq!(cases.iter().filter(|c| c.6.is_some()).count(), 6);
    for Shape(op, bucket, body, line, ctype, sha, oracle, signed) in cases {
        let c = offline(op.clone(), bucket);
        let (head, sent) = split(&bucket_request(&c, &creds(), DATE, &body));
        assert!(head.starts_with(&format!("{line}\r\n")), "{op:?}: {head}");
        assert_eq!(sent, body, "{op:?}");
        assert_eq!(header(&head, "Host"), Some("s3.grant.test:9443"));
        assert_eq!(header(&head, "x-amz-date"), Some(DATE));
        assert_eq!(header(&head, "x-amz-content-sha256"), Some(sha), "{op:?}");
        assert_eq!(header(&head, "Content-Type"), ctype, "{op:?}");
        assert_eq!(
            header(&head, "Content-Length"),
            Some(body.len().to_string().as_str())
        );
        let auth = header(&head, "Authorization").unwrap();
        assert!(auth.starts_with(SIG_HEAD), "{auth}");
        assert!(
            auth.contains(&format!("SignedHeaders={signed}, Signature=")),
            "{op:?}: {auth}"
        );
        if let Some(o) = oracle {
            assert_eq!(auth, format!("{SIG_HEAD}{o}"), "{op:?}");
        }
        assert!(!head.contains(SECRET));
        // the extra signed headers are on the wire as signed
        let lock = header(&head, "x-amz-bucket-object-lock-enabled");
        assert_eq!(lock, (signed.contains("lock")).then_some("true"), "{op:?}");
        let if_match = header(&head, "If-Match");
        assert_eq!(if_match, signed.contains("if-match").then_some("\"lim-3\""));
    }
}

fn with(status: u16, headers: &[(&str, &str)], body: &str) -> Answer {
    Answer {
        status,
        error_code: None,
        body: body.as_bytes().to_vec(),
        headers: headers
            .iter()
            .map(|(n, v)| (n.to_ascii_lowercase(), (*v).to_owned()))
            .collect(),
    }
}

fn listing_doc(owner: Option<&str>, entries: &str) -> String {
    let owner = owner.map_or(String::new(), |o| format!("<Owner><ID>{o}</ID></Owner>"));
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListAllMyBucketsResult \
         xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">{owner}<Buckets>{entries}</Buckets></ListAllMyBucketsResult>"
    )
}

fn entry(name: &str, region: &str) -> String {
    format!(
        "<Bucket><Name>{name}</Name><CreationDate>2026-11-09T12:00:00.000Z</CreationDate><BucketRegion>{region}\
         </BucketRegion></Bucket>"
    )
}

/// ALLOW and DENY over each answer form: a listing (with an owner, an escaped region, none), a create's `Location`, the
/// `204`s and `200`s, a policy document, the three versioning states, Object Lock with and without a default retention,
/// the limits view and its ETag; and every form's refusal: an answer outside it is never printed (a read's exit 1, a
/// write's 12), a create's 5xx is 12, `SlowDown` 11, the statuses by `grant`'s table, a registered code by its kind.
#[test]
fn s219_plan4_the_classifier_maps_answers() {
    let b = |op: BucketOp| offline(op, Some("photos"));
    let list = offline(BucketOp::List, None);
    let o = classify(
        &list,
        &with(
            200,
            &[],
            &listing_doc(
                Some(PRINCIPAL),
                &format!(
                    "{}{}",
                    entry("photos", "us-east-1"),
                    entry("a.b-c", "lab&amp;1")
                ),
            ),
        ),
    )
    .unwrap();
    assert_eq!(
        o,
        Outcome::Listed {
            owner: Some(PRINCIPAL.to_owned()),
            buckets: vec![
                Entry {
                    name: "photos".to_owned(),
                    creation_date: "2026-11-09T12:00:00.000Z".to_owned(),
                    region: "us-east-1".to_owned()
                },
                Entry {
                    name: "a.b-c".to_owned(),
                    creation_date: "2026-11-09T12:00:00.000Z".to_owned(),
                    region: "lab&1".to_owned()
                },
            ]
        }
    );
    assert_eq!(
        classify(&list, &with(200, &[], &listing_doc(None, ""))),
        Ok(Outcome::Listed {
            owner: None,
            buckets: vec![]
        })
    );
    for bad in [
        listing_doc(Some("nd_0000000000000000000000000z"), ""),
        listing_doc(None, &entry("Photos", "us-east-1")),
        listing_doc(None, &entry("photos", "us/east")),
        listing_doc(None, &entry("photos", "a&b")),
        listing_doc(None, &entry("photos", "us-east-1").replace(".000Z", "Z")),
        format!("{}x", listing_doc(None, "")),
        listing_doc(None, "").replace("ListAllMyBucketsResult", "ListBucketResult"),
        String::new(),
    ] {
        assert_eq!(
            classify(&list, &with(200, &[], &bad)).unwrap_err().0,
            1,
            "{bad}"
        );
    }

    let create = b(BucketOp::Create { object_lock: false });
    assert_eq!(
        classify(&create, &with(200, &[("Location", "/photos")], "")),
        Ok(Outcome::Created {
            location: "/photos".to_owned()
        })
    );
    let no_location: [&[(&str, &str)]; 3] = [
        &[],
        &[("Location", "/videos")],
        &[("Location", "/photos"), ("Location", "/photos")],
    ];
    for hs in no_location {
        assert_eq!(
            classify(&create, &with(200, hs, "")).unwrap_err().0,
            12,
            "{hs:?}"
        );
    }
    assert_eq!(classify(&create, &with(204, &[], "")).unwrap_err().0, 12);

    let ok = |op: BucketOp, status: u16| classify(&b(op), &with(status, &[], ""));
    assert_eq!(ok(BucketOp::Delete, 204), Ok(Outcome::Done));
    assert_eq!(ok(BucketOp::PolicyDelete, 204), Ok(Outcome::Done));
    let put = BucketOp::PolicyPut {
        file: "unused".into(),
    };
    assert_eq!(ok(put.clone(), 204), Ok(Outcome::Done));
    assert_eq!(
        ok(
            BucketOp::VersioningPut {
                status: Versioning::Enabled
            },
            200
        ),
        Ok(Outcome::Done)
    );
    assert_eq!(
        ok(BucketOp::ObjectLockPut { retention: None }, 200),
        Ok(Outcome::Done)
    );
    // an unexpected 2xx: a delete's is 1, a put's may have written (12)
    assert_eq!(ok(BucketOp::Delete, 200).unwrap_err().0, 1);
    assert_eq!(ok(put, 200).unwrap_err().0, 12);
    assert_eq!(
        ok(
            BucketOp::VersioningPut {
                status: Versioning::Enabled
            },
            204
        )
        .unwrap_err()
        .0,
        12
    );

    let json = [("Content-Type", "application/json")];
    let doc = "{\n  \"Version\": \"2012-10-17\",\n  \"Statement\": []\n}";
    assert_eq!(
        classify(&b(BucketOp::PolicyGet), &with(200, &json, doc)),
        Ok(Outcome::Policy(doc.as_bytes().to_vec()))
    );
    let big = format!("{{\"a\":\"{}\"}}", "x".repeat(POLICY_MAX));
    let xml = [("Content-Type", "application/xml")];
    let not_policy: [(&[(&str, &str)], &str); 6] = [
        (&json, "not json"),
        (&json, "[1]"),
        (&json, ""),
        (&json, big.as_str()),
        (&xml, doc),
        (&[], doc),
    ];
    for (hs, body) in not_policy {
        assert_eq!(
            classify(&b(BucketOp::PolicyGet), &with(200, hs, body))
                .unwrap_err()
                .0,
            1,
            "{hs:?}"
        );
    }

    let vdoc = |inner: &str| {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><VersioningConfiguration \
             xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">{inner}</VersioningConfiguration>"
        )
    };
    for (inner, want) in [
        ("", None),
        ("<Status>Enabled</Status>", Some(Versioning::Enabled)),
        ("<Status>Suspended</Status>", Some(Versioning::Suspended)),
    ] {
        assert_eq!(
            classify(&b(BucketOp::VersioningGet), &with(200, &[], &vdoc(inner))),
            Ok(Outcome::Versioning(want))
        );
    }
    for inner in [
        "<Status>Disabled</Status>",
        "<Status>Enabled</Status><Status>Enabled</Status>",
    ] {
        assert_eq!(
            classify(&b(BucketOp::VersioningGet), &with(200, &[], &vdoc(inner)))
                .unwrap_err()
                .0,
            1
        );
    }

    let ldoc = |rule: &str| {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ObjectLockConfiguration \
             xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><ObjectLockEnabled>Enabled</ObjectLockEnabled>{rule}\
             </ObjectLockConfiguration>"
        )
    };
    let rule = |inner: &str| format!("<Rule><DefaultRetention>{inner}</DefaultRetention></Rule>");
    for (r, want) in [
        (String::new(), None),
        (
            rule("<Mode>GOVERNANCE</Mode><Days>30</Days>"),
            Some(Retention {
                mode: Mode::Governance,
                period: Period::Days(30),
            }),
        ),
        (
            rule("<Mode>COMPLIANCE</Mode><Years>2</Years>"),
            Some(Retention {
                mode: Mode::Compliance,
                period: Period::Years(2),
            }),
        ),
    ] {
        assert_eq!(
            classify(&b(BucketOp::ObjectLockGet), &with(200, &[], &ldoc(&r))),
            Ok(Outcome::ObjectLock(want))
        );
    }
    for r in [
        rule("<Mode>GOVERNANCE</Mode><Days>30</Days><Years>1</Years>"),
        rule("<Mode>GOVERNANCE</Mode>"),
        rule("<Mode>governance</Mode><Days>30</Days>"),
        rule("<Mode>GOVERNANCE</Mode><Days>0</Days>"),
        rule("<Mode>GOVERNANCE</Mode><Days>36501</Days>"),
        format!(
            "{}{}",
            rule("<Mode>GOVERNANCE</Mode><Days>1</Days>"),
            "<x/>"
        ),
    ] {
        assert_eq!(
            classify(&b(BucketOp::ObjectLockGet), &with(200, &[], &ldoc(&r)))
                .unwrap_err()
                .0,
            1,
            "{r}"
        );
    }
    assert_eq!(
        classify(
            &b(BucketOp::ObjectLockGet),
            &with(200, &[], &ldoc("").replace(">Enabled<", ">Disabled<"))
        )
        .unwrap_err()
        .0,
        1
    );

    let view = "{\"etag\":\"\\\"lim-2\\\"\",\"dimensions\":[]}";
    let tagged = [("Content-Type", "application/json"), ("ETag", "\"lim-2\"")];
    assert_eq!(
        classify(&b(BucketOp::LimitsGet), &with(200, &tagged, view)),
        Ok(Outcome::Limits {
            generation: 2,
            document: view.as_bytes().to_vec()
        })
    );
    let untagged: [&[(&str, &str)]; 4] = [
        &json,
        &[("Content-Type", "application/json"), ("ETag", "\"lim-02\"")],
        &[
            ("Content-Type", "application/json"),
            ("ETag", "W/\"lim-2\""),
        ],
        &[("ETag", "\"lim-2\"")],
    ];
    for hs in untagged {
        assert_eq!(
            classify(&b(BucketOp::LimitsGet), &with(200, hs, view))
                .unwrap_err()
                .0,
            1,
            "{hs:?}"
        );
    }
    let lput = b(BucketOp::LimitsPut {
        file: "unused".into(),
        if_match: 2,
    });
    assert_eq!(
        classify(&lput, &with(200, &[("ETag", "\"lim-3\"")], "")),
        Ok(Outcome::LimitsWritten { generation: 3 })
    );
    assert_eq!(classify(&lput, &with(200, &[], "")).unwrap_err().0, 12);

    // refusals: (op, status, code, exit)
    let err_doc =
        |code: &str| format!("<Error><Code>{code}</Code><Message>private detail</Message></Error>");
    for (op, status, code, exit) in [
        (
            BucketOp::Create { object_lock: false },
            409,
            "BucketAlreadyOwnedByYou",
            6,
        ),
        (
            BucketOp::Create { object_lock: false },
            500,
            "InternalError",
            12,
        ),
        (
            BucketOp::Create { object_lock: false },
            503,
            "ServiceUnavailable",
            12,
        ),
        (BucketOp::Create { object_lock: false }, 503, "SlowDown", 11),
        (
            BucketOp::Create { object_lock: true },
            501,
            "NotImplemented",
            9,
        ),
        (BucketOp::Delete, 409, "BucketNotEmpty", 6),
        (BucketOp::Delete, 503, "ServiceUnavailable", 10),
        (BucketOp::PolicyGet, 404, "NoSuchBucketPolicy", 5),
        (
            BucketOp::PolicyPut {
                file: "unused".into(),
            },
            400,
            "MalformedPolicy",
            2,
        ),
        (
            BucketOp::PolicyPut {
                file: "unused".into(),
            },
            403,
            "AccessDenied",
            4,
        ),
        (
            BucketOp::VersioningPut {
                status: Versioning::Enabled,
            },
            501,
            "NotImplemented",
            9,
        ),
        (
            BucketOp::ObjectLockGet,
            404,
            "ObjectLockConfigurationNotFoundError",
            5,
        ),
        (
            BucketOp::LimitsPut {
                file: "unused".into(),
                if_match: 1,
            },
            412,
            "PreconditionFailed",
            6,
        ),
        (
            BucketOp::LimitsPut {
                file: "unused".into(),
                if_match: 1,
            },
            501,
            "NotImplemented",
            9,
        ),
        (BucketOp::LimitsGet, 403, "AccessDenied", 4),
    ] {
        let (e, line) = classify(&b(op.clone()), &with(status, &[], &err_doc(code))).unwrap_err();
        assert_eq!(e, exit, "{op:?} {status} {code}");
        assert_eq!(line, format!("HTTP {status}, Code {code}"));
    }
    // a registered x-nv-stx-error-code decides by its kind: ADM_DIMENSION_UNSUPPORTED is unsupported_feature (9)
    let mut a = with(400, &[], &err_doc("InvalidArgument"));
    a.error_code = Some("ADM_DIMENSION_UNSUPPORTED".to_owned());
    let (e, line) = classify(&lput, &a).unwrap_err();
    assert_eq!(
        (e, line.as_str()),
        (
            9,
            "HTTP 400, Code InvalidArgument, x-nv-stx-error-code ADM_DIMENSION_UNSUPPORTED"
        )
    );
}

/// Serves one connection on `l`: the client's head and the `Content-Length` bytes after it (empty when the handshake
/// failed), answering `resp` to a complete request.
fn serve(l: &TcpListener, cfg: &Arc<ServerConfig>, resp: Vec<u8>) -> Receiver<(String, Vec<u8>)> {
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
        let _ = tls.write_all(&resp);
        tls.conn.send_close_notify();
        let _ = tls.flush();
        let _ = tx.send((head, body));
    });
    rx
}

fn reply(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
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
    r
}

/// The server's check of a received request: the payload digest is the body's SHA-256, and the signature re-derived
/// from the bytes on the wire (method, path, query, the headers `SignedHeaders` names, as received) equals the one sent,
/// so what was signed is what was sent. Returns the request line.
fn verify_sigv4(head: &str, body: &[u8]) -> String {
    let mut lines = head.split("\r\n");
    let line = lines.next().unwrap().to_owned();
    let mut parts = line.split(' ');
    let method = parts.next().unwrap();
    let target = parts.next().unwrap();
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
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
        .unwrap();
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
            path,
            query: &query,
            headers: &headers,
            payload_sha256: payload,
        },
        &creds(),
        "us-east-1",
        "s3",
        date,
    );
    assert_eq!(auth, again);
    line
}

/// One verified round trip: `resp` served, `c` run; the request line seen and the body sent, and the run's result.
fn round(
    l: &TcpListener,
    cfg: &Arc<ServerConfig>,
    c: &BucketCall,
    resp: Vec<u8>,
) -> (String, Vec<u8>, (u8, String, String)) {
    let seen = serve(l, cfg, resp);
    let r = run_call(c);
    let (head, body) = seen.recv().unwrap();
    let line = verify_sigv4(&head, &body);
    for text in [&r.1, &r.2] {
        assert!(
            !text.contains(SECRET) && !text.contains("Signature="),
            "{text}"
        );
    }
    (line, body, r)
}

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
    fn call(&self, op: BucketOp, bucket: Option<&str>) -> BucketCall {
        call(op, bucket, self.port, self.ca.clone(), self.creds.clone())
    }
    fn round(&self, c: &BucketCall, resp: Vec<u8>) -> (String, Vec<u8>, (u8, String, String)) {
        round(&self.l, &self.cfg, c, resp)
    }
}

/// The lifecycle family over verified TLS. ALLOW: create (lock-enabled, the flag signed) prints the `Location` (JSON
/// too); list prints one line per bucket; delete prints nothing on `204`. DENY: a create answered 409 exits 6 with one
/// line, nothing on stdout.
#[test]
fn s219_plan4_lifecycle_round_trip_over_verified_tls() {
    let t = bed("bkt-life");
    let create = t.call(BucketOp::Create { object_lock: true }, Some("photos"));
    let (line, body, (code, out, err)) =
        t.round(&create, reply("200 OK", &[("Location", "/photos")], b""));
    assert_eq!(line, "PUT /photos HTTP/1.1");
    assert!(body.is_empty());
    assert_eq!((code, out.as_str()), (0, "/photos\n"), "{err}");
    let (_, _, (code, out, _)) = t.round(
        &BucketCall {
            json: true,
            ..create.clone()
        },
        reply("200 OK", &[("Location", "/photos")], b""),
    );
    assert_eq!((code, out.as_str()), (0, "{\"location\":\"/photos\"}\n"));

    let doc = listing_doc(
        Some(PRINCIPAL),
        &format!(
            "{}{}",
            entry("photos", "us-east-1"),
            entry("videos", "us-east-1")
        ),
    );
    let (line, _, (code, out, err)) = t.round(
        &t.call(BucketOp::List, None),
        reply(
            "200 OK",
            &[("Content-Type", "application/xml")],
            doc.as_bytes(),
        ),
    );
    assert_eq!(line, "GET / HTTP/1.1");
    assert_eq!(
        (code, out.as_str()),
        (
            0,
            "photos\t2026-11-09T12:00:00.000Z\tus-east-1\nvideos\t2026-11-09T12:00:00.000Z\tus-east-1\n"
        ),
        "{err}"
    );

    let (line, _, (code, out, err)) = t.round(
        &t.call(BucketOp::Delete, Some("photos")),
        reply("204 No Content", &[], b""),
    );
    assert_eq!(line, "DELETE /photos HTTP/1.1");
    assert_eq!((code, out.as_str()), (0, ""), "{err}");

    let (_, _, (code, out, err)) = t.round(
        &create,
        reply(
            "409 Conflict",
            &[("Content-Type", "application/xml")],
            b"<Error><Code>BucketAlreadyOwnedByYou</Code><Message>yours</Message></Error>",
        ),
    );
    assert_eq!(
        (code, out.as_str(), err.as_str()),
        (
            6,
            "",
            "nv-stxctl: bucket create: HTTP 409, Code BucketAlreadyOwnedByYou\n"
        )
    );
}

/// The policy family. ALLOW: put sends the file's exact bytes and prints nothing on `204`; get prints the stored
/// document as received; delete prints nothing on `204`. DENY: a get answered `404 NoSuchBucketPolicy` exits 5.
#[test]
fn s219_plan4_policy_round_trip_over_verified_tls() {
    let t = bed("bkt-policy");
    let file = t.dir.join("policy.json");
    std::fs::write(&file, POLICY).unwrap();
    let (line, body, (code, out, err)) = t.round(
        &t.call(BucketOp::PolicyPut { file }, Some("photos")),
        reply("204 No Content", &[], b""),
    );
    assert_eq!(line, "PUT /photos?policy= HTTP/1.1");
    assert_eq!(body, POLICY);
    assert_eq!((code, out.as_str()), (0, ""), "{err}");

    let stored = b"{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\"}]}";
    let get = t.call(BucketOp::PolicyGet, Some("photos"));
    let (line, _, (code, out, err)) = t.round(
        &get,
        reply("200 OK", &[("Content-Type", "application/json")], stored),
    );
    assert_eq!(line, "GET /photos?policy= HTTP/1.1");
    assert_eq!(
        (code, out.as_bytes()),
        (0, [&stored[..], b"\n"].concat().as_slice()),
        "{err}"
    );

    let (line, _, (code, out, err)) = t.round(
        &t.call(BucketOp::PolicyDelete, Some("photos")),
        reply("204 No Content", &[], b""),
    );
    assert_eq!(line, "DELETE /photos?policy= HTTP/1.1");
    assert_eq!((code, out.as_str()), (0, ""), "{err}");

    let (_, _, (code, out, err)) = t.round(
        &get,
        reply(
            "404 Not Found",
            &[("Content-Type", "application/xml")],
            b"<Error><Code>NoSuchBucketPolicy</Code><Message>none</Message></Error>",
        ),
    );
    assert_eq!(
        (code, out.as_str(), err.as_str()),
        (
            5,
            "",
            "nv-stxctl: bucket policy get: HTTP 404, Code NoSuchBucketPolicy\n"
        )
    );
}

/// The versioning family. ALLOW: put sends CP-021's `VersioningConfiguration` and prints nothing on `200`; get prints
/// the state (and `{"status":…}` with JSON). DENY: a put answered 501 (no version-lifecycle provider) exits 9.
#[test]
fn s219_plan4_versioning_round_trip_over_verified_tls() {
    let t = bed("bkt-ver");
    let put = t.call(
        BucketOp::VersioningPut {
            status: Versioning::Suspended,
        },
        Some("photos"),
    );
    let (line, body, (code, out, err)) = t.round(&put, reply("200 OK", &[], b""));
    assert_eq!(line, "PUT /photos?versioning= HTTP/1.1");
    assert_eq!(body, VERSIONING_SUSPENDED.as_bytes());
    assert_eq!((code, out.as_str()), (0, ""), "{err}");

    let doc = VERSIONING_SUSPENDED.replace("Suspended", "Enabled");
    let get = t.call(BucketOp::VersioningGet, Some("photos"));
    let (line, _, (code, out, err)) = t.round(
        &get,
        reply(
            "200 OK",
            &[("Content-Type", "application/xml")],
            doc.as_bytes(),
        ),
    );
    assert_eq!(line, "GET /photos?versioning= HTTP/1.1");
    assert_eq!((code, out.as_str()), (0, "Enabled\n"), "{err}");
    let unversioned = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><VersioningConfiguration \
                       xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"></VersioningConfiguration>";
    let (_, _, (code, out, _)) = t.round(
        &BucketCall {
            json: true,
            ..get.clone()
        },
        reply("200 OK", &[], unversioned.as_bytes()),
    );
    assert_eq!((code, out.as_str()), (0, "{\"status\":null}\n"));

    let (_, _, (code, out, err)) = t.round(
        &put,
        reply(
            "501 Not Implemented",
            &[],
            b"<Error><Code>NotImplemented</Code><Message>no provider</Message></Error>",
        ),
    );
    assert_eq!(
        (code, out.as_str(), err.as_str()),
        (
            9,
            "",
            "nv-stxctl: bucket versioning put: HTTP 501, Code NotImplemented\n"
        )
    );
}

/// The Object Lock family. ALLOW: put sends CP-021's `ObjectLockConfiguration` for the typed default retention and
/// prints nothing on `200`; get prints `Enabled` and the retention (JSON too). DENY: a get on a bucket created without
/// Object Lock, `404 ObjectLockConfigurationNotFoundError`, exits 5.
#[test]
fn s219_plan4_object_lock_round_trip_over_verified_tls() {
    let t = bed("bkt-lock");
    let put = t.call(
        BucketOp::ObjectLockPut {
            retention: Some(Retention {
                mode: Mode::Compliance,
                period: Period::Years(2),
            }),
        },
        Some("photos"),
    );
    let (line, body, (code, out, err)) = t.round(&put, reply("200 OK", &[], b""));
    assert_eq!(line, "PUT /photos?object-lock= HTTP/1.1");
    assert_eq!(body, OBJECT_LOCK_COMPLIANCE_2Y.as_bytes());
    assert_eq!((code, out.as_str()), (0, ""), "{err}");

    let get = t.call(BucketOp::ObjectLockGet, Some("photos"));
    let (line, _, (code, out, err)) = t.round(
        &get,
        reply(
            "200 OK",
            &[("Content-Type", "application/xml")],
            OBJECT_LOCK_COMPLIANCE_2Y.as_bytes(),
        ),
    );
    assert_eq!(line, "GET /photos?object-lock= HTTP/1.1");
    assert_eq!(
        (code, out.as_str()),
        (0, "Enabled\tCOMPLIANCE\t2\tyears\n"),
        "{err}"
    );
    let (_, _, (code, out, _)) = t.round(
        &BucketCall {
            json: true,
            ..get.clone()
        },
        reply("200 OK", &[], OBJECT_LOCK_COMPLIANCE_2Y.as_bytes()),
    );
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(code, 0);
    assert_eq!(
        v,
        serde_json::json!({"object_lock_enabled": true, "default_retention": {"mode": "COMPLIANCE", "years": 2}})
    );

    let (_, _, (code, out, err)) = t.round(
        &get,
        reply(
            "404 Not Found",
            &[],
            b"<Error><Code>ObjectLockConfigurationNotFoundError</Code><Message>no</Message></Error>",
        ),
    );
    assert_eq!(
        (code, out.as_str(), err.as_str()),
        (
            5,
            "",
            "nv-stxctl: bucket object-lock get: HTTP 404, Code ObjectLockConfigurationNotFoundError\n"
        )
    );
}

/// The limits family. ALLOW: get prints the generation of the ETag and the view (JSON: `{"generation":…,"limits":…}`,
/// the view spliced as received); put sends the file's bytes with `If-Match: "lim-<generation>"` signed and prints the
/// new generation. DENY: a put answered 501 (the production registry enforces no dimension) exits 9; one answered 412
/// exits 6.
#[test]
fn s219_plan4_limits_round_trip_over_verified_tls() {
    let t = bed("bkt-lim");
    let view = b"{\"etag\":\"\\\"lim-0\\\"\",\"dimensions\":[]}";
    let get = t.call(BucketOp::LimitsGet, Some("photos"));
    let resp = || {
        reply(
            "200 OK",
            &[("Content-Type", "application/json"), ("ETag", "\"lim-0\"")],
            view,
        )
    };
    let (line, _, (code, out, err)) = t.round(&get, resp());
    assert_eq!(line, "GET /photos?x-nv-stx-limits= HTTP/1.1");
    assert_eq!(
        (code, out.as_bytes()),
        (0, [&b"0\n"[..], view, b"\n"].concat().as_slice()),
        "{err}"
    );
    let (_, _, (code, out, _)) = t.round(
        &BucketCall {
            json: true,
            ..get.clone()
        },
        resp(),
    );
    assert_eq!(code, 0);
    assert_eq!(
        out.as_bytes(),
        [&b"{\"generation\":0,\"limits\":"[..], view, b"}\n"]
            .concat()
            .as_slice()
    );

    let file = t.dir.join("limits.json");
    std::fs::write(&file, LIMITS).unwrap();
    let put = t.call(BucketOp::LimitsPut { file, if_match: 0 }, Some("photos"));
    let seen = serve(&t.l, &t.cfg, reply("200 OK", &[("ETag", "\"lim-1\"")], b""));
    let (code, out, err) = run_call(&put);
    let (head, body) = seen.recv().unwrap();
    assert_eq!(
        verify_sigv4(&head, &body),
        "PUT /photos?x-nv-stx-limits= HTTP/1.1"
    );
    assert_eq!(header(&head, "If-Match"), Some("\"lim-0\""));
    assert!(
        header(&head, "Authorization")
            .unwrap()
            .contains("SignedHeaders=host;if-match;")
    );
    assert_eq!(body, LIMITS);
    assert_eq!((code, out.as_str()), (0, "1\n"), "{err}");

    for (status, code_name, want) in [
        ("501 Not Implemented", "NotImplemented", 9),
        ("412 Precondition Failed", "PreconditionFailed", 6),
    ] {
        let (_, _, (code, out, err)) = t.round(
            &put,
            reply(
                status,
                &[],
                format!("<Error><Code>{code_name}</Code><Message>x</Message></Error>").as_bytes(),
            ),
        );
        let n = &status[..3];
        assert_eq!(
            (code, out.as_str(), err.as_str()),
            (
                want,
                "",
                format!("nv-stxctl: bucket limits put: HTTP {n}, Code {code_name}\n").as_str()
            )
        );
    }
}

/// No argument, output or envelope carries a credential: through `main`'s whole CLI (the default `agent` envelope and
/// `--output table`), a success and a refusal print neither the secret, the access key ID nor any signature part on
/// stdout or stderr, and the envelope names the command, the S3 authority and the endpoint only.
#[test]
fn s219_plan4_credentials_never_reach_stdout_stderr_or_the_envelope() {
    let t = bed("bkt-creds");
    let ca = t.ca.display().to_string();
    let creds_file = t.creds.display().to_string();
    let endpoint = format!("127.0.0.1:{}", t.port);
    let base = |words: &[&str]| -> Vec<String> {
        ["s3", "bucket"]
            .iter()
            .chain(words)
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
    let doc = listing_doc(Some(PRINCIPAL), &entry("photos", "us-east-1"));
    let denied =
        b"<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>".to_vec();
    // (the command words, the server's answer, extra options, the exit)
    type Run = (
        &'static [&'static str],
        Vec<u8>,
        &'static [&'static str],
        u8,
    );
    let runs: [Run; 4] = [
        (&["list"], reply("200 OK", &[], doc.as_bytes()), &[], 0),
        (
            &["policy", "get", "photos"],
            reply("403 Forbidden", &[], &denied),
            &[],
            4,
        ),
        (
            &["list"],
            reply("200 OK", &[], doc.as_bytes()),
            &["--output", "table"],
            0,
        ),
        (
            &["delete", "photos"],
            reply("403 Forbidden", &[], &denied),
            &["--output", "table"],
            4,
        ),
    ];
    for (words, resp, extra, exit) in runs {
        let seen = serve(&t.l, &t.cfg, resp);
        let mut a = base(words);
        a.extend(extra.iter().map(|s| (*s).to_owned()));
        let argv: Vec<&str> = a.iter().map(String::as_str).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = crate::run_cli(Some(&argv), &no_env, &mut out, &mut err);
        let (head, body) = seen.recv().unwrap();
        verify_sigv4(&head, &body);
        let (out, err) = (
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        );
        assert_eq!(code, exit, "{words:?}: {out} {err}");
        for text in [&out, &err] {
            for secret in [
                SECRET,
                AKID,
                "Signature=",
                "AWS4-HMAC-SHA256",
                "Credential=",
            ] {
                assert!(!text.contains(secret), "{words:?} printed {secret}: {text}");
            }
        }
        if extra.is_empty() {
            let env: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
            assert_eq!(env["ok"], exit == 0);
            assert_eq!(env["authority"], "s3");
            assert_eq!(env["endpoint"], format!("https://127.0.0.1:{}", t.port));
            assert_eq!(env["command"][1], "bucket");
            if exit == 0 {
                assert_eq!(env["result"]["buckets"][0]["name"], "photos");
                assert_eq!(env["result"]["owner"], PRINCIPAL);
                assert_eq!(env["operation"], "ListBuckets");
            } else {
                assert_eq!(env["operation"], "GetBucketPolicy");
                assert_eq!(env["http_status"], 403);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// `limits apply` (S2.19 plan slice 13): the declarative form over the same verified-TLS server, which re-derives every
// request's signature; what was sent is read from the server's side.
// ---------------------------------------------------------------------------------------------------------------

/// The stored generation in these tests.
const LIM_GEN: u64 = 3;

/// nv-stx-admission's JSON terms with a `max` ceiling of `n` (typed here from its documented form, SEAM-21 §3.5).
fn lim_terms(n: u64) -> String {
    format!(
        r#"{{"ceiling":{{"mode":"max","value":"{n}"}},"guaranteed":"0","burst":{{"mode":"none"}}}}"#
    )
}

/// A GetBucketLimits view at `generation` (nv-stx-admission `bucket_view`'s documented shape): `logical_total_bytes`
/// configured at `total` when given (`source` `bucket`), else at its default; `object_count` at its default.
fn lim_view(generation: u64, total: Option<u64>) -> String {
    let (source, terms) = total.map_or(("default", lim_terms(1 << 40)), |n| {
        ("bucket", lim_terms(n))
    });
    format!(
        r#"{{"scope":"bucket","generation":"{generation}","etag":"\"lim-{generation}\"","dimensions":[{{"dimension":"logical_total_bytes","unit":"bytes","enforced":true,"source":"{source}","terms":{terms}}},{{"dimension":"object_count","unit":"objects","enforced":false,"source":"default","terms":{}}}]}}"#,
        lim_terms(1 << 20)
    )
}

fn lim_reply(generation: u64, total: Option<u64>) -> Vec<u8> {
    let tag = format!("\"lim-{generation}\"");
    reply(
        "200 OK",
        &[("Content-Type", "application/json"), ("ETag", tag.as_str())],
        lim_view(generation, total).as_bytes(),
    )
}

/// Serves `resps.len()` connections on `l` in turn, each answering its response; sends (head, body) per request.
fn serve_seq(
    l: &TcpListener,
    cfg: &Arc<ServerConfig>,
    resps: Vec<Vec<u8>>,
) -> Receiver<(String, Vec<u8>)> {
    let (tx, rx) = std::sync::mpsc::channel();
    let l = l.try_clone().unwrap();
    let cfg = Arc::clone(cfg);
    std::thread::spawn(move || {
        for resp in resps {
            let (tcp, _) = l.accept().unwrap();
            let mut tls = StreamOwned::new(ServerConnection::new(Arc::clone(&cfg)).unwrap(), tcp);
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                match tls.read(&mut b) {
                    Ok(1) => head.push(b[0]),
                    _ => break,
                }
            }
            let head = String::from_utf8(head).unwrap();
            let len: usize = header(&head, "Content-Length").map_or(0, |v| v.parse().unwrap());
            let mut body = vec![0u8; len];
            tls.read_exact(&mut body).unwrap();
            let _ = tls.write_all(&resp);
            tls.conn.send_close_notify();
            let _ = tls.flush();
            let _ = tx.send((head, body));
        }
    });
    rx
}

/// Whether no further connection is waiting on `l` (one the client made would be in the backlog by now).
fn no_more(l: &TcpListener) -> bool {
    l.set_nonblocking(true).unwrap();
    let r = matches!(l.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock);
    l.set_nonblocking(false).unwrap();
    r
}

/// `limits apply` of `change` (written to a file) through `run`, against `resps`: (exit, stdout, stderr, requests).
fn lim_apply(
    t: &Bed,
    change: &str,
    dry_run: bool,
    resps: Vec<Vec<u8>>,
) -> (u8, String, String, Vec<(String, Vec<u8>)>) {
    let n = resps.len();
    let file = t.dir.join("limits-apply.json");
    std::fs::write(&file, change).unwrap();
    let seen = serve_seq(&t.l, &t.cfg, resps);
    let (code, out, err) =
        run_call(&t.call(BucketOp::LimitsApply { file, dry_run }, Some("photos")));
    let mut reqs = Vec::new();
    while reqs.len() < n {
        match seen.recv_timeout(std::time::Duration::from_millis(500)) {
            Ok(r) => reqs.push(r),
            Err(_) => break,
        }
    }
    for text in [&out, &err] {
        assert!(
            !text.contains(SECRET) && !text.contains("Signature="),
            "{text}"
        );
    }
    (code, out, err, reqs)
}

/// ALLOW, nothing to do: the change sets `logical_total_bytes` to the terms the bucket already has (members reordered),
/// or unsets a dimension already at its default. The run sends the signed GET only (no second connection) and prints
/// `changed:false` with the generation read.
#[test]
fn s219_plan13_bucket_limits_equal_sends_no_put() {
    let t = bed("bkt-lim-eq");
    for change in [
        r#"{"set":[{"burst":{"mode":"none"},"dimension":"logical_total_bytes","guaranteed":"0","ceiling":{"value":"100","mode":"max"}}]}"#,
        r#"{"unset":["object_count"]}"#,
    ] {
        let (code, out, err, reqs) =
            lim_apply(&t, change, false, vec![lim_reply(LIM_GEN, Some(100))]);
        assert_eq!(code, 0, "{change}: {err}");
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            verify_sigv4(&reqs[0].0, &reqs[0].1),
            "GET /photos?x-nv-stx-limits= HTTP/1.1"
        );
        assert!(no_more(&t.l), "{change}: a PUT was sent");
        assert_eq!(
            out, "{\"changed\":false,\"generation\":\"3\"}\n",
            "{change}"
        );
    }
}

/// ALLOW, a change: exactly one signed PUT after the read, of the file's exact bytes, with `If-Match: "lim-<generation
/// read>"` among the signed headers; the result names the If-Match and the new generation. No Idempotency-Key is sent
/// (CP-021 reads none).
#[test]
fn s219_plan13_bucket_limits_change_sends_one_put_with_the_read_etag() {
    let t = bed("bkt-lim-put");
    let change = format!(
        r#"{{"set":[{{"dimension":"logical_total_bytes",{}}}]}}"#,
        &lim_terms(200)[1..lim_terms(200).len() - 1]
    );
    let (code, out, err, reqs) = lim_apply(
        &t,
        &change,
        false,
        vec![
            lim_reply(LIM_GEN, Some(100)),
            reply("200 OK", &[("ETag", "\"lim-4\"")], b""),
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(reqs.len(), 2);
    assert!(no_more(&t.l), "a second PUT");
    let (head, body) = &reqs[1];
    assert_eq!(
        verify_sigv4(head, body),
        "PUT /photos?x-nv-stx-limits= HTTP/1.1"
    );
    assert_eq!(header(head, "If-Match"), Some("\"lim-3\""));
    assert!(
        header(head, "Authorization")
            .unwrap()
            .contains("SignedHeaders=host;if-match;")
    );
    assert!(header(head, "Idempotency-Key").is_none(), "{head}");
    assert_eq!(body, change.as_bytes(), "the file's exact bytes");
    assert_eq!(
        out,
        "{\"changed\":true,\"if_match\":\"lim-3\",\"unverifiable\":[],\"generation\":\"4\"}\n"
    );
}

/// DENY, stale: another writer moved the document after the read; CP-021's 412 after the one PUT exits 6.
#[test]
fn s219_plan13_bucket_limits_stale_generation_exits_6() {
    let t = bed("bkt-lim-412");
    let (code, out, err, reqs) = lim_apply(
        &t,
        r#"{"unset":["logical_total_bytes"]}"#,
        false,
        vec![
            lim_reply(LIM_GEN, Some(100)),
            reply(
                "412 Precondition Failed",
                &[("x-nv-stx-error-code", "ERR_REVISION_CONFLICT")],
                b"<Error><Code>PreconditionFailed</Code><Message>x</Message></Error>",
            ),
        ],
    );
    assert_eq!(code, 6, "{err}");
    assert_eq!(reqs.len(), 2);
    assert!(no_more(&t.l), "retried");
    assert_eq!(header(&reqs[1].0, "If-Match"), Some("\"lim-3\""));
    assert!(out.is_empty(), "{out}");
    assert!(err.contains("HTTP 412"), "{err}");
}

/// `--dry-run`: the read only (CP-021 has no limits validate operation), never a PUT; the result is the RFC 6902 diff of
/// the configured terms, computed here by hand, with `validated_by` `none`.
#[test]
fn s219_plan13_bucket_limits_dry_run_sends_no_put() {
    let t = bed("bkt-lim-dry");
    let change = format!(
        r#"{{"set":[{{"dimension":"logical_total_bytes",{}}}]}}"#,
        &lim_terms(200)[1..lim_terms(200).len() - 1]
    );
    let (code, out, err, reqs) = lim_apply(&t, &change, true, vec![lim_reply(LIM_GEN, Some(100))]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(reqs.len(), 1);
    assert!(reqs[0].0.starts_with("GET "), "{}", reqs[0].0);
    assert!(no_more(&t.l), "a PUT was sent");
    let r: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(r["dry_run"], true);
    assert_eq!(r["changed"], true);
    assert_eq!(r["generation"], "3");
    assert_eq!(r["if_match"], "lim-3");
    assert_eq!(r["validated_by"], "none");
    assert_eq!(
        r["validation"],
        crate::remote::declarative::VALIDATED_BY_NONE
    );
    assert_eq!(
        r["diff"],
        serde_json::json!([
            {"op": "replace", "path": "/logical_total_bytes/ceiling/value", "value": "200"}
        ])
    );
    // from nothing configured, the same change adds the dimension's terms whole
    let (code, out, _, _) = lim_apply(&t, &change, true, vec![lim_reply(LIM_GEN, None)]);
    assert_eq!(code, 0);
    let r: serde_json::Value = serde_json::from_str(&out).unwrap();
    let want: serde_json::Value = serde_json::from_str(&lim_terms(200)).unwrap();
    assert_eq!(
        r["diff"],
        serde_json::json!([{"op": "add", "path": "/logical_total_bytes", "value": want}])
    );
}

/// DENY, a 403: anyone but the bucket's owner is refused the read; exit 4, and no PUT follows.
#[test]
fn s219_plan13_bucket_limits_refused_read_exits_4() {
    let t = bed("bkt-lim-403");
    let (code, out, err, reqs) = lim_apply(
        &t,
        r#"{"unset":["logical_total_bytes"]}"#,
        false,
        vec![reply(
            "403 Forbidden",
            &[],
            b"<Error><Code>AccessDenied</Code><Message>x</Message></Error>",
        )],
    );
    assert_eq!(code, 4, "{err}");
    assert_eq!(reqs.len(), 1);
    assert!(no_more(&t.l), "a PUT after the refused read");
    assert!(out.is_empty(), "{out}");
}

/// A change this reading cannot apply (an unknown member) is never called equal: it is sent, and CP-021 judges it.
/// DENY, usage: `apply` needs `--file`, takes no `--if-match` and no `--idempotency-key`; `--dry-run` belongs to it
/// alone; a file that is not one JSON object is refused before any connection.
#[test]
fn s219_plan13_bucket_limits_unproven_is_sent_and_usage_is_checked() {
    let t = bed("bkt-lim-args");
    let (code, _, err, reqs) = lim_apply(
        &t,
        r#"{"set":[],"unset":["object_count"],"extra":1}"#,
        false,
        vec![
            lim_reply(LIM_GEN, None),
            reply("200 OK", &[("ETag", "\"lim-4\"")], b""),
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(reqs.len(), 2, "sent, not skipped");

    let p = |words: &[&str], rest: &[&str]| parse(&argv(words, rest));
    assert_eq!(
        p(
            &["limits", "apply"],
            &["photos", "--file", "f.json", "--dry-run"]
        )
        .unwrap()
        .op,
        BucketOp::LimitsApply {
            file: "f.json".into(),
            dry_run: true
        }
    );
    for (words, rest) in [
        (&["limits", "apply"][..], &["photos"][..]),
        (
            &["limits", "apply"],
            &["photos", "--file", "f", "--if-match", "3"],
        ),
        (
            &["limits", "apply"],
            &[
                "photos",
                "--file",
                "f",
                "--idempotency-key",
                "caller-key-0000000001",
            ],
        ),
        (
            &["limits", "put"],
            &["photos", "--file", "f", "--if-match", "3", "--dry-run"],
        ),
        (&["limits", "get"], &["photos", "--dry-run"]),
    ] {
        assert!(p(words, rest).is_err(), "{words:?} {rest:?}");
    }
    let (code, _, err, reqs) = lim_apply(&t, "[1]", false, Vec::new());
    assert_eq!(code, 2, "{err}");
    assert!(reqs.is_empty() && no_more(&t.l), "connected");
}
