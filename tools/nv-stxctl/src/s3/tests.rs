//! `grant create|revoke`: SigV4 against values the bed's oracle produced (and AWS's published `get-vanilla` vector),
//! the argument and credentials-file refusals, the answer classifier, and round trips against an in-process TLS server
//! whose chain is SEAM-13's `mgmt` issuance (an `MK` CA and a leaf for `s3.grant.test`), built independently of the
//! client code.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::Permissions;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::Receiver;

use nv_stx_identity::cert::{IssueTime, MgmtSan, issue_mgmt_chain};
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::node::{MK_KEY_NAME, activate};
use nv_stx_identity::tls::mgmt::{mgmt_certified_key, mgmt_crypto_provider};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, ServerConnection};

use super::*;

// S4.7: `s3 identity-mappings`, a child of this module so it reuses the TLS server and the credentials file
#[path = "identity_tests.rs"]
mod identity_tests;

// S4.7 (WP-D3-07): `s3 folder-security`, likewise a child of this module
#[path = "folder_tests.rs"]
mod folder_tests;

// S2.19 slice 4: `s3 bucket …`, likewise a child of this module
#[path = "bucket_tests.rs"]
mod bucket_tests;
// S2.19 plan slice 5: `s3 principal|lock|object …`, likewise a child of this module
#[path = "admin_b_tests.rs"]
pub(crate) mod admin_b_tests;

/// AWS's documented example credential (the SigV4 test suite's), never a real one.
const AKID: &str = "AKIDEXAMPLE";
const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
const RELEASE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const GRANT: &str = "gt_0123456789abcdefghjkmnpqrs";
const NAME: &str = "s3.grant.test";
const DATE: &str = "20261109T120000Z";

// Produced once by the bed's SigV4 oracle (tests/benchmarks/d36-raw-s3/t1/bed/s3obj.py, itself checked against AWS's
// suite), never by the code under test:
//   python3 -I -c 'import sys, hashlib; sys.path.insert(0,"tests/benchmarks/d36-raw-s3/t1/bed"); import s3obj
//   S="wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"; D="20261109T120000Z"; P=hashlib.sha256(b"").hexdigest()
//   h={"host":"s3.grant.test:9443","x-amz-date":D,"x-amz-content-sha256":P}
//   print(s3obj.sign("POST","/photos",[("x-nv-stx-destination-grants","0123456789abcdef"*4)],h,P,"AKIDEXAMPLE",S,
//                    "us-east-1","s3",D)[0])
//   print(s3obj.sign("DELETE","/photos",[("x-nv-stx-destination-grant","gt_0123456789abcdefghjkmnpqrs")],h,P,
//                    "AKIDEXAMPLE",S,"us-east-1","s3",D)[0])'
const ORACLE_CREATE: &str = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261109/us-east-1/s3/aws4_request, \
SignedHeaders=host;x-amz-content-sha256;x-amz-date, \
Signature=fc2b865dd52250a4ba99a7efa03c46bb5ea2f359eabe8b4570ee19dd2b0d034e";
// S4.25, the same oracle with the header (`h` above plus "x-nv-stx-grant-actions":"mutation.delete", the create's
// query); it reproduces ORACLE_CREATE without the header
const ORACLE_CREATE_DELETE: &str = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261109/us-east-1/s3/aws4_request, \
SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-nv-stx-grant-actions, \
Signature=15f6363c0d496d334271289504b297fdc2ad5993c241aa33528083cfacbbe74f";
const ORACLE_REVOKE: &str = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261109/us-east-1/s3/aws4_request, \
SignedHeaders=host;x-amz-content-sha256;x-amz-date, \
Signature=2ff84b608a41c053f7859356117ef18ab4327c422caaf86b82f845f1636f1fd4";

static N: AtomicU32 = AtomicU32::new(0);

/// A fresh, empty directory: the pid and counter alone repeat under nextest (one process per test, the counter always
/// 0) when the long-lived builder reuses a pid, so the name also carries a random OS-CSPRNG nonce, and a stale
/// directory of the same name is removed first (`FileKeyStore::create` refuses an existing `keys/`; #3638's eviction).
fn tmp(tag: &str) -> PathBuf {
    let mut nonce = [0u8; 8];
    aws_lc_rs::rand::fill(&mut nonce).unwrap();
    let nonce = u64::from_le_bytes(nonce);
    let d = std::env::temp_dir().join(format!(
        "nvstxctl-grant-{}-{tag}-{}-{nonce:016x}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

pub(crate) fn creds() -> Credentials {
    Credentials {
        access_key_id: AKID.to_owned(),
        secret: Secret::new(SECRET),
    }
}

fn grant(op: GrantOp, port: u16, ca: PathBuf, credentials: PathBuf) -> Grant {
    Grant {
        host: "127.0.0.1".to_owned(),
        port,
        sni: NAME.to_owned(),
        ca,
        credentials: credentials.into(),
        bucket: "photos".to_owned(),
        op,
        json: false,
    }
}

fn create_op() -> GrantOp {
    GrantOp::Create {
        release: RELEASE.to_owned(),
        source_bucket: None,
        grantee: None,
        allow_delete: false,
    }
}

/// (S3.9 1b) The example grantee.
const GRANTEE: &str = "pr_0123456789abcdefghjkmnpqrs";

/// (S3.9 1b) A create naming source bucket `thumbs` and [`GRANTEE`].
fn cross_op() -> GrantOp {
    GrantOp::Create {
        release: RELEASE.to_owned(),
        source_bucket: Some("thumbs".to_owned()),
        grantee: Some(PrincipalId::parse_text(GRANTEE).unwrap()),
        allow_delete: false,
    }
}

/// S3.9 1b. ALLOW: `--source-bucket` with `--grantee` parses; the request's own bucket as source needs no grantee.
/// DENY (usage, nothing sent): an invalid source name, a grantee that is not a canonical `PrincipalId` (uppercase,
/// another kind), and another source bucket with no grantee.
#[test]
fn grant_create_source_bucket_and_grantee_arguments_both_halves() {
    let with = |extra: &[&str]| {
        let mut a = argv_create(RELEASE);
        a.extend(extra.iter().map(|s| (*s).to_owned()));
        parse(&a)
    };
    let g = with(&["--source-bucket", "thumbs", "--grantee", GRANTEE]).unwrap();
    assert_eq!(g.op, cross_op());
    let same = with(&["--source-bucket", "photos"]).unwrap();
    assert_eq!(
        same.op,
        GrantOp::Create {
            release: RELEASE.to_owned(),
            source_bucket: Some("photos".to_owned()),
            grantee: None,
            allow_delete: false,
        }
    );
    let upper = GRANTEE.to_ascii_uppercase();
    for (what, extra) in [
        (
            "an invalid source",
            vec!["--source-bucket", "Thumbs", "--grantee", GRANTEE],
        ),
        (
            "an uppercase grantee",
            vec!["--source-bucket", "thumbs", "--grantee", upper.as_str()],
        ),
        (
            "another kind's ID",
            vec![
                "--source-bucket",
                "thumbs",
                "--grantee",
                "gt_0123456789abcdefghjkmnpqrs",
            ],
        ),
        (
            "another source, no grantee",
            vec!["--source-bucket", "thumbs"],
        ),
    ] {
        assert!(with(&extra).is_err(), "{what}");
    }
}

/// S3.9 1b: the create's head carries both headers and lists them in SignedHeaders (the lb refuses an unsigned
/// `x-nv-stx-*` header); a plain create's head names neither (main's request, byte for byte as before).
#[test]
fn grant_create_signs_the_source_bucket_and_grantee_headers() {
    let g = grant(cross_op(), 9443, "unused".into(), "unused".into());
    let head = request_head(&g, &creds(), "20261123T000000Z");
    assert_eq!(
        header(&head, "x-nv-stx-grant-source-bucket"),
        Some("thumbs")
    );
    assert_eq!(header(&head, "x-nv-stx-grant-grantee"), Some(GRANTEE));
    let auth = header(&head, "Authorization").unwrap();
    assert!(
        auth.contains(
            "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-nv-stx-grant-grantee;x-nv-stx-grant-source-bucket,"
        ),
        "{auth}"
    );
    let plain = request_head(
        &grant(create_op(), 9443, "unused".into(), "unused".into()),
        &creds(),
        "20261123T000000Z",
    );
    assert!(!plain.contains("x-nv-stx-grant"), "{plain}");
}

fn revoke_op() -> GrantOp {
    GrantOp::Revoke {
        grant: DestinationGrantId::parse_text(GRANT).unwrap(),
    }
}

pub(crate) fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n")
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(": "))
}

/// `dir/creds` holding the example credential, at `mode`.
pub(crate) fn write_creds(dir: &Path, mode: u32) -> PathBuf {
    let p = dir.join("creds");
    std::fs::write(
        &p,
        format!("access_key_id={AKID}\nsecret_access_key={SECRET}\n"),
    )
    .unwrap();
    std::fs::set_permissions(&p, Permissions::from_mode(mode)).unwrap();
    p
}

#[test]
fn sigv4_matches_the_s3obj_oracle_for_create_and_revoke() {
    let ca = PathBuf::from("unused");
    for (op, method, query, oracle) in [
        (
            create_op(),
            "POST",
            format!("x-nv-stx-destination-grants={RELEASE}"),
            ORACLE_CREATE,
        ),
        (
            revoke_op(),
            "DELETE",
            format!("x-nv-stx-destination-grant={GRANT}"),
            ORACLE_REVOKE,
        ),
    ] {
        let g = grant(op, 9443, ca.clone(), ca.clone());
        let head = request_head(&g, &creds(), DATE);
        assert!(
            head.starts_with(&format!("{method} /photos?{query} HTTP/1.1\r\n")),
            "{method}"
        );
        assert_eq!(header(&head, "Authorization"), Some(oracle), "{method}");
        assert_eq!(header(&head, "Host"), Some("s3.grant.test:9443"));
        assert_eq!(header(&head, "x-amz-date"), Some(DATE));
        assert_eq!(
            header(&head, "x-amz-content-sha256"),
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        assert_eq!(header(&head, "Content-Length"), Some("0"));
        assert!(head.ends_with("\r\n\r\n") && !head.contains(SECRET));
    }
}

/// S4.25: `grant create --allow-delete` sends `x-nv-stx-grant-actions: mutation.delete` and signs it (SEAM-07
/// INV-S3-25: an unsigned `x-nv-stx-*` header is refused); the signature is the s3obj oracle's. PRESERVE: without the
/// flag the head carries no such header (`sigv4_matches_the_s3obj_oracle_for_create_and_revoke`).
#[test]
fn allow_delete_sends_the_signed_grant_actions_header() {
    let ca = PathBuf::from("unused");
    let op = GrantOp::Create {
        release: RELEASE.to_owned(),
        source_bucket: None,
        grantee: None,
        allow_delete: true,
    };
    let head = request_head(&grant(op, 9443, ca.clone(), ca), &creds(), DATE);
    assert_eq!(
        header(&head, "x-nv-stx-grant-actions"),
        Some("mutation.delete")
    );
    assert_eq!(header(&head, "Authorization"), Some(ORACLE_CREATE_DELETE));
    let plain = request_head(
        &grant(create_op(), 9443, "unused".into(), "unused".into()),
        &creds(),
        DATE,
    );
    assert_eq!(header(&plain, "x-nv-stx-grant-actions"), None);
}

/// AWS's published SigV4 suite, `get-vanilla` (credentials AKIDEXAMPLE, 20150830T123600Z), copied from its `.authz`
/// file (the value tests/scenarios/tests/t1_precheck_object.rs pins for s3obj).
#[test]
fn sigv4_reproduces_the_aws_get_vanilla_vector() {
    let auth = sign_v4(
        &ToSign {
            method: "GET",
            path: "/",
            query: &[],
            headers: &[
                ("host", "example.amazonaws.com"),
                ("x-amz-date", "20150830T123600Z"),
            ],
            payload_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        },
        &creds(),
        "us-east-1",
        "service",
        "20150830T123600Z",
    );
    assert_eq!(
        auth,
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
         SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
    );
}

/// Expected values from Python's `datetime` (UTC), including a leap day.
#[test]
fn amz_date_is_utc_civil_time() {
    for (unix, want) in [
        (0, "19700101T000000Z"),
        (951_868_799, "20000229T235959Z"),
        (1_440_938_160, "20150830T123600Z"),
        (1_794_225_600, "20261109T120000Z"),
    ] {
        assert_eq!(amz_date(unix), want, "{unix}");
    }
}

/// SEAM-17 INV-MGT-13: the secret never appears in a `Debug` rendering.
#[test]
fn credentials_debug_redacts_the_secret() {
    let shown = format!("{:?}", creds());
    assert!(shown.contains(AKID) && !shown.contains(SECRET), "{shown}");
}

fn argv_create(release: &str) -> Vec<String> {
    [
        "grant",
        "create",
        "--endpoint",
        "127.0.0.1:9443",
        "--sni",
        NAME,
        "--ca",
        "ca.pem",
        "--credentials",
        "creds",
        "--bucket",
        "photos",
        "--release",
        release,
    ]
    .map(str::to_owned)
    .to_vec()
}

fn argv_revoke(grant_text: &str) -> Vec<String> {
    let mut a = argv_create(RELEASE);
    a[1] = "revoke".to_owned();
    a[12] = "--grant".to_owned();
    a[13] = grant_text.to_owned();
    a
}

fn parse(a: &[String]) -> Result<Grant, String> {
    parse_argv(&a.iter().map(String::as_str).collect::<Vec<_>>())
}

/// ALLOW: the good create and revoke forms parse (no file is read, nothing is sent). DENY: a short, long, non-hex or
/// upper-case digest; a grant ID of another kind, upper-case or malformed; a bad bucket; an IP or empty SNI; an
/// endpoint without a port; a flag of the other verb; a repeated flag; a missing flag.
#[test]
fn grant_arguments_deny_bad_forms_and_allow_good_ones() {
    let g = parse(&argv_create(RELEASE)).unwrap();
    assert_eq!(g, grant(create_op(), 9443, "ca.pem".into(), "creds".into()));
    let mut json = argv_create(RELEASE);
    json.extend(["--output".to_owned(), "json".to_owned()]);
    assert!(parse(&json).unwrap().json);
    let g = parse(&argv_revoke(GRANT)).unwrap();
    assert_eq!(g.op, revoke_op());
    // S4.25: `--allow-delete` on a create sets the flag; absent it stays false (above)
    let mut del = argv_create(RELEASE);
    del.push("--allow-delete".to_owned());
    assert_eq!(
        parse(&del).unwrap().op,
        GrantOp::Create {
            release: RELEASE.to_owned(),
            source_bucket: None,
            grantee: None,
            allow_delete: true,
        }
    );
    // DENY: a revoke does not take it, a value is refused, and twice is refused
    let mut on_revoke = argv_revoke(GRANT);
    on_revoke.push("--allow-delete".to_owned());
    assert!(parse(&on_revoke).is_err());
    let mut with_value = argv_create(RELEASE);
    with_value.push("--allow-delete=yes".to_owned());
    assert!(parse(&with_value).is_err());
    let mut twice = del.clone();
    twice.push("--allow-delete".to_owned());
    assert!(parse(&twice).is_err());

    let upper = RELEASE.to_uppercase();
    for bad in [
        &RELEASE[..63],
        &format!("{RELEASE}0"),
        &format!("{}g", &RELEASE[..63]),
        &upper,
        &format!("A{}", &RELEASE[1..]),
        "",
    ] {
        assert!(parse(&argv_create(bad)).is_err(), "release {bad}");
    }
    for bad in [
        "gt_0123456789ABCDEFGHJKMNPQRS",
        "gt_0123456789abcdefghjkmnpqr",
        "nd_0123456789abcdefghjkmnpqrs",
        "gt_0123456789abcdefghjkmnpqri",
        "0123456789abcdefghjkmnpqrs",
        "",
    ] {
        assert!(parse(&argv_revoke(bad)).is_err(), "grant {bad}");
    }
    for (i, bad) in [
        (11, "Photos"),
        (11, "ab"),
        (11, "192.168.1.1"),
        (5, "127.0.0.1"),
        (5, ""),
        (3, "127.0.0.1"),
        (3, "127.0.0.1:0"),
    ] {
        let mut a = argv_create(RELEASE);
        a[i] = bad.to_owned();
        assert!(parse(&a).is_err(), "{} {bad}", a[i - 1]);
    }
    let mut other = argv_create(RELEASE);
    other.extend(["--grant".to_owned(), GRANT.to_owned()]);
    assert!(parse(&other).is_err());
    let mut twice = argv_create(RELEASE);
    twice.extend(["--bucket".to_owned(), "photos".to_owned()]);
    assert!(parse(&twice).is_err());
    assert!(parse(&argv_create(RELEASE)[..12]).is_err());
    let mut yaml = argv_create(RELEASE);
    yaml.extend(["--output".to_owned(), "yaml".to_owned()]);
    assert!(parse(&yaml).is_err());
}

/// DENY: a credentials file group or other can read (0640, 0604, 0644), a directory, a symlink to a 0600 file, a file
/// another user owns, and a file missing the secret line; each error names the path and never the secret. ALLOW: a
/// 0600 regular file the caller owns.
#[test]
fn credentials_file_is_a_private_regular_file_both_halves() {
    let d = tmp("creds");
    let mine: &OwnerCheck = &|_| true;
    let good = write_creds(&d, 0o600);
    let c = load_credentials(&good, mine).unwrap();
    assert_eq!(c.access_key_id, AKID);
    assert_eq!(c.secret.expose(), SECRET);

    let deny = |p: &Path, owned: &OwnerCheck| {
        let e = load_credentials(p, owned).unwrap_err();
        assert!(e.contains(&p.display().to_string()), "{e}");
        assert!(!e.contains(SECRET) && !e.contains(AKID), "{e}");
    };
    for mode in [0o640, 0o604, 0o644] {
        let sub = tmp("mode");
        deny(&write_creds(&sub, mode), mine);
    }
    deny(&d, mine);
    let link = tmp("link").join("creds-link");
    std::os::unix::fs::symlink(&good, &link).unwrap();
    deny(&link, mine);
    deny(&good, &|_| false);
    let partial = tmp("partial").join("creds");
    std::fs::write(&partial, format!("access_key_id={AKID}\nsecret={SECRET}\n")).unwrap();
    std::fs::set_permissions(&partial, Permissions::from_mode(0o600)).unwrap();
    deny(&partial, mine);
}

fn answer(status: u16, code: Option<&str>, body: &str) -> Answer {
    Answer {
        status,
        error_code: code.map(str::to_owned),
        body: body.as_bytes().to_vec(),
        headers: Vec::new(),
    }
}

fn created(id: &str) -> String {
    format!("{RESULT_HEAD}{id}{RESULT_TAIL}")
}

/// ALLOW: a `200` with a well-formed result names the grant; a revoke's `204` is success. DENY: a malformed `200`
/// (another root, a trailing byte, an ID of another kind) and an unexpected 2xx exit 1; 400/403/404 exit 2/4/5, 5xx
/// exits 10, and a registered `x-nv-stx-error-code` decides the exit; the stderr line never echoes body text.
#[test]
fn the_classifier_maps_answers_to_ids_and_exits() {
    let id = DestinationGrantId::parse_text(GRANT).unwrap();
    assert_eq!(
        classify(&create_op(), &answer(200, None, &created(GRANT))),
        Ok(Some(id))
    );
    assert_eq!(classify(&revoke_op(), &answer(204, None, "")), Ok(None));
    for bad in [
        created(GRANT).replace("CreateDestinationGrantResult", "CreateBucketResult"),
        format!("{}\n", created(GRANT)),
        created("nd_0123456789abcdefghjkmnpqrs"),
        String::new(),
    ] {
        // SEAM-20 INV-ERR-26: (§3.26) a 200 that is not the document leaves the create's outcome unknown: exit 12, never 0 or 1
        let (code, _) = classify(&create_op(), &answer(200, None, &bad)).unwrap_err();
        assert_eq!(code, 12, "{bad}");
    }
    assert_eq!(
        classify(&create_op(), &answer(204, None, ""))
            .unwrap_err()
            .0,
        12
    );
    assert_eq!(
        classify(&revoke_op(), &answer(200, None, ""))
            .unwrap_err()
            .0,
        1
    );

    let doc = |code: &str| {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>{code}</Code><Message>private detail \
             text</Message><Resource>/photos</Resource></Error>"
        )
    };
    // (status, code, create's exit, revoke's exit)
    for (status, code, want_create, want_revoke) in [
        (400, "InvalidArgument", 2, 2),
        (403, "AccessDenied", 4, 4),
        (404, "NoSuchBucket", 5, 5),
        (409, "OperationAborted", 6, 6),
        // review H1 (SEAM-20 §3.26 INV-ERR-14): a create's 5xx with no registered code may have committed: 12, never
        // a "retry later"; a revoke is idempotent, so it keeps the retryable exit
        (500, "InternalError", 12, 10),
        (502, "InternalError", 12, 10),
        (503, "ServiceUnavailable", 12, 10),
        (504, "InternalError", 12, 10),
        // SlowDown is refused before any work: overloaded (11) for both
        (503, "SlowDown", 11, 11),
    ] {
        for (op, want) in [(create_op(), want_create), (revoke_op(), want_revoke)] {
            let (exit, line) = classify(&op, &answer(status, None, &doc(code))).unwrap_err();
            assert_eq!(exit, want, "{status} {code}");
            assert_eq!(line, format!("HTTP {status}, Code {code}"));
        }
    }
    // a create answered with another 2xx may have committed too: 12; a revoke's unexpected 2xx stays 1
    assert_eq!(
        classify(&create_op(), &answer(202, None, ""))
            .unwrap_err()
            .0,
        12
    );
    // a registered x-nv-stx-error-code decides: DM_INVALID_ID is invalid_argument (2) whatever the status says
    let (exit, line) = classify(
        &revoke_op(),
        &answer(403, Some("DM_INVALID_ID"), &doc("InvalidArgument")),
    )
    .unwrap_err();
    assert_eq!(
        (exit, line.as_str()),
        (
            2,
            "HTTP 403, Code InvalidArgument, x-nv-stx-error-code DM_INVALID_ID"
        )
    );
    // malformed codes are dropped, never echoed
    let (exit, line) = classify(
        &create_op(),
        &answer(403, Some("x <b>"), &doc("Access Denied<script>")),
    )
    .unwrap_err();
    assert_eq!((exit, line.as_str()), (4, "HTTP 403"));
}

#[test]
fn a_response_is_cut_to_its_content_length() {
    let a = parse_response(
        b"HTTP/1.1 403 Forbidden\r\nX-Nv-Stx-Error-Code: AUZ_DENIED\r\nContent-Length: 3\r\n\r\nabcdef",
    )
    .unwrap();
    // (S4.7) the answer also carries every header line, names lowercased and values trimmed
    assert_eq!(
        a,
        Answer {
            headers: vec![
                ("x-nv-stx-error-code".to_owned(), "AUZ_DENIED".to_owned()),
                ("content-length".to_owned(), "3".to_owned()),
            ],
            ..answer(403, Some("AUZ_DENIED"), "abc")
        }
    );
    assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc").is_none());
    assert!(parse_response(b"HTTP/1.1 200 OK\r\n").is_none());
}

#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);
impl ResolvesServerCert for Fixed {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// A server for `s3.grant.test`: its config and its CA (the `MK` certificate) written to `<dir>/ca.pem`.
pub(crate) fn server(dir: &Path) -> (Arc<ServerConfig>, PathBuf) {
    let store = Arc::new(FileKeyStore::create(dir.join("keys")).unwrap());
    let id = activate(store.as_ref()).unwrap();
    let node = nv_stx_types::id::NodeId::from_bytes(id.node_id).unwrap();
    let now = rustls::pki_types::UnixTime::now().as_secs();
    let chain = issue_mgmt_chain(
        store.as_ref(),
        MK_KEY_NAME,
        "tls-1",
        &node,
        &[MgmtSan::Dns(NAME.to_owned())],
        IssueTime(now),
    )
    .unwrap();
    let ca = dir.join("ca.pem");
    std::fs::write(&ca, crate::remote::tests::pem(chain.chain[1].as_ref())).unwrap();
    let keys: Arc<dyn ServiceKeyStore + Send + Sync> = store;
    let ck = mgmt_certified_key(chain.chain, keys, "tls-1").unwrap();
    let cfg = ServerConfig::builder_with_provider(Arc::new(mgmt_crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Fixed(Arc::new(ck))));
    (Arc::new(cfg), ca)
}

/// Serves one connection on `l`: every plaintext byte the client sent up to the end of its head (empty when the
/// handshake failed), answering `resp` to a complete head.
fn serve_once(l: &TcpListener, cfg: &Arc<ServerConfig>, resp: String) -> Receiver<Vec<u8>> {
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
                    let _ = tx.send(head);
                    return;
                }
            }
        }
        let _ = tls.write_all(resp.as_bytes());
        tls.conn.send_close_notify();
        let _ = tls.flush();
        let _ = tx.send(head);
    });
    rx
}

fn http(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn run_grant(g: &Grant) -> (u8, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(g, &|_| true, &mut out, &mut err);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// ALLOW: with the server's CA and its name, create sends the signed POST and prints the grant ID (text, and
/// `{"grant_id":…}` with `--output json`); revoke sends the signed DELETE and prints nothing on `204`; a `403` exits 4
/// with one line. Nothing printed holds the secret or a signature.
#[test]
fn grant_round_trips_over_verified_tls() {
    let d = tmp("ok");
    let (cfg, ca) = server(&d);
    let creds_file = write_creds(&d, 0o600);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();

    let seen = serve_once(&l, &cfg, http("200 OK", &created(GRANT)));
    let g = grant(create_op(), port, ca.clone(), creds_file.clone());
    let (code, out, err) = run_grant(&g);
    assert_eq!(
        (code, out.as_str()),
        (0, format!("{GRANT}\n").as_str()),
        "{err}"
    );
    let head = String::from_utf8(seen.recv().unwrap()).unwrap();
    assert!(head.starts_with(&format!(
        "POST /photos?x-nv-stx-destination-grants={RELEASE} HTTP/1.1\r\n"
    )));
    assert_eq!(
        header(&head, "Host"),
        Some(format!("{NAME}:{port}").as_str())
    );
    assert!(
        header(&head, "Authorization")
            .unwrap()
            .starts_with("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/")
    );
    assert!(!head.contains(SECRET));

    let seen = serve_once(&l, &cfg, http("200 OK", &created(GRANT)));
    let (code, out, _) = run_grant(&Grant {
        json: true,
        ..g.clone()
    });
    assert_eq!(
        (code, out.as_str()),
        (0, format!("{{\"grant_id\":\"{GRANT}\"}}\n").as_str())
    );
    seen.recv().unwrap();

    let seen = serve_once(&l, &cfg, http("204 No Content", ""));
    let (code, out, err) = run_grant(&grant(revoke_op(), port, ca.clone(), creds_file.clone()));
    assert_eq!((code, out.as_str()), (0, ""), "{err}");
    let head = String::from_utf8(seen.recv().unwrap()).unwrap();
    assert!(head.starts_with(&format!(
        "DELETE /photos?x-nv-stx-destination-grant={GRANT} HTTP/1.1\r\n"
    )));

    let seen = serve_once(
        &l,
        &cfg,
        http(
            "403 Forbidden",
            "<Error><Code>AccessDenied</Code><Message>not yours</Message></Error>",
        ),
    );
    let (code, out, err) = run_grant(&g);
    seen.recv().unwrap();
    assert_eq!(
        (code, out.as_str(), err.as_str()),
        (
            4,
            "",
            "nv-stxctl: grant create: HTTP 403, Code AccessDenied\n"
        )
    );
    for text in [&out, &err] {
        assert!(!text.contains(SECRET) && !text.contains("Signature="));
    }
}

/// S3.9 1b ALLOW, the CLI round trip: a create naming source bucket `thumbs` and a grantee sends both as signed
/// headers over verified TLS and shows them with the minted grant (text: one line each; `--output json`: the
/// `source_bucket` and `grantee` members beside `grant_id`).
#[test]
fn grant_create_with_a_source_bucket_round_trips() {
    let d = tmp("src");
    let (cfg, ca) = server(&d);
    let creds_file = write_creds(&d, 0o600);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let g = grant(cross_op(), port, ca, creds_file);
    let seen = serve_once(&l, &cfg, http("200 OK", &created(GRANT)));
    let (code, out, err) = run_grant(&g);
    assert_eq!(
        (code, out.as_str()),
        (
            0,
            format!("{GRANT}\nsource_bucket thumbs\ngrantee {GRANTEE}\n").as_str()
        ),
        "{err}"
    );
    let head = String::from_utf8(seen.recv().unwrap()).unwrap();
    assert_eq!(
        header(&head, "x-nv-stx-grant-source-bucket"),
        Some("thumbs")
    );
    assert_eq!(header(&head, "x-nv-stx-grant-grantee"), Some(GRANTEE));
    assert!(
        header(&head, "Authorization")
            .unwrap()
            .contains(";x-nv-stx-grant-grantee;x-nv-stx-grant-source-bucket,")
    );
    let seen = serve_once(&l, &cfg, http("200 OK", &created(GRANT)));
    let (code, out, err) = run_grant(&Grant { json: true, ..g });
    seen.recv().unwrap();
    assert_eq!(code, 0, "{err}");
    let doc: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(
        doc,
        serde_json::json!({ "grant_id": GRANT, "source_bucket": "thumbs", "grantee": GRANTEE })
    );
}

/// DENY: a CA that did not issue the server's certificate, and the right CA with another name, both fail the
/// handshake: exit 13, nothing on stdout, and no request byte reaches the server.
#[test]
fn grant_refuses_another_ca_or_name_and_sends_nothing() {
    let (da, db) = (tmp("srv"), tmp("other"));
    let (cfg, ca) = server(&da);
    let (_, other_ca) = server(&db);
    let creds_file = write_creds(&da, 0o600);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let wrong_ca = grant(create_op(), port, other_ca, creds_file.clone());
    let wrong_name = Grant {
        sni: "other.grant.test".to_owned(),
        ..grant(create_op(), port, ca, creds_file)
    };
    for g in [wrong_ca, wrong_name] {
        let seen = serve_once(&l, &cfg, http("200 OK", &created(GRANT)));
        let (code, out, err) = run_grant(&g);
        assert_eq!((code, out.as_str()), (13, ""), "{err}");
        assert!(err.contains("no verified connection"), "{err}");
        assert!(seen.recv().unwrap().is_empty(), "{}", g.sni);
        assert!(!err.contains(SECRET) && !err.contains("Signature="));
    }
}

/// DENY: a CA file that is not PEM refuses before any connection (2); the client configuration has roots only from it.
#[test]
fn an_unreadable_ca_file_is_a_usage_error() {
    let d = tmp("badca");
    let bad = d.join("ca.pem");
    std::fs::write(&bad, "not a certificate").unwrap();
    assert!(client_config(&bad).is_err());
    assert!(client_config(&d.join("missing.pem")).is_err());
    let g = grant(create_op(), 9, bad, write_creds(&d, 0o600));
    assert_eq!(run_grant(&g).0, 2);
}
