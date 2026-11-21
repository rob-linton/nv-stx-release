//! `s3 identity-mappings set|show|delete|list` (S4.7): SigV4 against values the bed's oracle produced, the argument
//! refusals, the answer classifier, and round trips against `grant`'s in-process TLS server (SEAM-13 `mgmt` issuance,
//! built independently of the client code). A child of the `grant` tests, so it shares their server and files.

use crate::s3::identity::{
    MappingCall, MappingOp, Outcome, classify, is_sid, is_subject, parse_argv,
    request_head as mapping_head, run as run_mapping,
};

use super::*;

const PRINCIPAL: &str = "principal:pr_0123456789abcdefghjkmnpqrs";
const GROUP: &str = "group:gr_0123456789abcdefghjkmnpqrs";
const ADMIN: &str = "pr_0000000000000000000000000z";

// Produced once by the bed's SigV4 oracle (tests/benchmarks/d36-raw-s3/t1/bed/s3obj.py), never by the code under test:
//   python3 -I -c 'import sys, hashlib; sys.path.insert(0,"tests/benchmarks/d36-raw-s3/t1/bed"); import s3obj
//   S="wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"; D="20261109T120000Z"; P=hashlib.sha256(b"").hexdigest()
//   h={"host":"s3.grant.test:9443","x-amz-date":D,"x-amz-content-sha256":P}
//   print(s3obj.sign("PUT","/",[("x-nv-stx-identity-mapping","principal:pr_0123456789abcdefghjkmnpqrs"),
//                    ("x-nv-stx-sid","S-1-5-21-1-2-3-1013")],h,P,"AKIDEXAMPLE",S,"us-east-1","s3",D)[0])
//   print(s3obj.sign("GET","/",[("x-nv-stx-identity-mappings",""),("max-keys","2"),
//                    ("start-after","group:gr_0123456789abcdefghjkmnpqrs")],h,P,"AKIDEXAMPLE",S,"us-east-1","s3",D)[0])'
const ORACLE_SET: &str = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261109/us-east-1/s3/aws4_request, \
SignedHeaders=host;x-amz-content-sha256;x-amz-date, \
Signature=b90d2f870ed63b64439862f879ac4c9b413f335549f69275ad63d2259e49a815";
const ORACLE_LIST: &str = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261109/us-east-1/s3/aws4_request, \
SignedHeaders=host;x-amz-content-sha256;x-amz-date, \
Signature=f1e86d70df956b08281b84c786fbe3b7e371fab419b4c5e6cb4783fa618601de";

fn call(op: MappingOp, port: u16, ca: PathBuf, credentials: PathBuf) -> MappingCall {
    MappingCall {
        host: "127.0.0.1".to_owned(),
        port,
        sni: NAME.to_owned(),
        ca,
        credentials: credentials.into(),
        op,
        json: false,
    }
}

fn set_op() -> MappingOp {
    MappingOp::Set {
        subject: PRINCIPAL.to_owned(),
        sid: "S-1-5-21-1-2-3-1013".to_owned(),
    }
}

fn argv(verb: &str, own: &[&str]) -> Vec<String> {
    ["s3", "identity-mappings", verb]
        .iter()
        .chain(own)
        .chain(&[
            "--endpoint",
            "127.0.0.1:9443",
            "--sni",
            NAME,
            "--ca",
            "ca.pem",
            "--credentials",
            "creds",
        ])
        .map(|s| (*s).to_owned())
        .collect()
}

fn parse(a: &[String]) -> Result<MappingCall, String> {
    parse_argv(&a.iter().map(String::as_str).collect::<Vec<_>>())
}

/// ALLOW: each verb's good form parses (no file is read, nothing is sent), with `--output json`. DENY: a subject of
/// another form or kind, a SID outside the canonical grammar, a page size outside 1..=256 or non-canonical, a flag of
/// another verb, a repeated flag, a missing flag, an unknown verb.
#[test]
fn identity_mapping_arguments_deny_bad_forms_and_allow_good_ones() {
    let c = parse(&argv(
        "set",
        &["--subject", PRINCIPAL, "--sid", "S-1-5-21-1-2-3-1013"],
    ))
    .unwrap();
    assert_eq!(c, call(set_op(), 9443, "ca.pem".into(), "creds".into()));
    assert_eq!(
        parse(&argv("show", &["--subject", GROUP])).unwrap().op,
        MappingOp::Show {
            subject: GROUP.to_owned()
        }
    );
    assert_eq!(
        parse(&argv("delete", &["--subject", PRINCIPAL]))
            .unwrap()
            .op,
        MappingOp::Delete {
            subject: PRINCIPAL.to_owned()
        }
    );
    assert_eq!(
        parse(&argv("list", &[])).unwrap().op,
        MappingOp::List {
            max_keys: None,
            start_after: None
        }
    );
    let l = parse(&argv(
        "list",
        &[
            "--max-keys",
            "256",
            "--start-after",
            GROUP,
            "--output",
            "json",
        ],
    ))
    .unwrap();
    assert!(l.json);
    assert_eq!(
        l.op,
        MappingOp::List {
            max_keys: Some(256),
            start_after: Some(GROUP.to_owned())
        }
    );

    for bad in [
        "pr_0123456789abcdefghjkmnpqrs",
        "principal:gr_0123456789abcdefghjkmnpqrs",
        "group:pr_0123456789abcdefghjkmnpqrs",
        "principal:pr_0123456789ABCDEFGHJKMNPQRS",
        "user:pr_0123456789abcdefghjkmnpqrs",
        "principal:",
        "",
    ] {
        assert!(!is_subject(bad), "{bad}");
        assert!(
            parse(&argv("show", &["--subject", bad])).is_err(),
            "subject {bad}"
        );
    }
    let sixteen = format!("S-1-5{}", "-1".repeat(16));
    for bad in [
        "S-1-5",
        "S-1-05-32",
        "S-1-5-032",
        "S-2-5-32",
        "s-1-5-32",
        "S-1-5-32-4294967296",
        "S-1-4294967296-1",
        "S-1-0x0000FFFFFFFF-1",
        "S-1-0x1000000000000-1",
        "S-1-0x0001000000ff-1",
        "S-1-5--32",
        "S-1-5-32-",
        sixteen.as_str(),
    ] {
        assert!(!is_sid(bad), "{bad}");
        assert!(
            parse(&argv("set", &["--subject", PRINCIPAL, "--sid", bad])).is_err(),
            "sid {bad}"
        );
    }
    for good in [
        "S-1-5-32-544",
        "S-1-0-0",
        "S-1-0x000100000000-1",
        "S-1-5-21-4294967295",
    ] {
        assert!(is_sid(good), "{good}");
    }
    for bad in ["0", "257", "01", "abc", "-1", ""] {
        assert!(
            parse(&argv("list", &["--max-keys", bad])).is_err(),
            "max-keys {bad}"
        );
    }
    assert!(
        parse(&argv(
            "show",
            &["--subject", GROUP, "--sid", "S-1-5-32-544"]
        ))
        .is_err()
    );
    assert!(parse(&argv("list", &["--subject", GROUP])).is_err());
    assert!(parse(&argv("show", &["--subject", GROUP, "--subject", GROUP])).is_err());
    assert!(parse(&argv("set", &["--subject", PRINCIPAL])).is_err());
    assert!(parse(&argv("show", &[])).is_err());
    assert!(parse(&argv("rename", &["--subject", GROUP])).is_err());
    assert!(parse(&argv("list", &["--output", "yaml"])).is_err());
    let mut no_endpoint = argv("list", &[]);
    no_endpoint.truncate(3);
    assert!(parse(&no_endpoint).is_err());
}

/// The signed request lines and `Authorization` values equal the bed oracle's for a set and a paged list, and the
/// request line carries the canonical (percent-encoded, sorted) query the signature covers.
#[test]
fn sigv4_matches_the_s3obj_oracle_for_identity_mappings() {
    let ca = PathBuf::from("unused");
    let set = mapping_head(
        &call(set_op(), 9443, ca.clone(), ca.clone()),
        &creds(),
        DATE,
    );
    assert!(set.starts_with(
        "PUT /?x-nv-stx-identity-mapping=principal%3Apr_0123456789abcdefghjkmnpqrs&x-nv-stx-sid=S-1-5-21-1-2-3-1013 \
         HTTP/1.1\r\n"
    ));
    assert_eq!(header(&set, "Authorization"), Some(ORACLE_SET));
    let list = mapping_head(
        &call(
            MappingOp::List {
                max_keys: Some(2),
                start_after: Some(GROUP.to_owned()),
            },
            9443,
            ca.clone(),
            ca,
        ),
        &creds(),
        DATE,
    );
    assert!(list.starts_with(
        "GET /?max-keys=2&start-after=group%3Agr_0123456789abcdefghjkmnpqrs&x-nv-stx-identity-mappings= HTTP/1.1\r\n"
    ));
    assert_eq!(header(&list, "Authorization"), Some(ORACLE_LIST));
    assert!(!set.contains(SECRET) && !list.contains(SECRET));
}

fn mapping_doc(subject: &str, sid: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>{}",
        mapping_element(subject, sid)
    )
}

fn mapping_element(subject: &str, sid: &str) -> String {
    format!(
        "<IdentityMapping><Subject>{subject}</Subject><Sid>{sid}</Sid><ValidFrom>2025-11-12T00:00:00.123Z</ValidFrom>\
         <Admin>{ADMIN}</Admin><Generation>1</Generation></IdentityMapping>"
    )
}

fn list_doc(truncated: bool, entries: &[(&str, &str)], next: Option<&str>) -> String {
    let mut d = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListIdentityMappingsResult><IsTruncated>{truncated}</IsTruncated>\
         <MaxKeys>2</MaxKeys>"
    );
    for (s, sid) in entries {
        d.push_str(&mapping_element(s, sid));
    }
    if let Some(n) = next {
        d.push_str(&format!("<NextStartAfter>{n}</NextStartAfter>"));
    }
    d.push_str("</ListIdentityMappingsResult>");
    d
}

/// ALLOW: a set's or show's `200` document is the mapping; a list's is its page (truncated with its continuation, or
/// not); a delete's `204` is success. DENY: a document holding a value outside its form (a SID with markup, a subject
/// of another form), another root, or a truncated page with no continuation is refused, a set's with exit 12 (the
/// mapping may have been written) and a read's with 1; 403/404/409 exit 4/5/6; the stderr line never echoes body text.
#[test]
fn the_classifier_maps_identity_mapping_answers() {
    let set = set_op();
    let show = MappingOp::Show {
        subject: PRINCIPAL.to_owned(),
    };
    let list = MappingOp::List {
        max_keys: Some(2),
        start_after: None,
    };
    let del = MappingOp::Delete {
        subject: PRINCIPAL.to_owned(),
    };
    let doc = mapping_doc(PRINCIPAL, "S-1-5-21-1-2-3-1013");
    let Ok(Outcome::Mapping(m)) = classify(&set, &answer(200, None, &doc)) else {
        panic!("a mapping");
    };
    assert_eq!(
        (
            m.subject.as_str(),
            m.sid.as_str(),
            m.generation,
            m.valid_until
        ),
        (PRINCIPAL, "S-1-5-21-1-2-3-1013", 1, None)
    );
    assert!(matches!(
        classify(&show, &answer(200, None, &doc)),
        Ok(Outcome::Mapping(_))
    ));
    let page = list_doc(
        true,
        &[(GROUP, "S-1-5-32-544"), (PRINCIPAL, "S-1-5-21-1-2-3-1013")],
        Some(PRINCIPAL),
    );
    let Ok(Outcome::Page {
        mappings,
        truncated,
        next_start_after,
    }) = classify(&list, &answer(200, None, &page))
    else {
        panic!("a page");
    };
    assert_eq!(mappings.len(), 2);
    assert!(truncated);
    assert_eq!(next_start_after.as_deref(), Some(PRINCIPAL));
    assert_eq!(
        classify(&list, &answer(200, None, &list_doc(false, &[], None))),
        Ok(Outcome::Page {
            mappings: Vec::new(),
            truncated: false,
            next_start_after: None
        })
    );
    assert_eq!(classify(&del, &answer(204, None, "")), Ok(Outcome::Deleted));
    // DENY: values outside their forms, never printed
    for bad in [
        mapping_doc(PRINCIPAL, "S-1-5-32-544<x>"),
        mapping_doc("principal:\nforged", "S-1-5-32-544"),
        format!("{doc} "),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error/>".to_owned(),
    ] {
        assert_eq!(classify(&set, &answer(200, None, &bad)).unwrap_err().0, 12);
        assert_eq!(classify(&show, &answer(200, None, &bad)).unwrap_err().0, 1);
    }
    for bad in [
        list_doc(true, &[(GROUP, "S-1-5-32-544")], None),
        list_doc(false, &[(GROUP, "S-1-5-32-544")], Some(GROUP)),
        list_doc(false, &[(GROUP, "S-1-5-32-544x")], None),
    ] {
        assert_eq!(classify(&list, &answer(200, None, &bad)).unwrap_err().0, 1);
    }
    assert_eq!(classify(&set, &answer(201, None, "")).unwrap_err().0, 12);
    assert_eq!(classify(&del, &answer(200, None, "")).unwrap_err().0, 1);
    for (status, code, exit) in [
        (403, "AccessDenied", 4),
        (404, "NoSuchKey", 5),
        (409, "Conflict", 6),
    ] {
        let body = format!("<Error><Code>{code}</Code><Message>secret detail</Message></Error>");
        let (e, line) = classify(&show, &answer(status, None, &body)).unwrap_err();
        assert_eq!(e, exit, "{status}");
        assert_eq!(line, format!("HTTP {status}, Code {code}"));
    }
}

fn run_call(c: &MappingCall) -> (u8, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_mapping(c, &|_| true, &mut out, &mut err);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// The wire test, against `grant`'s verified TLS server. ALLOW: set sends the signed `PUT` naming the subject and the
/// SID and prints the stored mapping; list with `--output json` prints the page and its continuation; delete sends the
/// signed `DELETE` and prints nothing on `204`. DENY: show of an unmapped subject (the concealed `404`) exits 5 with
/// one line; a CA that did not issue the server's certificate sends nothing (13). Nothing printed holds the secret or
/// a signature.
#[test]
fn identity_mappings_round_trip_over_verified_tls() {
    let d = tmp("idmap");
    let (cfg, ca) = server(&d);
    let creds_file = write_creds(&d, 0o600);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();

    let seen = serve_once(
        &l,
        &cfg,
        http("200 OK", &mapping_doc(PRINCIPAL, "S-1-5-21-1-2-3-1013")),
    );
    let c = call(set_op(), port, ca.clone(), creds_file.clone());
    let (code, out, err) = run_call(&c);
    assert_eq!(
        (code, out.as_str()),
        (
            0,
            format!("{PRINCIPAL}\tS-1-5-21-1-2-3-1013\t2025-11-12T00:00:00.123Z\t1\n").as_str()
        ),
        "{err}"
    );
    let head = String::from_utf8(seen.recv().unwrap()).unwrap();
    assert!(head.starts_with(
        "PUT /?x-nv-stx-identity-mapping=principal%3Apr_0123456789abcdefghjkmnpqrs&x-nv-stx-sid=S-1-5-21-1-2-3-1013 \
         HTTP/1.1\r\n"
    ));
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

    let page = list_doc(true, &[(GROUP, "S-1-5-32-544")], Some(GROUP));
    let seen = serve_once(&l, &cfg, http("200 OK", &page));
    let (code, out, err) = run_call(&MappingCall {
        json: true,
        ..call(
            MappingOp::List {
                max_keys: Some(1),
                start_after: None,
            },
            port,
            ca.clone(),
            creds_file.clone(),
        )
    });
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["is_truncated"], true);
    assert_eq!(v["next_start_after"], GROUP);
    assert_eq!(v["mappings"][0]["subject"], GROUP);
    assert_eq!(v["mappings"][0]["sid"], "S-1-5-32-544");
    let head = String::from_utf8(seen.recv().unwrap()).unwrap();
    assert!(head.starts_with("GET /?max-keys=1&x-nv-stx-identity-mappings= HTTP/1.1\r\n"));

    let seen = serve_once(&l, &cfg, http("204 No Content", ""));
    let del = MappingOp::Delete {
        subject: PRINCIPAL.to_owned(),
    };
    let (code, out, err) = run_call(&call(del, port, ca.clone(), creds_file.clone()));
    assert_eq!((code, out.as_str()), (0, ""), "{err}");
    let head = String::from_utf8(seen.recv().unwrap()).unwrap();
    assert!(head.starts_with(
        "DELETE /?x-nv-stx-identity-mapping=principal%3Apr_0123456789abcdefghjkmnpqrs HTTP/1.1\r\n"
    ));

    let seen = serve_once(
        &l,
        &cfg,
        http(
            "404 Not Found",
            "<Error><Code>NoSuchKey</Code><Message>gone</Message></Error>",
        ),
    );
    let show = MappingOp::Show {
        subject: PRINCIPAL.to_owned(),
    };
    let (code, out, err) = run_call(&call(show, port, ca, creds_file.clone()));
    seen.recv().unwrap();
    assert_eq!(
        (code, out.as_str(), err.as_str()),
        (
            5,
            "",
            "nv-stxctl: identity-mappings show: HTTP 404, Code NoSuchKey\n"
        )
    );
    for text in [&out, &err] {
        assert!(!text.contains(SECRET) && !text.contains("Signature="));
    }

    // DENY: another CA; no request byte reaches the server
    let other = tmp("idmap-other");
    let (_, other_ca) = server(&other);
    let seen = serve_once(&l, &cfg, http("204 No Content", ""));
    let (code, out, err) = run_call(&call(set_op(), port, other_ca, creds_file));
    assert_eq!((code, out.as_str()), (13, ""), "{err}");
    assert!(seen.recv().unwrap().is_empty());
}
