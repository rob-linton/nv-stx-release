//! `s3 folder-security put|get|delete` (S4.7, WP-D3-07): SigV4 against values the bed's oracle produced, the argument
//! and local-file refusals, the answer classifier, and round trips against `grant`'s in-process TLS server (SEAM-13
//! `mgmt` issuance, built independently of the client code). A child of the `grant` tests, so it shares their server
//! and files.

use crate::s3::folder::{
    DESCRIPTOR_MAX, FolderCall, FolderOp, Generations, Outcome, classify, is_prefix, parse_argv,
    read_descriptor, request as folder_request, run as run_folder,
};

use super::*;

/// A stand-in descriptor: the client never interprets the bytes, so any bytes do.
fn descriptor() -> Vec<u8> {
    (0u8..20).collect()
}

// Produced once by the bed's SigV4 oracle (tests/benchmarks/d36-raw-s3/t1/bed/s3obj.py), never by the code under test:
//   python3 -I -c 'import sys, hashlib; sys.path.insert(0,"tests/benchmarks/d36-raw-s3/t1/bed"); import s3obj
//   S="wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"; D="20261109T120000Z"
//   B=bytes(range(20)); P=hashlib.sha256(B).hexdigest(); E=hashlib.sha256(b"").hexdigest()
//   h={"host":"s3.grant.test:9443","x-amz-date":D,"x-amz-content-sha256":P}; print(P)
//   print(s3obj.sign("PUT","/photos",[("x-nv-stx-folder-security","a/b c")],h,P,"AKIDEXAMPLE",S,"us-east-1","s3",D)[0])
//   h={"host":"s3.grant.test:9443","x-amz-date":D,"x-amz-content-sha256":E}
//   print(s3obj.sign("DELETE","/photos",[("x-nv-stx-folder-security","a/")],h,E,"AKIDEXAMPLE",S,"us-east-1","s3",
//                    D)[0])'
const ORACLE_PAYLOAD: &str = "e7aebf577f60412f0312d442c70a1fa6148c090bf5bab404caec29482ae779e8";
const ORACLE_PUT: &str = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261109/us-east-1/s3/aws4_request, \
SignedHeaders=host;x-amz-content-sha256;x-amz-date, \
Signature=039af7cf514db8b222377a6311c00632a2371b02272f2b443d0d38089281030a";
const ORACLE_DELETE: &str = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261109/us-east-1/s3/aws4_request, \
SignedHeaders=host;x-amz-content-sha256;x-amz-date, \
Signature=18dbb8a8a8c6e6c249644c7f0c5dd9ef895215aca875e06d7d72a35df09cd127";

fn call(op: FolderOp, prefix: &str, port: u16, ca: PathBuf, credentials: PathBuf) -> FolderCall {
    FolderCall {
        host: "127.0.0.1".to_owned(),
        port,
        sni: NAME.to_owned(),
        ca,
        credentials: credentials.into(),
        bucket: "photos".to_owned(),
        prefix: prefix.to_owned(),
        op,
        json: false,
    }
}

fn argv(verb: &str, own: &[&str]) -> Vec<String> {
    ["s3", "folder-security", verb]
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

fn parse(a: &[String]) -> Result<FolderCall, String> {
    parse_argv(&a.iter().map(String::as_str).collect::<Vec<_>>())
}

fn run_call(c: &FolderCall) -> (u8, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_folder(c, &|_| true, &mut out, &mut err);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// ALLOW: each verb's good form parses (no file is read, nothing is sent), with `--output json`; `a`, `a/` and `a/b`
/// are each a prefix. DENY: a bucket name S3 refuses, an empty, over-long or control-character prefix, a flag of
/// another verb, a repeated flag, a missing flag, an unknown verb or output.
#[test]
fn folder_security_arguments_deny_bad_forms_and_allow_good_ones() {
    let c = parse(&argv(
        "put",
        &[
            "--bucket",
            "photos",
            "--prefix",
            "a/b",
            "--descriptor",
            "sd.bin",
        ],
    ))
    .unwrap();
    assert_eq!(
        c,
        call(
            FolderOp::Put {
                descriptor: "sd.bin".into()
            },
            "a/b",
            9443,
            "ca.pem".into(),
            "creds".into()
        )
    );
    let g = parse(&argv(
        "get",
        &[
            "--bucket", "photos", "--prefix", "a/", "--out", "o.bin", "--output", "json",
        ],
    ))
    .unwrap();
    assert!(g.json);
    assert_eq!(
        g.op,
        FolderOp::Get {
            out: "o.bin".into()
        }
    );
    assert_eq!(
        parse(&argv("delete", &["--bucket", "photos", "--prefix", "a"]))
            .unwrap()
            .op,
        FolderOp::Delete
    );
    for good in ["a", "a/", "a/b", "dir with space/é", &"x".repeat(1_024)] {
        assert!(is_prefix(good), "{good}");
    }
    let long = "x".repeat(1_025);
    for bad in ["", "a\0b", "a\nb", "a\u{7f}", long.as_str()] {
        assert!(!is_prefix(bad), "{bad:?}");
        assert!(
            parse(&argv("delete", &["--bucket", "photos", "--prefix", bad])).is_err(),
            "prefix {bad:?}"
        );
    }
    for bad in ["Photos", "ab", "-photos", "photos_", "a..b"] {
        assert!(
            parse(&argv("delete", &["--bucket", bad, "--prefix", "a"])).is_err(),
            "bucket {bad}"
        );
    }
    // another verb's flag, a repeat, a missing one, an unknown verb or output
    assert!(
        parse(&argv(
            "delete",
            &["--bucket", "photos", "--prefix", "a", "--out", "o"]
        ))
        .is_err()
    );
    assert!(
        parse(&argv(
            "get",
            &["--bucket", "photos", "--prefix", "a", "--descriptor", "d"]
        ))
        .is_err()
    );
    assert!(
        parse(&argv(
            "delete",
            &["--bucket", "photos", "--prefix", "a", "--prefix", "b"]
        ))
        .is_err()
    );
    assert!(parse(&argv("put", &["--bucket", "photos", "--prefix", "a"])).is_err());
    assert!(parse(&argv("get", &["--bucket", "photos", "--prefix", "a"])).is_err());
    assert!(parse(&argv("delete", &["--prefix", "a"])).is_err());
    assert!(parse(&argv("list", &["--bucket", "photos"])).is_err());
    assert!(
        parse(&argv(
            "delete",
            &["--bucket", "photos", "--prefix", "a", "--output", "yaml"]
        ))
        .is_err()
    );
    let mut no_endpoint = argv("delete", &["--bucket", "photos", "--prefix", "a"]);
    no_endpoint.truncate(7);
    assert!(parse(&no_endpoint).is_err());
}

/// The descriptor file, before any connection. ALLOW: exactly 61,440 bytes and one byte are read whole. DENY: 61,441
/// bytes, an empty file, a directory and a missing file are refused, and `run` exits 2 without contacting anyone (no
/// CA file is even read); an existing `--out` is refused likewise.
#[test]
fn the_descriptor_file_is_bounded_and_get_never_overwrites() {
    let d = tmp("fsd-file");
    let at = d.join("at.bin");
    std::fs::write(&at, vec![0xA5; DESCRIPTOR_MAX]).unwrap();
    assert_eq!(read_descriptor(&at).unwrap().len(), 61_440);
    let one = d.join("one.bin");
    std::fs::write(&one, [1u8]).unwrap();
    assert_eq!(read_descriptor(&one).unwrap(), vec![1u8]);
    let over = d.join("over.bin");
    std::fs::write(&over, vec![0xA5; DESCRIPTOR_MAX + 1]).unwrap();
    let empty = d.join("empty.bin");
    std::fs::write(&empty, b"").unwrap();
    for bad in [over.clone(), empty, d.clone(), d.join("absent.bin")] {
        assert!(read_descriptor(&bad).is_err(), "{}", bad.display());
    }
    // `run` refuses before the connection: the CA path does not exist, so any later step would say so instead
    let (code, out, err) = run_call(&call(
        FolderOp::Put { descriptor: over },
        "a/",
        1,
        d.join("no-ca.pem"),
        d.join("no-creds"),
    ));
    assert_eq!((code, out.as_str()), (2, ""), "{err}");
    assert!(err.contains("61440") && !err.contains("no-ca.pem"), "{err}");
    let (code, _, err) = run_call(&call(
        FolderOp::Get { out: one },
        "a/",
        1,
        d.join("no-ca.pem"),
        d.join("no-creds"),
    ));
    assert_eq!(code, 2, "{err}");
    assert!(
        err.contains("already exists") && !err.contains("no-ca.pem"),
        "{err}"
    );
}

/// The signed request line, payload hash and `Authorization` value equal the bed oracle's for a put (a prefix with a
/// `/` and a space, percent-encoded in the query the signature covers) and a delete; the put's body follows its head
/// byte for byte, typed `application/octet-stream` with its length.
#[test]
fn sigv4_matches_the_s3obj_oracle_for_folder_security() {
    let ca = PathBuf::from("unused");
    let body = descriptor();
    let put = folder_request(
        &call(
            FolderOp::Put {
                descriptor: ca.clone(),
            },
            "a/b c",
            9443,
            ca.clone(),
            ca.clone(),
        ),
        &creds(),
        DATE,
        &body,
    );
    let at = put.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let head = std::str::from_utf8(&put[..at]).unwrap();
    assert!(head.starts_with("PUT /photos?x-nv-stx-folder-security=a%2Fb%20c HTTP/1.1\r\n"));
    assert_eq!(header(head, "x-amz-content-sha256"), Some(ORACLE_PAYLOAD));
    assert_eq!(header(head, "Authorization"), Some(ORACLE_PUT));
    assert_eq!(
        header(head, "Content-Type"),
        Some("application/octet-stream")
    );
    assert_eq!(header(head, "Content-Length"), Some("20"));
    assert_eq!(&put[at..], body.as_slice());
    let del = folder_request(
        &call(FolderOp::Delete, "a/", 9443, ca.clone(), ca),
        &creds(),
        DATE,
        &[],
    );
    let del = String::from_utf8(del).unwrap();
    assert!(del.starts_with("DELETE /photos?x-nv-stx-folder-security=a%2F HTTP/1.1\r\n"));
    assert_eq!(header(&del, "Authorization"), Some(ORACLE_DELETE));
    assert_eq!(header(&del, "Content-Length"), Some("0"));
    assert_eq!(header(&del, "Content-Type"), None);
    assert!(!head.contains(SECRET) && !del.contains(SECRET));
}

fn with_headers(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Answer {
    Answer {
        status,
        error_code: None,
        body: body.to_vec(),
        headers: headers
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect(),
    }
}

const GENS: &[(&str, &str)] = &[
    ("x-nv-stx-descriptor-generation", "3"),
    ("x-nv-stx-guard-generation", "7"),
];

/// ALLOW: a put's `200` with both generation headers and no body is the stored pair; a get's `200` typed
/// `application/octet-stream` with the headers is the bytes and the pair; a delete's `204` is success. DENY: a
/// generation that is missing, repeated, 0, non-canonical or past `u64`, a put with a body, a get of another type or
/// with no bytes are refused, a put's with exit 12 (the descriptor may have been written) and a get's with 1;
/// 403/404/409 exit 4/5/6, and the stderr line never echoes body text.
#[test]
fn the_classifier_maps_folder_security_answers() {
    let put = FolderOp::Put {
        descriptor: "d".into(),
    };
    let get = FolderOp::Get { out: "o".into() };
    let pair = Generations {
        descriptor_generation: 3,
        guard_generation: 7,
    };
    assert_eq!(
        classify(&put, &with_headers(200, GENS, b"")),
        Ok(Outcome::Stored(pair))
    );
    let typed: Vec<(&str, &str)> = GENS
        .iter()
        .copied()
        .chain([("content-type", "application/octet-stream")])
        .collect();
    assert_eq!(
        classify(&get, &with_headers(200, &typed, &descriptor())),
        Ok(Outcome::Read {
            generations: pair,
            descriptor: descriptor()
        })
    );
    assert_eq!(
        classify(&FolderOp::Delete, &with_headers(204, &[], b"")),
        Ok(Outcome::Deleted)
    );
    // DENY: generations outside their form
    let guard = |v: &'static str| {
        vec![
            ("x-nv-stx-descriptor-generation", "3"),
            ("x-nv-stx-guard-generation", v),
            ("content-type", "application/octet-stream"),
        ]
    };
    for bad in [
        guard("0"),
        guard("07"),
        guard("+7"),
        guard("7 "),
        guard("18446744073709551616"),
        guard(""),
        vec![("x-nv-stx-descriptor-generation", "3")],
        vec![
            ("x-nv-stx-descriptor-generation", "3"),
            ("x-nv-stx-descriptor-generation", "3"),
            ("x-nv-stx-guard-generation", "7"),
        ],
    ] {
        assert_eq!(
            classify(&put, &with_headers(200, &bad, b"")).unwrap_err().0,
            12,
            "{bad:?}"
        );
        assert_eq!(
            classify(&get, &with_headers(200, &bad, &descriptor()))
                .unwrap_err()
                .0,
            1,
            "{bad:?}"
        );
    }
    assert_eq!(
        classify(&put, &with_headers(200, GENS, b"x"))
            .unwrap_err()
            .0,
        12
    );
    assert_eq!(
        classify(&get, &with_headers(200, GENS, &descriptor()))
            .unwrap_err()
            .0,
        1
    );
    assert_eq!(
        classify(&get, &with_headers(200, &typed, b""))
            .unwrap_err()
            .0,
        1
    );
    assert_eq!(
        classify(
            &get,
            &with_headers(200, &typed, &vec![0; DESCRIPTOR_MAX + 1])
        )
        .unwrap_err()
        .0,
        1
    );
    assert_eq!(classify(&put, &answer(201, None, "")).unwrap_err().0, 12);
    assert_eq!(
        classify(&FolderOp::Delete, &answer(200, None, ""))
            .unwrap_err()
            .0,
        1
    );
    for (status, code, exit) in [
        (403, "AccessDenied", 4),
        (404, "NoSuchKey", 5),
        (409, "Conflict", 6),
    ] {
        let body = format!("<Error><Code>{code}</Code><Message>secret detail</Message></Error>");
        let (e, line) = classify(&get, &answer(status, None, &body)).unwrap_err();
        assert_eq!(e, exit, "{status}");
        assert_eq!(line, format!("HTTP {status}, Code {code}"));
    }
}

/// Serves one connection on `l`: the client's head and the `Content-Length` bytes after it (empty when the handshake
/// failed), answering `resp` to a complete request.
fn serve_request(
    l: &TcpListener,
    cfg: &Arc<ServerConfig>,
    resp: Vec<u8>,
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
        let _ = tls.write_all(&resp);
        tls.conn.send_close_notify();
        let _ = tls.flush();
        let _ = tx.send((head, body));
    });
    rx
}

fn answer_bytes(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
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

/// The wire test, against `grant`'s verified TLS server. ALLOW: put sends the signed `PUT` with the file's bytes and
/// prints the stored generations (JSON too); get writes the stored bytes, a full 61,440, to a new 0600 file and prints
/// the generations; delete sends the signed `DELETE` and prints nothing on `204`. DENY: a get answered with the
/// concealed `404` exits 5 with one line and creates no file; a CA that did not issue the server's certificate sends
/// nothing (13 for a get; 12 never, nothing was sent). Nothing printed holds the secret or a signature.
#[test]
fn folder_security_round_trip_over_verified_tls() {
    let d = tmp("fsd");
    let (cfg, ca) = server(&d);
    let creds_file = write_creds(&d, 0o600);
    let sd = d.join("sd.bin");
    std::fs::write(&sd, descriptor()).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();

    let seen = serve_request(&l, &cfg, answer_bytes("200 OK", GENS, b""));
    let put = FolderOp::Put {
        descriptor: sd.clone(),
    };
    let (code, out, err) = run_call(&call(
        put.clone(),
        "a/b",
        port,
        ca.clone(),
        creds_file.clone(),
    ));
    assert_eq!((code, out.as_str()), (0, "3\t7\n"), "{err}");
    let (head, body) = seen.recv().unwrap();
    assert!(head.starts_with("PUT /photos?x-nv-stx-folder-security=a%2Fb HTTP/1.1\r\n"));
    assert_eq!(
        header(&head, "Host"),
        Some(format!("{NAME}:{port}").as_str())
    );
    assert!(
        header(&head, "Authorization")
            .unwrap()
            .starts_with("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/")
    );
    assert_eq!(body, descriptor());
    assert!(!head.contains(SECRET));

    let seen = serve_request(&l, &cfg, answer_bytes("200 OK", GENS, b""));
    let (code, out, err) = run_call(&FolderCall {
        json: true,
        ..call(put, "a/b", port, ca.clone(), creds_file.clone())
    });
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["descriptor_generation"], 3);
    assert_eq!(v["guard_generation"], 7);
    seen.recv().unwrap();

    let stored = vec![0x5A; DESCRIPTOR_MAX];
    let typed: Vec<(&str, &str)> = GENS
        .iter()
        .copied()
        .chain([("Content-Type", "application/octet-stream")])
        .collect();
    let seen = serve_request(&l, &cfg, answer_bytes("200 OK", &typed, &stored));
    let got = d.join("got.bin");
    let (code, out, err) = run_call(&call(
        FolderOp::Get { out: got.clone() },
        "a/",
        port,
        ca.clone(),
        creds_file.clone(),
    ));
    assert_eq!((code, out.as_str()), (0, "3\t7\n"), "{err}");
    assert_eq!(std::fs::read(&got).unwrap(), stored);
    assert_eq!(
        std::fs::metadata(&got).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let (head, _) = seen.recv().unwrap();
    assert!(head.starts_with("GET /photos?x-nv-stx-folder-security=a%2F HTTP/1.1\r\n"));

    let seen = serve_request(&l, &cfg, answer_bytes("204 No Content", &[], b""));
    let (code, out, err) = run_call(&call(
        FolderOp::Delete,
        "a",
        port,
        ca.clone(),
        creds_file.clone(),
    ));
    assert_eq!((code, out.as_str()), (0, ""), "{err}");
    let (head, _) = seen.recv().unwrap();
    assert!(head.starts_with("DELETE /photos?x-nv-stx-folder-security=a HTTP/1.1\r\n"));

    let seen = serve_request(
        &l,
        &cfg,
        answer_bytes(
            "404 Not Found",
            &[("Content-Type", "application/xml")],
            b"<Error><Code>NoSuchKey</Code><Message>gone</Message></Error>",
        ),
    );
    let missing = d.join("missing.bin");
    let (code, out, err) = run_call(&call(
        FolderOp::Get {
            out: missing.clone(),
        },
        "a/",
        port,
        ca,
        creds_file.clone(),
    ));
    seen.recv().unwrap();
    assert_eq!(
        (code, out.as_str(), err.as_str()),
        (
            5,
            "",
            "nv-stxctl: folder-security get: HTTP 404, Code NoSuchKey\n"
        )
    );
    assert!(!missing.exists());
    for text in [&out, &err] {
        assert!(!text.contains(SECRET) && !text.contains("Signature="));
    }

    // DENY: another CA; no request byte reaches the server
    let other = tmp("fsd-other");
    let (_, other_ca) = server(&other);
    let seen = serve_request(&l, &cfg, answer_bytes("204 No Content", &[], b""));
    let (code, out, err) = run_call(&call(
        FolderOp::Get {
            out: d.join("never.bin"),
        },
        "a/",
        port,
        other_ca,
        creds_file,
    ));
    assert_eq!((code, out.as_str()), (13, ""), "{err}");
    assert!(seen.recv().unwrap().0.is_empty());
}
