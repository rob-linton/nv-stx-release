//! The console contact (owner rulings G3 and G4): the pure checks, and the exchange against the TLS console double.
//! Every DENY is paired with an ALLOW against the same double.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::mgmt::console_double::{DEVICE_CODE, Double, Script, device_code_b64url, now_s};

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn request(floor: u64) -> CreateRequest {
    CreateRequest {
        request_id: RequestId::from_bytes([0x40; 16]).unwrap(),
        node_id: NodeId::from_bytes([0x41; 16]).unwrap(),
        key_epoch: 1,
        csr_der: vec![0x30, 0x00],
        request_nonce: Zeroizing::new([0x60; 32]),
        binding_floor: floor,
        fingerprint: "nvfp1:test".to_owned(),
        expected_console_identity: "localhost".to_owned(),
        requested_actions: vec!["observe"],
        claim_ref: EnrollmentClaimId::from_bytes([0x42; 16]).unwrap(),
        prior_binding: None,
        recovery: false,
    }
}

#[test]
fn the_allowlist_admits_exactly_create_and_redeem() {
    let dz = DeviceAuthorizationId::from_bytes([0x40; 16])
        .unwrap()
        .to_text();
    assert!(check_route("POST", CREATE_PATH).is_ok());
    assert!(check_route("POST", &format!("{CREATE_PATH}/{dz}/redeem")).is_ok());
    for (m, p) in [
        ("GET", CREATE_PATH.to_owned()),
        ("PUT", CREATE_PATH.to_owned()),
        ("POST", format!("{CREATE_PATH}/")),
        ("POST", format!("{CREATE_PATH}?x=1")),
        ("POST", format!("{CREATE_PATH}/{dz}")),
        ("POST", format!("{CREATE_PATH}/{dz}/approve")),
        ("POST", format!("{CREATE_PATH}/not-an-id/redeem")),
        ("POST", "/v1/system/console-bindings".to_owned()),
        ("POST", "/v1/system/device-authorizations-x".to_owned()),
    ] {
        assert_eq!(
            check_route(m, &p),
            Err(err::ERR_DEPENDENCY_UNAVAILABLE),
            "{m} {p}"
        );
    }
}

#[test]
fn origins_are_https_only_and_normalised() {
    let o = Origin::of("https://Console.Example.com:8443/enroll?x=1").unwrap();
    assert_eq!(
        o,
        Origin {
            host: "console.example.com".into(),
            port: 8443
        }
    );
    assert_eq!(Origin::of("https://c.example").unwrap().port, 443);
    assert_eq!(Origin::of("https://[::1]:9/x").unwrap().host, "::1");
    for bad in [
        "http://c.example",
        "https://",
        "https://u@c.example",
        "https://c.example:0",
        "https://c.example:99999",
        "c.example",
        "HTTPS://c.example",
    ] {
        assert!(Origin::of(bad).is_none(), "{bad}");
    }
}

#[test]
fn base64_round_trips_and_the_device_code_decoder_is_strict() {
    assert_eq!(b64(b""), "");
    assert_eq!(b64(b"f"), "Zg==");
    assert_eq!(b64(b"fo"), "Zm8=");
    assert_eq!(b64(b"foo"), "Zm9v");
    let s = device_code_b64url();
    assert_eq!(*unb64url_32(&s).unwrap(), DEVICE_CODE);
    // padded, standard alphabet, short, long, non-canonical last character
    let mut noncanon = s.clone();
    let last = noncanon.pop().unwrap();
    let flipped = B64URL[B64URL.iter().position(|&c| c == last as u8).unwrap() ^ 1] as char;
    noncanon.push(flipped);
    for bad in [
        format!("{s}="),
        format!("+{}", &s[1..]),
        format!("/{}", &s[1..]),
        s[..42].to_owned(),
        format!("{s}A"),
        noncanon,
    ] {
        assert!(unb64url_32(&bad).is_none(), "{bad}");
    }
}

#[test]
fn the_device_code_debug_names_no_byte() {
    let d = DeviceCode(Zeroizing::new(DEVICE_CODE));
    assert_eq!(format!("{d:?}"), "DeviceCode(<redacted>)");
}

#[test]
fn responses_with_a_redirect_chunking_or_a_bad_length_are_refused() {
    let ok = b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\n{}";
    assert_eq!(parse_response(ok).unwrap().status, 201);
    for bad in [
        &b"HTTP/1.1 302 Found\r\nLocation: https://elsewhere/\r\nContent-Length: 0\r\n\r\n"[..],
        b"HTTP/1.1 307 Temporary Redirect\r\nLocation: https://x/\r\n\r\n",
        b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
        b"HTTP/1.1 201 Created\r\nContent-Length: 5\r\n\r\n{}",
        b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}",
        b"HTTP/2 201\r\n\r\n{}",
        b"HTTP/1.1 201 Created\r\n",
    ] {
        assert_eq!(
            parse_response(bad).err(),
            Some(err::ERR_DEPENDENCY_UNAVAILABLE),
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[test]
fn only_the_passthrough_codes_pass_through() {
    let p = |d: &str| format!(r#"{{"detail_code":"{d}"}}"#).into_bytes();
    for c in PASSTHROUGH {
        assert_eq!(refusal_of(409, &p(c.name().unwrap())), c);
    }
    for other in [
        "CON_AUTHORIZATION_PENDING",
        "ERR_INTERNAL",
        "MGT_FIELD_INVALID",
        "",
    ] {
        assert_eq!(refusal_of(500, &p(other)), err::ERR_DEPENDENCY_UNAVAILABLE);
    }
    assert_eq!(
        refusal_of(503, b"not json"),
        err::ERR_DEPENDENCY_UNAVAILABLE
    );
}

fn created_body(g: u64, identity: &str, uri: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "device_authorization_id": DeviceAuthorizationId::from_bytes([0x40; 16]).unwrap().to_text(),
        "user_code": "BCDF-GHJK",
        "verification_uri": uri,
        "verification_uri_complete": format!("{uri}?user_code=BCDF-GHJK"),
        "expires_in": 900,
        "interval": 5,
        "device_code": device_code_b64url(),
        "console_id": ConsoleId::from_bytes([0x40; 16]).unwrap().to_text(),
        "console_identity": identity,
        "console_role": "production",
        "binding_generation": g,
    }))
    .unwrap()
}

fn pin() -> ConsolePin {
    ConsolePin {
        anchor_sha256: [1; 32],
        spki_sha256: None,
        identity: "c.example".into(),
    }
}

#[test]
fn the_201_checks_g_identity_and_origin() {
    let url = "https://c.example:8443/x";
    let a = check_created(
        url,
        &pin(),
        &created_body(7, "c.example", "https://C.example:8443/device"),
        7,
    )
    .unwrap();
    assert_eq!(*a.device_code.bytes(), DEVICE_CODE);
    assert_eq!(a.user_code, "BCDF-GHJK");
    for g in [6, 8, 0, u64::MAX] {
        assert_eq!(
            check_created(
                url,
                &pin(),
                &created_body(g, "c.example", "https://c.example:8443/d"),
                7
            )
            .err(),
            Some(con::CON_OWNER_CONFLICT)
        );
    }
    assert_eq!(
        check_created(
            url,
            &pin(),
            &created_body(7, "d.example", "https://c.example:8443/d"),
            7
        )
        .err(),
        Some(con::CON_WRONG_CONSOLE)
    );
    for uri in [
        "https://c.example/d",
        "https://evil.example:8443/d",
        "http://c.example:8443/d",
        "/device",
        "https://c.example:8443@evil.example/d",
    ] {
        assert_eq!(
            check_created(url, &pin(), &created_body(7, "c.example", uri), 7).err(),
            Some(con::CON_WRONG_CONSOLE),
            "{uri}"
        );
    }
}

#[test]
fn a_malformed_201_is_dependency_unavailable() {
    let url = "https://c.example";
    let good = created_body(1, "c.example", "https://c.example/d");
    let mut v: serde_json::Value = serde_json::from_slice(&good).unwrap();
    for (k, bad) in [
        ("user_code", serde_json::json!("BCDA-GHJK")),
        ("user_code", serde_json::json!("BCDFGHJK")),
        ("device_code", serde_json::json!("AAAA")),
        ("device_authorization_id", serde_json::json!("dz_bad")),
        ("console_role", serde_json::json!("root")),
        ("expires_in", serde_json::json!(0)),
    ] {
        let keep = v[k].clone();
        v[k] = bad;
        assert_eq!(
            check_created(url, &pin(), &serde_json::to_vec(&v).unwrap(), 1).err(),
            Some(err::ERR_DEPENDENCY_UNAVAILABLE),
            "{k}"
        );
        v[k] = keep;
    }
    assert!(check_created(url, &pin(), &serde_json::to_vec(&v).unwrap(), 1).is_ok());
}

/// G4 DENY: a third path is refused before any connection; the paired ALLOW reaches the same double.
#[test]
fn deny_a_third_path_opens_no_connection() {
    let d = Double::localhost("third");
    let r = rt().block_on(exchange(
        &d.url(),
        &d.pin(),
        "POST",
        "/v1/system/other",
        b"{}",
    ));
    assert_eq!(r.err(), Some(err::ERR_DEPENDENCY_UNAVAILABLE));
    let r = rt().block_on(exchange(&d.url(), &d.pin(), "GET", CREATE_PATH, b""));
    assert_eq!(r.err(), Some(err::ERR_DEPENDENCY_UNAVAILABLE));
    assert_eq!(d.connections(), 0);
    let a = rt()
        .block_on(create(&d.url(), &d.pin(), &request(0), 1))
        .unwrap();
    assert_eq!(*a.device_code.bytes(), DEVICE_CODE);
    assert_eq!(d.connections(), 1);
}

/// G4 DENY: a wrong anchor, a wrong SPKI, a leaf for another name and an expired leaf are refused in the handshake; the
/// double never sees a request byte.
#[test]
fn deny_a_wrong_anchor_spki_name_or_expired_leaf() {
    let d = Double::localhost("pins");
    let wrong_anchor = ConsolePin {
        anchor_sha256: [0x11; 32],
        ..d.pin()
    };
    let wrong_spki = ConsolePin {
        spki_sha256: Some([0x22; 32]),
        ..d.pin()
    };
    for (p, code) in [
        (wrong_anchor, id::ID_CERT_CHAIN_INVALID),
        (wrong_spki, id::ID_CERT_CHAIN_INVALID),
    ] {
        let r = rt().block_on(create(&d.url(), &p, &request(0), 1));
        assert_eq!(r.err(), Some(code));
    }
    let other = Double::start("other-name", &["other.example"], now_s());
    let r = rt().block_on(create(&other.url(), &other.pin(), &request(0), 1));
    assert_eq!(r.err(), Some(con::CON_WRONG_CONSOLE));
    let old = Double::start("expired", &["localhost"], now_s() - 60 * 86_400);
    let r = rt().block_on(create(&old.url(), &old.pin(), &request(0), 1));
    assert_eq!(r.err(), Some(id::ID_CERT_EXPIRED));
    for x in [&d, &other, &old] {
        assert!(x.requests().is_empty());
    }
    // the paired ALLOW: the matching pin, without and with the SPKI pin
    let no_spki = ConsolePin {
        spki_sha256: None,
        ..d.pin()
    };
    assert!(
        rt().block_on(create(&d.url(), &no_spki, &request(0), 1))
            .is_ok()
    );
    assert!(
        rt().block_on(create(&d.url(), &d.pin(), &request(0), 1))
            .is_ok()
    );
    assert_eq!(d.requests().len(), 2);
}

/// CT-CON-42 (SEAM-23 INV-CON-42; SEAM-13 §3.15 check 2), the certificate half of bench run 3 of #2385 (agent clock
/// 365 days behind: every handshake was `ID_CERT_CHAIN_INVALID`). DENY: a console leaf whose validity starts a year
/// after the card's clock is `ID_TIME_UNTRUSTED` and one that ended before it `ID_CERT_EXPIRED`, never
/// `ID_CERT_CHAIN_INVALID`. DENY 2: a wrong anchor stays `ID_CERT_CHAIN_INVALID`, on the not-yet-valid leaf too (the
/// anchor is checked first). No request byte reaches any double. ALLOW: a leaf valid at the card's clock completes.
#[test]
fn ct_con_42_a_leaf_outside_its_validity_is_a_time_code_never_chain_invalid() {
    let future = Double::start("ct-con-42-future", &["localhost"], now_s() + 365 * 86_400);
    let r = rt().block_on(create(&future.url(), &future.pin(), &request(0), 1));
    assert_eq!(r.err(), Some(id::ID_TIME_UNTRUSTED));
    let old = Double::start("ct-con-42-old", &["localhost"], now_s() - 60 * 86_400);
    let r = rt().block_on(create(&old.url(), &old.pin(), &request(0), 1));
    assert_eq!(r.err(), Some(id::ID_CERT_EXPIRED));
    let good = Double::localhost("ct-con-42-good");
    for d in [&future, &good] {
        let wrong_anchor = ConsolePin {
            anchor_sha256: [0x11; 32],
            ..d.pin()
        };
        let r = rt().block_on(create(&d.url(), &wrong_anchor, &request(0), 1));
        assert_eq!(r.err(), Some(id::ID_CERT_CHAIN_INVALID));
    }
    for d in [&future, &old, &good] {
        assert!(d.requests().is_empty());
    }
    assert!(
        rt().block_on(create(&good.url(), &good.pin(), &request(0), 1))
            .is_ok()
    );
    assert_eq!(good.requests().len(), 1);
}

/// CT-CON-42, the mapping itself (the channel's `Close::Tls` uses it too): every time-validity form rustls reports is a
/// time code, every other certificate error `ID_CERT_CHAIN_INVALID`, and a non-certificate failure
/// `ERR_DEPENDENCY_UNAVAILABLE`.
#[test]
fn ct_con_42_handshake_refusal_maps_time_errors_to_time_codes() {
    let t = rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(10));
    let io = |e: TlsError| std::io::Error::new(std::io::ErrorKind::InvalidData, e);
    for (e, want) in [
        (CertificateError::NotValidYet, id::ID_TIME_UNTRUSTED),
        (
            CertificateError::NotValidYetContext {
                time: t,
                not_before: t,
            },
            id::ID_TIME_UNTRUSTED,
        ),
        (CertificateError::Expired, id::ID_CERT_EXPIRED),
        (
            CertificateError::ExpiredContext {
                time: t,
                not_after: t,
            },
            id::ID_CERT_EXPIRED,
        ),
        (CertificateError::UnknownIssuer, id::ID_CERT_CHAIN_INVALID),
        (CertificateError::BadSignature, id::ID_CERT_CHAIN_INVALID),
        (CertificateError::NotValidForName, con::CON_WRONG_CONSOLE),
    ] {
        let label = format!("{e:?}");
        assert_eq!(
            handshake_refusal(&io(TlsError::InvalidCertificate(e))),
            want,
            "{label}"
        );
    }
    assert_eq!(
        handshake_refusal(&io(TlsError::HandshakeNotComplete)),
        err::ERR_DEPENDENCY_UNAVAILABLE
    );
}

/// ALLOW: the create body carries the §3.4.2 fields; the double's 201 is checked and returned.
#[test]
fn allow_create_sends_the_section_3_4_2_body() {
    let d = Double::localhost("body");
    let a = rt()
        .block_on(create(&d.url(), &d.pin(), &request(4), 5))
        .unwrap();
    assert_eq!(a.console_identity, "localhost");
    let v = d.request_json(0);
    assert_eq!(v["schema"], CREATE_SCHEMA);
    assert_eq!(v["binding_floor"], 4);
    assert_eq!(v["key_epoch"], 1);
    assert_eq!(v["csr_der_b64"], "MAA=");
    assert_eq!(v["request_nonce_b64"], b64(&[0x60; 32]));
    assert_eq!(v["expected_console_identity"], "localhost");
    assert_eq!(v["requested_actions"], serde_json::json!(["observe"]));
    let head = String::from_utf8_lossy(&d.requests()[0]).to_ascii_lowercase();
    assert!(head.starts_with(&format!("post {CREATE_PATH} http/1.1\r\n")));
    assert!(head.contains("connection: close\r\n"));
    // a scripted console problem passes through, an unlisted one does not
    d.set(Script::Problem {
        status: 429,
        detail_code: "CON_ENROLLMENT_BUDGET_EXHAUSTED".into(),
    });
    let r = rt().block_on(create(&d.url(), &d.pin(), &request(4), 5));
    assert_eq!(r.err(), Some(con::CON_ENROLLMENT_BUDGET_EXHAUSTED));
    d.set(Script::Problem {
        status: 500,
        detail_code: "ERR_INTERNAL".into(),
    });
    let r = rt().block_on(create(&d.url(), &d.pin(), &request(4), 5));
    assert_eq!(r.err(), Some(err::ERR_DEPENDENCY_UNAVAILABLE));
    d.set(Script::Raw(
        b"HTTP/1.1 302 Found\r\nLocation: https://localhost/x\r\nContent-Length: 0\r\n\r\n"
            .to_vec(),
    ));
    let r = rt().block_on(create(&d.url(), &d.pin(), &request(4), 5));
    assert_eq!(r.err(), Some(err::ERR_DEPENDENCY_UNAVAILABLE));
    let mut big = b"HTTP/1.1 201 Created\r\nContent-Length: 20000\r\n\r\n".to_vec();
    big.resize(big.len() + 20_000, b' ');
    d.set(Script::Raw(big));
    let r = rt().block_on(create(&d.url(), &d.pin(), &request(4), 5));
    assert_eq!(r.err(), Some(err::ERR_DEPENDENCY_UNAVAILABLE));
}
