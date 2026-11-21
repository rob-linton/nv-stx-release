//! `login --subject <s> --key-file <p>` (S4.7, the `ref-keypair` login) against the same rustls double and profile path
//! as `login`. The key is built here from a fixed seed (no key file is in the tree); every token is an obvious fake.
//!
//! ALLOW: the two requests are exactly the SEAM-14 §3.5 transaction (the verifier's hash, then the verifier, the subject
//! and an Ed25519 signature that verifies over the agent's challenge with the key's public half); the token is written.
//! DENY: a bad key file or option is refused before any connection; a challenge that is not a `ref-keypair` message is
//! never signed (no second request); a refused `complete` writes no token; the key, the verifier and the response never
//! reach an output.

use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ED25519, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _,
    UnparsedPublicKey,
};
use nv_stx_mgmt_api::auth::{ChallengeCompleteRequest, ChallengeRequest};

use super::super::keypair::{
    NODE_AUDIENCE_PREFIX, PEM_BEGIN, PEM_END, base64, hex, is_ref_keypair_message, parse_key,
    path_safe, unhex,
};
use super::*;

const SEED: [u8; 32] = [7; 32];
const TXN_ID: &str = "lt_00000000000000000000000004";
const AUDIENCE: &str = "nv-stx-mgmt:node:nd_00000000000000000000000001";

/// Standard base64 with padding (RFC 4648 §4), the encoder the decoder under test is checked against.
fn b64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                s.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                s.push('=');
            }
        }
    }
    s
}

/// A PEM `PRIVATE KEY` block of `der`, 64 columns, as `openssl genpkey` writes it.
fn pem(der: &[u8]) -> Vec<u8> {
    let text = b64(der);
    let mut s = format!("{PEM_BEGIN}\n");
    for line in text.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(line).unwrap());
        s.push('\n');
    }
    s.push_str(PEM_END);
    s.push('\n');
    s.into_bytes()
}

/// The PKCS#8 v1 (RFC 8410 §7) form of [`SEED`]: what `openssl genpkey -algorithm ED25519` writes.
fn v1_der() -> Vec<u8> {
    let mut d = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    d.extend_from_slice(&SEED);
    d
}

fn public_key() -> Vec<u8> {
    Ed25519KeyPair::from_seed_unchecked(&SEED)
        .unwrap()
        .public_key()
        .as_ref()
        .to_vec()
}

/// The audience the card in `<d>` pins (`nv-stx-mgmt:node:<its NodeId>`), from its MK certificate `ca`.
fn node_audience(ca: &Path) -> String {
    let r = parse_argv(&[
        "--endpoint",
        "https://127.0.0.1:1",
        "--ca-file",
        ca.to_str().unwrap(),
        "logout",
    ])
    .unwrap();
    format!(
        "{NODE_AUDIENCE_PREFIX}{}",
        crate::remote::load_pin(&r).unwrap().node_id.to_text()
    )
}

/// The agent's `ref_keypair_message` shape for fixed facts and `audience`.
fn message(audience: &str) -> Vec<u8> {
    let mut m = b"nv-stx/authn/ref-keypair/v1\0".to_vec();
    m.extend_from_slice(&[0x11; 16]);
    m.extend_from_slice(&[0x22; 32]);
    m.extend_from_slice(&[0x33; 16]);
    m.extend_from_slice(&u16::try_from(audience.len()).unwrap().to_be_bytes());
    m.extend_from_slice(audience.as_bytes());
    m.extend_from_slice(&[0x44; 32]);
    m
}

fn challenge_ok(m: &[u8]) -> String {
    format!(
        r#"{{"challenge_id":"{TXN_ID}","step":1,"challenge":"{}"}}"#,
        hex(m)
    )
}

fn key_file(d: &Path, der: &[u8], mode: u32) -> PathBuf {
    file(&d.join("id_ed25519.pem"), &pem(der), mode)
}

fn key_argv(k: &Path) -> Vec<String> {
    ["login", "--subject", "alice", "--key-file"]
        .iter()
        .map(|s| (*s).to_owned())
        .chain([k.display().to_string()])
        .collect()
}

/// None of `secrets` reaches stdout or stderr.
fn none_of(secrets: &[&str], out: &str, err: &str) {
    for s in secrets {
        assert!(!s.is_empty());
        assert!(!out.contains(s), "stdout carries a secret");
        assert!(!err.contains(s), "stderr carries a secret");
    }
}

#[test]
fn key_login_parses_and_refuses_a_key_argument() {
    let base = [
        "--endpoint",
        "https://127.0.0.1:7443",
        "--ca-file",
        "/c.pem",
    ];
    let with = |rest: &[&str]| {
        let mut v = base.to_vec();
        v.extend_from_slice(rest);
        parse_argv(&v)
    };
    // ALLOW
    assert_eq!(
        with(&["login", "--subject", "alice", "--key-file", "/k.pem"])
            .unwrap()
            .command,
        Command::KeyLogin {
            subject: "alice".to_owned(),
            key: PathBuf::from("/k.pem").into(),
        }
    );
    // DENY: a refused option never echoes its value
    let secret = "MC4CAQAwBQYDK2VwBCIEIfake";
    for bad in [
        vec!["login", "--subject", "alice"],
        vec!["login", "--key-file", "/k.pem"],
        vec![
            "login",
            "--subject",
            "alice",
            "--key-file",
            "/k.pem",
            "--username",
            "admin",
        ],
        vec![
            "login",
            "--subject",
            "alice",
            "--key-file",
            "/k.pem",
            "--password-file",
            "/p",
        ],
        vec!["login", "--subject", "alice", "--key", secret],
        vec!["login", "--subject", "alice", "--private-key", secret],
        vec![
            "login",
            "--subject",
            "alice",
            "--key=MC4CAQAwBQYDK2VwBCIEIfake",
        ],
        vec![
            "login",
            "--subject",
            "alice",
            "--key-file=MC4CAQAwBQYDK2VwBCIEIfake",
        ],
        vec!["login", "--subject", "", "--key-file", "/k.pem"],
        vec![
            "login",
            "--subject",
            "nvx1a_MC4CAQAwBQYDK2VwBCIEIfake",
            "--key-file",
            "/k.pem",
        ],
        vec!["login", "--subject", "al ice", "--key-file", "/k.pem"],
        vec!["logout", "--subject", "alice"],
        vec!["logout", "--key-file", "/k.pem"],
    ] {
        let e = with(&bad).unwrap_err();
        assert!(!e.contains(secret), "{bad:?}: {e}");
    }
    let long = "a".repeat(256);
    assert!(with(&["login", "--subject", &long, "--key-file", "/k.pem"]).is_err());
    assert!(with(&["login", "--subject", &long[..255], "--key-file", "/k.pem"]).is_ok());
}

#[test]
fn the_key_file_parser_takes_pkcs8_ed25519_only() {
    // ALLOW: v1 (openssl) and v2 (aws-lc-rs) forms, the same key from the seed
    let k = parse_key(&pem(&v1_der())).unwrap();
    assert_eq!(k.public_key().as_ref(), public_key().as_slice());
    let v2 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    assert!(parse_key(&pem(v2.as_ref())).is_ok());
    // DENY: another key type, a truncated key, two blocks, text around the block, a bad header, bad base64
    let p256 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
        .unwrap();
    let good = pem(&v1_der());
    let good_text = String::from_utf8(good.clone()).unwrap();
    for bad in [
        pem(p256.as_ref()),
        pem(&v1_der()[..40]),
        [good.clone(), good.clone()].concat(),
        format!("comment\n{good_text}").into_bytes(),
        good_text.replace("PRIVATE KEY", "PUBLIC KEY").into_bytes(),
        good_text.replace("-----\n", "-----\n!").into_bytes(),
        Vec::new(),
    ] {
        let Err(e) = parse_key(&bad) else {
            panic!("refused")
        };
        assert!(!e.contains(&b64(&SEED)[..20]), "{e}");
    }
    // the decoder against the encoder, every padding length
    for n in 0..8 {
        let v: Vec<u8> = (0..n).map(|i| i * 37 + 1).collect();
        assert_eq!(base64(b64(&v).as_bytes()).unwrap_or_default(), v);
    }
    for bad in ["", "QQ", "Q===", "QQ==QQ==", "QQ=A", "Q!=="] {
        assert!(base64(bad.as_bytes()).is_none() || bad.is_empty(), "{bad}");
    }
    assert_eq!(unhex("00aB"), Some(vec![0, 0xab]));
    assert_eq!(unhex("0"), None);
    assert_eq!(unhex("zz"), None);
}

#[test]
fn only_a_ref_keypair_message_and_a_plain_transaction_id_are_accepted() {
    let m = message(AUDIENCE);
    assert!(is_ref_keypair_message(&m, AUDIENCE.as_bytes()));
    // DENY (review M1): another node's audience, of the same length or another, is refused
    let other_node = AUDIENCE.replace("01", "02");
    assert_eq!(other_node.len(), AUDIENCE.len());
    for other in [other_node.as_str(), "nv-stx-mgmt:node:nd_1", ""] {
        assert!(
            !is_ref_keypair_message(&message(other), AUDIENCE.as_bytes()),
            "{other}"
        );
        assert!(
            is_ref_keypair_message(&message(other), other.as_bytes()),
            "{other}"
        );
    }
    let mut other_domain = m.clone();
    other_domain[0] = b'N';
    let mut long_audience = m.clone();
    long_audience.push(0);
    for bad in [
        other_domain,
        long_audience,
        m[..m.len() - 1].to_vec(),
        Vec::new(),
    ] {
        assert!(!is_ref_keypair_message(&bad, AUDIENCE.as_bytes()));
    }
    assert!(path_safe(TXN_ID));
    for bad in [
        "lt_",
        "lt_../x",
        "lt_A",
        "lt_a/complete",
        "xx_abc",
        "lt_a?b",
    ] {
        assert!(!path_safe(bad), "{bad}");
    }
}

/// ALLOW (authn): the transaction on the wire, the signature verified with the key's public half, the token written.
#[test]
fn key_login_signs_the_challenge_and_writes_the_token() {
    let d = tmp("key-allow");
    let (cfg, ca) = card(&d);
    let m = message(&node_audience(&ca));
    let (port, rx) = serve(
        cfg,
        vec![
            Answer::Reply(201, challenge_ok(&m)),
            Answer::Reply(201, login_ok(ACCESS)),
        ],
    );
    profile(&d, port, &ca);
    let k = key_file(&d, &v1_der(), 0o600);
    let (code, out, err) = cli(&strs(&key_argv(&k)), &d, &process_owns);
    assert_eq!(code, 0, "{err}");
    let tok = token_of(&d);
    assert_eq!(
        std::fs::read(&tok).unwrap(),
        format!("{ACCESS}\n").as_bytes()
    );
    assert_eq!(mode(&tok), 0o600);

    let (head, body) = next(&rx);
    assert!(
        head.starts_with("POST /v1/auth/challenges HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(
        !head.to_ascii_lowercase().contains("authorization"),
        "{head}"
    );
    let begin: ChallengeRequest = serde_json::from_slice(&body).unwrap();
    assert_eq!(begin.mechanism, "ref-keypair");

    let (head, body) = next(&rx);
    assert!(
        head.starts_with(&format!(
            "POST /v1/auth/challenges/{TXN_ID}/complete HTTP/1.1\r\n"
        )),
        "{head}"
    );
    assert!(
        !head.to_ascii_lowercase().contains("authorization"),
        "{head}"
    );
    let done: ChallengeCompleteRequest = serde_json::from_slice(&body).unwrap();
    assert_eq!(done.step, 1);
    // the verifier is 32 bytes whose SHA-256 the first request named
    let verifier = unhex(done.client_verifier.expose()).unwrap();
    assert_eq!(verifier.len(), 32);
    assert_eq!(
        begin.client_verifier_hash,
        hex(digest::digest(&digest::SHA256, &verifier).as_ref())
    );
    // the response is [len][subject][signature], and the signature is the key's over the agent's message
    let r = unhex(done.response.expose()).unwrap();
    assert_eq!(r.len(), 1 + 5 + 64);
    assert_eq!((r[0], &r[1..6]), (5, b"alice".as_slice()));
    UnparsedPublicKey::new(&ED25519, public_key())
        .verify(&m, &r[6..])
        .expect("the signature verifies with the key's public half");
    // DENY (the other half): the same signature does not answer another message
    let mut other = m.clone();
    *other.last_mut().unwrap() ^= 1;
    assert!(
        UnparsedPublicKey::new(&ED25519, public_key())
            .verify(&other, &r[6..])
            .is_err()
    );
    none_of(
        &[
            &b64(&v1_der())[..24],
            &b64(&SEED)[..20],
            done.client_verifier.expose(),
            done.response.expose(),
        ],
        &out,
        &err,
    );
    no_token(&out, &err);
    let _ = std::fs::remove_dir_all(d);
}

/// DENY: a bad key file is refused before any connection, and no token is written.
#[test]
fn a_bad_key_file_is_refused_before_any_connection() {
    let d = tmp("key-file");
    let (_cfg, ca) = card(&d);
    let (l, port) = silent();
    profile(&d, port, &ca);
    let good = key_file(&d, &v1_der(), 0o600);
    let link = d.join("key-link");
    std::os::unix::fs::symlink(&good, &link).unwrap();
    let another_uid: &OwnerCheck = &|m: &Metadata| !m.is_file();
    let p256 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
        .unwrap();
    let cases: Vec<(PathBuf, &OwnerCheck)> = vec![
        (file(&d.join("wide"), &pem(&v1_der()), 0o644), &process_owns),
        (
            file(&d.join("group"), &pem(&v1_der()), 0o640),
            &process_owns,
        ),
        (good.clone(), another_uid),
        (link, &process_owns),
        (
            file(&d.join("p256"), &pem(p256.as_ref()), 0o600),
            &process_owns,
        ),
        (file(&d.join("text"), b"not a key\n", 0o600), &process_owns),
        (d.join("absent"), &process_owns),
    ];
    for (k, owned) in cases {
        let (code, out, err) = cli(&strs(&key_argv(&k)), &d, owned);
        assert_eq!(code, EXIT_USAGE, "{k:?}: {err}");
        assert!(out.is_empty(), "{k:?}");
        none_of(&[&b64(&v1_der())[..24]], &out, &err);
        no_connection(&l);
        assert!(!token_of(&d).exists(), "{k:?}");
    }
    let _ = std::fs::remove_dir_all(d);
}

/// DENY: a challenge that is not a ref-keypair message is never signed (no `complete` is sent), a refused begin sends
/// no `complete`, and a refused `complete` writes no token and keeps an existing one.
#[test]
fn a_foreign_challenge_or_a_refusal_writes_nothing() {
    let d = tmp("key-deny");
    let (cfg, ca) = card(&d);
    let mut foreign = message(&node_audience(&ca));
    foreign[0] = b'X';
    let (port, rx) = serve(
        cfg,
        vec![
            Answer::Reply(201, challenge_ok(&foreign)),
            Answer::Reply(401, UNAUTHENTICATED.to_owned()),
            Answer::Reply(201, challenge_ok(&message(&node_audience(&ca)))),
            Answer::Reply(401, UNAUTHENTICATED.to_owned()),
        ],
    );
    profile(&d, port, &ca);
    let k = key_file(&d, &v1_der(), 0o600);
    let tok = token_of(&d);

    // a foreign challenge: one request only, nothing signed
    let (code, out, err) = cli(&strs(&key_argv(&k)), &d, &process_owns);
    assert_eq!(code, EXIT_INTERNAL, "{err}");
    assert!(err.contains("nothing was signed"), "{err}");
    assert!(next(&rx).0.starts_with("POST /v1/auth/challenges HTTP/1.1"));
    no_token(&out, &err);
    assert!(!tok.exists());

    // a refused begin: no complete
    let (code, out, err) = cli(&strs(&key_argv(&k)), &d, &process_owns);
    assert_eq!(code, 3, "{err}");
    assert!(
        out.contains("AUZ_LOGIN_FAILED") && err.contains("HTTP 401"),
        "{out}{err}"
    );
    assert!(next(&rx).0.starts_with("POST /v1/auth/challenges HTTP/1.1"));
    assert!(!tok.exists());

    // a refused complete: the existing token stays
    let dir = tok.parent().unwrap().to_path_buf();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
    file(&tok, b"nvx1a_oldfake\n", 0o600);
    let (code, out, err) = cli(&strs(&key_argv(&k)), &d, &process_owns);
    assert_eq!(code, 3, "{err}");
    assert!(next(&rx).0.starts_with("POST /v1/auth/challenges HTTP/1.1"));
    let (head, body) = next(&rx);
    assert!(head.contains("/complete HTTP/1.1"), "{head}");
    let done: ChallengeCompleteRequest = serde_json::from_slice(&body).unwrap();
    none_of(
        &[done.client_verifier.expose(), done.response.expose()],
        &out,
        &err,
    );
    no_token(&out, &err);
    assert_eq!(std::fs::read(&tok).unwrap(), b"nvx1a_oldfake\n");
    assert!(
        rx.recv_timeout(Duration::from_millis(200)).is_err(),
        "no further request"
    );
    let _ = std::fs::remove_dir_all(d);
}

/// DENY (authn, review M1): a well-formed challenge whose audience is another node's (a relayed transaction) is never
/// signed: one request, no `complete`, no token. ALLOW is `key_login_signs_the_challenge_and_writes_the_token`, whose
/// challenge carries this card's audience.
#[test]
fn a_challenge_for_another_node_is_never_signed() {
    let d = tmp("key-audience");
    let (cfg, ca) = card(&d);
    let mine = node_audience(&ca);
    assert!(mine.starts_with("nv-stx-mgmt:node:nd_"), "{mine}");
    // another card's NodeId, so the same length and shape
    std::fs::create_dir_all(d.join("other")).unwrap();
    let other = node_audience(&card(&d.join("other")).1);
    assert_ne!(other, mine);
    let (port, rx) = serve(
        cfg,
        vec![Answer::Reply(201, challenge_ok(&message(&other)))],
    );
    profile(&d, port, &ca);
    let k = key_file(&d, &v1_der(), 0o600);
    let (code, out, err) = cli(&strs(&key_argv(&k)), &d, &process_owns);
    assert_eq!(code, EXIT_INTERNAL, "{err}");
    assert!(
        err.contains("nothing was signed") && err.contains(&mine),
        "{err}"
    );
    assert!(next(&rx).0.starts_with("POST /v1/auth/challenges HTTP/1.1"));
    assert!(
        rx.recv_timeout(Duration::from_millis(200)).is_err(),
        "no complete is sent"
    );
    no_token(&out, &err);
    assert!(!token_of(&d).exists());
    let _ = std::fs::remove_dir_all(d);
}
