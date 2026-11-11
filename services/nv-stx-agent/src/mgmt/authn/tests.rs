//! WP-D3-07 slice 4b: the provider-mechanism login through the real `agent.mgmt` routes (`session::respond`) against
//! the real reference provider's serve loop (`nv_stx_authn_reference::provider::serve_listener`) on the bed's
//! socket, dialled by the broker with the full `HELLO` admission. Every DENY is paired with an ALLOW on the same
//! fixture.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use nv_stx_authn_reference::provider::{self as authn_ref, ProviderConfig};
use nv_stx_types::id::{CredentialId, NodeId, PrincipalId};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::*;
use crate::bootstrap_store::Journal;
use crate::journal::store::Store;
use crate::mgmt::local;
use crate::mgmt::session::{Authority, respond};
use crate::release::tests::{D, lay_out};

const PW: &str = "correct horse battery staple";
const SOURCE: [u8; 5] = [4, 192, 0, 2, 7];
const ISSUER: &str = "nv-stx-authn-reference:node";
const VERIFIER: [u8; 32] = [0x5a; 32];

static SEQ: AtomicU32 = AtomicU32::new(0);

/// A bed: the shared release layout with `bin/nv-stx-authn-reference` beside CP-023's, `installations/authn-reference
/// /active -> ../../releases/<D>`, the provider's run directory and `etc/nv-stx/auth/`. Removed on drop.
struct Bed(PathBuf);

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn bed(tag: &str) -> Bed {
    let d = std::env::temp_dir().join(format!(
        "authn-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    lay_out(&d, &[]);
    let exe = d.join(format!("releases/{D}/bin/{}", AUTHN_REF.release.1));
    std::fs::write(&exe, b"exe").unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o555)).unwrap();
    std::fs::create_dir_all(d.join("installations/authn-reference")).unwrap();
    std::os::unix::fs::symlink(
        format!("../../releases/{D}"),
        d.join("installations/authn-reference/active"),
    )
    .unwrap();
    std::fs::set_permissions(
        d.join("installations/authn-reference"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    std::fs::create_dir_all(d.join("run/providers/authn-reference")).unwrap();
    for p in ["etc", "etc/nv-stx", "etc/nv-stx/auth"] {
        std::fs::create_dir_all(d.join(p)).unwrap();
        std::fs::set_permissions(d.join(p), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    Bed(d)
}

fn uid(b: &Bed) -> u32 {
    std::fs::metadata(&b.0).unwrap().uid()
}

fn decode(name: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&name[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn mappings_path(b: &Bed) -> PathBuf {
    b.0.join("etc/nv-stx/auth/account-mappings")
}

fn write_mappings(b: &Bed, text: &str, mode: u32) {
    let p = mappings_path(b);
    std::fs::write(&p, text).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn key() -> Ed25519KeyPair {
    let p8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    Ed25519KeyPair::from_pkcs8(p8.as_ref()).unwrap()
}

fn public(k: &Ed25519KeyPair) -> [u8; 32] {
    k.public_key().as_ref().try_into().unwrap()
}

/// The reference provider's own serve loop at the bed's socket, announcing `digest`.
struct Provider {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<u64>>,
}

impl Provider {
    fn start(b: &Bed, digest: [u8; 32], subjects: &[(&str, [u8; 32])]) -> Self {
        let path = b.0.join("run").join(AUTHN_REF.socket);
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let cfg = ProviderConfig {
            release_digest: digest,
            host_uid: uid(b),
            issuer: ISSUER.as_bytes().to_vec(),
            keys: subjects
                .iter()
                .map(|(s, k)| (s.as_bytes().to_vec(), *k))
                .collect::<BTreeMap<_, _>>(),
        };
        let stop = Arc::new(AtomicBool::new(false));
        let s = Arc::clone(&stop);
        let thread = std::thread::spawn(move || authn_ref::serve_listener(&listener, &cfg, &s));
        Self {
            path,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for Provider {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.path);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn node(last: u8) -> NodeId {
    let mut b = [0u8; 16];
    b[0] = 0x40;
    b[15] = last;
    NodeId::from_bytes(b).unwrap()
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

async fn exchange<F, Fut>(request: &[u8], serve: F) -> (u16, String)
where
    F: FnOnce(tokio::io::DuplexStream) -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (mut client, server) = tokio::io::duplex(256 * 1024);
    let task = tokio::spawn(serve(server));
    client.write_all(request).await.unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    task.await.unwrap();
    let text = String::from_utf8(out).unwrap();
    if text.is_empty() {
        return (0, String::new());
    }
    let (_, body) = text.split_once("\r\n\r\n").unwrap();
    (text[9..12].parse().unwrap(), body.to_owned())
}

/// The host under test: a journal with the claimed administrator `admin` and the extra accounts `seed` appends
/// (opened after them, as a restart folds them), with a broker over `b` when `hosted`.
struct Node {
    host: Arc<ClaimHost>,
}

/// Appends a `0x8060` account for `login` beside the claimed administrator, `active` or disabled.
fn seed_account(j: &Arc<Mutex<dyn Journal>>, login: &str, active: bool, tag: u8) {
    use nv_stx_auth::node::journal::{
        ACCOUNT_RECORD_TYPE, PAYLOAD_VERSION, decode_account, encode_account,
    };
    let mut j = j.lock().unwrap();
    let admin = j
        .frames()
        .iter()
        .find(|f| f.record_type == ACCOUNT_RECORD_TYPE)
        .map(|f| decode_account(&f.payload, f.payload_version).unwrap())
        .expect("the claim wrote the administrator");
    let mut a = admin;
    a.login = LoginName::new(login).unwrap();
    a.record.credential_id = CredentialId::from_bytes([tag; 16]).unwrap();
    a.record.principal_id = PrincipalId::from_bytes([tag.wrapping_add(1); 16]).unwrap();
    if !active {
        a.record.state = nv_stx_auth::local::CredentialState::Disabled;
    }
    j.append_batch(&[(
        ACCOUNT_RECORD_TYPE,
        PAYLOAD_VERSION,
        encode_account(&a).unwrap(),
    )])
    .unwrap();
}

fn node_host(b: &Bed, hosted: bool) -> Node {
    let jd = b.0.join("journal");
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&jd, *node(21).as_bytes()).unwrap(),
    ));
    let first = Arc::new(
        ClaimHost::open(Arc::clone(&j), node(21), 1_762_400_000_000)
            .unwrap()
            .0,
    );
    let body = format!(r#"{{"admin":"admin","password":"{PW}"}}"#);
    let req = format!(
        "POST /local/v1/node/claim HTTP/1.1\r\nidempotency-key: ik_0123456789ABCDEFGHJKMNPQRS\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    );
    let (status, out) = rt().block_on(exchange(req.as_bytes(), move |mut s| async move {
        local::respond(&mut s, 0, &first).await;
    }));
    assert_eq!(status, 201, "{out}");
    seed_account(&j, "operator", true, 0x31);
    seed_account(&j, "retired", false, 0x41);
    let broker = hosted.then(|| Arc::new(AuthnBroker::bed(&b.0, uid(b))));
    let host = ClaimHost::open(j, node(21), 1_762_400_000_000)
        .unwrap()
        .0
        .with_authn(broker);
    Node {
        host: Arc::new(host),
    }
}

impl Node {
    fn ask_from(&self, source: &[u8], authority: Authority, request: &[u8]) -> (u16, String) {
        let (h, src) = (Arc::clone(&self.host), source.to_vec());
        rt().block_on(exchange(request, move |mut s| async move {
            respond(&mut s, src, &h, authority).await;
        }))
    }

    fn post_from(&self, source: &[u8], target: &str, body: &str) -> (u16, String) {
        let req = format!(
            "POST {target} HTTP/1.1\r\nhost: node\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        self.ask_from(source, Authority::Node, req.as_bytes())
    }

    fn post(&self, target: &str, body: &str) -> (u16, String) {
        self.post_from(&SOURCE, target, body)
    }

    /// `POST /v1/auth/challenges` from `source`: the status and, on 201, the transaction and the bytes to sign.
    fn begin_from(&self, source: &[u8]) -> (u16, Option<(String, Vec<u8>)>, String) {
        let body = format!(
            r#"{{"mechanism":"ref-keypair","client_verifier_hash":"{}"}}"#,
            hex(&sha256(&VERIFIER))
        );
        let (status, out) = self.post_from(source, CHALLENGES_PATH, &body);
        if status != 201 {
            return (status, None, out);
        }
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["step"], 1, "{out}");
        let id = v["challenge_id"].as_str().unwrap().to_owned();
        let msg = unhex(v["challenge"].as_str().unwrap()).unwrap();
        (status, Some((id, msg)), out)
    }

    fn begin(&self) -> (String, Vec<u8>) {
        let (status, t, out) = self.begin_from(&SOURCE);
        assert_eq!(status, 201, "{out}");
        t.unwrap()
    }

    fn complete_with(
        &self,
        id: &str,
        step: u32,
        response: &[u8],
        verifier: &[u8; 32],
    ) -> (u16, String) {
        let body = format!(
            r#"{{"step":{step},"response":"{}","client_verifier":"{}"}}"#,
            hex(response),
            hex(verifier)
        );
        self.post(
            &format!("{CHALLENGES_PATH}/{id}{CHALLENGE_COMPLETE_SUFFIX}"),
            &body,
        )
    }

    /// Signs the challenge as `subject` with `k`, and completes it.
    fn complete(&self, id: &str, msg: &[u8], subject: &str, k: &Ed25519KeyPair) -> (u16, String) {
        let sig: [u8; 64] = k.sign(msg).as_ref().try_into().unwrap();
        let r = wire::ref_keypair_response(subject.as_bytes(), &sig).unwrap();
        self.complete_with(id, 1, &r, &VERIFIER)
    }

    /// A whole login from `source` (its own throttle pair: SEAM-14 §3.5.1 frees 5 failures per account and source).
    fn login_from(&self, source: &[u8], subject: &str, k: &Ed25519KeyPair) -> (u16, String) {
        let (status, t, out) = self.begin_from(source);
        assert_eq!(status, 201, "{out}");
        let (id, msg) = t.unwrap();
        let sig: [u8; 64] = k.sign(&msg).as_ref().try_into().unwrap();
        let r = wire::ref_keypair_response(subject.as_bytes(), &sig).unwrap();
        let body = format!(
            r#"{{"step":1,"response":"{}","client_verifier":"{}"}}"#,
            hex(&r),
            hex(&VERIFIER)
        );
        let target = format!("{CHALLENGES_PATH}/{id}{CHALLENGE_COMPLETE_SUFFIX}");
        self.post_from(source, &target, &body)
    }

    /// A whole login as `subject` with `k`.
    fn login(&self, subject: &str, k: &Ed25519KeyPair) -> (u16, String) {
        let (id, msg) = self.begin();
        self.complete(&id, &msg, subject, k)
    }
}

fn detail(body: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    v["detail_code"].as_str().unwrap().to_owned()
}

/// A provider with alice and bob (and an unmapped carol), alice mapped to the administrator, bob to `operator`, and
/// `dave` (no key at the provider) mapped too.
fn fixture(tag: &str) -> (Bed, Provider, Node, [Ed25519KeyPair; 3]) {
    let b = bed(tag);
    let keys = [key(), key(), key()];
    let p = Provider::start(
        &b,
        decode(D),
        &[
            ("alice", public(&keys[0])),
            ("bob", public(&keys[1])),
            ("carol", public(&keys[2])),
        ],
    );
    write_mappings(
        &b,
        &format!(
            "# instance issuer subject login\n\
             authn-reference {ISSUER} alice admin\n\
             authn-reference {ISSUER} bob operator\n\
             authn-reference {ISSUER} dave admin\n\
             authn-reference {ISSUER} erin retired\n\
             authn-reference {ISSUER} frank nobody\n"
        ),
        0o644,
    );
    let n = node_host(&b, true);
    (b, p, n, keys)
}

/// ALLOW: a mapped subject signing its challenge with its configured key gets a `NodeMgmt` session as its account,
/// factor `public_key`, and the session works (`GET /v1/me`). DENY on the same fixture: another subject's key, an
/// unmapped subject the provider knows, a subject the provider does not know (#1785 M1: verified against the dummy
/// key and refused), a mapping to a disabled account and to no account are each one `AUZ_LOGIN_FAILED`.
#[test]
fn a_mapped_subject_logs_in_and_every_other_answer_is_login_failed() {
    let (_b, _p, n, k) = fixture("allow");
    let (status, out) = n.login("alice", &k[0]);
    assert_eq!(status, 201, "{out}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["session"]["principal"]["login"], "admin", "{out}");
    assert_eq!(
        v["session"]["assurance"],
        serde_json::json!(["public_key"]),
        "{out}"
    );
    let token = v["access_token"].as_str().unwrap();
    let req = format!("GET /v1/me HTTP/1.1\r\nhost: node\r\nauthorization: Bearer {token}\r\n\r\n");
    let (status, me) = n.ask_from(&SOURCE, Authority::Node, req.as_bytes());
    assert_eq!(status, 200, "{me}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&me).unwrap()["login"],
        "admin"
    );
    // bob logs in as his own account
    let (status, out) = n.login("bob", &k[1]);
    assert_eq!(status, 201, "{out}");
    assert!(out.contains("\"login\":\"operator\""), "{out}");
    for (subject, key) in [
        ("alice", &k[1]), // another subject's key
        ("carol", &k[2]), // the provider knows carol; no mapping
        ("dave", &k[0]),  // mapped, but unknown to the provider
        ("zed", &k[0]),   // unknown everywhere
    ] {
        let (status, out) = n.login(subject, key);
        assert_eq!(
            (status, detail(&out).as_str()),
            (401, "AUZ_LOGIN_FAILED"),
            "{subject}"
        );
    }
}

/// #1785 M1 closed in 4b: an unknown subject is verified against a fixed dummy key, RFC 8032 §7.1 test 1's public
/// key, whose private key is public. DENY: a signature that verifies under that key, for a subject the provider does
/// not have, still fails closed. ALLOW: alice still logs in.
#[test]
fn an_unknown_subject_signed_with_the_dummy_keys_private_key_fails_closed() {
    let (_b, _p, n, k) = fixture("dummy");
    let seed = decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let dummy = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    assert_eq!(
        hex(&public(&dummy)),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "the RFC 8032 test-1 pair"
    );
    for subject in ["dave", "mallory"] {
        let (status, out) = n.login(subject, &dummy);
        assert_eq!(
            (status, detail(&out).as_str()),
            (401, "AUZ_LOGIN_FAILED"),
            "{subject}"
        );
    }
    assert_eq!(n.login("alice", &k[0]).0, 201);
}

/// SEAM-14 §3.5 rule 5 with the account's standing. DENY: a mapping to a disabled account, and to a login with no
/// account, are `AUZ_LOGIN_FAILED` even with the subject's valid key. ALLOW: the same provider's mapped alice.
#[test]
fn a_mapping_to_a_disabled_or_missing_account_fails() {
    let b = bed("standing");
    let (ke, kf, ka) = (key(), key(), key());
    let _p = Provider::start(
        &b,
        decode(D),
        &[
            ("erin", public(&ke)),
            ("frank", public(&kf)),
            ("alice", public(&ka)),
        ],
    );
    write_mappings(
        &b,
        &format!(
            "authn-reference {ISSUER} erin retired\nauthn-reference {ISSUER} frank nobody\n\
             authn-reference {ISSUER} alice admin\n"
        ),
        0o644,
    );
    let n = node_host(&b, true);
    for (subject, k) in [("erin", &ke), ("frank", &kf)] {
        let (status, out) = n.login(subject, k);
        assert_eq!(
            (status, detail(&out).as_str()),
            (401, "AUZ_LOGIN_FAILED"),
            "{subject}"
        );
    }
    assert_eq!(n.login("alice", &ka).0, 201);
}

/// nv-stx4's condition (a), through the route. DENY: a group-writable file, a repeated `(instance, issuer, subject)`
/// and a malformed line each refuse the whole file, so alice (validly mapped on another line) gets
/// `AUZ_LOGIN_FAILED`; an absent file maps nothing. ALLOW: the same file made 0644 and well-formed maps her.
#[test]
fn a_refused_mapping_file_maps_nobody() {
    let (b, _p, n, k) = fixture("file");
    let good = format!("authn-reference {ISSUER} alice admin\n");
    for (i, (text, mode)) in [
        (good.clone(), 0o664),
        (
            format!("{good}authn-reference {ISSUER} alice operator\n"),
            0o644,
        ),
        (format!("{good}authn-reference {ISSUER} bob\n"), 0o644),
        (format!("{good}cp-023 {ISSUER} bob operator\n"), 0o644),
    ]
    .into_iter()
    .enumerate()
    {
        write_mappings(&b, &text, mode);
        let source = [4, 10, 0, 0, u8::try_from(i).unwrap()];
        let (status, out) = n.login_from(&source, "alice", &k[0]);
        assert_eq!(
            (status, detail(&out).as_str()),
            (401, "AUZ_LOGIN_FAILED"),
            "{text} {mode:o}"
        );
    }
    std::fs::remove_file(mappings_path(&b)).unwrap();
    let (status, out) = n.login("alice", &k[0]);
    assert_eq!(
        (status, detail(&out).as_str()),
        (401, "AUZ_LOGIN_FAILED"),
        "absent"
    );
    write_mappings(&b, &good, 0o644);
    assert_eq!(n.login("alice", &k[0]).0, 201);
}

/// The mapping file's checks as pure rules and on disk. DENY: another owner, a group- or other-writable file, not a
/// regular file, over 64 KiB, a writable or foreign directory; a symlink to a good file. ALLOW: owner 0644 under
/// 0755; an absent file is an empty mapping.
#[test]
fn the_mapping_file_rules_both_halves() {
    assert!(check_file(true, 0, 0o100_644, 10, 0).is_ok());
    assert!(check_file(true, 1000, 0o100_644, 10, 0).is_err());
    assert!(check_file(true, 0, 0o100_664, 10, 0).is_err());
    assert!(check_file(true, 0, 0o100_646, 10, 0).is_err());
    assert!(check_file(false, 0, 0o100_644, 10, 0).is_err());
    assert!(check_file(true, 0, 0o100_644, MAX_MAPPINGS_FILE + 1, 0).is_err());
    assert!(check_dir(true, 0, 0o40_755, 0).is_ok());
    assert!(check_dir(true, 0, 0o40_775, 0).is_err());
    assert!(check_dir(true, 7, 0o40_755, 0).is_err());
    assert!(check_dir(false, 0, 0o40_755, 0).is_err());
    let b = bed("rules");
    let owner = uid(&b);
    let p = mappings_path(&b);
    assert_eq!(load_mappings(&p, owner).unwrap().len(), 0, "absent");
    write_mappings(
        &b,
        &format!("authn-reference {ISSUER} alice admin\n"),
        0o644,
    );
    assert_eq!(load_mappings(&p, owner).unwrap().len(), 1);
    // a production owner (root) is refused for a file this test owns
    if owner != 0 {
        assert!(load_mappings(&p, 0).is_err());
    }
    let link = b.0.join("etc/nv-stx/auth/linked");
    std::os::unix::fs::symlink(&p, &link).unwrap();
    assert!(load_mappings(&link, owner).is_err(), "a symlink");
    write_mappings(&b, &"#".repeat(70 * 1024), 0o644);
    assert!(load_mappings(&p, owner).is_err(), "oversize");
    // the parser alone: a fifth field, a name over 255 bytes, a non-ASCII issuer; ALLOW comments and blank lines
    assert!(parse_mappings("authn-reference i s admin extra\n").is_err());
    assert!(parse_mappings(&format!("authn-reference i {} admin\n", "s".repeat(256))).is_err());
    assert!(parse_mappings("authn-reference \u{e9} s admin\n").is_err());
    assert_eq!(
        parse_mappings("# c\n\nauthn-reference i s admin\n")
            .unwrap()
            .len(),
        1
    );
}

/// SEAM-14 §3.5 anti-replay and binding. DENY: a second complete of the same transaction, an unknown ID, a
/// malformed ID and another kind's ID are one `AUZ_TXN_EXPIRED`; a wrong client verifier and a wrong step are
/// `AUZ_LOGIN_FAILED` and consume the transaction (the right answer afterwards is `AUZ_TXN_EXPIRED`). ALLOW: the
/// first, well-bound complete issues the session.
#[test]
fn a_transaction_is_answered_once_and_bound_to_its_verifier() {
    let (_b, _p, n, k) = fixture("replay");
    let (id, msg) = n.begin();
    assert_eq!(n.complete(&id, &msg, "alice", &k[0]).0, 201);
    let (status, out) = n.complete(&id, &msg, "alice", &k[0]);
    assert_eq!((status, detail(&out).as_str()), (401, "AUZ_TXN_EXPIRED"));
    for other in [
        "lt_01h00000000000000000000000",
        "lt_nope",
        "op_01h00000000000000000000035",
        "%2e%2e",
    ] {
        let (status, out) = n.complete(other, &msg, "alice", &k[0]);
        assert_eq!(
            (status, detail(&out).as_str()),
            (401, "AUZ_TXN_EXPIRED"),
            "{other}"
        );
    }
    let sig: [u8; 64] = k[0].sign(&msg).as_ref().try_into().unwrap();
    let r = wire::ref_keypair_response(b"alice", &sig).unwrap();
    // a wrong verifier, then the right one: consumed
    let (id, msg) = n.begin();
    let sig: [u8; 64] = k[0].sign(&msg).as_ref().try_into().unwrap();
    let r2 = wire::ref_keypair_response(b"alice", &sig).unwrap();
    let (status, out) = n.complete_with(&id, 1, &r2, &[0x11; 32]);
    assert_eq!((status, detail(&out).as_str()), (401, "AUZ_LOGIN_FAILED"));
    let (status, out) = n.complete_with(&id, 1, &r2, &VERIFIER);
    assert_eq!((status, detail(&out).as_str()), (401, "AUZ_TXN_EXPIRED"));
    // a wrong step
    let (id, msg) = n.begin();
    let sig: [u8; 64] = k[0].sign(&msg).as_ref().try_into().unwrap();
    let r3 = wire::ref_keypair_response(b"alice", &sig).unwrap();
    let (status, out) = n.complete_with(&id, 2, &r3, &VERIFIER);
    assert_eq!((status, detail(&out).as_str()), (401, "AUZ_LOGIN_FAILED"));
    // another transaction's signature does not answer this one
    let (id, _) = n.begin();
    let (status, out) = n.complete_with(&id, 1, &r, &VERIFIER);
    assert_eq!((status, detail(&out).as_str()), (401, "AUZ_LOGIN_FAILED"));
    assert_eq!(n.login("alice", &k[0]).0, 201);
}

/// The pre-authentication budget (#1785 M2). DENY: a source holding [`MAX_PER_SOURCE`] transactions gets 429
/// `AUZ_RATE_LIMITED` with a `Retry-After`, before any dispatch, and so does one that answered each at once with a
/// bogus complete (they count until they expire). ALLOW: another source still begins, and the first
/// source's held transactions still complete.
#[test]
fn the_per_source_budget_refuses_before_dispatch_and_spares_other_sources() {
    let (_b, _p, n, k) = fixture("budget");
    let held: Vec<(String, Vec<u8>)> = (0..MAX_PER_SOURCE)
        .map(|_| {
            let (s, t, out) = n.begin_from(&SOURCE);
            assert_eq!(s, 201, "{out}");
            t.unwrap()
        })
        .collect();
    let (status, _, out) = n.begin_from(&SOURCE);
    assert_eq!(
        (status, detail(&out).as_str()),
        (429, "AUZ_RATE_LIMITED"),
        "{out}"
    );
    let (status, _, out) = n.begin_from(&[4, 198, 51, 100, 9]);
    assert_eq!(status, 201, "{out}");
    let (id, msg) = &held[0];
    assert_eq!(n.complete(id, msg, "alice", &k[0]).0, 201);
    // review HIGH on 4b: a begin answered at once with a bogus complete still holds its slot until it expires (the
    // provider may hold its challenge that long), so the loop cannot fill the provider's pending table
    let looper = [4, 203, 0, 113, 5];
    for _ in 0..MAX_PER_SOURCE {
        let (status, t, out) = n.begin_from(&looper);
        assert_eq!(status, 201, "{out}");
        let (id, _) = t.unwrap();
        let target = format!("{CHALLENGES_PATH}/{id}{CHALLENGE_COMPLETE_SUFFIX}");
        for body in [r#"{"step":1,"response":"zz","client_verifier":"00"}"#, "{}"] {
            let (status, out) = n.post_from(&looper, &target, body);
            assert!(matches!(status, 400 | 401), "{status} {out}");
        }
    }
    let (status, _, out) = n.begin_from(&looper);
    assert_eq!(
        (status, detail(&out).as_str()),
        (429, "AUZ_RATE_LIMITED"),
        "{out}"
    );
}

/// Configured public choices only (SEAM-14 §3.5), and no fallback. DENY: a host that does not host authn-reference
/// offers no mechanism (422 `mechanism`) and knows no transaction; `local` and an unknown mechanism are 422; a bad
/// verifier hash is 422 and a non-object body 400; the cluster listener is 503 `AUZ_DEPENDENCY_UNAVAILABLE`. ALLOW:
/// the hosted node begins.
#[test]
fn only_the_configured_mechanism_on_the_node_listener() {
    let (_b, _p, n, _k) = fixture("choices");
    let hash = hex(&sha256(&VERIFIER));
    for mech in ["local", "oidc-code", ""] {
        let body = format!(r#"{{"mechanism":"{mech}","client_verifier_hash":"{hash}"}}"#);
        let (status, out) = n.post(CHALLENGES_PATH, &body);
        assert_eq!(status, 422, "{mech}: {out}");
    }
    for bad in ["00", &hash.to_uppercase(), &format!("{hash}00")] {
        let body = format!(r#"{{"mechanism":"ref-keypair","client_verifier_hash":"{bad}"}}"#);
        assert_eq!(n.post(CHALLENGES_PATH, &body).0, 422, "{bad}");
    }
    assert_eq!(n.post(CHALLENGES_PATH, "[]").0, 400);
    let body = format!(r#"{{"mechanism":"ref-keypair","client_verifier_hash":"{hash}"}}"#);
    let req = format!(
        "POST {CHALLENGES_PATH} HTTP/1.1\r\nhost: node\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    let (status, out) = n.ask_from(&SOURCE, Authority::Cluster, req.as_bytes());
    assert_eq!(
        (status, detail(&out).as_str()),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE")
    );
    n.begin();
    let other = bed("choices-plain");
    let plain = node_host(&other, false);
    let (status, out) = plain.post(CHALLENGES_PATH, &body);
    assert_eq!(status, 422, "{out}");
    let (status, out) =
        plain.complete_with("lt_01h00000000000000000000000", 1, b"\x01a", &VERIFIER);
    assert_eq!((status, detail(&out).as_str()), (401, "AUZ_TXN_EXPIRED"));
}

/// The full `HELLO` admission on every dial (nv-stx3's condition 2). DENY: no provider listening, and a provider
/// announcing another release than the admitted one, are 503 `AUZ_PROVIDER_UNAVAILABLE` (no session). ALLOW: once
/// the admitted release's provider is up, the next request dials again and begins.
#[test]
fn an_unadmitted_or_absent_provider_is_unavailable_and_the_next_dial_recovers() {
    let b = bed("admission");
    let n = node_host(&b, true);
    let (status, _, out) = n.begin_from(&SOURCE);
    assert_eq!(
        (status, detail(&out).as_str()),
        (503, "AUZ_PROVIDER_UNAVAILABLE"),
        "{out}"
    );
    {
        let _wrong = Provider::start(&b, [0x77; 32], &[]);
        let (status, _, out) = n.begin_from(&SOURCE);
        assert_eq!(
            (status, detail(&out).as_str()),
            (503, "AUZ_PROVIDER_UNAVAILABLE"),
            "{out}"
        );
    }
    let right = Provider::start(&b, decode(D), &[]);
    let (status, _, out) = n.begin_from(&SOURCE);
    assert_eq!(status, 201, "{out}");
    // the broker's session ends first, so the provider's loop can stop
    drop(n);
    drop(right);
}

/// The route matcher: exact paths only.
#[test]
fn only_the_two_exact_paths_are_challenge_routes() {
    assert_eq!(kind("/v1/auth/challenges"), Some(RouteKind::Create));
    assert_eq!(
        kind("/v1/auth/challenges/lt_01h00000000000000000000000/complete"),
        Some(RouteKind::Complete)
    );
    for not in [
        "/v1/auth/challenges/",
        "/v1/auth/challenges?x=1",
        "/v1/auth/challenges//complete",
        "/v1/auth/challenges/a/b/complete",
        "/v1/auth/challenges/a/complete?x",
        "/v1/auth/challenges/a",
        "/v1/auth/sessions",
    ] {
        assert_eq!(kind(not), None, "{not}");
    }
}

/// The `Environment=` lines of a rendered service drop-in, as systemd hands them to the process.
fn dropin_env(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|l| l.strip_prefix("Environment="))
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

/// The reference provider as `nv-stx-provider@authn-reference` would run it: its configuration from `env` (a
/// rendered service drop-in) through the provider's own `ProviderConfig::from_env`, its key file at the absolute path
/// the drop-in names (read beneath the bed), serving at the socket unit's `ListenStream` (beneath the bed's run
/// directory). `None` when the provider refuses that configuration (its `main` exits 78).
fn provider_from_unit(b: &Bed, env: &BTreeMap<String, String>) -> Option<Provider> {
    let root = b.0.clone();
    let cfg = ProviderConfig::from_env(
        |k| env.get(k).cloned(),
        |p| std::fs::read_to_string(root.join(p.strip_prefix("/").ok()?)).ok(),
    )
    .ok()?;
    // the real socket unit's path, %i expanded, must be where the broker dials
    let unit = include_str!("../../../../../packaging/core/systemd/nv-stx-provider@.socket");
    let listen = unit
        .lines()
        .find_map(|l| l.strip_prefix("ListenStream="))
        .unwrap()
        .replace("%i", AUTHN_REF.instance);
    let rel = listen.strip_prefix("/run/nv-stx/").unwrap();
    assert_eq!(rel, AUTHN_REF.socket, "the unit's socket is the broker's");
    let path = b.0.join("run").join(rel);
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let s = Arc::clone(&stop);
    let thread = std::thread::spawn(move || authn_ref::serve_listener(&listener, &cfg, &s));
    Some(Provider {
        path,
        stop,
        thread: Some(thread),
    })
}

/// WP-D3-07 slice 4c, the unit path end to end. The helper's compiled row for `nv-stx-provider@authn-reference`
/// renders the service drop-in (`InterimProviderUnit::service_dropin`, the bytes `drain-queue` writes) for the admitted
/// release and this host's uid; the provider is configured from exactly its `Environment=` lines and serves at the
/// socket unit's `ListenStream`; the subject's key is in the key file the drop-in names, and the account mapping names
/// the drop-in's issuer. ALLOW: a ref-keypair login through the agent's routes gets a `NodeMgmt` session that serves
/// `GET /v1/me`. DENY: a drop-in rendered for another release is refused at the broker's HELLO admission (503
/// `AUZ_PROVIDER_UNAVAILABLE`, no session), and CP-023's row's drop-in (no issuer, no key file) configures no
/// authentication provider at all.
#[test]
fn the_unit_path_starts_a_provider_that_completes_a_login() {
    use nv_stx_config::bootstrap::{
        INTERIM_AUTHN_REF_ISSUER, interim_provider_service_account, interim_provider_unit,
    };
    let b = bed("unit");
    let alice = key();
    let row = interim_provider_unit("nv-stx-provider@authn-reference.socket").unwrap();
    let (user, group) = interim_provider_service_account(row.instance).unwrap();
    // the key file and the mapping, at the paths and issuer the drop-in names
    let keys = b.0.join("etc/nv-stx/providers/authn-reference/keys");
    std::fs::create_dir_all(keys.parent().unwrap()).unwrap();
    std::fs::write(&keys, format!("alice {}\n", hex(&public(&alice)))).unwrap();
    write_mappings(
        &b,
        &format!("authn-reference {INTERIM_AUTHN_REF_ISSUER} alice admin\n"),
        0o644,
    );
    let n = node_host(&b, true);
    // DENY: a drop-in for a release other than the admitted one
    let stale = dropin_env(&row.service_dropin(&"ab".repeat(32), uid(&b), user, group));
    {
        let _p = provider_from_unit(&b, &stale).expect("a well-formed drop-in configures it");
        let (status, _, out) = n.begin_from(&SOURCE);
        assert_eq!(
            (status, detail(&out).as_str()),
            (503, "AUZ_PROVIDER_UNAVAILABLE"),
            "{out}"
        );
    }
    // DENY: CP-023's row's drop-in configures no authentication provider
    let cp023 = interim_provider_unit("nv-stx-provider@cp-023.socket").unwrap();
    let other = dropin_env(&cp023.service_dropin(D, uid(&b), "nvstx-cp023", "nvstx-cp023"));
    assert!(provider_from_unit(&b, &other).is_none());
    // ALLOW: the admitted release's drop-in
    let env = dropin_env(&row.service_dropin(D, uid(&b), user, group));
    assert_eq!(env["NVSTX_AUTHN_REF_ISSUER"], INTERIM_AUTHN_REF_ISSUER);
    let p = provider_from_unit(&b, &env).expect("the drop-in configures the provider");
    let (status, out) = n.login("alice", &alice);
    assert_eq!(status, 201, "{out}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["session"]["principal"]["login"], "admin");
    assert_eq!(v["session"]["assurance"], serde_json::json!(["public_key"]));
    let token = v["access_token"].as_str().unwrap();
    let req = format!("GET /v1/me HTTP/1.1\r\nhost: node\r\nauthorization: Bearer {token}\r\n\r\n");
    assert_eq!(n.ask_from(&SOURCE, Authority::Node, req.as_bytes()).0, 200);
    drop(n);
    drop(p);
}
