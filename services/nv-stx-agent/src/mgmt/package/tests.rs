//! Package upload sessions (SEAM-17 §3.14.2; SEAM-19 §3.15): authorization (deny and allow on one fixture), chunk
//! rules, verification into staging, and SEAM-19 step 6 against the ABIs the agent binary implements.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_package::DeploymentProfile;
use nv_stx_types::id::NodeId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::bootstrap_store::Journal;
use crate::journal::store::Store;
use crate::lifecycle::facts::binary_abis;
use crate::lifecycle::probe::{CpuArch, normalise_cpu_features};
use crate::mgmt::{local, session};

const PW: &str = "correct horse battery staple";
/// The fixtures' reference clock, 2026-11-01T00:00:00Z (SEAM-19 goldens).
const NOW_MS: u64 = 1_793_491_200_000;
const SIGNED_DIGEST: &str =
    "sha256:5f72b7174b00adfd89c1e1bb54df458eeb762772692a331b64f76527ff9c5c96";
const GENERIC_DIGEST: &str =
    "sha256:2a7f490b29a0c619f4a82ced78615b3a54c21e247d75106523c44459b7a452b2";

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn tmp(tag: &str) -> TmpDir {
    static N: AtomicU32 = AtomicU32::new(0);
    let p = std::env::temp_dir().join(format!(
        "nvstx-pkg-{}-{}-{tag}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    TmpDir(p)
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/formats/fixtures/artifact")
}

fn fixture(name: &str) -> Vec<u8> {
    fs::read(fixtures().join(name)).unwrap()
}

/// `platform-fixture.json` (the BF3 card facts the signed fixture targets).
fn card_facts() -> PlatformFacts {
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    PlatformFacts {
        deployment_profile: DeploymentProfile::Bluefield,
        host_class: None,
        triple: "aarch64-unknown-linux-gnu".to_owned(),
        cpu_features: s(&["aes", "crc", "lse", "neon", "sha2"]),
        glibc: "2.39".to_owned(),
        kernel: "6.8".to_owned(),
        os: "ubuntu-24.04".to_owned(),
        bsp: "BF-BSP-4.16.0".to_owned(),
        doca: Some("3.5.0".to_owned()),
        card: "bf3-b3220".to_owned(),
        installed_abis: binary_abis(),
        installed_dependencies: Vec::new(),
    }
}

/// `platform-generic-x86_64-nvme.json`, with the ABIs the agent binary implements.
fn generic_facts() -> PlatformFacts {
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    PlatformFacts {
        deployment_profile: DeploymentProfile::GenericHost,
        host_class: Some("generic-x86_64-nvme".to_owned()),
        triple: "x86_64-unknown-linux-gnu".to_owned(),
        cpu_features: s(&["aes", "avx2", "sse4.2"]),
        glibc: "2.35".to_owned(),
        kernel: "6.8".to_owned(),
        os: "ubuntu-22.04".to_owned(),
        bsp: String::new(),
        doca: None,
        card: String::new(),
        installed_abis: binary_abis(),
        installed_dependencies: Vec::new(),
    }
}

fn node() -> NodeId {
    let mut b = [0u8; 16];
    b[0] = 0x40;
    b[15] = 9;
    NodeId::from_bytes(b).unwrap()
}

/// A claim host with a packages store under `d`, trusting `policy-fixture.json`, verifying with `facts`.
fn host(d: &Path, facts: PlatformFacts) -> Arc<ClaimHost> {
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d.join("journal"), [9; 16]).unwrap(),
    ));
    let trust = d.join("trust");
    fs::create_dir_all(&trust).unwrap();
    fs::write(trust.join("policy.json"), fixture("policy-fixture.json")).unwrap();
    let packages = d.join("packages");
    fs::create_dir_all(&packages).unwrap();
    let p = PackageHost::open(&packages, trust.join("policy.json"), facts, NOW_MS).unwrap();
    let h = ClaimHost::open(j, node(), 1_762_400_000_000).unwrap().0;
    Arc::new(h.with_packages(Some(Arc::new(p))))
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Status, head and body of one answer.
fn ask_with(h: &Arc<ClaimHost>, request: Vec<u8>, local_uid: Option<u32>) -> (u16, String, String) {
    let h = Arc::clone(h);
    rt().block_on(async move {
        let (mut client, mut server) = tokio::io::duplex(4 * 1024 * 1024);
        let task = tokio::spawn(async move {
            match local_uid {
                Some(uid) => local::respond(&mut server, uid, &h).await,
                None => {
                    session::respond(
                        &mut server,
                        vec![4, 192, 0, 2, 7],
                        &h,
                        session::Authority::Node,
                    )
                    .await
                }
            }
        });
        client.write_all(&request).await.unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        task.await.unwrap();
        let text = String::from_utf8(out).unwrap();
        if text.is_empty() {
            return (0, String::new(), String::new());
        }
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        (
            text[9..12].parse().unwrap(),
            head.to_owned(),
            body.to_owned(),
        )
    })
}

fn ask(h: &Arc<ClaimHost>, request: Vec<u8>) -> (u16, String, String) {
    ask_with(h, request, None)
}

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap()
}

fn detail(body: &str) -> String {
    let v = json(body);
    v["detail_code"]
        .as_str()
        .or_else(|| v["code"].as_str())
        .unwrap()
        .to_owned()
}

/// The claim's restricted session token, then the administrator's unrestricted login token.
fn tokens(h: &Arc<ClaimHost>) -> (String, String) {
    let body = format!(r#"{{"admin":"admin","password":"{PW}"}}"#);
    let req = format!(
        "POST /local/v1/node/claim HTTP/1.1\r\nidempotency-key: ik_0123456789ABCDEFGHJKMNPQRS\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    );
    let (status, _, b) = ask_with(h, req.into_bytes(), Some(0));
    assert_eq!(status, 201, "{b}");
    let restricted = json(&b)["session"]["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let body = format!(r#"{{"mechanism":"local","username":"admin","password":"{PW}"}}"#);
    let req = format!(
        "POST /v1/auth/sessions HTTP/1.1\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    let (status, _, b) = ask(h, req.into_bytes());
    assert_eq!(status, 201, "{b}");
    (
        restricted,
        json(&b)["access_token"].as_str().unwrap().to_owned(),
    )
}

fn request(method: &str, target: &str, token: Option<&str>, extra: &str, body: &[u8]) -> Vec<u8> {
    let auth = token.map_or_else(String::new, |t| format!("authorization: Bearer {t}\r\n"));
    let mut r = format!(
        "{method} {target} HTTP/1.1\r\nhost: node\r\n{auth}{extra}content-length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}

fn reservation(kind: &str, version: &str, digest: &str, size: usize) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "artifact_kind": kind,
        "release": {"package_id": "nv-stx-fixture", "release_id": "fixture-0.3.0", "version": version},
        "expected_digest": digest,
        "total_size": size,
    }))
    .unwrap()
}

fn reserve(h: &Arc<ClaimHost>, token: &str, key: &str, body: &[u8]) -> (u16, String) {
    let (s, _, b) = ask(
        h,
        request(
            "POST",
            UPLOADS_PATH,
            Some(token),
            &format!("idempotency-key: {key}\r\n"),
            body,
        ),
    );
    (s, b)
}

fn put(
    h: &Arc<ClaimHost>,
    token: &str,
    id: &str,
    offset: usize,
    bytes: &[u8],
    digest: Option<String>,
) -> (u16, String) {
    let d = digest.unwrap_or_else(|| hex(&sha256(bytes)));
    let (s, _, b) = ask(
        h,
        request(
            "PUT",
            &format!("{UPLOADS_PATH}/{id}/chunks/{offset}"),
            Some(token),
            &format!("{CHUNK_SHA256_HEADER}: {d}\r\n"),
            bytes,
        ),
    );
    (s, b)
}

fn get(h: &Arc<ClaimHost>, token: &str, id: &str) -> (u16, String) {
    let (s, _, b) = ask(
        h,
        request("GET", &format!("{UPLOADS_PATH}/{id}"), Some(token), "", b""),
    );
    (s, b)
}

fn complete(h: &Arc<ClaimHost>, token: &str, id: &str) -> (u16, String) {
    let (s, _, b) = ask(
        h,
        request(
            "POST",
            &format!("{UPLOADS_PATH}/{id}/complete"),
            Some(token),
            "idempotency-key: ik_complete_0123456789\r\n",
            b"",
        ),
    );
    (s, b)
}

/// Polls until the session leaves `completing`.
fn settled(h: &Arc<ClaimHost>, token: &str, id: &str) -> serde_json::Value {
    for _ in 0..500 {
        let (s, b) = get(h, token, id);
        assert_eq!(s, 200, "{b}");
        let v = json(&b);
        if v["state"] != "completing" {
            return v;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("verification did not settle");
}

/// Reserves, uploads in two chunks and completes `artifact`; returns the settled session.
fn upload(
    h: &Arc<ClaimHost>,
    token: &str,
    key: &str,
    reservation: &[u8],
    artifact: &[u8],
) -> serde_json::Value {
    let (s, b) = reserve(h, token, key, reservation);
    assert_eq!(s, 201, "{b}");
    let id = json(&b)["upload_id"].as_str().unwrap().to_owned();
    let half = artifact.len() / 2;
    assert_eq!(put(h, token, &id, 0, &artifact[..half], None).0, 200);
    let (s, b) = put(h, token, &id, half, &artifact[half..], None);
    assert_eq!(s, 200, "{b}");
    assert_eq!(
        json(&b)["received"],
        serde_json::json!([{"start": 0, "end": artifact.len()}])
    );
    let (s, b) = complete(h, token, &id);
    assert_eq!(s, 202, "{b}");
    settled(h, token, &id)
}

fn staged(d: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(d.join("packages/staged"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn uploads_need_an_unrestricted_node_admin() {
    let d = tmp("authz");
    let h = host(&d.0, card_facts());
    let (restricted, admin) = tokens(&h);
    let artifact = fixture("valid-signed-fixture.nvx");
    let body = reservation("core", "0.3.0", SIGNED_DIGEST, artifact.len());
    // DENY: no session is the §3.8 401; the claim's restricted host-maintenance session is AUZ_DENIED (XO Q5)
    let (s, _, b) = ask(
        &h,
        request(
            "POST",
            UPLOADS_PATH,
            None,
            "idempotency-key: ik_authz_0123456789\r\n",
            &body,
        ),
    );
    assert_eq!((s, detail(&b)), (401, "AUZ_TOKEN_INVALID".to_owned()));
    let (s, b) = reserve(&h, &restricted, "ik_authz_0123456789", &body);
    assert_eq!((s, detail(&b)), (403, "AUZ_DENIED".to_owned()));
    // ALLOW: the same reservation with the administrator's unrestricted session
    let (s, b) = reserve(&h, &admin, "ik_authz_0123456789", &body);
    assert_eq!(s, 201, "{b}");
    let v = json(&b);
    let id = v["upload_id"].as_str().unwrap().to_owned();
    assert!(id.starts_with("pu_"), "{id}");
    assert_eq!(v["state"], "open");
    assert_eq!(v["max_chunk_bytes"], MAX_CHUNK_BYTES);
    // DENY again on the session itself: the restricted session cannot read it either
    let (s, _, b) = ask(
        &h,
        request(
            "GET",
            &format!("{UPLOADS_PATH}/{id}"),
            Some(&restricted),
            "",
            b"",
        ),
    );
    assert_eq!((s, detail(&b)), (403, "AUZ_DENIED".to_owned()));
    assert_eq!(get(&h, &admin, &id).0, 200);
}

/// The fixture key is trusted only through a fixture-class policy, which only a `bed-probe-root` build honours.
#[cfg(feature = "bed-probe-root")]
#[test]
fn a_signed_artifact_is_verified_and_staged_inert() {
    let d = tmp("signed");
    let h = host(&d.0, card_facts());
    let (_, admin) = tokens(&h);
    let artifact = fixture("valid-signed-fixture.nvx");
    let v = upload(
        &h,
        &admin,
        "ik_signed_0123456789",
        &reservation("core", "0.3.0", SIGNED_DIGEST, artifact.len()),
        &artifact,
    );
    assert_eq!(v["state"], "verified", "{v}");
    assert_eq!(v["verification"]["artifact_digest"], SIGNED_DIGEST);
    assert_eq!(v["verification"]["signature_status"], "verified");
    assert_eq!(v["verification"]["provenance_status"], "verified");
    // the tree is staged under its digest, inert; the upload's bytes are gone
    assert_eq!(staged(&d.0), vec![SIGNED_DIGEST.to_owned()]);
    let tree = d.0.join("packages/staged").join(SIGNED_DIGEST);
    assert!(tree.join("bin/nv-stxctl-fixture").is_file());
    assert_eq!(
        fs::read_dir(d.0.join("packages/uploads")).unwrap().count(),
        0
    );
}

/// Steps 4 and 1 run only after trust is admitted, so this needs the fixture policy: a `bed-probe-root` build.
#[cfg(feature = "bed-probe-root")]
#[test]
fn refused_artifacts_stage_nothing() {
    let d = tmp("refused");
    let h = host(&d.0, card_facts());
    let (_, admin) = tokens(&h);
    // DENY: no release envelope (step 10), a digest other than the reservation's (step 4), a manifest other than the
    // reserved release (step 1)
    let unsigned = fixture("unsigned-production.nvx");
    let v = upload(
        &h,
        &admin,
        "ik_unsigned_012345678",
        &reservation("core", "0.3.0", SIGNED_DIGEST, unsigned.len()),
        &unsigned,
    );
    assert_eq!(
        (
            v["state"].as_str(),
            v["failure"]["code"].as_str(),
            v["failure"]["step"].as_u64()
        ),
        (Some("failed"), Some("DEP_SIGNATURE_REQUIRED"), Some(10)),
        "{v}"
    );
    let signed = fixture("valid-signed-fixture.nvx");
    let v = upload(
        &h,
        &admin,
        "ik_digest_0123456789",
        &reservation("core", "0.3.0", GENERIC_DIGEST, signed.len()),
        &signed,
    );
    assert_eq!(
        (v["failure"]["code"].as_str(), v["failure"]["step"].as_u64()),
        (Some("DEP_ARTIFACT_DIGEST_MISMATCH"), Some(4)),
        "{v}"
    );
    let v = upload(
        &h,
        &admin,
        "ik_unbound_012345678",
        &reservation("core", "9.9.9", SIGNED_DIGEST, signed.len()),
        &signed,
    );
    assert_eq!(
        (v["failure"]["code"].as_str(), v["failure"]["step"].as_u64()),
        (Some("DEP_UPLOAD_UNBOUND"), Some(1)),
        "{v}"
    );
    let v = upload(
        &h,
        &admin,
        "ik_kind_01234567890",
        &reservation("plugin", "0.3.0", SIGNED_DIGEST, signed.len()),
        &signed,
    );
    assert_eq!(v["failure"]["code"], "DEP_UPLOAD_UNBOUND", "{v}");
    assert!(staged(&d.0).is_empty(), "{:?}", staged(&d.0));
    // ALLOW: the same signed bytes under the right reservation are staged
    let v = upload(
        &h,
        &admin,
        "ik_right_0123456789",
        &reservation("core", "0.3.0", SIGNED_DIGEST, signed.len()),
        &signed,
    );
    assert_eq!(v["state"], "verified", "{v}");
    assert_eq!(staged(&d.0), vec![SIGNED_DIGEST.to_owned()]);
}

/// SEAM-19 INV-DEP-52 (review HIGH): no card accepts a fixture policy. DENY: a default (release-shaped) build given
/// `policy-fixture.json` drops it, so the fixture-signed artifact is refused at step 10 `DEP_SIGNATURE_REQUIRED` and
/// nothing is staged; ALLOW: a `bed-probe-root` build honours it from its state root and stages the artifact. A
/// tampered release statement is refused at step 10 in both builds.
#[test]
fn a_fixture_policy_is_honoured_only_in_a_bed_build() {
    let d = tmp("fixture-policy");
    let h = host(&d.0, card_facts());
    let (_, admin) = tokens(&h);
    let signed = fixture("valid-signed-fixture.nvx");
    let v = upload(
        &h,
        &admin,
        "ik_fixture_policy_01",
        &reservation("core", "0.3.0", SIGNED_DIGEST, signed.len()),
        &signed,
    );
    if cfg!(feature = "bed-probe-root") {
        assert_eq!(v["state"], "verified", "{v}");
        assert_eq!(staged(&d.0), vec![SIGNED_DIGEST.to_owned()]);
    } else {
        assert_eq!(
            (
                v["state"].as_str(),
                v["failure"]["code"].as_str(),
                v["failure"]["step"].as_u64()
            ),
            (Some("failed"), Some("DEP_SIGNATURE_REQUIRED"), Some(10)),
            "{v}"
        );
        assert!(staged(&d.0).is_empty(), "{:?}", staged(&d.0));
    }
    let tampered = fixture("tampered-release-statement.nvx");
    let v = upload(
        &h,
        &admin,
        "ik_fixture_tampered1",
        &reservation("core", "0.3.0", SIGNED_DIGEST, tampered.len()),
        &tampered,
    );
    let want = if cfg!(feature = "bed-probe-root") {
        "DEP_SIGNER_NOT_TRUSTED"
    } else {
        "DEP_SIGNATURE_REQUIRED"
    };
    assert_eq!(
        (
            v["state"].as_str(),
            v["failure"]["code"].as_str(),
            v["failure"]["step"].as_u64()
        ),
        (Some("failed"), Some(want), Some(10)),
        "{v}"
    );
    // the tampered bytes staged nothing (the signed artifact's tree is the only entry in a bed build)
    let n = usize::from(cfg!(feature = "bed-probe-root"));
    assert_eq!(staged(&d.0).len(), n, "{:?}", staged(&d.0));
}

#[test]
fn chunks_are_bounded_checked_and_idempotent() {
    let d = tmp("chunks");
    let h = host(&d.0, card_facts());
    let (_, admin) = tokens(&h);
    let artifact = fixture("valid-signed-fixture.nvx");
    let body = reservation("core", "0.3.0", SIGNED_DIGEST, artifact.len());
    let (s, b) = reserve(&h, &admin, "ik_chunks_0123456789", &body);
    assert_eq!(s, 201, "{b}");
    let id = json(&b)["upload_id"].as_str().unwrap().to_owned();
    // the same key and body replay the session; another body under that key is a conflict
    let (s, b) = reserve(&h, &admin, "ik_chunks_0123456789", &body);
    assert_eq!(
        (s, json(&b)["upload_id"].as_str()),
        (201, Some(id.as_str()))
    );
    let other = reservation("core", "0.3.1", SIGNED_DIGEST, artifact.len());
    assert_eq!(
        detail(&reserve(&h, &admin, "ik_chunks_0123456789", &other).1),
        "ERR_IDEMPOTENCY_KEY_REUSED"
    );
    // a debug tool needs development mode; a missing key is refused
    let dbg = reservation("debug-tool", "0.3.0", SIGNED_DIGEST, 10);
    assert_eq!(
        detail(&reserve(&h, &admin, "ik_debug_0123456789", &dbg).1),
        "MGT_DEV_MODE_REQUIRED"
    );
    let (s, _, b) = ask(&h, request("POST", UPLOADS_PATH, Some(&admin), "", &body));
    assert_eq!(
        (s, detail(&b)),
        (400, "ERR_IDEMPOTENCY_KEY_REQUIRED".to_owned())
    );
    // a wrong chunk digest records nothing
    let (s, b) = put(&h, &admin, &id, 0, &artifact[..100], Some("00".repeat(32)));
    assert_eq!((s, detail(&b)), (422, "MGT_FIELD_INVALID".to_owned()));
    assert_eq!(
        json(&get(&h, &admin, &id).1)["received"],
        serde_json::json!([])
    );
    // a chunk past total_size, a non-canonical offset
    let len = artifact.len();
    assert_eq!(
        put(&h, &admin, &id, len - 10, &artifact[..100], None).0,
        422
    );
    let (s, _, _) = ask(
        &h,
        request(
            "PUT",
            &format!("{UPLOADS_PATH}/{id}/chunks/007"),
            Some(&admin),
            &format!("{CHUNK_SHA256_HEADER}: {}\r\n", hex(&sha256(b"x"))),
            b"x",
        ),
    );
    assert_eq!(s, 422);
    // ALLOW: a chunk, then the same bytes again (200, idempotent); DENY: different bytes over them (409)
    assert_eq!(put(&h, &admin, &id, 0, &artifact[..200], None).0, 200);
    assert_eq!(put(&h, &admin, &id, 100, &artifact[100..200], None).0, 200);
    let mut changed = artifact[100..200].to_vec();
    changed[0] ^= 1;
    let (s, b) = put(&h, &admin, &id, 100, &changed, None);
    assert_eq!(
        (s, detail(&b)),
        (409, "MGT_UPLOAD_RANGE_CONFLICT".to_owned())
    );
    // complete needs every byte
    let (s, b) = complete(&h, &admin, &id);
    assert_eq!(
        (s, detail(&b)),
        (409, "MGT_UPLOAD_RANGE_CONFLICT".to_owned())
    );
    assert!(staged(&d.0).is_empty());
    // an oversized chunk is refused before its body is read
    let big = vec![0u8; MAX_CHUNK_LEN + 1];
    assert_eq!(put(&h, &admin, &id, 0, &big, None).0, 413);
    // abort reclaims the session; it is then the concealed 404
    let (s, _, _) = ask(
        &h,
        request(
            "DELETE",
            &format!("{UPLOADS_PATH}/{id}"),
            Some(&admin),
            "",
            b"",
        ),
    );
    assert_eq!(s, 204);
    let (s, b) = get(&h, &admin, &id);
    assert_eq!((s, detail(&b)), (404, "not_found".to_owned()));
    assert_eq!(
        fs::read_dir(d.0.join("packages/uploads")).unwrap().count(),
        0
    );
}

#[test]
fn the_staging_sink_bounds_what_an_unverified_manifest_declares() {
    // review H1: files reach the sink before the signature is checked, so the sink bounds them itself
    let d = tmp("sink");
    let mut s = DirSink::new(d.0.clone(), 100, 0);
    // ALLOW: files within the budget, each receiving exactly its declared size
    s.begin_file("bin/a", 60).unwrap();
    s.write(&[1u8; 60]).unwrap();
    // DENY: one byte more than declared
    assert_eq!(
        s.write(&[1u8]).unwrap_err().kind(),
        io::ErrorKind::StorageFull
    );
    s.end_file().unwrap();
    s.begin_file("share/b", 40).unwrap();
    s.write(&[2u8; 40]).unwrap();
    s.end_file().unwrap();
    assert_eq!(fs::read(d.0.join("bin/a")).unwrap().len(), 60);
    // DENY: a declared size past the budget, before anything is written; paths outside the directory
    let e = s.begin_file("share/c", 1).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::StorageFull);
    assert!(!d.0.join("share/c").exists());
    let mut s = DirSink::new(d.0.clone(), u64::MAX, 0);
    for bad in ["../x", "/etc/x", "a//b", "./a", ""] {
        assert_eq!(
            s.begin_file(bad, 1).unwrap_err().kind(),
            io::ErrorKind::InvalidInput,
            "{bad}"
        );
    }
    // DENY: a file that would leave the filesystem below the floor (here, more than any disk holds)
    let mut s = DirSink::new(d.0.clone(), u64::MAX, u64::MAX / 2);
    assert_eq!(
        s.begin_file("big", 1).unwrap_err().kind(),
        io::ErrorKind::StorageFull
    );
    assert!(!d.0.join("big").exists());
}

#[test]
fn step_6_admits_the_binary_abi_and_refuses_another() {
    // generic-x86-64-valid declares abi.mgmt_api 1.0. ALLOW: the agent's own ABI set (MGMT_API_ABI) passes step 6,
    // so in production it is refused only later, at step 10 (no release signature); DENY: a node implementing only
    // mgmt_api 2.0 refuses it at step 6
    assert_eq!(verify_generic(&generic_facts(), dev()), None);
    assert_eq!(
        verify_generic(&generic_facts(), AdmissionMode::Production),
        Some(("DEP_SIGNATURE_REQUIRED", 10))
    );
    let mut other = generic_facts();
    other.installed_abis = [("mgmt_api".to_owned(), vec!["2.0".to_owned()])]
        .into_iter()
        .collect();
    assert_eq!(
        verify_generic(&other, dev()),
        Some(("DEP_ABI_INCOMPATIBLE", 6))
    );
}

#[test]
fn step_5_checks_the_probed_cpu_features() {
    // generic-x86-64-valid requires sse4.2. ALLOW: the features the probe normalises from b1's recorded cpuinfo
    // (`sse4_2` → `sse4.2`) pass step 5, so in production it is refused only later, at step 10; DENY: the same
    // cpuinfo without `sse4_2` refuses it at step 5 DEP_TARGET_MISMATCH
    let b1 = include_str!("../../../tests/data/cpuinfo-b1-c7i-2cpu.txt");
    let probed = |cpuinfo: &str| PlatformFacts {
        cpu_features: normalise_cpu_features(cpuinfo, CpuArch::X86_64),
        ..generic_facts()
    };
    assert_eq!(verify_generic(&probed(b1), dev()), None);
    assert_eq!(
        verify_generic(&probed(b1), AdmissionMode::Production),
        Some(("DEP_SIGNATURE_REQUIRED", 10))
    );
    let without = b1.replace(" sse4_2 ", " ");
    assert_ne!(without, b1);
    let facts = probed(&without);
    assert!(facts.cpu_features.iter().any(|f| f == "avx2"));
    assert!(!facts.cpu_features.iter().any(|f| f == "sse4.2"));
    assert_eq!(
        verify_generic(&facts, dev()),
        Some(("DEP_TARGET_MISMATCH", 5))
    );
}

fn dev() -> AdmissionMode {
    AdmissionMode::Development {
        epoch: std::num::NonZeroU64::new(1).unwrap(),
    }
}

/// generic-x86-64-valid through `verify_stream` on `facts` under the fixture trust policy: `None` if accepted, else
/// the refusal's code and step.
fn verify_generic(facts: &PlatformFacts, mode: AdmissionMode) -> Option<(&'static str, u8)> {
    let artifact = fixture("generic-x86-64-valid.nvx");
    let trust = TrustPolicy::from_json(&fixture("policy-fixture.json")).unwrap();
    let p = VerificationPolicy {
        mode,
        trust: Some(&trust),
        platform: facts,
        staging_budget_bytes: STAGING_BUDGET,
        expected_digest: Some(GENERIC_DIGEST.parse().unwrap()),
        now_unix_s: Some(NOW_MS / 1000),
    };
    match verify_stream(
        artifact.as_slice(),
        &p,
        &mut nv_stx_package::verify::DiscardSink,
    ) {
        Ok(_) => None,
        Err(e) => {
            let r = e.rejection().unwrap();
            Some((r.code.as_str(), r.step()))
        }
    }
}
