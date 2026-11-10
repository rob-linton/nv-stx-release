//! WP-D3-29 task 2 slice 2, end to end over loopback TLS: `POST /v1/system/plugin-packages` (nv-stx3's rulings
//! D329f-R1..R10, R5 the SEAM-12 owner's, 8 November 2026). A package server on loopback serves with the console's own
//! `console.api` TLS identity (SAN `localhost`), and each source names the console's anchor, PEM-encoded, as its
//! `ca_file`.
//!
//! - AUTHZ: DENY a read-only administrator and a `must_change` administrator (`AUZ_DENIED`, nothing written, nothing
//!   dialled); ALLOW `console.admin`.
//! - EGRESS (production policy): DENY a source host resolving to 127.0.0.1 and to 10.0.0.1; the package server
//!   accepts nothing and nothing is staged.
//! - END TO END (a console-test policy admitting loopback): a real `.nvx` from nv-stx-package's writer is fetched,
//!   answered 200 `staged`, and the staged `<hex>.nvx` has the answered `stream_sha256`.
//! - REFUSALS: a digest mismatch (part file removed), a `Content-Length` over `max_artifact_bytes`, a 302 (one
//!   connection, never followed), chunked, a `"system"`-trust source and an `oci_registry` source (both
//!   `ERR_FEATURE_DISABLED`, no dial), an unknown source (concealed 404) and a malformed body.
//! - CREDENTIAL AT USE TIME: a group-writable credentials directory refuses with no dial; restored, the server sees
//!   `Authorization: Bearer <line>` and the line is in no answer, audit record or journal byte.
//! - TRUST AT USE TIME: a second hard link to the CA file refuses with no dial.

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_net::egress::{
    EgressOwner, EgressPermit, EgressPolicy, ProductionPolicy, Resolve, ResolvedDestination,
};
use nv_stx_net::error::NetError;
use nv_stx_types::id::PrincipalId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::enroll::{post, val};
use super::{PASSWORD, ask, client, login};
use crate::api::import::{AUDIT_PACKAGE_IMPORTED, PLUGIN_PACKAGES_PATH, STAGING_DIR};
use crate::api::sources::{CREDENTIALS_DIR, PACKAGE_SOURCES_PATH, SOURCES_DIR, TRUST_DIR};
use crate::store::JOURNAL_FILE;
use crate::store::tests::scratch;
use crate::{TLS_CERT_FILE, init, prepare};

const R_PASSWORD: &str = "a different long passphrase";
const CA: &str = "console-anchor.pem";
const CRED: &str = "pkg-cred";
/// The credential's first line (a stand-in, not a secret); it must reach the server and nowhere else.
const BEARER: &str = "standin-bearer-line-7c1e";

/// Admits loopback (the test server) and defers everything else to the production policy.
struct LoopbackForTest;

impl EgressPolicy for LoopbackForTest {
    fn authorize(
        &self,
        owner: &EgressOwner,
        dest: &ResolvedDestination,
    ) -> Result<EgressPermit, NetError> {
        if dest.addr().ip().is_loopback() {
            return Ok(EgressPermit::for_resolved(dest));
        }
        ProductionPolicy.authorize(owner, dest)
    }
}

/// Resolves any name to `ip` at the asked port.
struct To(std::net::IpAddr);

impl Resolve for To {
    fn resolve(&self, _name: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Ok(vec![SocketAddr::new(self.0, port)])
    }
}

/// A request with a bearer and a JSON body.
fn req(method: &str, path: &str, auth: &str, body: &serde_json::Value) -> String {
    let body = body.to_string();
    format!(
        "{method} {path} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {auth}\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn pem(der: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for c in der.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                b64.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                b64.push('=');
            }
        }
    }
    let lines: Vec<&str> = b64
        .as_bytes()
        .chunks(64)
        .map(|l| std::str::from_utf8(l).unwrap())
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

/// `<state>/sources/<sub>/<name>` with `bytes` at `mode`, every walked directory 0700.
fn place(state: &Path, sub: &str, name: &str, bytes: &[u8], mode: u32) {
    let dir = state.join(SOURCES_DIR).join(sub);
    std::fs::create_dir_all(&dir).unwrap();
    for d in [state.to_path_buf(), state.join(SOURCES_DIR), dir.clone()] {
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let f = dir.join(name);
    std::fs::write(&f, bytes).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// An unsigned `dev-local` core artifact from nv-stx-package's writer (#1382's test inputs) and its digest text.
fn artifact() -> (Vec<u8>, String) {
    use nv_stx_package::assemble::{DevPackOptions, DistInputs, dev_package_from_dist};
    use nv_stx_package::{ArtifactWriter, WriterFile, sha256};
    let mut bin = vec![0u8; 64];
    bin[..4].copy_from_slice(b"\x7fELF");
    bin[4] = 2;
    bin[5] = 1;
    bin[6] = 1;
    bin[16..18].copy_from_slice(&2u16.to_le_bytes());
    bin[18..20].copy_from_slice(&183u16.to_le_bytes());
    let rec = serde_json::json!({
        "schema": "nv-stx.workspace.build-record.v1", "artifact": "nv-stxctl", "package": "nv-stxctl",
        "version": "0.1.0", "artifact_class": "card", "profile": "release", "target": "aarch64-unknown-linux-gnu",
        "cpu_baseline": "neon", "features": [],
        "source": {"revision": "0123456789abcdef0123456789abcdef01234567", "dirty": false, "tree_sha256": "11".repeat(32)},
        "lockfile_sha256": "22".repeat(32), "dependency_closure_sha256": "33".repeat(32),
        "toolchain": {"rustc": "rustc 1.98.1 (48a229cea 2026-09-01)", "cargo": "cargo 1.98.1",
                      "host": "aarch64-unknown-linux-gnu", "linker": "cc"},
        "builder": {"image": "test", "network": "offline", "kind": "native-aarch64"}, "native_sdk": null,
        "binary": {"sha256": nv_stx_package::digest::hex(&sha256(&bin)), "size_bytes": bin.len(),
                   "build_id": "44".repeat(20), "elf_machine": "AArch64", "glibc_max": "GLIBC_2.34",
                   "needed": ["libc.so.6", "libgcc_s.so.1"]},
        "debug": {"path": format!(".build-id/44/{}.debug", "44".repeat(19)), "sha256": "55".repeat(32)},
        "sbom": {"sha256": "66".repeat(32)}, "unsafe_inventory": {"sha256": "77".repeat(32)},
        "checks": {"elf": "pass"}
    });
    let rec = serde_json::to_vec(&rec).unwrap();
    let (sbom, inv) = (
        b"{\"bomFormat\":\"CycloneDX\"}".to_vec(),
        b"{\"blocks\":[]}".to_vec(),
    );
    let o = DevPackOptions {
        artifact_kind: "core".into(),
        execution_class: "core".into(),
        entry_kind: "tool".into(),
        kernel_min: "6.8".into(),
        memory_bytes: 64 << 20,
        cpu_milli: 100,
        security_version: 0,
        license_spdx: "LicenseRef-nv-stx-development".into(),
        force_development_only: false,
    };
    let d = DistInputs {
        artifact: "nv-stxctl",
        binary: &bin,
        build_record: &rec,
        sbom: &sbom,
        unsafe_inventory: &inv,
    };
    let p = dev_package_from_dist(&d, &o).unwrap();
    let files: Vec<WriterFile<'_>> = p
        .files
        .iter()
        .map(|(path, mode, b)| WriterFile {
            path: path.clone(),
            mode: *mode,
            source: b,
        })
        .collect();
    let w = ArtifactWriter::new(p.manifest, files).unwrap();
    let mut out = Vec::new();
    w.write_to(&mut out, &[]).unwrap();
    (out, w.artifact_digest().to_string())
}

/// The loopback package server: its port, how many connections it accepted, the heads it read, and the answer it
/// gives next.
struct Pkg {
    port: u16,
    accepts: Arc<AtomicUsize>,
    heads: Arc<Mutex<Vec<String>>>,
    next: Arc<Mutex<Vec<u8>>>,
}

async fn pkg_server(cfg: Arc<rustls::ServerConfig>) -> Pkg {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let (accepts, heads, next) = (
        Arc::new(AtomicUsize::new(0)),
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
    );
    let (a, h, n) = (Arc::clone(&accepts), Arc::clone(&heads), Arc::clone(&next));
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = l.accept().await else {
                return;
            };
            a.fetch_add(1, Ordering::SeqCst);
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&cfg));
            let (h, n) = (Arc::clone(&h), Arc::clone(&n));
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if tls.read(&mut b).await.unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(b[0]);
                }
                h.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&head).into_owned());
                let resp = n.lock().unwrap().clone();
                let _ = tls.write_all(&resp).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    Pkg {
        port,
        accepts,
        heads,
        next,
    }
}

fn ok_response(body: &[u8]) -> Vec<u8> {
    let mut r = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    r.extend_from_slice(body);
    r
}

/// The `*.nvx` and `*.part` files in staging.
fn staged(d: &Path) -> (Vec<String>, usize) {
    let dir = d.join(SOURCES_DIR).join(STAGING_DIR);
    let names: Vec<String> = std::fs::read_dir(&dir)
        .map(|r| {
            r.flatten()
                .filter_map(|e| e.file_name().to_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let parts = names.iter().filter(|n| n.ends_with(".part")).count();
    (
        names.into_iter().filter(|n| n.ends_with(".nvx")).collect(),
        parts,
    )
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// A console on `d` with `policy` and `resolver`, behind loopback TLS: its API address, the console, its TLS config
/// and the token of `root-admin`.
macro_rules! serve {
    ($d:expr, $policy:expr, $resolver:expr, $console:ident, $cfg:ident, $ask:ident, $admin:ident) => {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (console, $cfg) = prepare($d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let $console = Arc::new(
            Arc::try_unwrap(console)
                .unwrap()
                .with_egress($policy, $resolver),
        );
        let _server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(Arc::clone(&$cfg)),
            Arc::clone(&$console),
        ));
        let c = client(
            &std::fs::read($d.join(TLS_CERT_FILE)).unwrap(),
            &[&rustls::version::TLS13],
        );
        let $ask = move |r: String| {
            let c = c.clone();
            async move { ask(&c, addr, r).await.unwrap() }
        };
        let (_, body) = $ask(login("root-admin", PASSWORD)).await;
        let $admin = val(&body)["access_token"].as_str().unwrap().to_owned();
    };
}

fn source(port: u16) -> serde_json::Value {
    serde_json::json!({
        "kind": "https_directory",
        "base_url": format!("https://localhost:{port}/pkgs/"),
        "allowed_hosts": ["localhost"],
        "tls_trust": {"ca_file": CA},
    })
}

fn import_body(po: &str, digest: &str) -> serde_json::Value {
    serde_json::json!({"source_id": po, "reference": "core-0.1.0.nvx", "expected_artifact_digest": digest})
}

#[test]
#[allow(clippy::too_many_lines)]
fn an_import_is_admin_only_fetches_through_egress_stages_by_digest_and_refuses_off_policy() {
    let d = scratch("import");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    place(
        &d,
        CREDENTIALS_DIR,
        CRED,
        format!("  {BEARER}  \nsecond line\n").as_bytes(),
        0o600,
    );
    let (nvx, digest) = artifact();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let loopback = std::net::IpAddr::from([127, 0, 0, 1]);
        serve!(&d, Arc::new(LoopbackForTest), Arc::new(To(loopback)), console, cfg, ask, admin);
        // the console's anchor exists once `prepare` has run; it is the sources' CA file
        let anchor = std::fs::read(d.join(TLS_CERT_FILE)).unwrap();
        place(&d, TRUST_DIR, CA, pem(&anchor).as_bytes(), 0o644);
        let pkg = pkg_server(Arc::clone(&cfg)).await;
        let accepts = || pkg.accepts.load(Ordering::SeqCst);
        let audits = || {
            console
                .store()
                .read(|e| {
                    e.audit
                        .iter()
                        .filter(|r| r.kind == AUDIT_PACKAGE_IMPORTED)
                        .map(|r| r.outcome.clone())
                        .collect::<Vec<_>>()
                })
                .unwrap()
        };
        let create = |doc: serde_json::Value| {
            let ask = ask.clone();
            let admin = admin.clone();
            async move {
                let (st, body) = ask(req("POST", PACKAGE_SOURCES_PATH, &admin, &doc)).await;
                assert_eq!(st, 201, "{body}");
                val(&body)["id"].as_str().unwrap().to_owned()
            }
        };
        let po = create(source(pkg.port)).await;
        let detail = |b: &str| val(b)["detail_code"].as_str().unwrap_or("").to_owned();

        // AUTHZ DENY: read-only, and console.admin under must_change; nothing dialled, staged or audited
        let mut denied = Vec::new();
        for (login_name, role) in [("r-reader", "console.read-only"), ("m-admin", "console.admin")] {
            let (st, body) = ask(post(
                "/v1/system/console-administrators",
                Some(&admin),
                &serde_json::json!({"login": login_name, "password": R_PASSWORD, "role": role}),
            ))
            .await;
            assert_eq!(st, 201, "{body}");
            let id = PrincipalId::parse_text(val(&body)["principal_id"].as_str().unwrap()).unwrap();
            console.store().set_must_change(id, false).unwrap();
            let (_, body) = ask(login(login_name, R_PASSWORD)).await;
            denied.push((id, val(&body)["access_token"].as_str().unwrap().to_owned()));
        }
        console.store().set_must_change(denied[1].0, true).unwrap();
        *pkg.next.lock().unwrap() = ok_response(&nvx);
        for (_, tok) in &denied {
            let (st, body) = ask(req("POST", PLUGIN_PACKAGES_PATH, tok, &import_body(&po, &digest))).await;
            assert_eq!((st, detail(&body)), (403, "AUZ_DENIED".to_owned()), "{body}");
        }
        assert_eq!(accepts(), 0, "AUTHZ: nothing dialled");
        assert!(audits().is_empty() && staged(&d).0.is_empty());

        // ALLOW, end to end: 200 staged, the staged file carries the answered stream_sha256
        let (st, body) = ask(req("POST", PLUGIN_PACKAGES_PATH, &admin, &import_body(&po, &digest))).await;
        assert_eq!(st, 200, "{body}");
        let v = val(&body);
        assert_eq!(
            (v["state"].as_str(), v["artifact_digest"].as_str(), v["size"].as_u64(), v["source_id"].as_str()),
            (Some("staged"), Some(digest.as_str()), Some(u64::try_from(nvx.len()).unwrap()), Some(po.as_str()))
        );
        let hex = digest.trim_start_matches("sha256:");
        let file = d.join(SOURCES_DIR).join(STAGING_DIR).join(format!("{hex}.nvx"));
        let bytes = std::fs::read(&file).unwrap();
        assert_eq!(bytes, nvx);
        assert_eq!(
            v["stream_sha256"].as_str().unwrap(),
            nv_stx_package::digest::hex(&nv_stx_package::sha256(&bytes))
        );
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(d.join(SOURCES_DIR).join(STAGING_DIR))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(accepts(), 1);
        assert_eq!(audits(), vec![format!("staged:{digest}")]);
        std::fs::remove_file(&file).unwrap();

        // DENY: a digest mismatch; the part file is removed and nothing is staged
        let other = format!("sha256:{}", "ab".repeat(32));
        let (st, body) = ask(req("POST", PLUGIN_PACKAGES_PATH, &admin, &import_body(&po, &other))).await;
        assert_eq!(detail(&body), "DEP_ARTIFACT_DIGEST_MISMATCH", "{st} {body}");
        assert_eq!(staged(&d), (Vec::new(), 0));

        // DENY: a 302 is refused and never followed (one connection only)
        let before = accepts();
        *pkg.next.lock().unwrap() =
            format!("HTTP/1.1 302 Found\r\nLocation: https://localhost:{}/x\r\nContent-Length: 0\r\n\r\n", pkg.port)
                .into_bytes();
        let (st, body) = ask(req("POST", PLUGIN_PACKAGES_PATH, &admin, &import_body(&po, &digest))).await;
        assert_eq!((st, detail(&body)), (403, "CON_IMPORT_SOURCE_POLICY".to_owned()), "{body}");
        assert_eq!(accepts(), before + 1, "the redirect was not followed");

        // DENY: chunked
        *pkg.next.lock().unwrap() =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_vec();
        let (_, body) = ask(req("POST", PLUGIN_PACKAGES_PATH, &admin, &import_body(&po, &digest))).await;
        assert_eq!(detail(&body), "CON_IMPORT_SOURCE_POLICY", "{body}");

        // DENY: Content-Length over the source's max_artifact_bytes, before the body is read
        let mut small = source(pkg.port);
        small["max_artifact_bytes"] = serde_json::json!(100);
        let small = create(small).await;
        *pkg.next.lock().unwrap() =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", nvx.len()).into_bytes();
        let (_, body) = ask(req("POST", PLUGIN_PACKAGES_PATH, &admin, &import_body(&small, &digest))).await;
        assert_eq!(detail(&body), "CON_IMPORT_SOURCE_POLICY", "{body}");
        assert_eq!(staged(&d), (Vec::new(), 0));
        *pkg.next.lock().unwrap() = ok_response(&nvx);

        // DENY with no dial: a "system"-trust source and an oci_registry source are ERR_FEATURE_DISABLED
        let mut system = source(pkg.port);
        system.as_object_mut().unwrap().remove("tls_trust");
        let system = create(system).await;
        let mut oci = source(pkg.port);
        oci["kind"] = serde_json::json!("oci_registry");
        let oci = create(oci).await;
        let before = accepts();
        for p in [&system, &oci] {
            let (st, body) = ask(req("POST", PLUGIN_PACKAGES_PATH, &admin, &import_body(p, &digest))).await;
            assert_eq!(detail(&body), "ERR_FEATURE_DISABLED", "{st} {body}");
        }
        // an unknown source is the concealed 404; a malformed body ERR_MALFORMED_MESSAGE
        let unknown = "po_00000000000000000000000001";
        let (st, body) = ask(req("POST", PLUGIN_PACKAGES_PATH, &admin, &import_body(unknown, &digest))).await;
        assert_eq!(st, 404, "{body}");
        for bad in [
            serde_json::json!({"source_id": po, "reference": "../x", "expected_artifact_digest": digest}),
            serde_json::json!({"source_id": po, "reference": "a.nvx", "expected_artifact_digest": "sha256:AB"}),
            serde_json::json!({"source_id": po, "reference": "a.nvx", "expected_artifact_digest": digest, "url": "x"}),
        ] {
            let (st, body) = ask(req("POST", PLUGIN_PACKAGES_PATH, &admin, &bad)).await;
            assert_eq!((st, detail(&body)), (400, "ERR_MALFORMED_MESSAGE".to_owned()), "{body}");
        }
        assert_eq!(accepts(), before, "no dial for any of these");

        // CREDENTIAL AT USE TIME: a group-writable credentials directory refuses with no dial
        let mut with_cred = source(pkg.port);
        with_cred["credential_ref"] = serde_json::json!({"file": CRED});
        let with_cred = create(with_cred).await;
        let creds = d.join(SOURCES_DIR).join(CREDENTIALS_DIR);
        std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o770)).unwrap();
        let before = accepts();
        let (_, body) = ask(req("POST", PLUGIN_PACKAGES_PATH, &admin, &import_body(&with_cred, &digest))).await;
        assert_eq!(detail(&body), "CON_IMPORT_SOURCE_POLICY", "{body}");
        assert_eq!(accepts(), before, "a refused walk dials nothing");
        // restored: the server sees the bearer line, and the answer does not carry it
        std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (st, body) = ask(req("POST", PLUGIN_PACKAGES_PATH, &admin, &import_body(&with_cred, &digest))).await;
        assert_eq!(st, 200, "{body}");
        assert!(!body.contains(BEARER));
        let last = pkg.heads.lock().unwrap().last().cloned().unwrap();
        assert!(last.contains(&format!("\r\nAuthorization: Bearer {BEARER}\r\n")), "{last}");
        assert!(last.starts_with("GET /pkgs/core-0.1.0.nvx HTTP/1.1\r\n"), "{last}");
        std::fs::remove_file(d.join(SOURCES_DIR).join(STAGING_DIR).join(format!("{hex}.nvx"))).unwrap();

        // TRUST AT USE TIME: a second hard link to the CA file refuses with no dial
        let trust = d.join(SOURCES_DIR).join(TRUST_DIR);
        std::fs::hard_link(trust.join(CA), trust.join("second-link")).unwrap();
        let before = accepts();
        let (_, body) = ask(req("POST", PLUGIN_PACKAGES_PATH, &admin, &import_body(&po, &digest))).await;
        assert_eq!(detail(&body), "CON_IMPORT_SOURCE_POLICY", "{body}");
        assert_eq!(accepts(), before);
        std::fs::remove_file(trust.join("second-link")).unwrap();

        // the audit trail: one record per request that reached the dial step, never the credential
        let trail = audits();
        assert_eq!(trail.first(), Some(&format!("staged:{digest}")));
        assert!(trail.contains(&"failed:DEP_ARTIFACT_DIGEST_MISMATCH".to_owned()), "{trail:?}");
        assert_eq!(trail.iter().filter(|o| o.starts_with("staged:")).count(), 2, "{trail:?}");
        assert_eq!(trail.len(), 6, "{trail:?}");
        let journal = std::fs::read(d.join(JOURNAL_FILE)).unwrap();
        assert!(!contains(&journal, BEARER.as_bytes()));
        assert!(trail.iter().all(|o| !o.contains(BEARER)));
    });
    let _ = std::fs::remove_dir_all(&d);
}

/// EGRESS under the production policy: a source host resolving to loopback or to RFC 1918 space is refused; the package
/// server accepts nothing and nothing is staged.
#[test]
fn the_production_policy_refuses_a_source_resolving_to_loopback_or_private_space() {
    for ip in [[127, 0, 0, 1], [10, 0, 0, 1]] {
        let d = scratch("import-deny");
        init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
        let (nvx, digest) = artifact();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let to = Arc::new(To(std::net::IpAddr::from(ip)));
            serve!(&d, Arc::new(ProductionPolicy), to, console, cfg, ask, admin);
            let anchor = std::fs::read(d.join(TLS_CERT_FILE)).unwrap();
            place(&d, TRUST_DIR, CA, pem(&anchor).as_bytes(), 0o644);
            let pkg = pkg_server(Arc::clone(&cfg)).await;
            *pkg.next.lock().unwrap() = ok_response(&nvx);
            let (st, body) =
                ask(req("POST", PACKAGE_SOURCES_PATH, &admin, &source(pkg.port))).await;
            assert_eq!(st, 201, "{body}");
            let po = val(&body)["id"].as_str().unwrap().to_owned();
            let (st, body) = ask(req(
                "POST",
                PLUGIN_PACKAGES_PATH,
                &admin,
                &import_body(&po, &digest),
            ))
            .await;
            assert_eq!(
                (st, val(&body)["detail_code"].as_str()),
                (403, Some("CON_IMPORT_SOURCE_POLICY")),
                "{ip:?}: {body}"
            );
            assert_eq!(
                pkg.accepts.load(Ordering::SeqCst),
                0,
                "{ip:?}: never dialled"
            );
            assert_eq!(staged(&d), (Vec::new(), 0));
            let _ = console;
        });
        let _ = std::fs::remove_dir_all(&d);
    }
}
