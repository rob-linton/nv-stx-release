//! The bed seed tool (`examples/bed-seed-credential`), both halves, without a metadata store (the XO's Q1 (b) ruling:
//! C2 tool side, C5; SEAM-03 0.21 OD-MD-29). Its real-TiKV half is scenario S10 of `tikv-pd-fit`.
//!
//! The "before any connection" claims are proven with a TCP listener standing in for PD that counts connections: a
//! refusal leaves it at 0, and a seed that passes every gate connects to it (and then fails, since the stub is not PD).
//!
//! The tool judges its private files only by this process's own uid view (the bed source exposes no other; SEAM-13
//! INV-ID-14, R1-T6 of the B1 review of #577), so these tests need a harness whose uid is mapped: in a user namespace
//! that does not map it, every file is refused for ownership, by design. The unmapped refusal itself is proven by
//! `b1_an_unmapped_seed_refuses_its_files_before_any_connection`, in a child `unshare -U` makes.
// the B1 test reports on stderr which arm ran, and NO DATA when it cannot run here; its unshare -U child speaks to
// the parent through stderr too
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr
)]

#[allow(dead_code)]
#[path = "../examples/tikv-pd-fit/pki.rs"]
mod pki;
#[allow(dead_code)]
#[path = "../examples/bed-seed-credential/seed.rs"]
mod seed;
mod support;

use nv_stx_cp_019_tikv_metadata::bed_source;
use nv_stx_metadata::authority::{NamespaceKey, PolicyStripeKey, StripeScope};
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{NamespaceId, PrincipalId, TenantId};

use std::ffi::OsString;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use nv_stx_cp_019_tikv_metadata::lb_adapter::{
    AdapterPorts, LbAdapter, PolicySnapshot, PolicyStateStore,
};
use nv_stx_identity::names::{LeafUsage, VerifiedLeaf, svc_uri_of};
use nv_stx_metadata::authority::MdError;
use nv_stx_metadata::lb_adapter::{CredentialAnswer, LookupCredential, MembershipFact, wire};
use nv_stx_types::generation::EndpointGeneration;
use nv_stx_types::id::{ClusterId, EndpointId, NodeId};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};
use nv_stx_types::{ServiceInstanceRef, ServiceRole};
use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::UnixTime;

/// A private 0700 directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("nvstx-bed-seed-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(p)
    }
    fn file(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, bytes).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dn(cn: &str) -> DistinguishedName {
    let mut d = DistinguishedName::new();
    d.push(DnType::CommonName, cn);
    d
}

/// A meta-issuing CA and one client leaf of `domain` (SEAM-13 §3.12 URI 1, role `storage/q/cp-019.t1`), as PEM
/// files `ca.pem`, `cert.pem`, `key.pem` in `d`.
fn pki_files(d: &Dir, domain: &str) -> (PathBuf, PathBuf, PathBuf) {
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p = CertificateParams::default();
    p.distinguished_name = dn("meta-issuing-test");
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = CertifiedIssuer::self_signed(p, ca_key).unwrap();
    let uri = format!(
        "nvstx://{domain}/{}/node/{}/role/storage/q/cp-019.t1",
        ClusterId::from_bytes([0x31; 16]).unwrap().to_text(),
        NodeId::from_bytes([0x42; 16]).unwrap().to_text()
    );
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut l = CertificateParams::default();
    l.distinguished_name = dn("storage/q/cp-019.t1");
    l.subject_alt_names = vec![SanType::URI(Ia5String::try_from(uri).unwrap())];
    l.is_ca = IsCa::ExplicitNoCa;
    l.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    l.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    l.use_authority_key_identifier_extension = true;
    let i: &Issuer<'_, KeyPair> = &ca;
    let cert = l.signed_by(&key, i).unwrap();
    (
        d.file("ca.pem", pem("CERTIFICATE", ca.der()).as_bytes(), 0o644),
        d.file("cert.pem", pem("CERTIFICATE", cert.der()).as_bytes(), 0o644),
        d.file(
            "key.pem",
            pem("PRIVATE KEY", &key.serialize_der()).as_bytes(),
            0o600,
        ),
    )
}

/// RFC 7468 PEM of `der` (rcgen is built without its `pem` feature here).
fn pem(label: &str, der: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for c in der.chunks(3) {
        let n = c.len();
        let v = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            b64.push(if i <= n {
                char::from(A[((v >> (18 - 6 * i)) & 63) as usize])
            } else {
                '='
            });
        }
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// The 40-character canonical base64 text of a 30-byte secret (no `+`, `/` or padding needed for this one).
const SECRET_TEXT: &str = "Q1BedSeedSecretForTestsOnly0123456789ABC";

#[test]
fn harness_the_test_secret_is_a_canonical_40_character_text() {
    // the oracle for every secret-file case below: without this, a refusal could come from a bad fixture
    assert_eq!(SECRET_TEXT.len(), 40);
}

/// A PD stand-in that counts connections and closes each at once.
fn pd_stub() -> (String, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let n = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&n);
    std::thread::spawn(move || {
        for s in l.incoming() {
            c.fetch_add(1, Ordering::SeqCst);
            drop(s);
        }
    });
    (addr, n)
}

struct Inputs {
    d: Dir,
    pd: String,
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
    secret: PathBuf,
    seal: PathBuf,
    token: PathBuf,
    emit: PathBuf,
}

fn inputs(tag: &str, domain: &str, pd: &str) -> Inputs {
    let d = Dir::new(tag);
    let (ca, cert, key) = pki_files(&d, domain);
    let secret = d.file("secret", SECRET_TEXT.as_bytes(), 0o600);
    // key files hold the 32-byte key as 64 lowercase hex characters (an SSM parameter is text)
    let seal = d.file("seal-1", "6b".repeat(32).as_bytes(), 0o600);
    let token = d.file("token-root-1", "7c".repeat(32).as_bytes(), 0o600);
    let emit = d.0.join("bed-source.json");
    Inputs {
        d,
        pd: pd.to_string(),
        ca,
        cert,
        key,
        secret,
        seal,
        token,
        emit,
    }
}

fn argv(i: &Inputs, extra: &[(&str, &str)]) -> Vec<OsString> {
    let p = |x: &Path| x.display().to_string();
    let mut v = vec![
        ("--pd", i.pd.clone()),
        ("--ca", p(&i.ca)),
        ("--cert", p(&i.cert)),
        ("--key", p(&i.key)),
        (
            "--endpoint-id",
            EndpointId::from_bytes([0x45; 16]).unwrap().to_text(),
        ),
        ("--endpoint-generation", "7".to_string()),
        (
            "--lb-node",
            NodeId::from_bytes([0x4C; 16]).unwrap().to_text(),
        ),
        ("--secret-file", p(&i.secret)),
        ("--seal-key-file", p(&i.seal)),
        ("--seal-key-id", "1".to_string()),
        ("--token-root-key-file", p(&i.token)),
        ("--read-audit", "not-required".to_string()),
        ("--emit-bed-source", p(&i.emit)),
    ];
    for (k, val) in extra {
        if let Some(e) = v.iter_mut().find(|(f, _)| f == k) {
            e.1 = (*val).to_string();
        } else {
            v.push((k, (*val).to_string()));
        }
    }
    v.into_iter()
        .flat_map(|(f, val)| [OsString::from(f), OsString::from(val)])
        .collect()
}

fn run(args: Vec<OsString>) -> (i32, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = seed::run_with(args, &mut out, &mut err, &seed::TikvWriter);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// Waits briefly for the stub to see what it will see (a refused run sees nothing; give a connection time to land).
fn settle() {
    std::thread::sleep(Duration::from_millis(200));
}

#[test]
fn usage_errors_exit_2() {
    let (pd, _) = pd_stub();
    let i = inputs("usage", "dev-t1", &pd);
    assert_eq!(run(vec![]).0, seed::EXIT_USAGE);
    let mut a = argv(&i, &[]);
    a.extend([OsString::from("--secret"), OsString::from("x")]);
    assert_eq!(run(a).0, seed::EXIT_USAGE, "unknown flag");
    let mut a = argv(&i, &[]);
    a.truncate(a.len() - 2);
    assert_eq!(run(a).0, seed::EXIT_USAGE, "missing --emit-bed-source");
    let mut a = argv(&i, &[]);
    a.extend([OsString::from("--pd"), OsString::from("127.0.0.1:1")]);
    assert_eq!(run(a).0, seed::EXIT_USAGE, "a flag given twice");
    assert_eq!(
        run(argv(&i, &[("--endpoint-generation", "0")])).0,
        seed::EXIT_USAGE
    );
    // (SEAM-03 0.25, C3) the read-audit requirement is the operator's explicit value: missing or unknown is usage
    let a: Vec<OsString> = argv(&i, &[])
        .chunks(2)
        .filter(|kv| kv[0] != "--read-audit")
        .flatten()
        .cloned()
        .collect();
    assert_eq!(run(a).0, seed::EXIT_USAGE, "missing --read-audit");
    for bad in ["unspecified", "", "Not-Required"] {
        assert_eq!(
            run(argv(&i, &[("--read-audit", bad)])).0,
            seed::EXIT_USAGE,
            "--read-audit {bad:?}"
        );
    }
}

/// Bed e2e (S4.2 h): `--principal` seeds the given principal as the credential's principal and the namespace owner
/// (the DENY half: a value that is not a principal ID is usage, nothing written); without it one is minted (PRESERVE).
#[test]
fn principal_flag_seeds_the_given_principal_and_refuses_a_non_principal_id() {
    let (pd, conns) = pd_stub();
    let i = inputs("principal-deny", "dev-t1", &pd);
    let given = PrincipalId::from_bytes([0x50; 16]).unwrap().to_text();
    let not_principal = NodeId::from_bytes([0x50; 16]).unwrap().to_text();
    for bad in [not_principal.as_str(), "", "pr_"] {
        let rec = Recording::default();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = seed::run_with(argv(&i, &[("--principal", bad)]), &mut out, &mut err, &rec);
        assert_eq!(code, seed::EXIT_USAGE, "--principal {bad:?}");
        assert!(rec.0.lock().unwrap().is_empty(), "nothing written");
    }
    settle();
    assert_eq!(
        conns.load(Ordering::SeqCst),
        0,
        "refused before any connection"
    );
    for (tag, extra) in [
        ("principal-given", vec![("--principal", given.as_str())]),
        ("principal-minted", vec![]),
    ] {
        let i = inputs(tag, "dev-t1", &pd);
        let rec = Recording::default();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = seed::run_with(argv(&i, &extra), &mut out, &mut err, &rec);
        let err = String::from_utf8(err).unwrap();
        assert_eq!(code, seed::EXIT_WRITTEN, "{tag}: {err}");
        let report: serde_json::Value =
            serde_json::from_str(String::from_utf8(out).unwrap().trim()).unwrap();
        let written = rec.0.lock().unwrap();
        assert_eq!(written.len(), 1, "{tag}");
        assert_eq!(
            report["principal"],
            written[0].principal_id.to_text(),
            "{tag}"
        );
        let f: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&i.emit).unwrap()).unwrap();
        assert_eq!(f["namespaces"][0]["owner"], report["principal"], "{tag}");
        if extra.is_empty() {
            assert_ne!(
                report["principal"],
                given.as_str(),
                "minted, not the given one"
            );
        } else {
            assert_eq!(report["principal"], given.as_str(), "the given principal");
        }
    }
}

#[test]
fn c5_no_flag_carries_a_secret() {
    // every secret input is a file: the flag table has no flag that takes a secret value
    for f in seed::FLAGS {
        let secretish = ["secret", "seal-key", "token-root", "key"]
            .iter()
            .any(|w| f.contains(w));
        assert!(
            !secretish || f.ends_with("-file") || *f == "--key" || *f == "--seal-key-id",
            "{f}"
        );
    }
    // `--key` is the TLS key's path (rustls reads it), `--seal-key-id` a member number: neither is key material
    assert!(seed::FLAGS.contains(&"--secret-file") && !seed::FLAGS.contains(&"--secret"));
}

#[test]
fn c2_a_production_or_bare_dev_leaf_is_refused_before_any_connection() {
    for (tag, domain) in [("prod", "prod"), ("bare", "dev")] {
        let (pd, conns) = pd_stub();
        let i = inputs(tag, domain, &pd);
        let (code, out, err) = run(argv(&i, &[]));
        settle();
        assert_eq!(code, seed::EXIT_REFUSED, "{domain}: {err}");
        assert_eq!(conns.load(Ordering::SeqCst), 0, "{domain}: connected");
        assert!(out.is_empty());
        assert!(!i.emit.exists(), "{domain}: a fragment was left");
    }
}

#[test]
fn deny_bad_private_files_and_a_mismatched_domain_before_any_connection() {
    let (pd, conns) = pd_stub();
    let i = inputs("files", "dev-t1", &pd);
    let open = i.d.file("open", SECRET_TEXT.as_bytes(), 0o644);
    let short = i.d.file("short", &SECRET_TEXT.as_bytes()[..39], 0o600);
    let dash = i.d.file(
        "dash",
        "Q1BedSeedSecretForTestsOnly0123456789A-C".as_bytes(),
        0o600,
    );
    // raw key bytes, not the 64-hex text form
    let seal31 = i.d.file("seal31", &[0x6B; 32], 0o600);
    // each case names the reason it must be refused for, so a refusal for another reason fails the test
    let cases: Vec<(&str, Vec<OsString>, &str)> = vec![
        (
            "secret 0644",
            argv(&i, &[("--secret-file", &open.display().to_string())]),
            "must be mode 0600 or tighter",
        ),
        (
            "secret 39 chars",
            argv(&i, &[("--secret-file", &short.display().to_string())]),
            "40-character canonical base64",
        ),
        (
            "secret not base64",
            argv(&i, &[("--secret-file", &dash.display().to_string())]),
            "40-character canonical base64",
        ),
        (
            "seal key as raw bytes",
            argv(&i, &[("--seal-key-file", &seal31.display().to_string())]),
            "is not exactly 64 lowercase hex characters",
        ),
        (
            "--trust-domain differs",
            argv(&i, &[("--trust-domain", "dev-t2")]),
            "--trust-domain differs",
        ),
    ];
    for (what, a, why) in cases {
        let (code, out, err) = run(a);
        assert_eq!(code, seed::EXIT_REFUSED, "{what}: {err}");
        assert!(
            err.contains(why),
            "{what}: refused for another reason: {err}"
        );
        assert!(out.is_empty(), "{what}");
        // the refusal never echoes the secret
        assert!(
            !err.contains(SECRET_TEXT) && !err.contains("SeedSecret"),
            "{what}: {err}"
        );
    }
    settle();
    assert_eq!(conns.load(Ordering::SeqCst), 0, "a refused run connected");
}

/// The child's argv travels in this variable, each argument hex-encoded and the arguments comma-separated (an
/// environment value cannot hold NUL); its presence makes the test the child.
const UNMAPPED_CHILD: &str = "NVSTX_BED_SEED_UNMAPPED_CHILD_ARGV";
const UNMAPPED_TEST: &str = "b1_an_unmapped_seed_refuses_its_files_before_any_connection";

#[test]
fn b1_an_unmapped_seed_refuses_its_files_before_any_connection() {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    // B1 (owner review), the tool's own half: in a user namespace that does not map this uid, every owner (root's
    // included) reads as the overflow uid, so the tool refuses its good 0600 files for ownership, before any
    // connection. The child is this test binary re-run by `unshare -U` (unprivileged, no mapping written); the
    // namespace is confirmed unmapped by `/proc/self/uid_map`, a source the product does not read.
    if let Some(packed) = std::env::var_os(UNMAPPED_CHILD) {
        eprintln!("nvstx-b1-child: start");
        let map =
            std::fs::read_to_string("/proc/self/uid_map").expect("harness: /proc/self/uid_map");
        if !map.trim().is_empty() {
            eprintln!("nvstx-b1-child: mapped");
            return;
        }
        let unhex = |h: &[u8]| -> Vec<u8> {
            h.chunks(2)
                .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
                .collect()
        };
        let args: Vec<OsString> = packed
            .as_bytes()
            .split(|b| *b == b',')
            .map(|a| OsString::from_vec(unhex(a)))
            .collect();
        let (code, out, err) = run(args);
        assert_eq!(code, seed::EXIT_REFUSED, "{err}");
        assert!(
            err.contains("cannot establish file ownership"),
            "refused for another reason: {err}"
        );
        assert!(out.is_empty());
        eprintln!("nvstx-b1-child: refused");
        return;
    }
    let (pd, conns) = pd_stub();
    let i = inputs("unmapped", "dev-t1", &pd);
    // PRESERVE first: in this (mapped) process the same files and arguments pass every gate and are written
    let rec = Recording::default();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = seed::run_with(argv(&i, &[]), &mut out, &mut err, &rec);
    let err = String::from_utf8(err).unwrap();
    assert_eq!(code, seed::EXIT_WRITTEN, "good files refused here: {err}");
    assert!(i.emit.exists(), "the mapped run emitted no fragment");
    std::fs::remove_file(&i.emit).unwrap();
    let packed = argv(&i, &[])
        .iter()
        .map(|a| {
            a.as_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join(",");
    let exe = std::env::current_exe().expect("harness: current_exe");
    let child = std::process::Command::new("unshare")
        .arg("-U")
        .arg(&exe)
        .args(["--exact", UNMAPPED_TEST, "--nocapture", "--test-threads=1"])
        .env(UNMAPPED_CHILD, packed)
        .output();
    let child = match child {
        Ok(c) => c,
        // only a missing `unshare` is a gap of this leg; any other spawn error is this harness's own fault
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("NO DATA: b1 unmapped seed: no unshare on this leg ({e})");
            return;
        }
        Err(e) => panic!("harness: the unmapped child cannot be spawned: {e}"),
    };
    let stderr = String::from_utf8_lossy(&child.stderr);
    if !stderr.contains("nvstx-b1-child: start") {
        // the child never reached this test. Only unshare's own refusal (no unprivileged user namespaces, or an already
        // unmapped harness: it exits non-zero, names itself and runs nothing) is a gap of this leg; a child that ran
        // and found no test (a wrong --exact name) is this harness's bug, never NO DATA
        let stdout = String::from_utf8_lossy(&child.stdout);
        assert!(
            !child.status.success()
                && stderr.trim_start().starts_with("unshare:")
                && !stdout.contains("running "),
            "harness: the unmapped child ran no test (exit {:?}): {stdout} {stderr}",
            child.status.code()
        );
        eprintln!("NO DATA: b1 unmapped seed: unshare refused here: {stderr}");
        return;
    }
    if stderr.contains("nvstx-b1-child: mapped") {
        eprintln!("NO DATA: b1 unmapped seed: unshare -U gave a mapped namespace");
        return;
    }
    assert!(
        child.status.success(),
        "the unmapped child failed: {stderr}"
    );
    assert!(
        stderr.contains("nvstx-b1-child: refused"),
        "the child did not refuse: {stderr}"
    );
    settle();
    // the child's writer is the real one: a gate it passed would have reached the stub
    assert_eq!(
        conns.load(Ordering::SeqCst),
        0,
        "the unmapped run connected"
    );
    assert!(!i.emit.exists(), "the unmapped run left a fragment");
    eprintln!("b1 unmapped seed: the child ran unmapped and refused before any connection");
}

#[test]
fn preserve_a_dev_leaf_with_good_files_passes_every_gate_and_only_then_connects() {
    let (pd, conns) = pd_stub();
    let i = inputs("ok", "dev-t1", &pd);
    // a secret file with one trailing newline (what `ssm-secrets.py get --out` may write) is accepted
    std::fs::write(&i.secret, format!("{SECRET_TEXT}\n")).unwrap();
    let (code, out, err) = run(argv(&i, &[("--trust-domain", "dev-t1")]));
    settle();
    // the stub is not PD: the write fails after connecting, so nothing is reported and no fragment is left
    assert_eq!(code, seed::EXIT_REFUSED, "{err}");
    assert!(
        conns.load(Ordering::SeqCst) >= 1,
        "the gate passed but no connection was made: {err}"
    );
    assert!(err.contains("metadata store"), "{err}");
    assert!(out.is_empty());
    assert!(!i.emit.exists());
    assert!(!err.contains(SECRET_TEXT), "{err}");
}

/// Records what the tool would write to TiKV (the real write is scenario S10's), so the success path runs end to end:
/// the library's own transaction (`seed_credential_in`) runs over an in-memory store, committed on success.
#[derive(Default)]
struct Recording(
    std::sync::Mutex<Vec<nv_stx_auth::s3cred::S3CredentialRecord>>,
    std::sync::Mutex<support::Stored>,
);

impl seed::CredentialWriter for Recording {
    fn write(
        &self,
        _a: &seed::Args,
        rec: &nv_stx_auth::s3cred::S3CredentialRecord,
    ) -> Result<(), String> {
        // the rows the real write would insert must encode (codecs and the R18 pair) before anything is reported
        nv_stx_cp_019_tikv_metadata::record_value::credential_rows(rec)
            .map_err(|e| format!("rows: {:?}", e.code()))?;
        let mut store = self.1.lock().unwrap();
        let mut t = support::MemTxn::new(&mut store);
        support::block_on(bed_source::seed_credential_in(
            &mut t,
            rec,
            bed_source::PolicyStripes::BED_DEFAULT,
        ))
        .map_err(|e| format!("the store refused: {:?}", e.code()))?;
        t.commit();
        self.0.lock().unwrap().push(rec.clone());
        Ok(())
    }
}

/// The 16 NsPolicy stripe keys of `scope` (the bed's `S`, SEAM-03 §3.6's default, spelled here as the literal), from
/// nv-stx-metadata's typed builder.
fn ns_stripe_keys(scope: &NamespaceScope) -> Vec<Vec<u8>> {
    ns_stripe_keys_n(scope, 16)
}

/// Stripe keys `0..n` of `scope`'s NsPolicy.
fn ns_stripe_keys_n(scope: &NamespaceScope, n: u16) -> Vec<Vec<u8>> {
    (0..n)
        .map(|stripe| {
            PolicyStripeKey {
                scope: StripeScope::Namespace,
                stripe,
            }
            .encode_in(scope)
            .unwrap()
        })
        .collect()
}

fn test_scope(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x61; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

/// `S`, through the bed source's bound.
fn s(n: u16) -> bed_source::PolicyStripes {
    bed_source::PolicyStripes::new(n).unwrap()
}

/// The credential seed's transaction over `store` with `S` = `n`; committed only on success. Returns the outcome (or
/// the refusal's code) and the keys an insert was attempted on.
fn seed_in(
    store: &mut support::Stored,
    rec: &nv_stx_auth::s3cred::S3CredentialRecord,
    n: u16,
) -> (
    Result<bed_source::NamespaceStripes, nv_stx_errors::ErrorCode>,
    Vec<Vec<u8>>,
) {
    let mut t = support::MemTxn::new(store);
    let got = support::block_on(bed_source::seed_credential_in(&mut t, rec, s(n)));
    let inserts = t.inserts.clone();
    if got.is_ok() {
        t.commit();
    }
    (got.map_err(|e| e.code()), inserts)
}

/// Stores `keys` as NsPolicy stripes of `scope` at `generation`, through the store's own encoder.
fn plant(store: &mut support::Stored, scope: &NamespaceScope, keys: &[Vec<u8>], generation: u64) {
    for k in keys {
        let v = nv_stx_cp_019_tikv_metadata::record_value::encode_owned(
            scope,
            k,
            &PolicyStripe {
                policy_generation: generation,
            },
        )
        .unwrap();
        store.insert(k.clone(), v);
    }
}

#[test]
fn the_bed_default_s_is_16_and_s_0_and_s_17_are_refused_at_load() {
    // the seam's default (SEAM-03 §3.6 NamespaceDescriptor `policy_stripes`: "default 16"), spelled as the literal
    assert_eq!(bed_source::PolicyStripes::BED_DEFAULT.get(), 16);
    // the adapter refuses a stripe index at or above 16 (OD-MD-07), so a larger S could never be read
    assert!(bed_source::PolicyStripes::new(0).is_none());
    assert!(bed_source::PolicyStripes::new(17).is_none());
}

#[test]
fn deny_s_8_and_s_32_are_refused_at_load() {
    // the product's stripe selection (nv-stx-metadata `stripe_from_digest`) is `mod 16`, so until it takes S a
    // namespace of any other S would guard publications on stripes it does not have (nv-stx's Q9 ruling R-3)
    for n in [8u16, 32, 1, 4, 15] {
        assert!(bed_source::PolicyStripes::new(n).is_none(), "S = {n}");
    }
}

#[test]
fn preserve_s_16_loads_and_is_the_product_stripe_count() {
    let sixteen = bed_source::PolicyStripes::new(16).expect("S = 16 loads");
    assert_eq!(sixteen, bed_source::PolicyStripes::BED_DEFAULT);
    assert_eq!(sixteen.get(), 16);
    // the product's modulus, observed through its own function: the largest digest prefix lands on stripe 15
    let top = nv_stx_metadata::authority::stripe_from_digest(&[0xFF; 32]);
    assert_eq!(top, 0xFFFF % 16);
    assert_eq!(top + 1, sixteen.get());
}

#[test]
fn preserve_a_new_namespace_gets_every_nspolicy_stripe_at_generation_1_with_its_credential() {
    // Rule (SEAM-03 §3.8 (b1)): the S NsPolicy stripes are written with the namespace, at generation 1, never 0
    // (INV-DM-22 of SEAM-02)
    let scope = test_scope(0x62);
    let p = PrincipalId::from_bytes([0x63; 16]).unwrap();
    let rec = support::credential(scope, p, [0x64; 16], 'C');
    let mut store = support::Stored::new();
    let mut t = support::MemTxn::new(&mut store);
    let got = support::block_on(bed_source::seed_credential_in(
        &mut t,
        &rec,
        bed_source::PolicyStripes::BED_DEFAULT,
    ))
    .unwrap();
    assert_eq!(got, bed_source::NamespaceStripes::Written);
    t.commit();
    let [(k08, _), (k45, _)] =
        nv_stx_cp_019_tikv_metadata::record_value::credential_rows(&rec).unwrap();
    let stripes = ns_stripe_keys(&scope);
    // WP-D0-13 task 5: the namespace's fence, Active at the epoch the tool's bed fragment declares
    let fence = nv_stx_metadata::authority::NamespaceFenceKey
        .encode_in(&scope)
        .unwrap();
    // S1.14 task 3: the principal's OD-MD-24 (a) mirror row, a local user of the tenant, active, generation 1
    let mirror = nv_stx_metadata::authority::PrincipalMirrorKey { principal: p }
        .encode_in(&scope)
        .unwrap();
    // SEAM-24 INV-BAK-28: (XO ruling (ii) condition 3) the namespace is created with its BackupCoverage row
    let coverage = nv_stx_metadata::authority::BackupCoverageKey {
        namespace: scope.namespace,
    }
    .encode_in(&scope)
    .unwrap();
    // KMS slice 2e (SEAM-03 §3.6 L688): the namespace is created with its NamespaceSecurityProfile 0xC0 version 1
    let profile = nv_stx_metadata::authority::NamespaceSecurityProfileKey { profile_version: 1 }
        .encode_in(&scope)
        .unwrap();
    let mut want: Vec<&Vec<u8>> = stripes
        .iter()
        .chain([&k08, &k45, &fence, &mirror, &coverage, &profile])
        .collect();
    want.sort();
    let got: Vec<&Vec<u8>> = store.keys().collect();
    assert_eq!(
        got, want,
        "exactly the credential pair, the 16 stripes, the fence, the mirror row, the coverage row and the profile v1"
    );
    let v1: nv_stx_metadata::records::namespace_security_profile::NamespaceSecurityProfile =
        support::decode(&profile, &store[&profile]);
    assert_eq!(
        v1,
        nv_stx_metadata::records::namespace_security_profile::NamespaceSecurityProfile::initial_none(),
        "created explicit none"
    );
    let c: nv_stx_metadata::records::backup::BackupCoverage =
        support::decode(&coverage, &store[&coverage]);
    assert_eq!(c.first_accepted_seq, None, "created as never accepted");
    let m: nv_stx_metadata::records::principal_mirror::PrincipalMirror =
        support::decode(&mirror, &store[&mirror]);
    assert_eq!((m.generation, m.membership_active().unwrap()), (1, true));
    assert_eq!(
        m.principal_home().unwrap(),
        nv_stx_types::principal::PrincipalHome::Tenant(scope.tenant)
    );
    let f: nv_stx_metadata::records::namespace_fence::NamespaceFence =
        support::decode(&fence, &store[&fence]);
    assert_eq!(
        f,
        nv_stx_metadata::records::namespace_fence::NamespaceFence::active(
            bed_source::BED_NAMESPACE_EPOCH
        )
    );
    for k in &stripes {
        let s: PolicyStripe = support::decode(k, &store[k]);
        assert_eq!(
            s.policy_generation, 1,
            "an empty namespace policy at generation 1"
        );
    }
    // no namespace policy document: an empty, no-statement namespace policy is the stripe alone
    assert!(
        store.keys().all(|k| support::key_header(k).family != 0x06),
        "a policy document was written"
    );
}

#[test]
fn preserve_a_rerun_in_a_seeded_namespace_leaves_every_stripe_unchanged() {
    let scope = test_scope(0x65);
    let p = PrincipalId::from_bytes([0x66; 16]).unwrap();
    // the namespace already holds its stripes at generation 5 (a later policy change), written by the store's encoder
    let mut store = support::Stored::new();
    plant(&mut store, &scope, &ns_stripe_keys(&scope), 5);
    let before = store.clone();
    let rec = support::credential(scope, p, [0x67; 16], 'D');
    let (got, inserts) = seed_in(&mut store, &rec, 16);
    assert_eq!(got, Ok(bed_source::NamespaceStripes::Kept));
    // no stripe insert was even attempted
    assert!(
        inserts.iter().all(|k| !before.contains_key(k)),
        "an insert over an existing stripe was attempted"
    );
    for (k, v) in &before {
        assert_eq!(store.get(k), Some(v), "a stripe's bytes changed");
    }
    // WP-D0-13 task 5: a namespace seeded before the fence existed also gets its missing fence
    // (S1.14 task 3) and its principal's mirror row
    assert_eq!(
        store.len(),
        before.len() + 4,
        "only the credential pair, the missing fence and the principal's mirror row are new"
    );
    let fence = nv_stx_metadata::authority::NamespaceFenceKey
        .encode_in(&scope)
        .unwrap();
    assert!(inserts.contains(&fence));
    let mirror = nv_stx_metadata::authority::PrincipalMirrorKey { principal: p }
        .encode_in(&scope)
        .unwrap();
    assert!(inserts.contains(&mirror));
    // XO ruling (ii) amendment: a namespace that existed before the rule gets no coverage row (no backfill: it reads
    // Unknown until an operator-decided one), and its re-seed still commits
    let coverage = nv_stx_metadata::authority::BackupCoverageKey {
        namespace: scope.namespace,
    }
    .encode_in(&scope)
    .unwrap();
    assert!(
        !store.contains_key(&coverage),
        "a coverage row was backfilled"
    );
    // a further seed in the same namespace keeps the fence and the principal's mirror row as stored: no second
    // insert of either
    let rec2 = support::credential(scope, p, [0x68; 16], 'E');
    let (got, inserts) = seed_in(&mut store, &rec2, 16);
    assert_eq!(got, Ok(bed_source::NamespaceStripes::Kept));
    assert!(
        !inserts.contains(&fence),
        "the stored fence was re-inserted"
    );
    assert!(
        !inserts.contains(&mirror),
        "the stored mirror row was re-inserted"
    );
}

/// A mix of present and absent stripes is malformed state: the seed refuses it before any insert, so its transaction
/// writes nothing (the SEAM-03 owner's symmetric rule, nv-stx's Q9 correction 2).
fn assert_mix_refused(scope: NamespaceScope, present: &[Vec<u8>], tag: char, cred: u8) {
    let mut store = support::Stored::new();
    plant(&mut store, &scope, present, 1);
    let before = store.clone();
    let rec = support::credential(
        scope,
        PrincipalId::from_bytes([0x6A; 16]).unwrap(),
        [cred; 16],
        tag,
    );
    let (got, inserts) = seed_in(&mut store, &rec, 16);
    assert_eq!(got, Err(nv_stx_errors::md::MD_VALUE_MALFORMED));
    assert!(inserts.is_empty(), "an insert was attempted: {inserts:?}");
    assert_eq!(store, before, "the refused seed wrote");
}

#[test]
fn deny_a_namespace_with_stripe_0_absent_but_another_stripe_present_writes_nothing() {
    let scope = test_scope(0x69);
    assert_mix_refused(scope, &[ns_stripe_keys(&scope).swap_remove(3)], 'F', 0x6B);
}

#[test]
fn deny_a_namespace_with_stripe_0_present_but_another_stripe_absent_writes_nothing() {
    // stripe 0 alone, and every stripe but one: neither is a namespace the seed may keep or fill in
    let scope = test_scope(0x6C);
    assert_mix_refused(scope, &[ns_stripe_keys(&scope).swap_remove(0)], 'G', 0x6D);
    let mut fifteen = ns_stripe_keys(&scope);
    fifteen.remove(9);
    assert_mix_refused(scope, &fifteen, 'H', 0x6E);
}

#[test]
fn deny_a_namespace_whose_stripes_carry_two_generations_writes_nothing() {
    // Rule (SEAM-03 §3.16 0.25): every NsPolicy stripe equals the namespace's one policy_generation, never "newer
    // wins"; all S present but stripe 7 at 2 and the rest at 1 is malformed state, refused before any insert. The
    // PRESERVE twin (all S at one generation is Kept) is the rerun test above.
    let scope = test_scope(0x76);
    let mut store = support::Stored::new();
    let keys = ns_stripe_keys(&scope);
    plant(&mut store, &scope, &keys, 1);
    plant(&mut store, &scope, &keys[7..8], 2);
    let before = store.clone();
    let rec = support::credential(
        scope,
        PrincipalId::from_bytes([0x77; 16]).unwrap(),
        [0x78; 16],
        'M',
    );
    let (got, inserts) = seed_in(&mut store, &rec, 16);
    assert_eq!(got, Err(nv_stx_errors::md::MD_VALUE_MALFORMED));
    assert!(inserts.is_empty(), "an insert was attempted: {inserts:?}");
    assert_eq!(store, before, "the refused seed wrote");
}

#[test]
fn deny_a_namespace_holding_only_stripes_0_to_4_is_refused_at_s_16() {
    // S cannot be anything but 16 at load (R-3), so a namespace stored with 4 stripes is malformed state for the seed
    let scope = test_scope(0x6F);
    let p = PrincipalId::from_bytes([0x70; 16]).unwrap();
    let mut store = support::Stored::new();
    plant(&mut store, &scope, &ns_stripe_keys_n(&scope, 4), 1);
    let before = store.clone();
    let rec = support::credential(scope, p, [0x73; 16], 'K');
    let (got, inserts) = seed_in(&mut store, &rec, 16);
    assert_eq!(got, Err(nv_stx_errors::md::MD_VALUE_MALFORMED));
    assert!(inserts.is_empty());
    assert_eq!(store, before);
}

/// S1.23 (XO, 10 November 2026): `--tenant`/`--namespace` put the credential in the latched first tenant's pair.
/// DENY: one without the other, or a non-canonical ID, is usage (exit 2) and nothing is written. ALLOW: both given, the
/// record, the report and the fragment name exactly that pair.
#[test]
fn the_named_pair_is_the_credentials_scope_and_half_a_pair_is_usage() {
    let (pd, _) = pd_stub();
    let want = test_scope(0x77);
    let (t, n) = (want.tenant.to_text(), want.namespace.to_text());
    let i = inputs("pair-deny", "dev-t1", &pd);
    for (what, extra) in [
        ("tenant alone", vec![("--tenant", t.as_str())]),
        ("namespace alone", vec![("--namespace", n.as_str())]),
        (
            "tenant not a tn_ ID",
            vec![("--tenant", n.as_str()), ("--namespace", n.as_str())],
        ),
        (
            "namespace not an ns_ ID",
            vec![("--tenant", t.as_str()), ("--namespace", "ns_x")],
        ),
    ] {
        let rec = Recording::default();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = seed::run_with(argv(&i, &extra), &mut out, &mut err, &rec);
        assert_eq!(code, seed::EXIT_USAGE, "{what}");
        assert!(rec.0.lock().unwrap().is_empty(), "{what}: written");
        assert!(!i.emit.exists(), "{what}: a fragment was left");
    }
    let i = inputs("pair-allow", "dev-t1", &pd);
    let rec = Recording::default();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = seed::run_with(
        argv(&i, &[("--tenant", &t), ("--namespace", &n)]),
        &mut out,
        &mut err,
        &rec,
    );
    assert_eq!(
        code,
        seed::EXIT_WRITTEN,
        "{}",
        String::from_utf8_lossy(&err)
    );
    let written = rec.0.lock().unwrap();
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].scope, want);
    let report: serde_json::Value =
        serde_json::from_str(String::from_utf8(out).unwrap().trim()).unwrap();
    assert_eq!(
        (report["tenant"].as_str(), report["namespace"].as_str()),
        (Some(t.as_str()), Some(n.as_str()))
    );
    let frag = std::fs::read_to_string(&i.emit).unwrap();
    assert!(frag.contains(&t) && frag.contains(&n), "{frag}");
}

#[test]
fn preserve_the_success_path_reports_ids_only_and_emits_a_loadable_fragment() {
    use nv_stx_auth::s3cred::seal::RingSecretOpener;
    use nv_stx_auth::s3cred::{CredentialKind, CredentialState, SecretOpener};
    let (pd, conns) = pd_stub();
    let i = inputs("success", "dev-t1", &pd);
    let rec = Recording::default();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = seed::run_with(argv(&i, &[]), &mut out, &mut err, &rec);
    let (out, err) = (
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    );
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
    assert!(err.is_empty(), "{err}");
    settle();
    assert_eq!(
        conns.load(Ordering::SeqCst),
        0,
        "the recording writer opens no connection"
    );
    // exactly one JSON line of exactly the six IDs
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 1, "{out}");
    let report: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    let mut keys: Vec<&str> = report
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "access_key_id",
            "credential",
            "namespace",
            "principal",
            "tenant",
            "trust_domain"
        ]
    );
    assert_eq!(report["trust_domain"], "dev-t1");
    // the written record is the reported one, sealed under the seal key file's key, opening to the secret file's secret
    let written = rec.0.lock().unwrap();
    assert_eq!(written.len(), 1);
    let r = &written[0];
    assert_eq!(report["access_key_id"], r.access_key_id.as_str());
    assert_eq!(report["credential"], r.credential_id.to_text());
    assert_eq!(report["tenant"], r.scope.tenant.to_text());
    assert_eq!(report["principal"], r.principal_id.to_text());
    assert!(nv_stx_auth::s3cred::is_record_access_key_id(
        &r.access_key_id
    ));
    assert_eq!(
        (
            r.kind,
            r.state,
            r.credential_generation.get(),
            r.expires_at_ms
        ),
        (CredentialKind::Permanent, CredentialState::Active, 1, None)
    );
    let secret = seed::decode_secret_text(SECRET_TEXT.as_bytes()).unwrap();
    let opener = RingSecretOpener::new([(1, zeroize::Zeroizing::new([0x6B; 32]))]).unwrap();
    assert_eq!(
        *opener
            .open(r.scope, r.credential_id, &r.sealed_secret)
            .unwrap(),
        *secret
    );
    // no secret or key material in the output: the secret's text and hex, and both key files' hex
    let secret_hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    for leak in [
        SECRET_TEXT,
        secret_hex.as_str(),
        &"6b".repeat(32),
        &"7c".repeat(32),
    ] {
        assert!(!out.contains(leak), "stdout leaks key material");
    }
    // (Q9 PR-1, SEAM-03 §3.8 (b1)) the same transaction created the reported namespace's 16 NsPolicy stripes at 1
    let ns_scope = r.scope;
    drop(written);
    assert_eq!(ns_scope.namespace.to_text(), report["namespace"]);
    let stored = rec.1.lock().unwrap();
    for k in ns_stripe_keys(&ns_scope) {
        let s: PolicyStripe =
            support::decode(&k, stored.get(&k).expect("a namespace stripe is missing"));
        assert_eq!(s.policy_generation, 1);
    }
    drop(stored);
    // the fragment: a new 0600 file naming the record's scope, the owner, explicit none, the lb node and key paths only
    let md = std::fs::metadata(&i.emit).unwrap();
    assert_eq!(md.permissions().mode() & 0o777, 0o600);
    let text = std::fs::read_to_string(&i.emit).unwrap();
    for leak in [
        SECRET_TEXT,
        secret_hex.as_str(),
        &"6b".repeat(32),
        &"7c".repeat(32),
    ] {
        assert!(!text.contains(leak), "the fragment leaks key material");
    }
    let f: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(f["schema"], "nv-stx.bed-metadata-source.v1");
    assert_eq!(f["trust_domain"], "dev-t1");
    assert_eq!(f["endpoints"][0]["tenant"], report["tenant"]);
    assert_eq!(f["endpoints"][0]["namespace"], report["namespace"]);
    assert_eq!(f["endpoints"][0]["generation"], 7);
    assert_eq!(
        f["assignments"][0]["node"],
        NodeId::from_bytes([0x4C; 16]).unwrap().to_text()
    );
    assert_eq!(f["namespaces"][0]["owner"], report["principal"]);
    assert_eq!(f["namespaces"][0]["default_bucket_profile"], "none");
    // (SEAM-03 0.25) the namespace authority stand-in, every field explicit, read audit as the operator gave it
    let view = &f["namespaces"][0]["namespace_authority"];
    let mut fields: Vec<&str> = view
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort_unstable();
    assert_eq!(
        fields,
        [
            "authz_selection",
            "namespace_epoch",
            "profile_id",
            "profile_version",
            "read_audit",
            "storage_format_version",
            "storage_provider_profile_generation",
            "trust_class"
        ]
    );
    assert_eq!(view["read_audit"], "not-required");
    assert_eq!(view["trust_class"], "trusted-infrastructure");
    assert_eq!(view["authz_selection"], "0001");
    assert!(
        view["profile_id"].as_str().unwrap().starts_with("np_"),
        "{view}"
    );
    assert_eq!(
        f["s3_credential_seal"][0]["key_file"],
        i.seal.display().to_string()
    );
    // S1.14 task 3: the seal ring's Active member is the one member the tool wrote
    assert_eq!(
        f["s3_credential_seal_active"],
        f["s3_credential_seal"][0]["key_id"]
    );
    assert!(f["s3_credential_seal_active"].is_u64(), "{f}");
    assert_eq!(
        f["token_root"][0]["key_file"],
        i.token.display().to_string()
    );
    // (SEAM-03 0.32) PRESERVE through the real adapter: the fragment the tool emitted, loaded as storage loads it,
    // answers the reported key with the seeded principal's facts. This is the proof that the tool writes them;
    // bed_source_tests' hand copy of the shape is not
    let want_tenant: TenantId = report["tenant"].as_str().unwrap().parse().unwrap();
    let akid = report["access_key_id"].as_str().unwrap().to_owned();
    let ans = bed_lookup(&i, text.as_bytes(), rec.1.lock().unwrap().clone(), &akid);
    assert_eq!(
        ans.principal,
        report["principal"].as_str().unwrap().parse().unwrap()
    );
    assert_eq!(
        (ans.principal_kind, ans.principal_home, ans.membership),
        (
            PrincipalKind::LocalUser,
            PrincipalHome::Tenant(want_tenant),
            MembershipFact::Active
        )
    );
    // (SEAM-03 0.32 §12 D13) field 10 is the seeded row's own generation
    assert_eq!(
        Some(ans.principal_mirror_generation.get()),
        f["namespaces"][0]["principal_mirrors"][0]["generation"].as_u64()
    );
    // DENY (bed membership): the same row edited to inactive loads, and its answer carries Inactive (the bed parser
    // cannot map every row to Active); the row's generation, edited to 77, is the one answered
    let mut inactive = f.clone();
    inactive["namespaces"][0]["principal_mirrors"][0]["membership"] = "inactive".into();
    inactive["namespaces"][0]["principal_mirrors"][0]["generation"] = 77.into();
    // (S1.14 task 3) the seed also stored the principal's OD-MD-24 (a) mirror row, which the adapter reads before the
    // fragment's stand-in: with it stored, its facts (Active, generation 1) answer, whatever the fragment says
    let ans = bed_lookup(
        &i,
        &serde_json::to_vec(&inactive).unwrap(),
        rec.1.lock().unwrap().clone(),
        &akid,
    );
    assert_eq!(
        (ans.membership, ans.principal_mirror_generation.get()),
        (MembershipFact::Active, 1)
    );
    // and with no stored row (a principal seeded before the row existed), the fragment's stand-in answers
    let mirror = nv_stx_metadata::authority::PrincipalMirrorKey {
        principal: report["principal"].as_str().unwrap().parse().unwrap(),
    }
    .encode_in(&NamespaceScope {
        tenant: want_tenant,
        namespace: report["namespace"].as_str().unwrap().parse().unwrap(),
    })
    .unwrap();
    let mut without = rec.1.lock().unwrap().clone();
    assert!(
        without.remove(&mirror).is_some(),
        "the seed stored no mirror row"
    );
    let ans = bed_lookup(&i, &serde_json::to_vec(&inactive).unwrap(), without, &akid);
    assert_eq!(ans.membership, MembershipFact::Inactive);
    assert_eq!(ans.principal_mirror_generation.get(), 77);
    // a second run onto the same fragment path is refused before anything is written (the file is never replaced)
    let (code2, _, err2) = {
        let (mut o, mut e) = (Vec::new(), Vec::new());
        let c = seed::run_with(argv(&i, &[]), &mut o, &mut e, &rec);
        (c, o, String::from_utf8(e).unwrap())
    };
    assert_eq!(code2, seed::EXIT_REFUSED, "{err2}");
    assert_eq!(
        rec.0.lock().unwrap().len(),
        1,
        "nothing written by the refused second run"
    );
}

/// The recorded store as the adapter's read-only store port (the public `PolicyStateStore`/`PolicySnapshot` traits; no
/// test-doubles fixture involved): one snapshot is a copy of the committed rows.
struct StoredPolicy(support::Stored);

struct StoredSnapshot(support::Stored);

impl PolicySnapshot for StoredSnapshot {
    async fn get(&mut self, key: Vec<u8>) -> Result<Option<Vec<u8>>, MdError> {
        Ok(self.0.get(&key).cloned())
    }
    async fn scan(
        &mut self,
        start: Vec<u8>,
        end: Vec<u8>,
        limit: u32,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, MdError> {
        if start >= end {
            return Ok(Vec::new());
        }
        let n = usize::try_from(limit).unwrap_or(usize::MAX);
        Ok(self
            .0
            .range(start..end)
            .take(n)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }
}

impl PolicyStateStore for StoredPolicy {
    type Snapshot = StoredSnapshot;
    async fn snapshot(&self) -> Result<StoredSnapshot, MdError> {
        Ok(StoredSnapshot(self.0.clone()))
    }
}

/// Loads `fragment` under the trust domain of `i`'s verified meta-plane leaf (what nv-stx-storage does in a bed
/// build), serves CP-019's real `LbAdapter` from it over `stored`, and asks `LookupCredential` for `akid` at the
/// fragment's endpoint, today's date, from the assigned LB node; the decoded answer.
fn bed_lookup(
    i: &Inputs,
    fragment: &[u8],
    stored: support::Stored,
    akid: &str,
) -> CredentialAnswer {
    let chain = seed::certs(&i.cert).unwrap();
    let anchors = seed::certs(&i.ca).unwrap();
    let leaf =
        VerifiedLeaf::verify(&chain, &anchors, UnixTime::now(), LeafUsage::ClientAuth).unwrap();
    let domain = bed_source::DevTrustDomain::from_verified(&leaf, None).unwrap();
    let shared = bed_source::SharedBedSource::new(
        bed_source::BedConfigSource::from_json(fragment, &domain).unwrap(),
    );
    let scope = {
        let f: serde_json::Value = serde_json::from_slice(fragment).unwrap();
        NamespaceScope {
            tenant: f["namespaces"][0]["tenant"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap(),
            namespace: f["namespaces"][0]["namespace"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap(),
        }
    };
    let adapter = LbAdapter::new(AdapterPorts {
        endpoints: shared.clone(),
        assignments: shared.clone(),
        store: StoredPolicy(stored),
        guards: shared.clone(),
        opener: shared.clone(),
        clock: bed_source::BedHostClock,
        ring: shared.clone(),
        holders: shared.clone(),
        cluster: shared.source().cluster(),
    });
    // today's date on the host clock, the clock BedHostClock reads
    let days = UnixTime::now().as_secs() / 86_400;
    let (y, m, d) = pki::civil_from_days(i64::try_from(days).unwrap());
    let date: [u8; 8] = format!("{y:04}{m:02}{d:02}")
        .into_bytes()
        .try_into()
        .unwrap();
    let req = wire::encode_lookup_credential(&LookupCredential {
        endpoint: EndpointId::from_bytes([0x45; 16]).unwrap(),
        endpoint_generation: EndpointGeneration::new(7).unwrap(),
        access_key_id: akid.as_bytes().to_vec(),
        date,
        region: "us-east-1".to_string(),
    })
    .unwrap();
    let lb = ServiceInstanceRef {
        node: NodeId::from_bytes([0x4C; 16]).unwrap(),
        role: ServiceRole::Lb,
    };
    let bytes = support::block_on(adapter.lookup_credential(&lb, &req)).unwrap();
    wire::decode_credential_answer(&bytes, &scope.namespace).unwrap()
}

#[test]
fn d7_every_fit_pki_leaf_uri_is_the_seam13_form() {
    // the run tag of tikv-pd-fit (hyphens, uppercase) becomes `dev-` + up to 16 [a-z0-9]
    assert_eq!(
        pki::run_domain("Run-2026-11-04T0300Z-abc"),
        "dev-run20261104t0300"
    );
    assert_eq!(pki::run_domain("---"), "dev-run");
    let run = pki::RunPki::generate("fit-4b2c").unwrap();
    for (what, der) in [
        ("server", &run.server.cert_der),
        ("client_meta", &run.client_meta.cert_der),
        ("client_svc", &run.client_svc.cert_der),
    ] {
        let uri = svc_uri_of(der).unwrap_or_else(|c| panic!("{what}: {}", c.as_str()));
        assert_eq!(uri.trust_domain(), "dev-fit4b2c", "{what}");
    }
}
