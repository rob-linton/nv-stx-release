//! The bed system seed tool (`examples/bed-seed-system`, S5.8 slice 1 part J) end to end over an in-memory writer: its
//! arguments and group file, MD's record rules before any connection, its trust-domain gate before the one store
//! write, and its report (as `bed_seed_time_policy_tool`). With `--login`: the password file's rules (a 0600 regular
//! file of this user, never through a symlink, judged on the descriptor's `fstat`), the login and password rules, and a
//! report and error stream that never carry the password. `tenant` (S2.9): its arguments (the three login flags
//! required), SEAM-02's tenant-name rule before any connection, and a report of IDs and the login only.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[allow(dead_code)]
#[path = "../examples/bed-seed-system/seed.rs"]
mod seed;
mod support;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use nv_stx_cp_019_tikv_metadata::bed_system_seed::{
    SeedRefusal, SystemBindingSeed, SystemLoginSeed, SystemSeedOutcome, TenantRootSeed,
};
use nv_stx_metadata::records::ingress_group::{FrontendMode, IngressGroup, MemberDesired};
use nv_stx_types::id::{
    EndpointId, IngressGroupId, NodeId, PrincipalId, RealmId, RoleBindingId, TenantId,
};
use support::{Dir, pki_files};

/// One binding write asked for: the seed, and the login's (name, realm) when given.
type BindingCall = (SystemBindingSeed, Option<(String, RealmId)>);
/// One tenant write asked for: the seed, and the root login's (name, realm).
type TenantCall = (TenantRootSeed, (String, RealmId));

/// Records every write it is asked for and answers `answer`; the only "connection".
struct Recording {
    groups: Mutex<Vec<IngressGroup>>,
    bindings: Mutex<Vec<BindingCall>>,
    tenants: Mutex<Vec<TenantCall>>,
    answer: SystemSeedOutcome,
}

impl Recording {
    fn new(answer: SystemSeedOutcome) -> Self {
        Self {
            groups: Mutex::new(Vec::new()),
            bindings: Mutex::new(Vec::new()),
            tenants: Mutex::new(Vec::new()),
            answer,
        }
    }
    fn calls(&self) -> usize {
        self.groups.lock().unwrap().len()
            + self.bindings.lock().unwrap().len()
            + self.tenants.lock().unwrap().len()
    }
}

impl seed::SystemWriter for Recording {
    fn ingress_group(
        &self,
        _a: &seed::Args,
        group: &IngressGroup,
    ) -> Result<SystemSeedOutcome, String> {
        self.groups.lock().unwrap().push(group.clone());
        Ok(self.answer)
    }
    fn binding(
        &self,
        _a: &seed::Args,
        s: &SystemBindingSeed,
        login: Option<&SystemLoginSeed>,
    ) -> Result<SystemSeedOutcome, String> {
        self.bindings.lock().unwrap().push((
            *s,
            login.map(|l| (l.login().as_str().to_owned(), l.realm())),
        ));
        Ok(self.answer)
    }
    fn tenant(
        &self,
        _a: &seed::Args,
        s: &TenantRootSeed,
        login: &SystemLoginSeed,
    ) -> Result<SystemSeedOutcome, String> {
        self.tenants.lock().unwrap().push((
            s.clone(),
            (login.login().as_str().to_owned(), login.realm()),
        ));
        Ok(self.answer)
    }
}

fn ig() -> String {
    IngressGroupId::from_bytes([0x1B; 16]).unwrap().to_text()
}
fn pr(b: u8) -> String {
    PrincipalId::from_bytes([b; 16]).unwrap().to_text()
}
fn rb() -> String {
    RoleBindingId::from_bytes([0x11; 16]).unwrap().to_text()
}

/// The group file's JSON: CP-023's GET shape without `etag`.
fn group_json() -> serde_json::Value {
    serde_json::json!({
        "schema_version": 1,
        "group_id": ig(),
        "revision": "1",
        "endpoints": [{
            "endpoint_id": EndpointId::from_bytes([0xE1; 16]).unwrap().to_text(),
            "aliases": [{"name": "s3.example.com", "virtual_hosted": true}],
        }],
        "members": [{
            "name": "m_a1",
            "node_id": NodeId::from_bytes([0xA1; 16]).unwrap().to_text(),
            "s3": "198.51.100.11:9000",
            "s3_proxied": null,
            "readiness_port": 7444,
            "weight": 100,
            "desired": "serve",
        }],
        "weights": "equal",
        "slow_start_s": 60,
        "proxy_protocol": "off",
        "frontends": [{"frontend_id": "fe-public", "mode": "customer_managed", "vips": ["203.0.113.10:443"]}],
        "drain_bound_s": 120,
    })
}

struct Inputs {
    d: Dir,
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
}

fn inputs(tag: &str, domain: &str) -> Inputs {
    let d = Dir::new(&format!("system-{tag}"));
    let (ca, cert, key) = pki_files(&d, domain);
    Inputs { d, ca, cert, key }
}

fn common(i: &Inputs) -> Vec<String> {
    let p = |x: &Path| x.display().to_string();
    vec![
        "--pd".into(),
        "127.0.0.1:1".into(),
        "--ca".into(),
        p(&i.ca),
        "--cert".into(),
        p(&i.cert),
        "--key".into(),
        p(&i.key),
    ]
}

fn os(v: Vec<String>) -> Vec<OsString> {
    v.into_iter().map(OsString::from).collect()
}

fn group_args(i: &Inputs, doc: &serde_json::Value, extra: &[&str]) -> Vec<OsString> {
    let file = i.d.file("group.json", doc.to_string().as_bytes(), 0o600);
    let mut v = vec![
        "ingress-group".to_string(),
        "--group-file".into(),
        file.display().to_string(),
    ];
    v.extend(common(i));
    v.extend(extra.iter().map(|s| (*s).to_string()));
    os(v)
}

fn binding_args(i: &Inputs, extra: &[&str]) -> Vec<OsString> {
    let mut v = vec![
        "binding".to_string(),
        "--principal".into(),
        pr(0xA1),
        "--binding".into(),
        rb(),
        "--granted-by".into(),
        pr(0x6B),
    ];
    v.extend(common(i));
    v.extend(extra.iter().map(|s| (*s).to_string()));
    os(v)
}

fn run_with(args: Vec<OsString>, w: &dyn seed::SystemWriter) -> (i32, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = seed::run_with(args, &mut out, &mut err, w);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

fn report(out: &str) -> serde_json::Value {
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 1, "{out}");
    serde_json::from_str(lines[0]).unwrap()
}

/// ALLOW: a dev-domain leaf proceeds to exactly one store write of the group the file describes, and the report names
/// the group, revision 1 and the verified domain. Twice (`Unchanged`): exit 0, `written` false.
#[test]
fn s58_j_tool_a_dev_leaf_writes_the_group_the_file_describes() {
    let i = inputs("group", "dev-t1");
    let rec = Recording::new(SystemSeedOutcome::Written);
    let (code, out, err) = run_with(
        group_args(&i, &group_json(), &["--trust-domain", "dev-t1"]),
        &rec,
    );
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
    let r = report(&out);
    assert_eq!(r["kind"], "ingress_group");
    assert_eq!(r["group_id"], ig());
    assert_eq!(r["record_revision"], 1);
    assert_eq!(r["written"], true);
    assert_eq!(r["trust_domain"], "dev-t1");
    let groups = rec.groups.lock().unwrap();
    let g = &groups[0];
    assert_eq!(g.group_id, vec![0x1B; 16]);
    assert_eq!(g.revision, 1);
    assert_eq!(g.endpoints[0].endpoint_id, vec![0xE1; 16]);
    assert_eq!(g.members[0].node_id, vec![0xA1; 16]);
    assert_eq!(g.members[0].desired, MemberDesired::Serve as u32);
    assert!(g.members[0].s3_proxied.is_empty());
    assert_eq!(g.frontends[0].mode, FrontendMode::CustomerManaged as u32);
    let again = Recording::new(SystemSeedOutcome::Unchanged);
    let (code, out, err) = run_with(group_args(&i, &group_json(), &[]), &again);
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
    assert_eq!(report(&out)["written"], false);
}

/// ALLOW: the binding subcommand writes the System binding of the named principal; the report names it and the role.
/// DENY: another body under the key (`Differs`) is exit 1 with no report.
#[test]
fn s58_j_tool_the_binding_seed_and_a_differing_store() {
    let i = inputs("binding", "dev-t1");
    let rec = Recording::new(SystemSeedOutcome::Written);
    let (code, out, err) = run_with(binding_args(&i, &[]), &rec);
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
    let r = report(&out);
    assert_eq!(r["kind"], "system_binding");
    assert_eq!(r["principal"], pr(0xA1));
    assert_eq!(r["binding_id"], rb());
    assert_eq!(r["role"], "system.infrastructure-admin");
    let (b, login) = rec.bindings.lock().unwrap()[0].clone();
    assert_eq!(b.principal.as_bytes(), &[0xA1; 16]);
    assert_eq!(b.granted_by.as_bytes(), &[0x6B; 16]);
    assert_eq!(login, None, "no login rows without --login");
    assert!(r.get("login").is_none());
    let differs = Recording::new(SystemSeedOutcome::Differs);
    let (code, out, err) = run_with(binding_args(&i, &[]), &differs);
    assert_eq!(code, seed::EXIT_REFUSED, "{err}");
    assert!(out.is_empty(), "{out}");
    assert!(err.contains("nothing was written"), "{err}");
}

/// DENY: a production identity (a leaf outside `dev-*`), and a dev leaf of another `--trust-domain`, are refused
/// before the store write.
#[test]
fn s58_j_tool_a_production_leaf_is_refused_before_any_connection() {
    let rec = Recording::new(SystemSeedOutcome::Written);
    let p = inputs("prod", "prod");
    let (code, out, err) = run_with(group_args(&p, &group_json(), &[]), &rec);
    assert_eq!(code, seed::EXIT_REFUSED, "{err}");
    assert!(out.is_empty());
    let (code, _, err) = run_with(binding_args(&p, &[]), &rec);
    assert_eq!(code, seed::EXIT_REFUSED, "{err}");
    let d = inputs("other", "dev-t1");
    let (code, _, err) = run_with(binding_args(&d, &["--trust-domain", "dev-t2"]), &rec);
    assert_eq!(code, seed::EXIT_REFUSED, "{err}");
    assert!(err.contains("--trust-domain"), "{err}");
    assert_eq!(rec.calls(), 0, "the writer was called");
}

/// DENY before any connection: a group file with an unknown member, a missing one, a non-canonical or wrong-kind ID,
/// a numeric revision, an unknown enum name, and a group MD's record rules refuse (an IngressRevision of 0, a drain
/// bound above 900, a non-canonical address); usage: no subcommand, an unknown one, a flag of the other subcommand, a repeated flag, a non-canonical
/// principal.
#[test]
fn s58_j_tool_a_bad_input_is_refused_before_any_connection() {
    let i = inputs("bad", "dev-t1");
    let rec = Recording::new(SystemSeedOutcome::Written);
    let mut cases: Vec<(&str, serde_json::Value)> = Vec::new();
    let mut v = group_json();
    v["etag"] = "\"r1\"".into();
    cases.push(("an unknown member", v));
    let mut v = group_json();
    v.as_object_mut().unwrap().remove("drain_bound_s");
    cases.push(("a missing member", v));
    let mut v = group_json();
    v["group_id"] = ig().to_uppercase().into();
    cases.push(("a non-canonical group id", v));
    let mut v = group_json();
    v["group_id"] = pr(0x1B).into();
    cases.push(("another kind's id", v));
    let mut v = group_json();
    v["revision"] = 1.into();
    cases.push(("a numeric revision", v));
    let mut v = group_json();
    v["weights"] = "random".into();
    cases.push(("an unknown weights", v));
    let mut v = group_json();
    v["revision"] = "0".into();
    cases.push(("IngressRevision 0", v));
    let mut v = group_json();
    v["drain_bound_s"] = 901.into();
    cases.push(("a drain bound above 900", v));
    let mut v = group_json();
    v["members"][0]["s3"] = "198.51.100.011:9000".into();
    cases.push(("a non-canonical address", v));
    for (why, doc) in cases {
        let (code, out, err) = run_with(group_args(&i, &doc, &[]), &rec);
        assert_eq!(code, seed::EXIT_REFUSED, "{why}: {err}");
        assert!(out.is_empty(), "{why}");
    }
    assert_eq!(rec.calls(), 0, "the writer was called");
    for argv in [
        Vec::<String>::new(),
        vec!["bogus".into()],
        vec!["binding".into(), "--group-file".into(), "/x".into()],
        vec![
            "ingress-group".into(),
            "--pd".into(),
            "a".into(),
            "--pd".into(),
            "b".into(),
        ],
    ] {
        let (code, _, err) = run_with(os(argv.clone()), &rec);
        assert_eq!(code, seed::EXIT_USAGE, "{argv:?}: {err}");
    }
    let mut upper = binding_args(&i, &[]);
    upper[2] = pr(0xA1).to_uppercase().into();
    let (code, _, err) = run_with(upper, &rec);
    assert_eq!(code, seed::EXIT_USAGE, "{err}");
    assert_eq!(rec.calls(), 0);
}

// ---- --login -------------------------------------------------------------------------------------------------------

/// A fixed test password (never logged; asserted absent from every output).
const PASSWORD: &str = "tool-test-passphrase-alpha";

fn realm() -> String {
    RealmId::from_bytes([0x71; 16]).unwrap().to_text()
}

/// The binding arguments with `--login infra-admin --realm <rm> --password-file <file>`.
fn login_args(i: &Inputs, file: &Path, extra: &[&str]) -> Vec<OsString> {
    let mut v = binding_args(i, &[]);
    for s in [
        "--login".to_string(),
        "infra-admin".into(),
        "--realm".into(),
        realm(),
        "--password-file".into(),
        file.display().to_string(),
    ] {
        v.push(s.into());
    }
    v.extend(extra.iter().map(OsString::from));
    v
}

/// The password file `name` holding `PASSWORD` and a newline, at `mode`.
fn password_file(i: &Inputs, name: &str, mode: u32) -> PathBuf {
    i.d.file(name, format!("{PASSWORD}\n").as_bytes(), mode)
}

fn no_password_in(out: &str, err: &str) {
    assert!(!out.contains(PASSWORD), "the password is in the output");
    assert!(
        !err.contains(PASSWORD),
        "the password is in the error stream"
    );
}

/// ALLOW: a 0600 password file of this user: the writer gets the binding with the login in the realm, and the report
/// names the principal and the login, never the password. Mode 0400 is as good. Twice (`Unchanged`): exit 0, `written`
/// false.
#[test]
fn s58_j_tool_login_a_0600_password_file_seeds_the_login_rows() {
    let i = inputs("login", "dev-t1");
    let rec = Recording::new(SystemSeedOutcome::Written);
    let file = password_file(&i, "pw", 0o600);
    let (code, out, err) = run_with(login_args(&i, &file, &[]), &rec);
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
    no_password_in(&out, &err);
    let r = report(&out);
    assert_eq!(r["principal"], pr(0xA1));
    assert_eq!(r["login"], "infra-admin");
    assert_eq!(r["written"], true);
    let mut keys: Vec<&str> = r.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "binding_id",
            "kind",
            "login",
            "principal",
            "record_revision",
            "role",
            "trust_domain",
            "written"
        ],
        "the report names nothing else"
    );
    let (b, login) = rec.bindings.lock().unwrap()[0].clone();
    assert_eq!(b.principal.as_bytes(), &[0xA1; 16]);
    assert_eq!(
        login,
        Some((
            "infra-admin".to_owned(),
            RealmId::from_bytes([0x71; 16]).unwrap()
        ))
    );
    let ro = password_file(&i, "pw-ro", 0o400);
    let again = Recording::new(SystemSeedOutcome::Unchanged);
    let (code, out, err) = run_with(login_args(&i, &ro, &[]), &again);
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
    assert_eq!(report(&out)["written"], false);
    no_password_in(&out, &err);
}

/// DENY before any connection: a password file with a group or an other bit (0640, 0604, 0660), a symlink to a 0600
/// file, a directory, a relative path, a missing file, a password under 15 bytes, a login outside the grammar; every
/// one exit 1 with the writer never called and the password nowhere in the output.
#[test]
fn s58_j_tool_login_a_loose_or_symlinked_password_file_is_refused() {
    let i = inputs("login-deny", "dev-t1");
    let rec = Recording::new(SystemSeedOutcome::Written);
    let good = password_file(&i, "pw", 0o600);
    let mut cases: Vec<(&str, PathBuf, &str)> = Vec::new();
    for (name, mode) in [("g", 0o640), ("o", 0o604), ("go", 0o660)] {
        cases.push((
            "a group or other bit",
            password_file(&i, name, mode),
            "mode 0600",
        ));
    }
    let link = i.d.0.join("pw-link");
    std::os::unix::fs::symlink(&good, &link).unwrap();
    cases.push(("a symlink", link, "symlink"));
    let dir = i.d.0.join("pw-dir");
    std::fs::create_dir(&dir).unwrap();
    cases.push(("a directory", dir, "regular file"));
    cases.push(("a relative path", PathBuf::from("pw"), "absolute"));
    cases.push(("a missing file", i.d.0.join("absent"), "cannot be opened"));
    cases.push((
        "a short password",
        i.d.file("short", b"fourteen-bytes\n", 0o600),
        "15-256",
    ));
    for (why, file, says) in cases {
        let (code, out, err) = run_with(login_args(&i, &file, &[]), &rec);
        assert_eq!(code, seed::EXIT_REFUSED, "{why}: {err}");
        assert!(out.is_empty(), "{why}: {out}");
        assert!(err.contains(says), "{why}: {err}");
        no_password_in(&out, &err);
    }
    let mut upper = login_args(&i, &good, &[]);
    let at = upper.iter().position(|a| a == "infra-admin").unwrap();
    upper[at] = "Infra-Admin".into();
    let (code, _, err) = run_with(upper, &rec);
    assert_eq!(code, seed::EXIT_REFUSED, "{err}");
    assert!(err.contains("login grammar"), "{err}");
    assert_eq!(rec.calls(), 0, "the writer was called");
}

/// DENY usage: `--login` without `--realm` and `--password-file` (or any one without the others), a non-canonical
/// realm, and `--login` on the ingress-group subcommand. The store's refusals are exit 1 naming the rule, the password
/// nowhere: the login taken, an existing credential, a tenant principal's ID.
#[test]
fn s58_j_tool_login_usage_and_store_refusals() {
    let i = inputs("login-usage", "dev-t1");
    let rec = Recording::new(SystemSeedOutcome::Written);
    let file = password_file(&i, "pw", 0o600);
    let mut only_login = binding_args(&i, &[]);
    only_login.extend(["--login", "infra-admin"].map(OsString::from));
    let mut no_file = only_login.clone();
    no_file.extend(["--realm".into(), realm()].map(OsString::from));
    let mut bad_realm = login_args(&i, &file, &[]);
    let at = bad_realm
        .iter()
        .position(|a| a == realm().as_str())
        .unwrap();
    bad_realm[at] = realm().to_uppercase().into();
    let mut on_group = group_args(&i, &group_json(), &[]);
    on_group.extend(["--login", "infra-admin"].map(OsString::from));
    for (why, argv) in [
        ("--login alone", only_login),
        ("no --password-file", no_file),
        ("a non-canonical realm", bad_realm),
        ("--login on ingress-group", on_group),
    ] {
        let (code, _, err) = run_with(argv, &rec);
        assert_eq!(code, seed::EXIT_USAGE, "{why}: {err}");
    }
    assert_eq!(rec.calls(), 0);
    for (refusal, says) in [
        (
            SeedRefusal::LoginTaken,
            "held in the realm by another principal",
        ),
        (SeedRefusal::CredentialStands, "not replaced"),
        (SeedRefusal::PrincipalNotFresh, "tenant principal"),
        (SeedRefusal::RealmNotActive, "ProductRealm"),
    ] {
        let store = Recording::new(SystemSeedOutcome::Refused(refusal));
        let (code, out, err) = run_with(login_args(&i, &file, &[]), &store);
        assert_eq!(code, seed::EXIT_REFUSED, "{refusal:?}: {err}");
        assert!(out.is_empty());
        assert!(err.contains(says), "{refusal:?}: {err}");
        assert!(err.contains("nothing was written"), "{err}");
        no_password_in(&out, &err);
    }
}

/// The reader on its own (`read_password_file`): the newline is dropped and the bytes are the file's; a file over the
/// product's 256 bytes and a newline is refused.
#[test]
fn s58_j_tool_login_the_password_file_reader() {
    let i = inputs("login-reader", "dev-t1");
    let file = password_file(&i, "pw", 0o600);
    assert_eq!(
        seed::read_password_file(&file).unwrap().as_slice(),
        PASSWORD.as_bytes()
    );
    let long = i.d.file("long", &[b'a'; 258], 0o600);
    let e = seed::read_password_file(&long).unwrap_err();
    assert!(e.contains("longer than 256"), "{e}");
    let max = i.d.file("max", &[b'a'; 256], 0o600);
    assert_eq!(seed::read_password_file(&max).unwrap().len(), 256);
}

// ---- tenant (S2.9) -------------------------------------------------------------------------------------------------

fn tn() -> String {
    TenantId::from_bytes([0x2E; 16]).unwrap().to_text()
}

/// `tenant --tenant <tn> --name tenant-two --root <pr> --login t2-root --realm <rm> --password-file <file>`, then the
/// common flags and `extra`.
fn tenant_args(i: &Inputs, file: &Path, extra: &[&str]) -> Vec<OsString> {
    let mut v = vec![
        "tenant".to_string(),
        "--tenant".into(),
        tn(),
        "--name".into(),
        "tenant-two".into(),
        "--root".into(),
        pr(0xD1),
        "--login".into(),
        "t2-root".into(),
        "--realm".into(),
        realm(),
        "--password-file".into(),
        file.display().to_string(),
    ];
    v.extend(common(i));
    v.extend(extra.iter().map(|s| (*s).to_string()));
    os(v)
}

/// ALLOW: the tenant subcommand hands the writer the tenant, its canonical name, the root and the root's login in the
/// realm; the report names the IDs and the login only (never the password, its verifier or the credential ID).
/// Twice (`Unchanged`): exit 0, `written` false.
#[test]
fn s29_tool_tenant_seeds_the_second_tenants_root_login() {
    let i = inputs("tenant", "dev-t1");
    let rec = Recording::new(SystemSeedOutcome::Written);
    let file = password_file(&i, "pw", 0o600);
    let (code, out, err) = run_with(tenant_args(&i, &file, &[]), &rec);
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
    no_password_in(&out, &err);
    let r = report(&out);
    assert_eq!(r["kind"], "tenant_root");
    assert_eq!(r["tenant_id"], tn());
    assert_eq!(r["root"], pr(0xD1));
    assert_eq!(r["login"], "t2-root");
    assert_eq!(r["written"], true);
    let mut keys: Vec<&str> = r.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "kind",
            "login",
            "record_revision",
            "root",
            "tenant_id",
            "trust_domain",
            "written"
        ],
        "the report names nothing else"
    );
    let (s, login) = rec.tenants.lock().unwrap()[0].clone();
    assert_eq!(s.tenant.as_bytes(), &[0x2E; 16]);
    assert_eq!(s.name.as_str(), "tenant-two");
    assert_eq!(s.root.as_bytes(), &[0xD1; 16]);
    assert_eq!(
        login,
        (
            "t2-root".to_owned(),
            RealmId::from_bytes([0x71; 16]).unwrap()
        )
    );
    let again = Recording::new(SystemSeedOutcome::Unchanged);
    let (code, out, err) = run_with(tenant_args(&i, &file, &[]), &again);
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
    assert_eq!(report(&out)["written"], false);
}

/// DENY usage (exit 2): a tenant without `--login` (the three login flags are required), a non-canonical tenant ID,
/// `--root` on binding, `--tenant` twice. DENY before any connection (exit 1): a tenant name outside SEAM-02's rule
/// (upper case, never folded), a loose password file. The store's refusals are exit 1 naming the rule: the name held by
/// another tenant, the login held by another principal.
#[test]
fn s29_tool_tenant_usage_and_refusals() {
    let i = inputs("tenant-deny", "dev-t1");
    let rec = Recording::new(SystemSeedOutcome::Written);
    let file = password_file(&i, "pw", 0o600);
    let good = tenant_args(&i, &file, &[]);
    let drop_flag = |argv: &[OsString], flag: &str| -> Vec<OsString> {
        let at = argv.iter().position(|a| a == flag).unwrap();
        let mut v = argv.to_vec();
        v.drain(at..at + 2);
        v
    };
    let mut upper_id = good.clone();
    upper_id[2] = tn().to_uppercase().into();
    let mut root_on_binding = binding_args(&i, &[]);
    root_on_binding.extend(["--root".into(), pr(0xD1)].map(OsString::from));
    let twice = tenant_args(&i, &file, &["--tenant", &tn()]);
    for (why, argv) in [
        ("no --login", drop_flag(&good, "--login")),
        ("no --password-file", drop_flag(&good, "--password-file")),
        ("a non-canonical tenant", upper_id),
        ("--root on binding", root_on_binding),
        ("--tenant twice", twice),
    ] {
        let (code, _, err) = run_with(argv, &rec);
        assert_eq!(code, seed::EXIT_USAGE, "{why}: {err}");
    }
    let mut upper_name = good.clone();
    upper_name[4] = "Tenant-Two".into();
    let (code, out, err) = run_with(upper_name, &rec);
    assert_eq!(code, seed::EXIT_REFUSED, "{err}");
    assert!(out.is_empty());
    assert!(err.contains("tenant name"), "{err}");
    let loose = password_file(&i, "pw-g", 0o640);
    let (code, _, err) = run_with(tenant_args(&i, &loose, &[]), &rec);
    assert_eq!(code, seed::EXIT_REFUSED, "{err}");
    assert!(err.contains("mode 0600"), "{err}");
    assert_eq!(rec.calls(), 0, "the writer was called");
    for (refusal, says) in [
        (SeedRefusal::TenantNameTaken, "held by another tenant"),
        (
            SeedRefusal::LoginTaken,
            "held in the realm by another principal",
        ),
    ] {
        let store = Recording::new(SystemSeedOutcome::Refused(refusal));
        let (code, out, err) = run_with(tenant_args(&i, &file, &[]), &store);
        assert_eq!(code, seed::EXIT_REFUSED, "{refusal:?}: {err}");
        assert!(out.is_empty());
        assert!(err.contains(says), "{refusal:?}: {err}");
        assert!(err.contains("nothing was written"), "{err}");
        no_password_in(&out, &err);
    }
}
