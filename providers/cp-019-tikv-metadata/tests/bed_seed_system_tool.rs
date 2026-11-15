//! The bed system seed tool (`examples/bed-seed-system`, S5.8 slice 1 part J) end to end over an in-memory writer: its
//! arguments and group file, MD's record rules before any connection, its trust-domain gate before the one store
//! write, and its report (as `bed_seed_time_policy_tool`).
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

use nv_stx_cp_019_tikv_metadata::bed_system_seed::{SystemBindingSeed, SystemSeedOutcome};
use nv_stx_metadata::records::ingress_group::{FrontendMode, IngressGroup, MemberDesired};
use nv_stx_types::id::{EndpointId, IngressGroupId, NodeId, PrincipalId, RoleBindingId};
use support::{Dir, pki_files};

/// Records every write it is asked for and answers `answer`; the only "connection".
struct Recording {
    groups: Mutex<Vec<IngressGroup>>,
    bindings: Mutex<Vec<SystemBindingSeed>>,
    answer: SystemSeedOutcome,
}

impl Recording {
    fn new(answer: SystemSeedOutcome) -> Self {
        Self {
            groups: Mutex::new(Vec::new()),
            bindings: Mutex::new(Vec::new()),
            answer,
        }
    }
    fn calls(&self) -> usize {
        self.groups.lock().unwrap().len() + self.bindings.lock().unwrap().len()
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
    fn binding(&self, _a: &seed::Args, s: &SystemBindingSeed) -> Result<SystemSeedOutcome, String> {
        self.bindings.lock().unwrap().push(*s);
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
    let b = rec.bindings.lock().unwrap()[0];
    assert_eq!(b.principal.as_bytes(), &[0xA1; 16]);
    assert_eq!(b.granted_by.as_bytes(), &[0x6B; 16]);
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
