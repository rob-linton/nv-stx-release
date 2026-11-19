//! SEAM-16 V9 (the descriptor lint and the digest equalities), V10's authority half and V11 (capability and resource
//! ceilings) inside SEAM-19 §3.15 step 8, through `verify_slice`. Every refusal is `EXT_PACKAGE_REJECTED` with its
//! SEAM-16 §3.6 subcode as the detail prefix, and is paired with an acceptance that differs from it in one place.
//!
//! The capability registry (`schemas/records/ext-capability-registry.v1.json`) is also checked against the SEAM-16
//! §3.14.1 table text, an oracle independent of the JSON file.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11
#![recursion_limit = "256"] // the complete extension object is one `json!` literal

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::path::Path;

use nv_stx_package::assemble::configless_release_descriptor;
use nv_stx_package::json::jcs;
use nv_stx_package::manifest::FileMode;
use nv_stx_package::{
    AdmissionMode, ArtifactManifest, ArtifactWriter, CapabilityRegistry, CeilingSet, Ceilings,
    DepCode, InstallAuthority, PlatformFacts, SANDBOX_MAXIMA, VerificationPolicy, VerifyError,
    WriterFile, sha256, verify_slice,
};
use serde_json::{Value, json};

const REV: &str = "0123456789abcdef0123456789abcdef01234567";
const RUSTC: &str = "rustc 1.98.1 (48a229cea 2026-09-01)";
const NAME: &str = "ext-step8";
const DESCRIPTOR_PATH: &str = "share/config.json";

fn hex(b: &[u8; 32]) -> String {
    nv_stx_package::digest::hex(b)
}

fn elf() -> Vec<u8> {
    let mut h = vec![0u8; 64];
    h[..4].copy_from_slice(b"\x7fELF");
    h[4] = 2;
    h[5] = 1;
    h[6] = 1;
    h[16..18].copy_from_slice(&2u16.to_le_bytes());
    h[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    h.extend_from_slice(b"ext-step8 worker\n");
    h
}

fn record(bin: &[u8]) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schema": "nv-stx.workspace.build-record.v1", "artifact": "worker", "package": "worker", "version": "0.3.0",
        "artifact_class": "card", "profile": "release", "target": "aarch64-unknown-linux-gnu", "cpu_baseline": "neon",
        "features": [], "source": {"revision": REV, "dirty": false, "tree_sha256": "11".repeat(32)},
        "lockfile_sha256": "22".repeat(32), "dependency_closure_sha256": "33".repeat(32),
        "toolchain": {"rustc": RUSTC, "cargo": "cargo 1.98.1", "host": "aarch64-unknown-linux-gnu", "linker": "cc"},
        "builder": {"image": "test", "network": "offline", "kind": "native-aarch64"}, "native_sdk": null,
        "binary": {"sha256": hex(&sha256(bin)), "size_bytes": bin.len(), "build_id": "44".repeat(20),
                   "elf_machine": "AArch64", "glibc_max": "GLIBC_2.34", "needed": ["libc.so.6"]},
        "debug": {"path": format!(".build-id/44/{}.debug", "44".repeat(19)), "sha256": "55".repeat(32)},
        "sbom": {"sha256": "66".repeat(32)}, "unsafe_inventory": {"sha256": "77".repeat(32)}, "checks": {"elf": "pass"}
    }))
    .unwrap()
}

/// One package: the manifest as JSON (changeable before it is built) and the descriptor bytes it carries.
struct Pkg {
    manifest: Value,
    descriptor: Vec<u8>,
}

/// A development bucket plugin that passes every check of steps 1-14 under node authority with the interim ceilings:
/// a packed configless descriptor (V9), a consistent extension (V10), no capability and worker resources at the
/// sandbox maxima (V11).
fn pkg() -> Pkg {
    let (descriptor, digest) = configless_release_descriptor(NAME, "bucket_binding").unwrap();
    let manifest = json!({
        "schema": "nv-stx.artifact.v1", "artifact_kind": "plugin", "name": NAME, "version": "0.3.0",
        "release_id": "ext-step8-0.3.0", "publisher": {"id": "dev-local", "display": NAME},
        "execution_class": "processing-worker",
        "target": {"triple": "aarch64-unknown-linux-gnu", "cpu_features": ["neon"], "glibc_max": "2.35", "kernel_min": "5.15",
                   "os": [], "bsp": [], "cards": []},
        "abi": {}, "entrypoints": [{"name": "worker", "path": "bin/worker", "kind": "worker"}],
        "files": [], "dependencies": [],
        "privileges": {"class": "bucket-plugin", "capabilities": [], "egress_profiles": [],
                       "native_operations": [], "unsafe_exception": false},
        "resources": {"memory_bytes": 256 << 20, "memlock_bytes": 0, "cpu_milli": 1000, "hugepages_2m": 0, "disk_bytes": 0},
        "config": {"descriptor_path": DESCRIPTOR_PATH, "schema_sha256": hex(&digest)},
        "build": {"source_revision": REV, "source_tree_sha256": "11".repeat(32), "lockfile_sha256": "22".repeat(32),
                  "toolchain_rustc": RUSTC, "records": [{"entrypoint": "worker", "path": "share/build-record.json"}]},
        "sbom": {"path": "share/sbom.json", "format": "cyclonedx-json"},
        "license": {"spdx": "LicenseRef-test", "redistribution": false},
        "development_only": true, "security_version": 1, "total_size_bytes": 0,
        "extension": {
            "extension_version": 1, "required_features": [], "class": "bucket-plugin",
            "hosting": {"modes": ["sandboxed-worker"], "entry": "worker"},
            "native_dependencies": [],
            "hooks": [{"hook": "put.admit", "bundle": "core", "required": true, "mode": "sync"}],
            "bundles": [{"id": "core", "required": true, "hooks": ["put.admit"], "valid_with": []}],
            "provides": [], "capabilities": [], "egress": [], "callbacks": [], "output_schemas": [],
            "worker_resources": {"pids": 32, "fds": 64, "scratch_bytes": 64 << 20, "output_ratio": 8000},
            "properties": {"deterministic": true, "range_independent": true, "streaming": false},
            "processing_profiles": ["metadata-only"], "state_schemas": [],
            "failure_modes": [{"hook": "put.admit", "on_timeout": "deny", "on_error": "deny", "on_crash": "deny"}],
            "errors": [],
            "compatible_profiles": {"security": [], "transport": []},
            "unsafe_inventory": {"forbid_unsafe": true, "unsafe_crates": [], "ffi": []}
        }
    });
    Pkg {
        manifest,
        descriptor,
    }
}

impl Pkg {
    /// Requests `names` (each at version 1), in `extension.capabilities` and in the `privileges` projection.
    fn with_capabilities(mut self, names: &[&str]) -> Self {
        let caps: Vec<Value> = names
            .iter()
            .map(|n| json!({"name": n, "version": "1", "reason": "test"}))
            .collect();
        let mut sorted: Vec<&str> = names.to_vec();
        sorted.sort_unstable();
        self.manifest["extension"]["capabilities"] = json!(caps);
        self.manifest["privileges"]["capabilities"] = json!(sorted);
        self
    }

    /// Replaces the descriptor with `d` (JCS bytes) and sets `config.schema_sha256` to its declared digest.
    fn with_descriptor(mut self, d: &Value) -> Self {
        self.descriptor = jcs(d).unwrap();
        let declared = d["schema_digest"].as_str().unwrap();
        self.manifest["config"]["schema_sha256"] = json!(declared.trim_start_matches("sha256:"));
        self
    }
}

/// A packed descriptor whose `schema_digest` is the true SHA-256 of JCS(`scopes`).
fn descriptor_with(schema: Value, configless: bool) -> Value {
    let scopes = json!([{"scope": "bucket_binding", "schema": schema}]);
    let digest = sha256(&jcs(&scopes).unwrap());
    json!({"descriptor_version": "1", "schema_version": "1", "schema_digest": format!("sha256:{}", hex(&digest)),
           "package_id": NAME, "required_features": [], "scopes": scopes, "fields": [], "callbacks": [],
           "configless": configless})
}

fn build(p: &Pkg) -> (Vec<u8>, nv_stx_package::ArtifactDigest) {
    let template: ArtifactManifest = serde_json::from_value(p.manifest.clone()).unwrap();
    let bin = elf();
    let rec = record(&bin);
    let sbom = b"{\"bomFormat\":\"CycloneDX\"}".to_vec();
    let files = vec![
        WriterFile {
            path: "bin/worker".into(),
            mode: FileMode::Executable,
            source: &bin,
        },
        WriterFile {
            path: "share/build-record.json".into(),
            mode: FileMode::ReadOnly,
            source: &rec,
        },
        WriterFile {
            path: "share/sbom.json".into(),
            mode: FileMode::ReadOnly,
            source: &sbom,
        },
        WriterFile {
            path: DESCRIPTOR_PATH.into(),
            mode: FileMode::ReadOnly,
            source: &p.descriptor,
        },
    ];
    let w = ArtifactWriter::new(template, files).unwrap();
    let mut out = Vec::new();
    w.write_to(&mut out, &[]).unwrap();
    (out, w.artifact_digest())
}

fn platform() -> PlatformFacts {
    PlatformFacts {
        triple: "aarch64-unknown-linux-gnu".into(),
        cpu_features: vec!["neon".into()],
        glibc: "2.39".into(),
        kernel: "6.8".into(),
        os: "ubuntu-24.04".into(),
        bsp: "BF-BSP-4.16.0".into(),
        doca: None,
        card: "bf3-b3220".into(),
        ..PlatformFacts::default()
    }
}

/// The interim node ceilings with the tenant's own ceiling set to the node's (so tenant = node ∩ node = node).
fn ceilings_with_tenant() -> Ceilings {
    let mut c = Ceilings::interim_node().unwrap();
    c.tenant = Some(c.node.clone());
    c
}

/// Verifies `p` under `authority` and `ceilings`: `Ok` or the step-8 refusal's detail (any other refusal panics).
fn verdict(
    p: &Pkg,
    authority: InstallAuthority,
    ceilings: Option<&Ceilings>,
) -> Result<(), String> {
    let (bytes, digest) = build(p);
    let pf = platform();
    let policy = VerificationPolicy {
        mode: AdmissionMode::Development {
            epoch: NonZeroU64::new(3).unwrap(),
        },
        trust: None,
        platform: &pf,
        abi_basis: nv_stx_package::AbiBasis::InstalledHost,
        staging_budget_bytes: 1 << 31,
        expected_digest: Some(digest),
        now_unix_s: None,
        install_authority: authority,
        ceilings,
    };
    match verify_slice(&bytes, &policy) {
        Ok(_) => Ok(()),
        Err(VerifyError::Rejected(r)) => {
            assert_eq!(
                (r.code, r.step()),
                (DepCode::ExtPackageRejected, 8),
                "{}",
                r.detail
            );
            Err(r.detail)
        }
        Err(e) => panic!("no verdict: {e:?}"),
    }
}

fn node(p: &Pkg) -> Result<(), String> {
    verdict(
        p,
        InstallAuthority::Node,
        Some(&Ceilings::interim_node().unwrap()),
    )
}

fn tenant(p: &Pkg, c: &Ceilings) -> Result<(), String> {
    verdict(p, InstallAuthority::Tenant, Some(c))
}

#[track_caller]
fn refused_with(got: Result<(), String>, subcode: &str, mention: &str) {
    let detail = got.expect_err(subcode);
    assert!(
        detail.starts_with(&format!("{subcode}: ")) && detail.contains(mention),
        "want {subcode} mentioning {mention:?}, got {detail}"
    );
}

#[test]
fn the_base_package_is_admitted_under_node_and_tenant_authority() {
    // the paired positive of every refusal below
    assert_eq!(node(&pkg()), Ok(()));
    assert_eq!(tenant(&pkg(), &ceilings_with_tenant()), Ok(()));
}

#[test]
fn v9_schema_digest_mismatch_is_refused() {
    // (a) the manifest's config.schema_sha256 is not the descriptor's schema_digest
    let mut p = pkg();
    p.manifest["config"]["schema_sha256"] = json!(hex(&sha256(b"{}")));
    refused_with(node(&p), "schema_digest_mismatch", "schema_sha256");
    // (b) the descriptor declares a schema_digest that is not SHA-256 over JCS(scopes) (the manifest agrees with it)
    let mut d = descriptor_with(
        json!({"additionalProperties": false, "type": "object"}),
        true,
    );
    d["schema_digest"] = json!(format!("sha256:{}", "ab".repeat(32)));
    refused_with(
        node(&pkg().with_descriptor(&d)),
        "schema_digest_mismatch",
        "scopes",
    );
    // paired positive: the same descriptor with its true digest is admitted
    let d = descriptor_with(
        json!({"additionalProperties": false, "type": "object"}),
        true,
    );
    assert_eq!(node(&pkg().with_descriptor(&d)), Ok(()));
}

#[test]
fn v9_descriptor_invalid_unknown_keyword_is_refused() {
    let string_field = |extra: Option<(&str, Value)>| {
        let mut f = json!({"type": "string", "maxLength": 64});
        if let Some((k, v)) = extra {
            f[k] = v;
        }
        json!({"type": "object", "additionalProperties": false, "properties": {"label": f}})
    };
    for (what, kw, v) in [
        ("an unknown keyword", "x-nv-stx-unknown", json!(1)),
        ("a regular expression", "pattern", json!("^a+$")),
        ("a reference", "$ref", json!("#/defs/x")),
        ("a format", "format", json!("email")),
    ] {
        let d = descriptor_with(string_field(Some((kw, v))), false);
        refused_with(node(&pkg().with_descriptor(&d)), "descriptor_invalid", kw);
        let _ = what;
    }
    // paired positive: the same schema without the keyword is inside the subset and admitted
    let d = descriptor_with(string_field(None), false);
    assert_eq!(node(&pkg().with_descriptor(&d)), Ok(()));
    // and a descriptor that is not one at all
    let mut p = pkg();
    p.descriptor = b"{}".to_vec();
    refused_with(node(&p), "descriptor_invalid", "");
}

#[test]
fn v9_admits_an_exact_number_field_and_refuses_a_spec_the_engine_refuses() {
    // V9 on SEAM-17 §3.16.4: the R5 refusal of `x-nv-stx-*` is lifted for the exact-number engine's keywords
    let schema = |kw: Value| {
        json!({"type": "object", "additionalProperties": false, "properties": {
            "ratio": {"type": "string", "maxLength": 16, "x-nv-stx-exact-number": kw},
            "shards": {"type": "integer", "minimum": 1, "x-nv-stx-step": {"size": "5", "base": "1"}}}})
    };
    let ok = json!({"kind": "decimal", "minimum": "0.5", "maximum": "10", "step": "0.25", "step_base": "0"});
    let d = descriptor_with(schema(ok), false);
    assert_eq!(node(&pkg().with_descriptor(&d)), Ok(()));
    for (kw, mention) in [
        (
            json!({"kind": "decimal", "minimum": "10", "maximum": "0.5"}),
            "empty range",
        ),
        (json!({"kind": "integer", "minimum": "0.5"}), "minimum"),
        (
            json!({"kind": "decimal", "exclusive_minimum": true}),
            "exclusive_minimum",
        ),
    ] {
        let d = descriptor_with(schema(kw), false);
        refused_with(
            node(&pkg().with_descriptor(&d)),
            "descriptor_invalid",
            mention,
        );
    }
}

#[test]
fn v11_capability_ceiling_is_refused() {
    // a capability the registry does not list
    refused_with(
        node(&pkg().with_capabilities(&["source.teleport"])),
        "capability_ceiling",
        "source.teleport",
    );
    // a registered capability at a version the registry does not have
    let mut p = pkg().with_capabilities(&["metadata.read"]);
    p.manifest["extension"]["capabilities"][0]["version"] = json!("2");
    refused_with(node(&p), "capability_ceiling", "version 2");
    // paired positive: the registered capability at its version
    assert_eq!(node(&pkg().with_capabilities(&["metadata.read"])), Ok(()));
}

/// One resource case: the field the refusal names, and the manifest edit that puts it one above its maximum.
type ResourceCase = (&'static str, fn(&mut Value));

#[test]
fn v11_resource_ceiling_is_refused() {
    let cases: [ResourceCase; 4] = [
        ("worker_resources.pids", |m| {
            m["extension"]["worker_resources"]["pids"] = json!(33)
        }),
        ("worker_resources.output_ratio", |m| {
            m["extension"]["worker_resources"]["output_ratio"] = json!(8001)
        }),
        ("resources.memory_bytes", |m| {
            m["resources"]["memory_bytes"] = json!((256u64 << 20) + 1)
        }),
        ("resources.cpu_milli", |m| {
            m["resources"]["cpu_milli"] = json!(1001)
        }),
    ];
    for (what, edit) in cases {
        let mut p = pkg();
        edit(&mut p.manifest);
        refused_with(node(&p), "resource_ceiling", what);
    }
    // paired positive: the base package sits exactly at every maximum
    assert_eq!(node(&pkg()), Ok(()));
    assert_eq!(SANDBOX_MAXIMA.pids, 32);
}

/// The bucket plugin turned into SEAM-16's own valid static data-path provider (a privileged class): its fixture's
/// `extension` and `privileges`, `artifact_kind = provider`, and a `service` entrypoint.
fn data_path_provider() -> Pkg {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../schemas/records/fixtures/ext/package-manifest/valid/data-path-provider-static.json",
    );
    let f: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let mut p = pkg();
    p.manifest["artifact_kind"] = f["artifact_kind"].clone();
    p.manifest["execution_class"] = f["execution_class"].clone();
    p.manifest["extension"] = f["extension"].clone();
    p.manifest["privileges"] = f["privileges"].clone();
    p.manifest["entrypoints"][0]["kind"] = json!("service");
    p
}

#[test]
fn v10_class_not_permitted_tenant_privileged_class() {
    // a data-path-provider is a privileged class (only bucket-plugin is tenant-installable): the node install of the
    // same package passes, the tenant one with the same ceilings is refused class_not_permitted
    let p = data_path_provider();
    assert_eq!(node(&p), Ok(()));
    refused_with(
        tenant(&p, &ceilings_with_tenant()),
        "class_not_permitted",
        "class data-path-provider is privileged",
    );
}

#[test]
fn tenant_refusals_privileged_capability_unsafe_exception_and_native() {
    // native.map-window is privileged (§3.14.1 "never via tenant approval"): the node install passes; for a tenant the
    // tenant ceiling excludes it, so V11 refuses it (capability_ceiling), even though the tenant's own ceiling lists it
    let p = pkg().with_capabilities(&["native.map-window"]);
    assert_eq!(node(&p), Ok(()));
    let c = ceilings_with_tenant();
    assert!(
        c.tenant
            .as_ref()
            .unwrap()
            .capabilities
            .values()
            .any(|n| n.contains("native.map-window")),
        "the tenant's own ceiling lists the privileged capability, so only the exclusion refuses it"
    );
    refused_with(
        tenant(&p, &c),
        "capability_ceiling",
        "native.map-window is privileged",
    );
    // an unsafe exception needs node authority
    let mut u = pkg();
    u.manifest["extension"]["unsafe_inventory"]["forbid_unsafe"] = json!(false);
    u.manifest["privileges"]["unsafe_exception"] = json!(true);
    assert_eq!(node(&u), Ok(()));
    refused_with(
        tenant(&u, &ceilings_with_tenant()),
        "class_not_permitted",
        "unsafe exception",
    );
    // and a native dependency the node has not system-qualified; qualified, the tenant install passes
    let mut n = pkg();
    n.manifest["extension"]["native_dependencies"] = json!([{"name": "qualified-lib", "soname": "libq.so.1",
        "version": "1.0", "sha256": "3c".repeat(32), "qualification_ref": "nvq-native-test"}]);
    assert_eq!(node(&n), Ok(()));
    let mut c = ceilings_with_tenant();
    refused_with(
        tenant(&n, &c),
        "class_not_permitted",
        "not system-qualified",
    );
    c.system_qualified_native.insert("3c".repeat(32));
    assert_eq!(tenant(&n, &c), Ok(()));
}

#[test]
fn a_tenant_ceiling_only_narrows_the_node_ceiling() {
    // the tenant's own ceiling lacks metadata.read: the node install passes, the tenant install is refused
    let p = pkg().with_capabilities(&["metadata.read"]);
    let mut c = ceilings_with_tenant();
    let t = c.tenant.as_mut().unwrap();
    for names in t.capabilities.values_mut() {
        names.remove("metadata.read");
    }
    assert_eq!(node(&p), Ok(()));
    refused_with(tenant(&p, &c), "capability_ceiling", "metadata.read");
    // a tenant ceiling wider than the node's adds nothing: node ∩ tenant keeps the node's maxima
    let mut wide = ceilings_with_tenant();
    wide.tenant.as_mut().unwrap().worker.pids = 1000;
    let mut q = pkg();
    q.manifest["extension"]["worker_resources"]["pids"] = json!(33);
    refused_with(
        tenant(&q, &wide),
        "resource_ceiling",
        "worker_resources.pids",
    );
    // tenant authority without a tenant ceiling fails closed
    refused_with(
        verdict(
            &pkg(),
            InstallAuthority::Tenant,
            Some(&Ceilings::interim_node().unwrap()),
        ),
        "capability_ceiling",
        "tenant ceiling",
    );
}

#[test]
fn no_ceilings_refuse_every_plugin() {
    // SEAM-16 INV-EXT-08: nothing to check against means refused, whatever the authority
    for authority in [InstallAuthority::Node, InstallAuthority::Tenant] {
        refused_with(
            verdict(&pkg(), authority, None),
            "capability_ceiling",
            "no ceilings",
        );
    }
}

/// SEAM-16 §3.14.1 parsed from the seam text: family name → (privileged, body).
fn seam_table() -> BTreeMap<String, (bool, bool)> {
    let doc = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../PLANS/architecture/seams/SEAM-16-plugin-extension.md");
    let text = std::fs::read_to_string(doc).unwrap();
    let section = text
        .split("#### 3.14.1 Capability registry")
        .nth(1)
        .unwrap()
        .split("#### 3.14.2")
        .next()
        .unwrap();
    let mut out = BTreeMap::new();
    for line in section.lines().filter(|l| l.starts_with("| `")) {
        let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
        let privileged = cells[2].contains("never via tenant approval");
        let body = match cells[3] {
            "body" => true,
            "non-body" => false,
            other => panic!("body class {other:?}"),
        };
        for name in cells[0].split(", ") {
            let name = name.trim_matches('`');
            let family = name.split([':', '{']).next().unwrap().trim_end_matches(':');
            out.insert(family.to_owned(), (privileged, body));
        }
    }
    out
}

#[test]
fn the_capability_registry_follows_seam_16_section_3_14_1() {
    let reg = CapabilityRegistry::v1().unwrap();
    let got: BTreeMap<String, (bool, bool)> = reg
        .capabilities
        .iter()
        .map(|c| {
            let body = matches!(
                c.body_class,
                nv_stx_package::extension::ceilings::BodyClass::Body
            );
            (c.name.clone(), (c.privileged, body))
        })
        .collect();
    let want = seam_table();
    assert_eq!(want.len(), 17, "{want:?}");
    assert_eq!(got, want);
    // the node ceiling built from it admits each name for every class the registry lists
    let set = CeilingSet::from_registry(reg, SANDBOX_MAXIMA);
    for c in &reg.capabilities {
        for class in &c.classes {
            assert!(set.capabilities[class].contains(&c.name), "{}", c.name);
        }
    }
}

// ---- WP-D2-02 slice 7: extension.metrics, the approved set of host method 0x000A ----

/// A counter and a gauge, with plain-text help.
const TWO_METRICS: [(&str, &str, &str); 2] = [
    ("rows_seen", "counter", "rows the validator read"),
    ("queue_depth", "gauge", "rows waiting"),
];

impl Pkg {
    /// Declares `metrics` as `(name, kind, help)` (none: no `metrics` member) and, when `emit`, requests `metric.emit`
    /// in `extension.capabilities` and in the `privileges` projection.
    fn with_metrics(self, metrics: &[(&str, &str, &str)], emit: bool) -> Self {
        let mut p = if emit {
            self.with_capabilities(&["metric.emit"])
        } else {
            self
        };
        if !metrics.is_empty() {
            let decls: Vec<Value> = metrics
                .iter()
                .map(|(name, kind, help)| json!({"name": name, "kind": kind, "help": help}))
                .collect();
            p.manifest["extension"]["metrics"] = json!(decls);
        }
        p
    }
}

/// Verifies `p` under node authority and requires the step-3 schema refusal; returns its detail.
#[track_caller]
fn refused_at_step_3(p: &Pkg) -> String {
    let (bytes, digest) = build(p);
    let pf = platform();
    let ceilings = Ceilings::interim_node().unwrap();
    let policy = VerificationPolicy {
        mode: AdmissionMode::Development {
            epoch: NonZeroU64::new(3).unwrap(),
        },
        trust: None,
        platform: &pf,
        abi_basis: nv_stx_package::AbiBasis::InstalledHost,
        staging_budget_bytes: 1 << 31,
        expected_digest: Some(digest),
        now_unix_s: None,
        install_authority: InstallAuthority::Node,
        ceilings: Some(&ceilings),
    };
    match verify_slice(&bytes, &policy) {
        Err(VerifyError::Rejected(r)) => {
            assert_eq!(
                (r.code, r.step()),
                (DepCode::ManifestUnknownRequired, 3),
                "{}",
                r.detail
            );
            r.detail
        }
        Ok(_) => panic!("admitted; want the step-3 schema refusal"),
        Err(e) => panic!("no verdict: {e:?}"),
    }
}

/// ALLOW: a counter and a gauge declared with `metric.emit` requested are admitted under node and tenant authority; so
/// are 64 declarations (the schema's maximum) and help at 256 bytes of non-ASCII plain text. The `privileges` projection
/// is unchanged by `metrics` (only the capability is projected).
#[test]
fn declared_metrics_with_metric_emit_are_admitted() {
    let p = pkg().with_metrics(&TWO_METRICS, true);
    assert_eq!(
        p.manifest["privileges"]["capabilities"],
        json!(["metric.emit"])
    );
    assert_eq!(node(&p), Ok(()));
    assert_eq!(tenant(&p, &ceilings_with_tenant()), Ok(()));
    let names: Vec<String> = (0..64).map(|i| format!("m{i}")).collect();
    let many: Vec<(&str, &str, &str)> = names.iter().map(|n| (n.as_str(), "gauge", "m")).collect();
    assert_eq!(node(&pkg().with_metrics(&many, true)), Ok(()));
    let help = format!("{}€", "r".repeat(253));
    assert_eq!(help.len(), 256);
    assert_eq!(
        node(&pkg().with_metrics(&[("rows", "counter", help.as_str())], true)),
        Ok(())
    );
}

/// DENY (V10, `manifest_inconsistent`): a duplicate name, `metric.emit` without metrics, metrics without `metric.emit`,
/// and a name with the reserved prefix `nvstx_`. Each is the admitted package of the test above changed in one place.
#[test]
fn v10_refuses_each_metric_inconsistency() {
    let dup = [
        TWO_METRICS[0],
        TWO_METRICS[1],
        ("rows_seen", "gauge", "again"),
    ];
    for (what, p, mention) in [
        (
            "a duplicate name",
            pkg().with_metrics(&dup, true),
            "rows_seen declared twice",
        ),
        (
            "metric.emit without metrics",
            pkg().with_metrics(&[], true),
            "metric.emit",
        ),
        (
            "metrics without metric.emit",
            pkg().with_metrics(&TWO_METRICS, false),
            "metric.emit",
        ),
        (
            "the reserved prefix",
            pkg().with_metrics(&[("nvstx_rows", "counter", "rows")], true),
            "nvstx_rows",
        ),
    ] {
        let got = node(&p);
        assert!(got.is_err(), "{what}: admitted");
        refused_with(got, "manifest_inconsistent", mention);
    }
    // a name that only contains nvstx is not the prefix
    assert_eq!(
        node(&pkg().with_metrics(&[("rows_nvstx_seen", "counter", "rows")], true)),
        Ok(())
    );
}

/// DENY (V12, `declared_text_invalid`): help with `{`, with U+202E (a Cf bidi override), with a control character, or
/// of 258 bytes in 129 characters (inside the schema's 256-character bound, over V12's 256 bytes).
#[test]
fn v12_refuses_metric_help_that_is_not_plain_text() {
    let wide = "é".repeat(129);
    for help in [
        "rows {n} seen",
        "rows \u{202E}seen",
        "rows\nseen",
        wide.as_str(),
    ] {
        refused_with(
            node(&pkg().with_metrics(&[("rows_seen", "counter", help)], true)),
            "declared_text_invalid",
            "metrics[0].help",
        );
    }
}

/// DENY (step 3, the schema): a name outside `^[a-z][a-z0-9_]{0,47}$`, an unknown kind, an unknown key and 65 entries.
#[test]
fn step_3_refuses_a_metric_outside_the_schema() {
    let long = "a".repeat(49);
    for name in ["Rows", "1rows", "rows-seen", long.as_str()] {
        let detail = refused_at_step_3(&pkg().with_metrics(&[(name, "counter", "h")], true));
        assert!(detail.contains("/metrics/0/name"), "{name}: {detail}");
    }
    // serde's closed enum names the variants it expects
    let detail = refused_at_step_3(&pkg().with_metrics(&[("rows", "summary", "h")], true));
    assert!(detail.contains("gauge"), "{detail}");
    let mut extra = pkg().with_metrics(&TWO_METRICS, true);
    extra.manifest["extension"]["metrics"][0]["unit"] = json!("rows");
    refused_at_step_3(&extra);
    let names: Vec<String> = (0..65).map(|i| format!("m{i}")).collect();
    let many: Vec<(&str, &str, &str)> = names.iter().map(|n| (n.as_str(), "gauge", "m")).collect();
    refused_at_step_3(&pkg().with_metrics(&many, true));
}

// ---- S4.20 P1b-2b: the host-driven provider tick (`tick_s`, `tick_capabilities`), refused or admitted at verify

/// SEAM-16's own valid operator-installed `provider-process` product service (the CP-023 shape): its fixture's
/// `extension` and `privileges`, `artifact_kind = provider`, and a `service` entrypoint the hosting names.
fn provider_process() -> Pkg {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../schemas/records/fixtures/ext/package-manifest/valid/product-service-provider-process.json",
    );
    let f: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let mut p = pkg();
    p.manifest["artifact_kind"] = f["artifact_kind"].clone();
    p.manifest["execution_class"] = f["execution_class"].clone();
    p.manifest["extension"] = f["extension"].clone();
    p.manifest["extension"]["hosting"]["entry"] = json!("worker");
    p.manifest["privileges"] = f["privileges"].clone();
    p.manifest["entrypoints"][0]["kind"] = json!("service");
    p
}

/// Written out, not taken from `TICK_CAPABILITIES`: the names the seam's closed set holds (P1b-2b's four and P1b-3b's
/// `records.read`).
const ALL_TICK_CAPABILITIES: [&str; 5] = [
    "outbox.consumer_read",
    "outbox.consumer_ack",
    "records.commit",
    "outbox.consumer_namespaces",
    "records.read",
];

impl Pkg {
    /// Sets `tick_s` (when given) and `tick_capabilities` (when given) on the `extension` object.
    fn with_tick(mut self, tick_s: Option<u64>, caps: Option<&[&str]>) -> Self {
        if let Some(t) = tick_s {
            self.manifest["extension"]["tick_s"] = json!(t);
        }
        if let Some(caps) = caps {
            let caps: Vec<Value> = caps
                .iter()
                .map(|n| json!({"name": n, "version": "1", "reason": "billing intake"}))
                .collect();
            self.manifest["extension"]["tick_capabilities"] = json!(caps);
        }
        self
    }
}

/// ALLOW (S4.20 P1b-2b): an operator-installed provider-process provider with `tick_s` 60 and the four tick
/// capabilities is admitted, and so are the bounds themselves (5 and 3600); its `privileges` projection is unchanged
/// (tick capabilities are not §3.14.1 registry capabilities).
#[test]
fn s420_p1b2b_a_provider_with_tick_s_60_and_the_four_tick_capabilities_is_admitted() {
    assert_eq!(node(&provider_process()), Ok(()));
    let p = provider_process().with_tick(Some(60), Some(&ALL_TICK_CAPABILITIES));
    assert_eq!(p.manifest["privileges"]["capabilities"], json!([]));
    assert_eq!(node(&p), Ok(()));
    for t in [5, 3600] {
        assert_eq!(
            node(&provider_process().with_tick(Some(t), Some(&["outbox.consumer_read"]))),
            Ok(())
        );
    }
}

/// DENY (SEAM-16 owner nv-stx6's (1)a, SEAM-17 co-owner nv-stx's condition 4): `tick_s` 4 and 3601 are refused at
/// step 3, never clamped; so is a tick capability outside the closed set or at another version, and an empty set.
#[test]
fn s420_p1b2b_tick_s_out_of_bounds_is_refused_never_clamped() {
    for t in [0, 4, 3601, 86_400] {
        let detail =
            refused_at_step_3(&provider_process().with_tick(Some(t), Some(&ALL_TICK_CAPABILITIES)));
        assert!(detail.contains("/tick_s"), "{t}: {detail}");
    }
    refused_at_step_3(&provider_process().with_tick(Some(60), Some(&["metadata.dispatch"])));
    refused_at_step_3(&provider_process().with_tick(Some(60), Some(&[])));
    let mut v2 = provider_process().with_tick(Some(60), Some(&["records.commit"]));
    v2.manifest["extension"]["tick_capabilities"][0]["version"] = json!("2");
    refused_at_step_3(&v2);
}

/// ALLOW (S4.20 P1b-3b): `records.read` is a tick capability, alone or with the other four, and the closed set holds
/// exactly these five names; a sixth entry (one named twice) is refused.
#[test]
fn s420_p1b3b_records_read_is_a_tick_capability() {
    assert_eq!(
        nv_stx_package::extension::manifest::TICK_CAPABILITIES,
        ALL_TICK_CAPABILITIES
    );
    assert_eq!(
        node(&provider_process().with_tick(Some(30), Some(&["records.read"]))),
        Ok(())
    );
    assert_eq!(
        node(&provider_process().with_tick(Some(30), Some(&ALL_TICK_CAPABILITIES))),
        Ok(())
    );
    let mut six = ALL_TICK_CAPABILITIES.to_vec();
    six.push("records.read");
    refused_at_step_3(&provider_process().with_tick(Some(30), Some(&six)));
}

/// DENY (nv-stx6's (1)a): a plugin manifest (`nvwk/1` bucket plugin) carrying `tick_s` is refused at verify (V10,
/// `manifest_inconsistent`), with or without tick capabilities; the same plugin without it is admitted.
#[test]
fn s420_p1b2b_a_plugin_manifest_with_tick_s_is_refused() {
    assert_eq!(node(&pkg()), Ok(()));
    for p in [
        pkg().with_tick(Some(60), Some(&ALL_TICK_CAPABILITIES)),
        pkg().with_tick(Some(60), None),
    ] {
        refused_with(
            node(&p),
            "manifest_inconsistent",
            "a bucket plugin may not declare a host tick",
        );
    }
}

/// DENY (the brief's rule): `tick_s` with no tick capability is refused (V10); so are tick capabilities without
/// `tick_s`, and one named twice.
#[test]
fn s420_p1b2b_tick_s_without_a_tick_capability_is_refused() {
    refused_with(
        node(&provider_process().with_tick(Some(60), None)),
        "manifest_inconsistent",
        "tick_s without a tick capability",
    );
    refused_with(
        node(&provider_process().with_tick(None, Some(&["records.commit"]))),
        "manifest_inconsistent",
        "tick_capabilities without tick_s",
    );
    let mut twice =
        provider_process().with_tick(Some(60), Some(&["records.commit", "records.commit"]));
    twice.manifest["extension"]["tick_capabilities"][1]["reason"] = json!("again");
    refused_with(
        node(&twice),
        "manifest_inconsistent",
        "a tick capability named twice",
    );
}
