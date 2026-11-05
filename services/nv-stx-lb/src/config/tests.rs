//! Both halves of the lb configuration (`nv-stx.lb-config.v1`, WP-D0-16 P5-3a). The envelope's digest and canonical
//! form are tested against the independent writer in `nv-stx-config`; here the files are built with that crate's
//! `canonical`/`digest_of`, and every case states the rule it is built to break.
#![allow(clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::path::PathBuf;

use serde_json::{Map, Value, json};

use super::*;

/// The uid view of a mapped process: this process's own uid, and an overflow uid that can never equal it (`u32::MAX`,
/// the invalid uid `(uid_t)-1`). Every test except the real-path one parses with it, so each rule is proven in every
/// environment, the aarch64 ci leg's unmapped user namespace included.
fn mapped_uids(key: &'static str) -> Result<ProcessIds, LbConfigError> {
    let me = process_uids(key)?.euid;
    Ok(ProcessIds {
        euid: me,
        overflow: u32::MAX,
    })
}

fn parse_mapped(bytes: &[u8]) -> Result<LbConfig, LbConfigError> {
    parse_with(bytes, mapped_uids)
}

/// Whether this process runs in a user namespace that does not map its uid. The oracle is `/proc/self/uid_map`, which
/// has no lines in that case, a source the product does not read; the test asserts it agrees with the product's
/// `me == overflowuid` view.
#[cfg(feature = "bed-file-identity")]
fn unmapped() -> bool {
    let map = std::fs::read_to_string("/proc/self/uid_map").expect("harness: /proc/self/uid_map");
    let unmapped = map.lines().next().is_none();
    let ProcessIds { euid: me, overflow } =
        process_uids("oracle").expect("harness: the process uid view");
    assert_eq!(
        unmapped,
        me == overflow,
        "uid_map ({} lines) disagrees with me={me} overflowuid={overflow}",
        map.lines().count()
    );
    unmapped
}

fn file(values: Value, role: &str) -> Vec<u8> {
    let mut env = Map::new();
    env.insert("schema".into(), json!(nv_stx_config::effective::SCHEMA));
    env.insert("role".into(), json!(role));
    env.insert("generation".into(), json!("3"));
    env.insert("release".into(), json!("cd".repeat(32)));
    env.insert("preset".into(), json!("bed-1"));
    env.insert("provenance".into(), json!({}));
    env.insert("values".into(), values);
    let digest = nv_stx_config::effective::digest_of(&env).expect("digest");
    env.insert("digest".into(), json!(digest));
    nv_stx_config::effective::canonical(&Value::Object(env)).expect("canonical")
}

// A unique scratch directory for this test process.
fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nvstx-lb-config-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&d).expect("scratch");
    d
}

#[cfg(feature = "bed-file-identity")]
fn key_file(dir: &std::path::Path, name: &str, mode: u32) -> String {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.join(name);
    std::fs::write(&p, b"-----TEST KEY PLACEHOLDER (not a key)-----\n").expect("write");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).expect("chmod");
    p.to_str().expect("utf-8").to_owned()
}

fn values(tag: &str) -> Value {
    let v = json!({
        "net": {
            "frontend": { "interface": "ens5", "address": "10.0.0.7" },
            "listeners": { "lb_s3": { "port": 9443 } }
        },
        "runtime_dir": "/run/nvstx-bed"
    });
    with_identity(v, tag, 0o600)
}

#[cfg(feature = "bed-file-identity")]
fn with_identity(mut v: Value, tag: &str, key_mode: u32) -> Value {
    let d = scratch(tag);
    let k = key_file(&d, "service.key", key_mode);
    let s3k = key_file(&d, "s3.key", 0o600);
    v["identity"] = json!({ "files": {
        "service_cert_chain": "/etc/nvstx-bed/service.pem",
        "service_key": k,
        "trust_bundle": "/etc/nvstx-bed/ca.pem",
        "s3_cert_chain": "/etc/nvstx-bed/s3.pem",
        "s3_key": s3k,
        // P5-3c-1: paths only at parse; the files are read and verified at load (admission/tests.rs)
        "admission_result": "/etc/nvstx-bed/admission.cose",
        "admission_signers": "/etc/nvstx-bed/signers.cbor"
    }});
    // P5-3c-2: the SEAM-19 bootstrap topology keys, carried for the HELLO (required in a bed build)
    v["topology"] = json!({ "site": "bed", "rack": "bed", "server": "lb-1" });
    v
}

#[cfg(not(feature = "bed-file-identity"))]
fn with_identity(v: Value, _tag: &str, _key_mode: u32) -> Value {
    v
}

fn refused(v: Value) -> LbConfigError {
    // the mapped view, so a DENY case is refused by the rule it breaks, never by the unmapped-uid rule first
    parse_mapped(&file(v, ROLE)).expect_err("refused")
}

#[test]
fn a_valid_config_gives_the_listener_and_socket_inputs() {
    // PRESERVE: the address, interface and port reach the SEAM-12 inputs; the sockets are the §3.3 paths.
    let c = parse_mapped(&file(values("ok"), ROLE)).expect("valid");
    assert_eq!(c.frontend.plane, NetworkPlane::Frontend);
    assert_eq!(c.frontend.interface.as_str(), "ens5");
    assert_eq!(
        c.frontend.addresses,
        vec!["10.0.0.7".parse::<IpAddr>().expect("ip")]
    );
    assert_eq!(
        (c.lb_s3.listener, c.lb_s3.port, c.lb_s3.disabled),
        (LB_S3, Some(9443), false)
    );
    assert_eq!(
        c.storage_rpc_socket(),
        PathBuf::from("/run/nvstx-bed/storage/rpc.sock")
    );
    assert_eq!(
        c.storage_payload_socket(),
        PathBuf::from("/run/nvstx-bed/storage/payload.sock")
    );
    assert_eq!(c.generation, 3);
    // Defaults: port 443 and /run/nv-stx.
    let mut v = values("defaults");
    v["net"].as_object_mut().expect("net").remove("listeners");
    v.as_object_mut().expect("values").remove("runtime_dir");
    let c = parse_mapped(&file(v, ROLE)).expect("defaults");
    assert_eq!(c.lb_s3.port, Some(443));
    assert_eq!(c.runtime_dir, PathBuf::from("/run/nv-stx"));
}

#[test]
fn every_field_rule_refuses() {
    type M = fn(&mut Value);
    #[rustfmt::skip]
    let deny: &[(&str, M, &str)] = &[
        ("interface any", |v| v["net"]["frontend"]["interface"] = json!("any"), "net.frontend.interface"),
        ("interface empty", |v| v["net"]["frontend"]["interface"] = json!(""), "net.frontend.interface"),
        ("interface 16 bytes", |v| v["net"]["frontend"]["interface"] = json!("a".repeat(16)), "net.frontend.interface"),
        ("address not an IP", |v| v["net"]["frontend"]["address"] = json!("lb.example"), "net.frontend.address"),
        ("port 0", |v| v["net"]["listeners"]["lb_s3"]["port"] = json!(0), "net.listeners.lb_s3.port"),
        ("port 65536", |v| v["net"]["listeners"]["lb_s3"]["port"] = json!(65_536), "net.listeners.lb_s3.port"),
        ("relative runtime_dir", |v| v["runtime_dir"] = json!("run/nv-stx"), "runtime_dir"),
    ];
    for (what, m, key) in deny {
        let mut v = values(what.replace(' ', "-").as_str());
        m(&mut v);
        let e = refused(v);
        assert!(
            matches!(e, LbConfigError::Field { key: k, .. } if k == *key),
            "{what}: {e:?}"
        );
        assert_eq!(e.rule(), "DEP_CONFIG_INVALID", "{what}");
    }
    // A missing required field is a shape refusal.
    let mut v = values("no-interface");
    v["net"]["frontend"]
        .as_object_mut()
        .expect("frontend")
        .remove("interface");
    assert_eq!(refused(v).rule(), "DEP_CONFIG_INVALID");
}

#[test]
fn unknown_keys_are_refused_at_every_level() {
    // SEAM-19 INV-DEP-41: an unknown key is refused at every level
    type M = fn(&mut Value);
    #[rustfmt::skip]
    let deny: &[(&str, M)] = &[
        ("top", |v| v["extra"] = json!(1)),
        ("net", |v| v["net"]["extra"] = json!(1)),
        ("frontend", |v| v["net"]["frontend"]["extra"] = json!(1)),
        ("listeners", |v| v["net"]["listeners"]["kms"] = json!({})),
        ("lb_s3", |v| v["net"]["listeners"]["lb_s3"]["address"] = json!("10.0.0.8")),
    ];
    for (what, m) in deny {
        let mut v = values(what);
        m(&mut v);
        assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY", "{what}");
    }
    // The envelope is for this role only.
    assert!(matches!(
        parse_mapped(&file(values("role"), "storage")),
        Err(LbConfigError::Effective(
            nv_stx_config::effective::ConfigError::Role
        ))
    ));
}

#[cfg(feature = "bed-file-identity")]
#[test]
fn the_bed_build_carries_the_topology_labels() {
    // PRESERVE: the three labels reach the HELLO inputs, 1 and 63 bytes included
    let mut v = values("topo");
    v["topology"]["server"] = json!("s".repeat(63));
    v["topology"]["rack"] = json!("r");
    let c = parse_mapped(&file(v, ROLE)).expect("labels");
    assert_eq!(
        (
            c.topology.site.as_str(),
            c.topology.rack.as_str(),
            c.topology.server.len()
        ),
        ("bed", "r", 63)
    );
    // DENY: an empty or 64-byte label (storage's validate_hello would refuse it), a missing table or key, an unknown
    // key (power-domain is a node.toml key the HELLO does not carry)
    for key in ["site", "rack", "server"] {
        for bad in [String::new(), "x".repeat(64)] {
            let mut v = values(&format!("topo-{key}-{}", bad.len()));
            v["topology"][key] = json!(bad);
            assert!(
                matches!(refused(v), LbConfigError::Field { key: k, rule: "must be 1-63 bytes" } if k.ends_with(key)),
                "{key} = {} bytes",
                bad.len()
            );
        }
        let mut v = values(&format!("topo-absent-{key}"));
        v["topology"].as_object_mut().expect("topology").remove(key);
        assert_eq!(refused(v).rule(), "DEP_CONFIG_INVALID", "{key} is required");
    }
    let mut v = values("topo-absent");
    v.as_object_mut().expect("values").remove("topology");
    assert_eq!(refused(v).rule(), "DEP_CONFIG_INVALID");
    let mut v = values("topo-unknown");
    v["topology"]["power-domain"] = json!("feed-a");
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
}

#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn a_production_build_refuses_the_topology_table() {
    // a production build starts no storage client (XO D-R3), so its config carries no HELLO topology: unknown key
    let mut v = values("prod-topo");
    v["topology"] = json!({ "site": "bed", "rack": "bed", "server": "lb-1" });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
}

#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn m8_a_production_build_refuses_to_start_the_storage_client() {
    // plan §5 M8 (XO D-R3): PRESERVE, the configuration is valid; DENY, the client is not started: exit 78, never 75
    // (a restart loop) and never 0 before READY
    let c = parse_mapped(&file(values("m8"), ROLE)).expect("a valid configuration");
    assert_eq!(crate::start_client(&c, &crate::Start::default()), 78);
}

#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn a_production_build_refuses_the_file_identity() {
    // SEAM-19 INV-DEP-14: a development posture is never a configuration key. Without the bed build the table is an
    // unknown key (DENY); the same config without it is accepted (PRESERVE, a_valid_config_gives_...).
    let mut v = values("prod");
    v["identity"] = json!({ "files": { "service_key": "/etc/k" } });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
}

#[cfg(feature = "bed-file-identity")]
#[test]
fn the_bed_build_takes_paths_and_checks_the_key_files() {
    // PRESERVE: the bed build accepts the table, with 0600 keys owned by this uid (the mapped view; the real view in an
    // unmapped namespace is the_process_view_of_ownership_is_fail_closed).
    let c = parse_mapped(&file(values("bed"), ROLE)).expect("bed");
    assert!(c.identity.service_key.ends_with("service.key"));
    // DENY: a key readable by group or others, a missing key file, a relative path, an unknown identity key.
    let v = with_identity(
        json!({ "net": { "frontend": { "interface": "ens5", "address": "10.0.0.7" } } }),
        "mode",
        0o640,
    );
    assert_eq!(
        refused(v),
        LbConfigError::Field {
            key: "identity.files.service_key",
            rule: "must be mode 0600 or tighter"
        }
    );
    let mut v = values("missing");
    v["identity"]["files"]["s3_key"] = json!("/nonexistent/nvstx/s3.key");
    assert!(matches!(
        refused(v),
        LbConfigError::Field {
            key: "identity.files.s3_key",
            ..
        }
    ));
    let mut v = values("relative");
    v["identity"]["files"]["trust_bundle"] = json!("ca.pem");
    assert!(matches!(
        refused(v),
        LbConfigError::Field {
            key: "identity.files.trust_bundle",
            ..
        }
    ));
    let mut v = values("unknown-id");
    v["identity"]["files"]["key_bytes"] = json!("x");
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
    // P5-3c-1: both admission files are required and absolute (SEAM-13 §3.15a)
    for key in ["admission_result", "admission_signers"] {
        let mut v = values(&format!("relative-{key}"));
        v["identity"]["files"][key] = json!("admission.bin");
        let e = refused(v);
        assert!(
            matches!(e, LbConfigError::Field { key: k, rule: "must be an absolute path" } if k.ends_with(key)),
            "{key}: {e:?}"
        );
        let mut v = values(&format!("absent-{key}"));
        v["identity"]["files"]
            .as_object_mut()
            .expect("files")
            .remove(key);
        assert_eq!(refused(v).rule(), "DEP_CONFIG_INVALID", "{key} is required");
    }
    // A 0600 key owned by another uid is refused. The rule is proven in every environment by
    // key_file_rules_hold_in_every_environment; this real-file probe adds the filesystem path where the host allows it:
    // the root-owned 0600 SSH host key, read by a mapped non-root process. Where that precondition does not hold (the
    // aarch64 leg's unmapped namespace reads root's file as our own overflow uid), the probe is not run; the pure test
    // carries the rule there, and the_process_view_of_ownership_is_fail_closed the unmapped real path.
    let foreign = "/etc/ssh/ssh_host_ed25519_key";
    let me = process_uids("probe")
        .expect("harness: the process uid view")
        .euid;
    let probe_ok = {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(foreign)
            .is_ok_and(|md| !unmapped() && me != 0 && md.uid() != me && md.mode() & 0o077 == 0)
    };
    if probe_ok {
        let mut v = values("foreign");
        v["identity"]["files"]["service_key"] = json!(foreign);
        assert_eq!(
            refused(v),
            LbConfigError::Field {
                key: "identity.files.service_key",
                rule: "must be owned by the lb's uid"
            }
        );
    }
    // A symlink to a 0600 key is refused (no indirection to a file another user controls).
    let d = scratch("symlink");
    let target = key_file(&d, "real.key", 0o600);
    let link = d.join("link.key");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&target, &link).expect("symlink");
    let mut v = values("symlink-v");
    v["identity"]["files"]["service_key"] = json!(link.to_str().expect("utf-8"));
    assert!(matches!(
        refused(v),
        LbConfigError::Field {
            key: "identity.files.service_key",
            rule: "must be a regular file (no symlink)"
        }
    ));
}

// SEAM-13 INV-ID-14: the private-key rule, pure, both halves, in every environment (the aarch64 ci leg's red of
// 3 November 2026: its unmapped namespace read root's key as owned by us)
#[cfg(feature = "bed-file-identity")]
#[test]
fn key_file_rules_hold_in_every_environment() {
    const K: &str = "identity.files.service_key";
    let own = |mode| KeyFileFacts {
        regular: true,
        mode,
        owner: 1000,
    };
    let rule = |f, me, overflow| {
        check_key_facts(f, ProcessIds { euid: me, overflow }, K).map_err(|e| match e {
            LbConfigError::Field { key, rule } => {
                assert_eq!(key, K);
                rule
            }
            other => panic!("expected a field refusal, got {other:?}"),
        })
    };
    // PRESERVE: our own regular file at 0600 and at 0400.
    assert_eq!(rule(own(0o100600), 1000, 65534), Ok(()));
    assert_eq!(rule(own(0o100400), 1000, 65534), Ok(()));
    // DENY: another owner, root included; group or other bits; not a regular file.
    let foreign = |owner| KeyFileFacts {
        regular: true,
        mode: 0o100600,
        owner,
    };
    assert_eq!(
        rule(foreign(1001), 1000, 65534),
        Err("must be owned by the lb's uid")
    );
    assert_eq!(
        rule(foreign(0), 1000, 65534),
        Err("must be owned by the lb's uid")
    );
    assert_eq!(
        rule(own(0o100640), 1000, 65534),
        Err("must be mode 0600 or tighter")
    );
    assert_eq!(
        rule(own(0o100604), 1000, 65534),
        Err("must be mode 0600 or tighter")
    );
    let link = KeyFileFacts {
        regular: false,
        ..own(0o120777)
    };
    assert_eq!(
        rule(link, 1000, 65534),
        Err("must be a regular file (no symlink)")
    );
    // DENY, the observed case (ci.log of build 20261103T074640Z-e22833fef685-ci): me = owner = overflow = 65534. The
    // key's owner reads as ours only because neither is mapped, so ownership cannot be established and it is refused.
    let unmapped_view = KeyFileFacts {
        regular: true,
        mode: 0o100600,
        owner: 65534,
    };
    assert_eq!(
        rule(unmapped_view, 65534, 65534),
        Err("cannot establish file ownership (this process's uid is unmapped)")
    );
}

// SEAM-13 INV-ID-14: the real uid view on a valid bed table: accepted where this process's uid is mapped, refused
// (fail closed) where it is not; the oracle is /proc/self/uid_map, not the product's view
#[cfg(feature = "bed-file-identity")]
#[test]
fn the_process_view_of_ownership_is_fail_closed() {
    let got = parse(&file(values("real-view"), ROLE));
    if unmapped() {
        assert_eq!(
            got.map(|_| ()),
            Err(LbConfigError::Field {
                key: "identity.files.service_key",
                rule: "cannot establish file ownership (this process's uid is unmapped)"
            })
        );
    } else {
        assert!(got.is_ok(), "a mapped process takes its own keys: {got:?}");
    }
}

#[test]
fn the_cli_takes_exactly_one_config() {
    use std::ffi::OsString;
    let args = |a: &[&str]| a.iter().map(OsString::from).collect::<Vec<_>>();
    // Usage: 64.
    for a in [
        &[][..],
        &["--config"][..],
        &["--cfg", "/x"][..],
        &["--config", "/x", "y"][..],
    ] {
        assert_eq!(crate::run(args(a)), crate::EXIT_USAGE, "{a:?}");
    }
    // A missing file and an invalid one: 78.
    assert_eq!(
        crate::run(args(&["--config", "/nonexistent/nvstx/lb.json"])),
        crate::EXIT_CONFIG
    );
    let d = scratch("cli");
    let bad = d.join("bad.json");
    std::fs::write(&bad, b"{\"schema\":1}").expect("write");
    assert_eq!(
        crate::run(args(&["--config", bad.to_str().expect("utf-8")])),
        crate::EXIT_CONFIG
    );
    // A valid file. P5-3c-2: after validation a bed build dials storage, and none listens at the config's runtime
    // directory, so it exits 75 when its start budget (shortened here) runs out (plan §0); a production build refuses
    // to start the client (78, M8). `run` reads the file through the real uid view, so a bed build in an unmapped user
    // namespace refuses its own keys there (78, fail closed).
    let good = d.join("lb.json");
    // P5-3c-1: `run` also verifies the bed's admission files at load, on the system clock, so the bed build is given a
    // complete bed issued now (fixtures.rs, the independent writer)
    #[cfg(feature = "bed-file-identity")]
    let bed = {
        let now = crate::admission::system_now_ms().expect("clock");
        crate::admission::fixtures::Bed::new(&d.join("bed"), now)
    };
    #[cfg(feature = "bed-file-identity")]
    let good_values = {
        let mut v = values("cli-ok");
        v["identity"] = bed.identity_json();
        v
    };
    #[cfg(not(feature = "bed-file-identity"))]
    let good_values = values("cli-ok");
    std::fs::write(&good, file(good_values, ROLE)).expect("write");
    #[cfg(feature = "bed-file-identity")]
    let (want, start) = {
        let want = if unmapped() { crate::EXIT_CONFIG } else { 75 };
        let mut start = crate::Start::default();
        start.session.budget = std::time::Duration::from_millis(300);
        (want, start)
    };
    #[cfg(not(feature = "bed-file-identity"))]
    let (want, start) = (crate::EXIT_CONFIG, crate::Start::default());
    assert_eq!(
        crate::run_with(args(&["--config", good.to_str().expect("utf-8")]), &start),
        want
    );
    // DENY (bed build): the same config with a decision that expired before now is 78, never 0
    #[cfg(feature = "bed-file-identity")]
    {
        use crate::admission::fixtures::{TTL_MS, lb_decision, write};
        let now = crate::admission::system_now_ms().expect("clock");
        let old = lb_decision(bed.service.spki_sha256, &bed.member, now - 2 * TTL_MS);
        write(&bed.dir, "admission.cose", &bed.member.sign(&old), 0o600);
        assert_eq!(
            crate::run(args(&["--config", good.to_str().expect("utf-8")])),
            crate::EXIT_CONFIG
        );
    }
}
