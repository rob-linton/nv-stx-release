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
    // the registry serves only storage's Unix rows: lb.s3 (0x0010) and an unregistered ID are no storage socket
    assert_eq!(storage_socket(LB_S3), None);
    assert_eq!(storage_socket(ListenerId(0xFFFF)), None);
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

fn store_values() -> Value {
    json!({
        "root_spki_sha256": "ab".repeat(32),
        "trust_bundle": "/etc/nv-stx/identity/bundle.cose",
        "service_cert_chain": "/etc/nv-stx/identity/lb.pem",
        "key_store": "/var/lib/nv-stx/lb/keys",
        "admission_result": "/var/lib/nv-stx/lb/admission.cose"
    })
}

/// P3a, `[identity.store]` in a product build. ALLOW: the five keys parse, and the start still refuses with 78
/// (OD-LK-25: no trusted time before P8). DENY: a pin that is not 64 lowercase hex digits, a relative or `..` path,
/// an unknown key.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn a_production_build_takes_the_identity_store_and_still_refuses_to_start() {
    let mut v = values("store");
    v["identity"] = json!({ "store": store_values() });
    let c = parse_mapped(&file(v, ROLE)).expect("valid");
    let st = c.identity_store.clone().expect("store");
    assert_eq!(st.root_spki_sha256, [0xAB; 32]);
    assert_eq!(
        st.key_store,
        std::path::PathBuf::from("/var/lib/nv-stx/lb/keys")
    );
    assert_eq!(crate::start_client(&c, &crate::Start::default()), 78);

    for (key, bad) in [
        ("root_spki_sha256", json!("AB".repeat(32))),
        ("root_spki_sha256", json!(format!("+a{}", "ab".repeat(31)))),
        ("trust_bundle", json!("etc/bundle.cose")),
        ("key_store", json!("/var/lib/../keys")),
    ] {
        let mut st = store_values();
        st[key] = bad;
        let mut v = values("store-bad");
        v["identity"] = json!({ "store": st });
        assert_eq!(refused(v).rule(), "DEP_CONFIG_INVALID", "{key}");
    }
    let mut st = store_values();
    st["key_name"] = json!("service");
    let mut v = values("store-unknown");
    v["identity"] = json!({ "store": st });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
}

/// P3a: DENY, `[identity.store]` beside the bed's `identity.files` (two identity sources) refuses (78). ALLOW is the bed
/// config without it.
#[cfg(feature = "bed-file-identity")]
#[test]
fn the_bed_build_refuses_the_store_beside_the_files() {
    let c = parse_mapped(&file(values("files-only"), ROLE)).expect("valid");
    assert!(c.identity_store.is_none());
    let mut v = values("both");
    v["identity"]["store"] = store_values();
    assert_eq!(refused(v).rule(), "DEP_CONFIG_INVALID");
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

/// P5-3d-2: the envelope's `release` is carried as its 32 bytes (CP-021's adapter digest), and the optional
/// `identity.files.endpoints` path: absent is `None`, an absolute path is kept, a relative one is refused by name.
#[test]
fn the_release_digest_and_the_endpoints_path_are_carried() {
    let cfg = parse_mapped(&file(values("release"), ROLE)).expect("valid");
    assert_eq!(cfg.release, [0xcd; 32], "the envelope's release bytes");
    #[cfg(feature = "bed-file-identity")]
    {
        assert_eq!(cfg.identity.endpoints, None, "PRESERVE: optional");
        let mut v = values("endpoints-abs");
        v["identity"]["files"]["endpoints"] = json!("/etc/nvstx-bed/endpoints.toml");
        let cfg = parse_mapped(&file(v, ROLE)).expect("valid");
        assert_eq!(
            cfg.identity.endpoints,
            Some(PathBuf::from("/etc/nvstx-bed/endpoints.toml"))
        );
        let mut v = values("endpoints-rel");
        v["identity"]["files"]["endpoints"] = json!("endpoints.toml");
        assert_eq!(
            refused(v),
            LbConfigError::Field {
                key: "identity.files.endpoints",
                rule: "must be an absolute path"
            },
            "DENY: a relative path"
        );
    }
}

/// A test-only subscriber recording every event as `LEVEL message field=value;...` (the message is the `message`
/// field). It sees the events of the thread it is the default on: the start path's load checks and its `block_on`.
#[cfg(all(feature = "provider-cp-021", feature = "bed-file-identity"))]
#[derive(Clone, Default)]
struct StartLog(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

#[cfg(all(feature = "provider-cp-021", feature = "bed-file-identity"))]
struct Fields(String);

#[cfg(all(feature = "provider-cp-021", feature = "bed-file-identity"))]
impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn core::fmt::Debug) {
        self.0.push_str(&format!("{}={v:?};", f.name()));
    }
}

#[cfg(all(feature = "provider-cp-021", feature = "bed-file-identity"))]
impl tracing::Subscriber for StartLog {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        let mut f = Fields(format!("{} ", e.metadata().level()));
        e.record(&mut f);
        self.0.lock().expect("log").push(f.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// SEAM-06 OD-LK-25 through the lb's real start path (`start_client`, what `main` runs once the configuration is
/// valid; XO condition 3 of 5 November 2026). The configuration is parsed with the mapped uid view so that both halves
/// reach the bed clock in every environment (an unmapped namespace would refuse the key files first).
///
/// - DENY: a non-dev trust domain with `bed-file-identity` refuses the bed clock: exit 78, one ERROR naming OD-LK-25,
///   the refused domain and `DEP_CONFIG_INVALID`; no `clock="system-bed"` producer is built and `lb.s3` is never bound,
///   so no request can be served on it. The trust domain is set through `Start::trust_domain`, because the
///   admission-signers decoder refuses every non-dev domain before the clock is reached (SEAM-13 INV-ID-56).
/// - PRESERVE: the bed's own dev domain admits the producer (`clock="system-bed"` logged) and the start goes on to the
///   storage session, which no storage answers here: exit 75 after the shortened budget, never 78.
#[cfg(all(feature = "provider-cp-021", feature = "bed-file-identity"))]
#[test]
fn od_lk_25_the_bed_clock_is_refused_outside_a_dev_trust_domain_on_the_start_path() {
    let d = scratch("bed-clock");
    let now = crate::admission::system_now_ms().expect("clock");
    let bed = crate::admission::fixtures::Bed::new(&d.join("bed"), now);
    let mut v = values("bed-clock");
    v["identity"] = bed.identity_json();
    let cfg = parse_mapped(&file(v, ROLE)).expect("harness: a valid bed config");
    let start_with = |trust_domain: Option<&'static str>| {
        let start = crate::Start {
            session: crate::session::tests::params(300),
            trust_domain,
            ..Default::default()
        };
        let log = StartLog::default();
        let code = tracing::subscriber::with_default(log.clone(), || {
            // harness: a callsite another test thread hit first, with no subscriber in place, keeps a cached
            // "never" interest (seen: the producer's INFO missing in one run, the admission INFO in another);
            // recompute every callsite's interest with this scoped subscriber in place
            tracing::callsite::rebuild_interest_cache();
            crate::start_client(&cfg, &start)
        });
        let lines = log.0.lock().expect("log").clone();
        (code, lines)
    };
    let refusal = |l: &String| {
        l.starts_with("ERROR ")
            && l.contains("od=\"OD-LK-25\"")
            && l.contains("rule=\"DEP_CONFIG_INVALID\"")
            && l.contains("trust_domain=\"prod-x\"")
    };
    // the producer's own INFO (the admission check logs the same clock name for its own load-time read)
    let producer = |l: &String| {
        l.starts_with("INFO ")
            && l.contains("od=\"OD-LK-25\"")
            && l.contains("clock=\"system-bed\"")
    };
    // harness: the capture saw the start path up to the bed clock (else a DENY "never built" would hold vacuously)
    let reached = |lines: &[String]| {
        lines
            .iter()
            .any(|l| l.contains("admission decision verified at load"))
    };
    let bound = |l: &String| l.contains("lb.s3 bound");
    // harness: both paths once, unmeasured, so that every callsite on them is registered (a first registration on a
    // parallel test thread that ends after the rebuild above would keep its "never"); the measured runs then rebuild
    // the interests with every callsite in place
    let _ = start_with(Some("prod-x"));
    let _ = start_with(None);

    // DENY
    let (code, lines) = start_with(Some("prod-x"));
    assert_eq!(code, crate::EXIT_CONFIG, "DENY: exit 78; {lines:#?}");
    assert!(
        reached(&lines),
        "harness: NO DATA, the capture missed the start path; {lines:#?}"
    );
    assert_eq!(
        lines.iter().filter(|l| refusal(l)).count(),
        1,
        "DENY: one ERROR naming OD-LK-25, the domain and the rule; {lines:#?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("rule=\"DEP_CONFIG_INVALID\"")
                && l.contains("configuration refused")),
        "DENY: the start refusal carries the rule; {lines:#?}"
    );
    assert!(
        !lines.iter().any(producer),
        "DENY: the system-bed producer is never built; {lines:#?}"
    );
    assert!(
        !lines.iter().any(bound),
        "DENY: lb.s3 is never bound; {lines:#?}"
    );
    // the variant and its rule, from the producer itself
    let node = nv_stx_types::id::NodeId::from_bytes([0x5A; 16]).expect("node id");
    let e = crate::pipeline::BedClock::admit("prod-x", node).expect_err("refused");
    assert_eq!(
        e,
        LbConfigError::BedClock {
            trust_domain: "prod-x".to_owned()
        }
    );
    assert_eq!(e.rule(), "DEP_CONFIG_INVALID");

    // PRESERVE
    let (code, lines) = start_with(None);
    assert_eq!(
        code, 75,
        "PRESERVE: the start goes on to the session; {lines:#?}"
    );
    assert!(
        reached(&lines),
        "harness: NO DATA, the capture missed the start path; {lines:#?}"
    );
    assert_eq!(
        lines.iter().filter(|l| producer(l)).count(),
        1,
        "PRESERVE: the producer is built once, logged system-bed; {lines:#?}"
    );
    assert!(
        !lines.iter().any(refusal),
        "PRESERVE: no refusal; {lines:#?}"
    );
}

/// A canonical `tp_` text (an independent spelling: SEAM-02's text form of fixed bytes).
#[cfg(feature = "bed-file-identity")]
fn producer_text() -> String {
    nv_stx_types::id::ProducerId::from_bytes([0x3C; 16])
        .expect("producer id")
        .to_text()
}

/// WP-D3-20 task 1 (SEAM-25 owner ruling B2, INV-BIL-30): the bed's `metering` table. PRESERVE: a canonical `tp_` ID and
/// an index 0-65535 are carried; absent means no producer. DENY: another kind's ID, a non-canonical spelling, an index
/// past u16, a missing field and an unknown key.
#[cfg(feature = "bed-file-identity")]
#[test]
fn the_bed_metering_table_is_a_canonical_producer_id_and_a_u16_index() {
    let c = parse_mapped(&file(values("meter-absent"), ROLE)).expect("valid");
    assert_eq!(c.metering, None, "absent: no producer");
    for index in [0u32, 65_535] {
        let mut v = values(&format!("meter-ok-{index}"));
        v["metering"] = json!({ "producer_id": producer_text(), "producer_index": index });
        let c = parse_mapped(&file(v, ROLE)).expect("valid");
        assert_eq!(
            c.metering,
            Some(MeteringConfig {
                producer_id: nv_stx_types::id::ProducerId::from_bytes([0x3C; 16])
                    .expect("producer id"),
                producer_index: u16::try_from(index).expect("u16"),
            })
        );
    }
    let node_text = nv_stx_types::id::NodeId::from_bytes([0x3C; 16])
        .expect("node id")
        .to_text();
    for (what, id, key) in [
        ("another kind", node_text, "metering.producer_id"),
        (
            "upper case",
            producer_text().to_uppercase(),
            "metering.producer_id",
        ),
        ("empty", String::new(), "metering.producer_id"),
    ] {
        let mut v = values(&format!("meter-{}", what.replace(' ', "-")));
        v["metering"] = json!({ "producer_id": id, "producer_index": 0 });
        assert!(
            matches!(refused(v), LbConfigError::Field { key: k, .. } if k == key),
            "{what}"
        );
    }
    let mut v = values("meter-index");
    v["metering"] = json!({ "producer_id": producer_text(), "producer_index": 65_536 });
    assert!(matches!(
        refused(v),
        LbConfigError::Field {
            key: "metering.producer_index",
            ..
        }
    ));
    let mut v = values("meter-missing");
    v["metering"] = json!({ "producer_id": producer_text() });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_INVALID");
    let mut v = values("meter-unknown");
    v["metering"] = json!({ "producer_id": producer_text(), "producer_index": 0, "boot_seq": 1 });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
}

/// SEAM-25 owner ruling B2 (INV-BIL-30): a production build has no producer assignment input, so the `metering` table
/// is an unknown key and nothing is ever counted there.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn a_production_build_refuses_the_metering_table() {
    let mut v = values("prod-meter");
    v["metering"] = json!({
        "producer_id": "tp_0000000000000000000000000z",
        "producer_index": 0
    });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
}
