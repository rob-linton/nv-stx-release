//! Both halves of the lb configuration (`nv-stx.lb-config.v1`, WP-D0-16 P5-3a). The envelope's digest and canonical
//! form are tested against the independent writer in `nv-stx-config`; here the files are built with that crate's
//! `canonical`/`digest_of`, and every case states the rule it is built to break.
#![allow(clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::path::PathBuf;

use serde_json::{Map, Value, json};

use super::*;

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
        "s3_key": s3k
    }});
    v
}

#[cfg(not(feature = "bed-file-identity"))]
fn with_identity(v: Value, _tag: &str, _key_mode: u32) -> Value {
    v
}

fn refused(v: Value) -> LbConfigError {
    parse(&file(v, ROLE)).expect_err("refused")
}

#[test]
fn a_valid_config_gives_the_listener_and_socket_inputs() {
    // PRESERVE: the address, interface and port reach the SEAM-12 inputs; the sockets are the §3.3 paths.
    let c = parse(&file(values("ok"), ROLE)).expect("valid");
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
    let c = parse(&file(v, ROLE)).expect("defaults");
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
        parse(&file(values("role"), "storage")),
        Err(LbConfigError::Effective(
            nv_stx_config::effective::ConfigError::Role
        ))
    ));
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
    // PRESERVE: the bed build accepts the table, with 0600 keys owned by this uid.
    let c = parse(&file(values("bed"), ROLE)).expect("bed");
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
    // A 0600 key owned by another uid is refused. The oracle file is the host's root-owned 0600 SSH host key; the
    // harness must be a non-root user on a host that has it, or the run is NO DATA (never a silent pass).
    let foreign = "/etc/ssh/ssh_host_ed25519_key";
    let me = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").expect("proc").uid()
    };
    {
        use std::os::unix::fs::MetadataExt;
        let md = std::fs::symlink_metadata(foreign)
            .unwrap_or_else(|_| panic!("harness: NO DATA, {foreign} is absent"));
        assert!(
            me != 0 && md.uid() != me && md.mode() & 0o077 == 0,
            "harness: NO DATA, needs a non-root test user and a foreign 0600 {foreign}"
        );
    }
    let mut v = values("foreign");
    v["identity"]["files"]["service_key"] = json!(foreign);
    assert_eq!(
        refused(v),
        LbConfigError::Field {
            key: "identity.files.service_key",
            rule: "must be owned by the lb's uid"
        }
    );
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
    // A valid file: 0 after validation (P5-3a binds nothing).
    let good = d.join("lb.json");
    std::fs::write(&good, file(values("cli-ok"), ROLE)).expect("write");
    assert_eq!(
        crate::run(args(&["--config", good.to_str().expect("utf-8")])),
        crate::EXIT_OK
    );
}
