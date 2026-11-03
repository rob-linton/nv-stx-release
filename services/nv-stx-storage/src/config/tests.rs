//! Both halves of the storage configuration (`nv-stx.storage-config.v1`, D36 D9-1a). The envelope's digest and canonical
//! form are tested against the independent writer in `nv-stx-config`; here the files are built with that crate's
//! `canonical`/`digest_of`, and every case states the rule it is built to break. The golden file written by
//! `tools/fixture-ref/effective_config_ref.py` is run through the real binary in `tests/ct_ffi_11_artifact.rs`.
#![allow(clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::path::PathBuf;

use serde_json::{Map, Value, json};

use super::*;

fn file(values: Value, role: &str) -> Vec<u8> {
    let mut env = Map::new();
    env.insert("schema".into(), json!(nv_stx_config::effective::SCHEMA));
    env.insert("role".into(), json!(role));
    env.insert("generation".into(), json!("4"));
    env.insert("release".into(), json!("ab".repeat(32)));
    env.insert("preset".into(), json!("bed-1"));
    env.insert("provenance".into(), json!({}));
    env.insert("values".into(), values);
    let digest = nv_stx_config::effective::digest_of(&env).expect("digest");
    env.insert("digest".into(), json!(digest));
    nv_stx_config::effective::canonical(&Value::Object(env)).expect("canonical")
}

#[cfg(feature = "bed-file-identity")]
fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nvstx-storage-config-{}-{tag}", std::process::id()));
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
        "pools": ["/srv/nv-stx/pools/p0", "/mnt/nvme1"],
        "metadata": { "pd_endpoints": ["127.0.0.1:2379"] },
        "runtime_dir": "/run/nvstx-bed"
    });
    with_identity(v, tag, 0o600)
}

#[cfg(feature = "bed-file-identity")]
fn with_identity(mut v: Value, tag: &str, key_mode: u32) -> Value {
    let d = scratch(tag);
    let k = key_file(&d, "service.key", key_mode);
    let mk = key_file(&d, "meta.key", 0o600);
    v["identity"] = json!({ "files": {
        "service_cert_chain": "/etc/nvstx-bed/storage.pem",
        "service_key": k,
        "trust_bundle": "/etc/nvstx-bed/ca.pem",
        "metadata_cert_chain": "/etc/nvstx-bed/meta.pem",
        "metadata_key": mk
    }});
    v
}

#[cfg(not(feature = "bed-file-identity"))]
fn with_identity(v: Value, _tag: &str, _key_mode: u32) -> Value {
    v
}

fn refused(v: Value) -> StorageConfigError {
    parse(&file(v, ROLE)).expect_err("refused")
}

#[test]
fn a_valid_config_gives_the_pools_endpoints_and_sockets() {
    // PRESERVE: every value reaches the validated config; the sockets are the SEAM-12 §3.3 paths
    let c = parse(&file(values("ok"), ROLE)).expect("valid");
    assert_eq!(
        c.pools,
        vec![
            PathBuf::from("/srv/nv-stx/pools/p0"),
            PathBuf::from("/mnt/nvme1")
        ]
    );
    assert_eq!(
        c.pd_endpoints,
        vec!["127.0.0.1:2379".parse::<SocketAddr>().expect("addr")]
    );
    assert_eq!(c.runtime_dir, PathBuf::from("/run/nvstx-bed"));
    assert_eq!(
        c.rpc_socket(),
        PathBuf::from("/run/nvstx-bed/storage/rpc.sock")
    );
    assert_eq!(
        c.payload_socket(),
        PathBuf::from("/run/nvstx-bed/storage/payload.sock")
    );
    assert_eq!(
        c.pool_subtrees().collect::<Vec<_>>(),
        vec![
            PathBuf::from("/srv/nv-stx/pools/p0/nv-stx"),
            PathBuf::from("/mnt/nvme1/nv-stx")
        ]
    );
    assert_eq!(c.generation, 4);
}

#[test]
fn defaults_apply_when_optional_keys_are_absent() {
    // PRESERVE: the minimal config: one pool, one endpoint, the SEAM-19 runtime directory
    let mut v = values("min");
    v.as_object_mut().expect("object").remove("runtime_dir");
    v["pools"] = json!(["/srv/p"]);
    v["metadata"]["pd_endpoints"] = json!(["[fd00::7]:2379"]);
    let c = parse(&file(v, ROLE)).expect("valid");
    assert_eq!(c.runtime_dir, PathBuf::from(DEFAULT_RUNTIME_DIR));
    assert_eq!(c.pools, vec![PathBuf::from("/srv/p")]);
    assert_eq!(c.pd_endpoints.len(), 1);
    // a trailing slash is the same directory, normalized away
    let mut v = values("slash");
    v["pools"] = json!(["/srv/p/"]);
    assert_eq!(
        parse(&file(v, ROLE)).expect("valid").pools,
        vec![PathBuf::from("/srv/p")]
    );
}

#[test]
fn the_wrong_role_is_refused() {
    // DENY: an lb config is not a storage config (SEAM-19 §3.10 role check)
    let e = parse(&file(values("role"), "lb")).expect_err("refused");
    assert_eq!(e, StorageConfigError::Effective(ConfigError::Role));
    // PRESERVE pair: the same values under the storage role
    assert!(parse(&file(values("role-ok"), ROLE)).is_ok());
}

/// One refusal case: the key path, the edit that breaks it, and a fragment of the rule text.
type FieldCase = (&'static str, fn(&mut Value), &'static str);

#[test]
fn every_field_rule_refuses() {
    let cases: Vec<FieldCase> = vec![
        ("pools", |v| v["pools"] = json!([]), "1-16"),
        (
            "pools",
            |v| v["pools"] = json!((0..17).map(|i| format!("/p{i}")).collect::<Vec<_>>()),
            "1-16",
        ),
        ("pools", |v| v["pools"] = json!(["relative/p"]), "absolute"),
        (
            "pools",
            |v| v["pools"] = json!(["/srv/../etc"]),
            "`.` or `..`",
        ),
        ("pools", |v| v["pools"] = json!(["/srv/./p"]), "`.` or `..`"),
        ("pools", |v| v["pools"] = json!(["/"]), "root directory"),
        (
            "pools",
            |v| v["pools"] = json!(["/srv/p", "/srv/p"]),
            "repeat or nest",
        ),
        (
            "pools",
            |v| v["pools"] = json!(["/srv/p", "/srv/p/q"]),
            "repeat or nest",
        ),
        (
            "pools",
            |v| v["pools"] = json!(["/srv/p/q", "/srv/p"]),
            "repeat or nest",
        ),
        (
            "metadata.pd_endpoints",
            |v| v["metadata"]["pd_endpoints"] = json!([]),
            "1-3",
        ),
        (
            "metadata.pd_endpoints",
            |v| {
                v["metadata"]["pd_endpoints"] =
                    json!(["10.0.0.1:1", "10.0.0.1:2", "10.0.0.1:3", "10.0.0.1:4"])
            },
            "1-3",
        ),
        (
            "metadata.pd_endpoints",
            |v| v["metadata"]["pd_endpoints"] = json!(["pd.local:2379"]),
            "IP:port",
        ),
        (
            "metadata.pd_endpoints",
            |v| v["metadata"]["pd_endpoints"] = json!(["0.0.0.0:2379"]),
            "wildcard",
        ),
        (
            "metadata.pd_endpoints",
            |v| v["metadata"]["pd_endpoints"] = json!(["[::]:2379"]),
            "wildcard",
        ),
        (
            "metadata.pd_endpoints",
            |v| v["metadata"]["pd_endpoints"] = json!(["224.0.0.1:2379"]),
            "wildcard",
        ),
        (
            "metadata.pd_endpoints",
            |v| v["metadata"]["pd_endpoints"] = json!(["255.255.255.255:2379"]),
            "wildcard",
        ),
        (
            "metadata.pd_endpoints",
            |v| v["metadata"]["pd_endpoints"] = json!(["127.0.0.1:0"]),
            "1-65535",
        ),
        (
            "metadata.pd_endpoints",
            |v| v["metadata"]["pd_endpoints"] = json!(["127.0.0.1:2379", "127.0.0.1:2379"]),
            "repeat",
        ),
        (
            "runtime_dir",
            |v| v["runtime_dir"] = json!("run/nv-stx"),
            "absolute",
        ),
        (
            "runtime_dir",
            // 87 + "/storage/payload.sock" (21) = 108 bytes: one over the sun_path limit
            |v| v["runtime_dir"] = json!(format!("/{}", "r".repeat(86))),
            "107 bytes",
        ),
    ];
    for (i, (key, edit, rule)) in cases.into_iter().enumerate() {
        let mut v = values(&format!("field-{i}"));
        edit(&mut v);
        match refused(v) {
            StorageConfigError::Field { key: k, rule: r } => {
                assert_eq!(k, key, "case {i}");
                assert!(r.contains(rule), "case {i}: {r}");
            }
            other => panic!("case {i}: {other:?}"),
        }
    }
}

#[test]
fn unknown_keys_are_refused_at_every_level() {
    // SEAM-19 INV-DEP-41: an unknown key at the top of `values` and inside each table
    let edits: Vec<fn(&mut Value)> = vec![
        |v| v["extra"] = json!(1),
        |v| v["metadata"]["extra"] = json!(1),
        |v| v["credential_fixture"] = json!("/etc/nvstx-bed/cred"),
        |v| v["dev_mode"] = json!(true),
    ];
    for (i, edit) in edits.into_iter().enumerate() {
        let mut v = values(&format!("unknown-{i}"));
        edit(&mut v);
        assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY", "case {i}");
    }
    // missing required keys are refused too
    let mut v = values("missing-pools");
    v.as_object_mut().expect("object").remove("pools");
    assert!(matches!(refused(v), StorageConfigError::Effective(_)));
    let mut v = values("missing-metadata");
    v.as_object_mut().expect("object").remove("metadata");
    assert!(matches!(refused(v), StorageConfigError::Effective(_)));
}

#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn a_production_build_refuses_the_file_identity() {
    // DENY: SEAM-19 §3.10, a development posture is never a configuration key; without the build feature the table is
    // an unknown key
    let mut v = values("prod");
    v["identity"] = json!({ "files": { "service_key": "/k" } });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
}

#[cfg(feature = "bed-file-identity")]
#[test]
fn the_bed_build_takes_paths_and_checks_the_key_files() {
    // PRESERVE: the bed build takes the identity table
    let c = parse(&file(values("bed-ok"), ROLE)).expect("valid");
    assert!(c.identity.service_key.is_absolute());
    // DENY: a group- or world-readable key
    let e = refused(with_identity(
        json!({
            "pools": ["/srv/p"],
            "metadata": { "pd_endpoints": ["127.0.0.1:2379"] }
        }),
        "bed-mode",
        0o640,
    ));
    assert_eq!(
        e,
        StorageConfigError::Field {
            key: "identity.files.service_key",
            rule: "must be mode 0600 or tighter"
        }
    );
    // DENY: a missing key file, and a relative path
    let mut v = values("bed-missing");
    v["identity"]["files"]["metadata_key"] = json!("/nonexistent/nvstx/meta.key");
    assert_eq!(
        refused(v),
        StorageConfigError::Field {
            key: "identity.files.metadata_key",
            rule: "cannot be read"
        }
    );
    let mut v = values("bed-rel");
    v["identity"]["files"]["trust_bundle"] = json!("ca.pem");
    assert_eq!(
        refused(v),
        StorageConfigError::Field {
            key: "identity.files.trust_bundle",
            rule: "must be an absolute path"
        }
    );
    // DENY: the bed build has no S3 credential source (D9-1a plan Q1)
    let mut v = values("bed-cred");
    v["identity"]["files"]["credential_fixture"] = json!("/etc/nvstx-bed/cred");
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
    // DENY: a 0600 key owned by another uid. The oracle file is the host's root-owned 0600 SSH host key (the lb's
    // twin uses the same one); the harness must be a non-root user on a host that has it, or the run is NO DATA
    // (never a silent pass).
    let foreign = "/etc/ssh/ssh_host_ed25519_key";
    {
        use std::os::unix::fs::MetadataExt;
        let me = std::fs::metadata("/proc/self").expect("proc").uid();
        let md = std::fs::symlink_metadata(foreign)
            .unwrap_or_else(|_| panic!("harness: NO DATA, {foreign} is absent"));
        assert!(
            me != 0 && md.uid() != me && md.mode() & 0o077 == 0,
            "harness: NO DATA, needs a non-root test user and a foreign 0600 {foreign}"
        );
    }
    let mut v = values("bed-foreign");
    v["identity"]["files"]["metadata_key"] = json!(foreign);
    assert_eq!(
        refused(v),
        StorageConfigError::Field {
            key: "identity.files.metadata_key",
            rule: "must be owned by storage's uid"
        }
    );
    // DENY: a symlink to a 0600 key of this uid (no indirection to a file another user controls)
    let d = scratch("bed-symlink");
    let target = key_file(&d, "real.key", 0o600);
    let link = d.join("link.key");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&target, &link).expect("symlink");
    let mut v = values("bed-symlink-v");
    v["identity"]["files"]["service_key"] = json!(link.to_str().expect("utf-8"));
    assert_eq!(
        refused(v),
        StorageConfigError::Field {
            key: "identity.files.service_key",
            rule: "must be a regular file (no symlink)"
        }
    );
    // PRESERVE pair of the symlink case: the link's own target is accepted
    let mut v = values("bed-symlink-ok");
    v["identity"]["files"]["service_key"] = json!(target);
    assert!(parse(&file(v, ROLE)).is_ok());
}

/// The socket paths and types come from SEAM-12 §3.3, an independent source: the 0x0021 and 0x0022 registry rows of
/// the seam document must name exactly the constants storage binds. A seam edit turns this red.
#[test]
fn the_local_sockets_are_the_seam_12_rows() {
    let doc = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../PLANS/architecture/seams/SEAM-12-network-topology.md"),
    )
    .expect("harness: the SEAM-12 document is readable");
    let row = |id: &str| -> Vec<String> {
        let line = doc
            .lines()
            .find(|l| l.starts_with(&format!("| {id} |")))
            .unwrap_or_else(|| panic!("SEAM-12 §3.3 has no row {id}"));
        line.split('|').map(|c| c.trim().to_owned()).collect()
    };
    for (id, name, path, kind) in [
        (
            "0x0021",
            "storage.rpc.local",
            STORAGE_RPC_SOCKET,
            STORAGE_RPC_KIND,
        ),
        (
            "0x0022",
            "storage.payload.local",
            STORAGE_PAYLOAD_SOCKET,
            STORAGE_PAYLOAD_KIND,
        ),
    ] {
        let cells = row(id);
        // | id | name | binder | plane | transport | path ... |
        assert_eq!(cells[2], format!("`{name}`"), "{id} name");
        assert_eq!(cells[3], "nv-stx-storage", "{id} binder");
        assert_eq!(cells[4], "Local", "{id} plane");
        let want = match kind {
            LocalKind::Seqpacket => "`AF_UNIX` seqpacket",
            LocalKind::Stream => "`AF_UNIX` stream",
        };
        assert!(cells[5].starts_with(want), "{id} transport: {}", cells[5]);
        assert!(
            cells[6].starts_with(&format!("`{path}`")),
            "{id} path: {}",
            cells[6]
        );
    }
}

#[test]
fn the_longest_socket_path_that_fits_is_accepted() {
    // PRESERVE pair of the length case: 86 + "/storage/payload.sock" (21) = 107 bytes
    let mut v = values("len-ok");
    v["runtime_dir"] = json!(format!("/{}", "r".repeat(85)));
    let c = parse(&file(v, ROLE)).expect("valid");
    assert_eq!(c.payload_socket().as_os_str().len(), MAX_SOCKET_PATH);
}

/// The golden storage config, written by the independent `tools/fixture-ref/effective_config_ref.py` (D9-1a). Its
/// decode verdict is checked here, at the layer that owns it; the binary's start needs a pool that exists.
#[test]
fn the_independent_writers_golden_config_decodes() {
    let golden =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/storage-config.v1.json");
    let got = load(&golden);
    if cfg!(feature = "bed-file-identity") {
        // DENY: a bed build requires `identity.files`, which the golden production file lacks
        assert!(
            matches!(got, Err(StorageConfigError::Effective(_))),
            "{got:?}"
        );
    } else {
        // PRESERVE: the production build takes the independent writer's bytes, digest and canonical form
        let c = got.expect("golden decodes");
        assert_eq!(c.pools, vec![PathBuf::from("/srv/nv-stx/pools/p0")]);
        assert_eq!(c.runtime_dir, PathBuf::from("/run/nvstx-golden"));
        assert_eq!(c.generation, 1);
    }
}

#[test]
fn an_oversized_file_is_refused_by_load() {
    // DENY: load reads at most MAX_FILE_BYTES + 1 and the envelope parser refuses the excess
    let d = std::env::temp_dir().join(format!("nvstx-storage-config-big-{}", std::process::id()));
    std::fs::create_dir_all(&d).expect("scratch");
    let p = d.join("big.json");
    std::fs::write(&p, vec![b' '; nv_stx_config::effective::MAX_FILE_BYTES + 1]).expect("write");
    assert!(load(&p).is_err());
    // and a missing file names `--config`
    assert_eq!(
        load(&d.join("absent.json")),
        Err(StorageConfigError::Field {
            key: "--config",
            rule: "cannot be opened"
        })
    );
}
