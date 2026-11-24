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
    let ar = key_file(&d, "admission.cose", 0o600);
    let sg = key_file(&d, "signers.cbor", 0o600);
    v["identity"] = json!({ "files": {
        "service_cert_chain": "/etc/nvstx-bed/storage.pem",
        "service_key": k,
        "trust_bundle": "/etc/nvstx-bed/ca.pem",
        "metadata_cert_chain": "/etc/nvstx-bed/meta.pem",
        "metadata_key": mk,
        "metadata_trust_bundle": "/etc/nvstx-bed/meta-ca.pem",
        "admission_result": ar,
        "admission_signers": sg
    }});
    v["topology"] = json!({ "site": "bed", "rack": "bed", "server": "storage-0" });
    v
}

#[cfg(not(feature = "bed-file-identity"))]
fn with_identity(v: Value, _tag: &str, _key_mode: u32) -> Value {
    v
}

/// The uid view of a mapped process: this process's own uid, and an overflow uid that can never equal it (`u32::MAX`,
/// the invalid uid `(uid_t)-1`), as nv-stx-lb's tests do. Every bed parse here uses it, so each rule is proven in every
/// environment, an unmapped user namespace (the aarch64 ci leg) included; the real view has its own test.
#[cfg(feature = "bed-file-identity")]
fn mapped_uids(key: &'static str) -> Result<ProcessIds, StorageConfigError> {
    let me = process_uids(key)?.euid;
    Ok(ProcessIds {
        euid: me,
        overflow: u32::MAX,
    })
}

#[cfg(feature = "bed-file-identity")]
fn parse_t(bytes: &[u8]) -> Result<StorageConfig, StorageConfigError> {
    parse_with(bytes, mapped_uids)
}

#[cfg(not(feature = "bed-file-identity"))]
fn parse_t(bytes: &[u8]) -> Result<StorageConfig, StorageConfigError> {
    parse(bytes)
}

/// A valid configuration of this build (its two pools are never touched by a caller that refuses the start before
/// step 5, as the D9 E2b MED-2 child does).
pub(crate) fn valid_config(tag: &str) -> StorageConfig {
    parse_t(&file(values(tag), ROLE)).expect("a valid configuration")
}

/// [`valid_config`]'s values changed by `set`, parsed by this build's parser (another module's test of a start step
/// that reads a key; S6.29 q121's start limits).
pub(crate) fn config_with(
    tag: &str,
    set: impl FnOnce(&mut Value),
) -> Result<StorageConfig, StorageConfigError> {
    let mut v = values(tag);
    set(&mut v);
    parse_t(&file(v, ROLE))
}

/// S1.17: [`valid_config`] parsed with `authz.cp018_provider = release` (`None`: the key absent), for a test of the
/// start's admission step.
#[cfg(feature = "provider-cp-018")]
pub(crate) fn config_with_cp018(tag: &str, release: Option<&str>) -> StorageConfig {
    let mut v = values(tag);
    if let Some(r) = release {
        v["authz"] = json!({ "cp018_provider": r });
    }
    parse_t(&file(v, ROLE)).expect("a valid configuration")
}

fn refused(v: Value) -> StorageConfigError {
    parse_t(&file(v, ROLE)).expect_err("refused")
}

#[test]
fn a_valid_config_gives_the_pools_endpoints_and_sockets() {
    // PRESERVE: every value reaches the validated config; the sockets are the SEAM-12 §3.3 paths
    let c = parse_t(&file(values("ok"), ROLE)).expect("valid");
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

/// S6.12: `[metadata] tikv_connections_per_store` defaults to four, takes 1-16 and refuses anything else.
#[test]
fn the_tikv_connection_count_defaults_to_four_and_is_bounded() {
    let c = parse_t(&file(values("tikv-conns-absent"), ROLE)).expect("valid");
    assert_eq!(c.tikv_connections_per_store, DEFAULT_TIKV_CONNECTIONS);
    assert_eq!(DEFAULT_TIKV_CONNECTIONS, 4);
    for n in [1_u32, 8, 16] {
        let mut v = values("tikv-conns");
        v["metadata"]["tikv_connections_per_store"] = json!(n);
        let got = parse_t(&file(v, ROLE)).expect("valid");
        assert_eq!(got.tikv_connections_per_store, n as usize);
    }
    for bad in [json!(0), json!(17), json!(-1), json!("4")] {
        let mut v = values("tikv-conns-bad");
        v["metadata"]["tikv_connections_per_store"] = bad.clone();
        assert!(parse_t(&file(v, ROLE)).is_err(), "{bad} must be refused");
    }
}

/// F DENY (operator ruling q40): a plaintext TiKV link with any PD endpoint off this host is refused at parse, as is an
/// unknown link mode; mutual TLS stays the default.
#[test]
fn a_plaintext_tikv_link_to_a_remote_pd_is_refused() {
    let c = parse_t(&file(values("tikv-link-absent"), ROLE)).expect("valid");
    assert!(!c.tikv_loopback_plaintext, "mutual TLS is the default");
    for eps in [
        json!(["10.0.0.5:2379"]),
        json!(["127.0.0.1:2379", "10.0.0.5:2379"]),
        json!(["[fd00::7]:2379"]),
    ] {
        let mut v = values("tikv-link-remote");
        v["metadata"]["pd_endpoints"] = eps.clone();
        v["metadata"]["tikv_link"] = json!("loopback-plaintext");
        let e = parse_t(&file(v, ROLE)).expect_err("a remote PD without mTLS");
        assert!(e.to_string().contains(TIKV_LINK_KEY), "{eps}: {e}");
    }
    for bad in [json!("plaintext"), json!("none"), json!(true)] {
        let mut v = values("tikv-link-bad");
        v["metadata"]["tikv_link"] = bad.clone();
        assert!(parse_t(&file(v, ROLE)).is_err(), "{bad} must be refused");
    }
}

/// S4.6 (Rob, q140): `[metadata] versioning` is `on` when absent or `on`, `off` only when written, and any other
/// value is refused at parse naming the key, never read as the default.
#[test]
fn the_versioning_switch_defaults_on_and_refuses_an_unknown_word() {
    assert!(
        parse_t(&file(values("versioning-absent"), ROLE))
            .expect("valid")
            .versioning
    );
    for (word, on) in [("on", true), ("off", false)] {
        let mut v = values("versioning-set");
        v["metadata"]["versioning"] = json!(word);
        assert_eq!(
            parse_t(&file(v, ROLE)).expect(word).versioning,
            on,
            "{word}"
        );
    }
    for bad in ["disabled", "OFF", ""] {
        let mut v = values("versioning-bad");
        v["metadata"]["versioning"] = json!(bad);
        let e = parse_t(&file(v, ROLE)).expect_err("refused");
        assert!(e.to_string().contains(VERSIONING_KEY), "{bad}: {e}");
    }
    // not a string at all: refused by the schema before the word is read
    let mut v = values("versioning-bool");
    v["metadata"]["versioning"] = json!(false);
    assert!(parse_t(&file(v, ROLE)).is_err());
}

/// F ALLOW: every PD endpoint on loopback (v4 or v6) takes the plaintext link; `mtls` stays explicit TLS.
#[test]
fn a_plaintext_tikv_link_to_a_loopback_pd_is_accepted() {
    for eps in [
        json!(["127.0.0.1:2379"]),
        json!(["127.0.0.1:2379", "[::1]:2380"]),
    ] {
        let mut v = values("tikv-link-local");
        v["metadata"]["pd_endpoints"] = eps.clone();
        v["metadata"]["tikv_link"] = json!("loopback-plaintext");
        let c = parse_t(&file(v, ROLE)).expect("loopback plaintext");
        assert!(c.tikv_loopback_plaintext, "{eps}");
    }
    let mut v = values("tikv-link-mtls");
    v["metadata"]["tikv_link"] = json!("mtls");
    assert!(
        !parse_t(&file(v, ROLE))
            .expect("mtls")
            .tikv_loopback_plaintext
    );
}

#[test]
fn defaults_apply_when_optional_keys_are_absent() {
    // PRESERVE: the minimal config: one pool, one endpoint, the SEAM-19 runtime directory
    let mut v = values("min");
    v.as_object_mut().expect("object").remove("runtime_dir");
    v["pools"] = json!(["/srv/p"]);
    v["metadata"]["pd_endpoints"] = json!(["[fd00::7]:2379"]);
    let c = parse_t(&file(v, ROLE)).expect("valid");
    assert_eq!(c.runtime_dir, PathBuf::from(DEFAULT_RUNTIME_DIR));
    assert_eq!(c.pools, vec![PathBuf::from("/srv/p")]);
    assert_eq!(c.pd_endpoints.len(), 1);
    // a trailing slash is the same directory, normalized away
    let mut v = values("slash");
    v["pools"] = json!(["/srv/p/"]);
    assert_eq!(
        parse_t(&file(v, ROLE)).expect("valid").pools,
        vec![PathBuf::from("/srv/p")]
    );
}

#[test]
fn the_wrong_role_is_refused() {
    // DENY: an lb config is not a storage config (SEAM-19 §3.10 role check)
    let e = parse_t(&file(values("role"), "lb")).expect_err("refused");
    assert_eq!(e, StorageConfigError::Effective(ConfigError::Role));
    // PRESERVE pair: the same values under the storage role
    assert!(parse_t(&file(values("role-ok"), ROLE)).is_ok());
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

/// A product configuration (this build's valid values, `identity` as its `[identity]` table), parsed: the product
/// tests' parse of `[identity.feed]` (WP-D3-17 L2b).
#[cfg(not(feature = "bed-file-identity"))]
pub(crate) fn product_config(
    identity: Value,
    topology: Value,
) -> Result<StorageConfig, StorageConfigError> {
    let mut v = values("product-feed");
    v["identity"] = identity;
    v["topology"] = topology;
    parse_t(&file(v, ROLE))
}

/// `[identity.feed]` as the product tests write it: one voter (`member_id`, `node`), the cluster, the threshold.
#[cfg(not(feature = "bed-file-identity"))]
pub(crate) fn feed_values(member_id: [u8; 16], node: &str, cluster: [u8; 16]) -> Value {
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    json!({
        "voters": [{ "member_id": hex(&member_id), "node": node, "addr": "127.0.0.1:9" }],
        "cluster_id": hex(&cluster),
        "max_staleness_s": 120
    })
}

/// WP-D3-17 L2b (the XO's HIGH 2; the SEAM-19 key owner's conditions 1 and (c)): a product build parses
/// `[identity.feed]` with nv-stx-config's one parser and meaning. ALLOW: the table beside `[identity.store]` gives the
/// voter, cluster and threshold (milliseconds) and the default skew; without it, none. DENY, one input each: a bed-only
/// key beside it (`identity.files`) and a bed-only key inside it (`admission_signers`) are unknown keys; a threshold at
/// TTL_MAX (259200 s) is refused by the shared validation, as in every service.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn l2b_a_production_build_parses_the_feed_with_the_one_parser() {
    let node = NodeId::from_bytes([0x11; 16]).expect("node").to_text();
    let feed = feed_values([0x4D; 16], &node, [0x5C; 16]);
    let topology = json!({ "site": "s1", "rack": "r1", "server": "storage-0" });
    // ALLOW
    let c = product_config(
        json!({ "store": store_values(), "feed": feed.clone() }),
        topology.clone(),
    )
    .expect("valid");
    let f = c.identity_feed.expect("the feed");
    assert_eq!(f.voters.len(), 1);
    assert_eq!(f.voters[0].member_id, [0x4D; 16]);
    assert_eq!(f.voters[0].addr, "127.0.0.1:9".parse().expect("addr"));
    assert_eq!(f.cluster_id, [0x5C; 16]);
    assert_eq!(f.max_staleness_ms, 120_000);
    // the default `identity.max_clock_skew_s` of SEAM-13 §3.25, 300 s
    assert_eq!(f.max_skew_ms, 300_000);
    let none = product_config(json!({ "store": store_values() }), topology.clone()).expect("valid");
    assert!(none.identity_feed.is_none());
    // DENY (c): no bed-only key or path leaks into the product parse
    let beside = product_config(
        json!({ "store": store_values(), "feed": feed.clone(), "files": { "service_key": "/k" } }),
        topology.clone(),
    )
    .expect_err("identity.files");
    assert_eq!(beside.rule(), "DEP_CONFIG_UNKNOWN_KEY");
    let mut inside = feed.clone();
    inside["admission_signers"] = json!("/etc/nvstx-bed/signers.cbor");
    let inside = product_config(
        json!({ "store": store_values(), "feed": inside }),
        topology.clone(),
    )
    .expect_err("a bed key in the feed table");
    assert_eq!(inside.rule(), "DEP_CONFIG_UNKNOWN_KEY");
    // DENY: the shared validation's bound (1-3600, and below TTL_MAX: the SEAM-19 key owner's condition 3)
    let mut at_ttl = feed;
    at_ttl["max_staleness_s"] = json!(259_200);
    let at_ttl = product_config(json!({ "store": store_values(), "feed": at_ttl }), topology)
        .expect_err("the threshold at TTL_MAX");
    assert_eq!(at_ttl.rule(), "DEP_CONFIG_INVALID");
}

fn store_values() -> Value {
    json!({
        "root_spki_sha256": "ab".repeat(32),
        "trust_bundle": "/etc/nv-stx/identity/bundle.cose",
        "service_cert_chain": "/etc/nv-stx/identity/storage.pem",
        "key_store": "/var/lib/nv-stx/storage/keys",
        "admission_result": "/var/lib/nv-stx/storage/admission.cose"
    })
}

/// P3a, `[identity.store]` in a product build. ALLOW: the five keys parse (the pin as bytes, the paths as written).
/// DENY: a pin that is not 64 hex digits, a relative path, an unknown key.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn a_production_build_takes_the_identity_store() {
    let mut v = values("store");
    v["identity"] = json!({ "store": store_values() });
    let c = parse_t(&file(v, ROLE)).expect("valid");
    let s = c.identity_store.expect("store");
    assert_eq!(s.root_spki_sha256, [0xAB; 32]);
    assert_eq!(s.key_store, PathBuf::from("/var/lib/nv-stx/storage/keys"));
    assert!(valid_config("none").identity_store.is_none());

    for (key, bad) in [
        ("root_spki_sha256", json!("ab".repeat(31))),
        ("root_spki_sha256", json!(format!("{}zz", "ab".repeat(31)))),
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

/// S1.23 P5b, `identity.store`'s meta-plane keys (#1834's names). ALLOW: all three parse to [`MetaStore`]; absent,
/// there is none. DENY: each key alone, each pair, and a relative path are refused (78), never half a credential.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn the_identity_store_takes_the_three_meta_keys_together() {
    let meta = [
        ("metadata_trust_bundle", "/etc/nv-stx/identity/meta-ca.pem"),
        ("metadata_cert_chain", "/etc/nv-stx/identity/meta-chain.pem"),
        ("metadata_key", "/var/lib/nv-stx/storage/meta-key.pem"),
    ];
    let mut st = store_values();
    for (k, p) in meta {
        st[k] = json!(p);
    }
    let mut v = values("meta");
    v["identity"] = json!({ "store": st });
    let s = parse_t(&file(v, ROLE))
        .expect("valid")
        .identity_store
        .expect("store");
    assert_eq!(
        s.meta,
        Some(MetaStore {
            ca: PathBuf::from(meta[0].1),
            cert_chain: PathBuf::from(meta[1].1),
            key: PathBuf::from(meta[2].1),
        })
    );
    let mut v = values("meta-none");
    v["identity"] = json!({ "store": store_values() });
    assert_eq!(
        parse_t(&file(v, ROLE))
            .expect("valid")
            .identity_store
            .expect("store")
            .meta,
        None
    );
    for keep in [&[0][..], &[1], &[2], &[0, 1], &[0, 2], &[1, 2]] {
        let mut st = store_values();
        for i in keep {
            st[meta[*i].0] = json!(meta[*i].1);
        }
        let mut v = values("meta-part");
        v["identity"] = json!({ "store": st });
        assert_eq!(refused(v).rule(), "DEP_CONFIG_INVALID", "{keep:?}");
    }
    let mut st = store_values();
    for (k, p) in meta {
        st[k] = json!(p);
    }
    st["metadata_key"] = json!("meta-key.pem");
    let mut v = values("meta-rel");
    v["identity"] = json!({ "store": st });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_INVALID");
}

/// S1.23 P5b (#1837 review MED-1), DENY: a catalog floor under `/run` or under `runtime_dir` is refused (78), since a
/// reboot would reset it to the minimum. PRESERVE pair: a floor on persistent storage, and a `/runx` sibling, load.
#[test]
fn a_catalog_floor_on_the_runtime_tmpfs_is_refused() {
    for bad in [
        "/run/nv-stx/storage/catalog.floor",
        "/run/catalog.floor",
        "/run/nvstx-bed/catalog.floor",
    ] {
        assert_eq!(
            refused(with_catalog("floor-run", json!(1), bad)),
            StorageConfigError::Field {
                key: CATALOG_FLOOR_KEY,
                rule: "must be on persistent storage, never under /run or runtime_dir",
            },
            "{bad}"
        );
    }
    let mut v = with_catalog("floor-rt", json!(1), "/srv/rt/catalog.floor");
    v["runtime_dir"] = json!("/srv/rt");
    assert!(matches!(
        refused(v),
        StorageConfigError::Field {
            key: CATALOG_FLOOR_KEY,
            ..
        }
    ));
    for ok in ["/var/lib/nv-stx/catalog.floor", "/runx/catalog.floor"] {
        assert!(
            parse_t(&file(with_catalog("floor-ok", json!(1), ok), ROLE)).is_ok(),
            "{ok}"
        );
    }
}

/// P3a: DENY, `[identity.store]` beside the bed's `identity.files` (two identity sources) refuses (78). ALLOW is the bed
/// config without it ([`valid_config`]).
#[cfg(feature = "bed-file-identity")]
#[test]
fn the_bed_build_refuses_the_store_beside_the_files() {
    assert!(valid_config("files-only").identity_store.is_none());
    let mut v = values("both");
    v["identity"]["store"] = store_values();
    assert_eq!(refused(v).rule(), "DEP_CONFIG_INVALID");
}

#[cfg(feature = "bed-file-identity")]
#[test]
fn the_bed_build_takes_paths_and_checks_the_key_files() {
    // PRESERVE: the bed build takes the identity table
    let c = parse_t(&file(values("bed-ok"), ROLE)).expect("valid");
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
        let me = process_uids("probe")
            .expect("harness: the process uid view")
            .euid;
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
    assert!(parse_t(&file(v, ROLE)).is_ok());
}

/// nv-stx7's finding on D9-1a: the owner rule is a pure function over the facts, so both halves hold in every
/// environment. The ids come from SEAM-13's one reader, `nv_stx_net::proc_ids` (the effective uid of the `Uid:` line;
/// the owner of a `/proc` path is never used), and the rule is its `owner_rule` (INV-ID-58).
#[cfg(feature = "bed-file-identity")]
#[test]
fn the_owner_rule_fails_closed_when_ownership_cannot_be_established() {
    const K: &str = "identity.files.service_key";
    const OVERFLOW: u32 = 65_534;
    let ids = |euid, overflow| ProcessIds { euid, overflow };
    let facts = |owner| KeyFileFacts {
        regular: true,
        mode: 0o100_600,
        owner,
    };
    // PRESERVE: a mapped 0600 file owned by our own uid
    assert_eq!(check_key_facts(facts(1001), ids(1001, OVERFLOW), K), Ok(()));
    // DENY: our euid is the overflow uid (an unmapped user namespace), even with owner == euid
    assert_eq!(
        check_key_facts(facts(OVERFLOW), ids(OVERFLOW, OVERFLOW), K),
        Err(StorageConfigError::Field {
            key: K,
            rule: "cannot establish file ownership (this process's uid is unmapped)"
        })
    );
    // DENY: a root-owned key when our euid is not 0 (a key another uid owns)
    assert_eq!(
        check_key_facts(facts(0), ids(1001, OVERFLOW), K),
        Err(StorageConfigError::Field {
            key: K,
            rule: "must be owned by storage's uid"
        })
    );
    assert_eq!(
        proc_ids::owner_rule(0, ids(1001, OVERFLOW)),
        Err(OwnerRefusal::NotOwner)
    );
    assert_eq!(
        proc_ids::owner_rule(OVERFLOW, ids(OVERFLOW, OVERFLOW)),
        Err(OwnerRefusal::Unmapped)
    );
    assert_eq!(proc_ids::owner_rule(1001, ids(1001, OVERFLOW)), Ok(()));
    // the real view reads field 2 (the euid) of the Uid: line; independent oracle: rustix's geteuid
    let ProcessIds { euid: me, overflow } = proc_ids::current().expect("harness: /proc readable");
    assert_eq!(me, rustix::process::geteuid().as_raw());
    assert_ne!(overflow, 0, "the overflow uid is never root");
}

/// The bed admission files and the topology labels (D9-1b, SEAM-13 0.23 §3.15a; SEAM-08 §3.6 label bound).
#[cfg(feature = "bed-file-identity")]
#[test]
fn the_bed_admission_files_and_topology_are_required_and_checked() {
    // PRESERVE: the bed values with both admission files (0600, ours) and the three labels
    let c = parse_t(&file(values("adm-ok"), ROLE)).expect("valid");
    assert!(c.identity.admission_result.is_absolute());
    assert!(c.identity.admission_signers.is_absolute());
    assert_eq!(c.topology.server, "storage-0");
    for key in ["admission_result", "admission_signers"] {
        // DENY: each file missing from the table (a bed build requires both)
        let mut v = values("adm-absent");
        v["identity"]["files"]
            .as_object_mut()
            .expect("table")
            .remove(key);
        assert!(
            matches!(refused(v), StorageConfigError::Effective(_)),
            "{key} absent"
        );
        // DENY: group-readable
        let d = scratch("adm-mode");
        let mut v = values("adm-mode-v");
        v["identity"]["files"][key] = json!(key_file(&d, "loose", 0o640));
        assert_eq!(refused(v).rule(), "DEP_CONFIG_INVALID", "{key} 0640");
        // DENY: a symlink to a 0600 file of ours
        let d = scratch("adm-link");
        let target = key_file(&d, "real", 0o600);
        let link = d.join("link");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        let mut v = values("adm-link-v");
        v["identity"]["files"][key] = json!(link.to_str().expect("utf-8"));
        assert!(
            matches!(
                refused(v),
                StorageConfigError::Field {
                    rule: "must be a regular file (no symlink)",
                    ..
                }
            ),
            "{key} symlink"
        );
    }
    // DENY: the topology table absent, an unknown topology key, an empty and a 64-byte label
    let mut v = values("topo-absent");
    v.as_object_mut().expect("values").remove("topology");
    assert!(matches!(refused(v), StorageConfigError::Effective(_)));
    let mut v = values("topo-unknown");
    v["topology"]["power_domain"] = json!("pd-1");
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
    let mut v = values("topo-empty");
    v["topology"]["rack"] = json!("");
    assert_eq!(
        refused(v),
        StorageConfigError::Field {
            key: "topology.rack",
            rule: "must be 1-63 bytes"
        }
    );
    let mut v = values("topo-long");
    v["topology"]["site"] = json!("s".repeat(64));
    assert_eq!(
        refused(v),
        StorageConfigError::Field {
            key: "topology.site",
            rule: "must be 1-63 bytes"
        }
    );
    // PRESERVE pair of the length case: a 63-byte label
    let mut v = values("topo-63");
    v["topology"]["site"] = json!("s".repeat(63));
    assert!(parse_t(&file(v, ROLE)).is_ok());
}

/// S1.23 P3b (replaces D9-1b's "a production build refuses the topology table": the product acceptor's HELLO_ACK now
/// carries it). ALLOW: a production build takes `[topology]` with its three labels; absent, there is none (the start
/// refuses a product identity without it). DENY: an unknown topology key, an empty and a 64-byte label.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn a_production_build_takes_the_topology_table_under_the_label_rules() {
    let mut v = values("prod-topo");
    v["topology"] = json!({ "site": "s1", "rack": "r1", "server": "storage-0" });
    let c = parse_t(&file(v.clone(), ROLE)).expect("valid");
    assert_eq!(
        c.topology.as_ref().map(|t| t.server.as_str()),
        Some("storage-0")
    );
    assert!(valid_config("prod-topo-none").topology.is_none());
    let mut bad = v.clone();
    bad["topology"]["power_domain"] = json!("pd-1");
    assert_eq!(refused(bad).rule(), "DEP_CONFIG_UNKNOWN_KEY");
    let mut bad = v.clone();
    bad["topology"]["rack"] = json!("");
    assert_eq!(
        refused(bad),
        StorageConfigError::Field {
            key: "topology.rack",
            rule: "must be 1-63 bytes"
        }
    );
    let mut bad = v;
    bad["topology"]["site"] = json!("s".repeat(64));
    assert_eq!(
        refused(bad),
        StorageConfigError::Field {
            key: "topology.site",
            rule: "must be 1-63 bytes"
        }
    );
}

/// The socket paths come from nv-stx-net's generated registry and the types from storage's binder; SEAM-12 §3.3 is the
/// independent source: the 0x0021 and 0x0022 rows of the seam document must name exactly what storage binds.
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
    for (id, name, listener, kind) in [
        ("0x0021", "storage.rpc.local", STORAGE_RPC, STORAGE_RPC_KIND),
        (
            "0x0022",
            "storage.payload.local",
            STORAGE_PAYLOAD,
            STORAGE_PAYLOAD_KIND,
        ),
    ] {
        let path = registry_socket(listener, kind).expect("the generated registry has the row");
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

/// `registry_socket` serves a row only as the socket type storage's binder opens, and only a registered row.
#[test]
fn a_registry_row_of_another_type_or_id_is_refused() {
    assert_eq!(registry_socket(STORAGE_RPC, LocalKind::Stream), None);
    assert_eq!(registry_socket(STORAGE_PAYLOAD, LocalKind::Seqpacket), None);
    // 0x0010 `lb.s3` is a TCP row of nv-stx-lb, never a storage socket
    assert_eq!(registry_socket(ListenerId(0x0010), LocalKind::Stream), None);
    assert_eq!(registry_socket(ListenerId(0xFFFF), LocalKind::Stream), None);
    assert_eq!(
        registry_socket(STORAGE_RPC, STORAGE_RPC_KIND),
        Some("storage/rpc.sock")
    );
}

#[test]
fn the_longest_socket_path_that_fits_is_accepted() {
    // PRESERVE pair of the length case: 86 + "/storage/payload.sock" (21) = 107 bytes
    let mut v = values("len-ok");
    v["runtime_dir"] = json!(format!("/{}", "r".repeat(85)));
    let c = parse_t(&file(v, ROLE)).expect("valid");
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
fn s16_the_role_starts_from_the_current_json_the_writer_installs() {
    // S1.6 (SEAM-19 §3.10, the §3.5 layout `current.json -> effective-<gen>.json`): the file nv-stx-config renders and
    // nv-stx-runtime installs is the one this role's `--config` reads, through the link, and a new generation
    // switches it.
    let d = std::env::temp_dir().join(format!("nvstx-storage-s16-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("scratch");
    let none = std::collections::BTreeMap::new();
    let release = "ab".repeat(32);
    let gen4 = nv_stx_config::effective::render(ROLE, 4, &release, "bed-1", values("s16"), &none)
        .expect("render");
    // the writer's bytes are the hand-built envelope's (the same canonical form and digest)
    assert_eq!(gen4, file(values("s16"), ROLE));
    nv_stx_runtime::effective_file::install(&d, 4, &gen4, 0o440, None).expect("install");
    let current = d.join(nv_stx_runtime::effective_file::CURRENT);
    assert_eq!(
        std::fs::read_link(&current).expect("a link"),
        PathBuf::from("effective-4.json")
    );
    // `load` opens the path as given, following the link
    let read = std::fs::read(&current).expect("read through the link");
    assert_eq!(read, gen4);
    let c4 = parse_t(&read).expect("the role starts from the written file");
    #[cfg(not(feature = "bed-file-identity"))]
    {
        // S4.13 slice 2: `load` also records where the agent's admitted-native document is, beside the path it read
        #[cfg(feature = "provider-cp-015")]
        let want = StorageConfig {
            admitted_native: Some(d.join(nv_stx_config::admitted_native::FILE_NAME)),
            ..c4.clone()
        };
        #[cfg(not(feature = "provider-cp-015"))]
        let want = c4.clone();
        assert_eq!(load(&current).expect("load"), want);
    }
    let mut v5 = values("s16");
    v5["pools"] = json!(["/mnt/nvme1"]);
    let gen5 =
        nv_stx_config::effective::render(ROLE, 5, &release, "bed-1", v5, &none).expect("render");
    nv_stx_runtime::effective_file::install(&d, 5, &gen5, 0o440, None).expect("install 5");
    let c5 = parse_t(&std::fs::read(&current).expect("read")).expect("generation 5");
    assert_eq!(c5.pools, vec![PathBuf::from("/mnt/nvme1")]);
    assert_ne!(c4, c5);
    let _ = std::fs::remove_dir_all(&d);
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

/// Q8, the SEAM-19 owner's condition (1), DENY half at the parser: every build without `bed-config-source` (the
/// default, `generic`, and `bed-file-identity` alone) refuses `[metadata] bed_source` as an unknown key (INV-DEP-41;
/// `main::run` maps it to exit 78, which `tests/storage_start.rs` checks on the real binary). The PRESERVE pair is the
/// same values without the key, which this build takes.
#[cfg(not(feature = "bed-config-source"))]
#[test]
fn a_bed_source_is_refused_outside_a_bed_config_source_build() {
    let mut v = values("no-bed-source");
    v["metadata"]["bed_source"] = json!("/etc/nvstx-bed/bed-metadata-source.json");
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
    // PRESERVE pair: the same values without the key load
    assert!(parse_t(&file(values("no-bed-source-ok"), ROLE)).is_ok());
}

/// PILOT plain-directory pools, DENY half: a build without `bed-config-source` refuses `[metadata] bed_plain_pools`
/// as an unknown key (exit 78), so a product config can never carry it.
#[cfg(not(feature = "bed-config-source"))]
#[test]
fn pilot_bed_plain_pools_is_refused_outside_a_bed_config_source_build() {
    let mut v = values("no-plain-pools");
    v["metadata"]["bed_plain_pools"] = json!(true);
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
}

/// PILOT plain-directory pools, ALLOW half: a `bed-config-source` build takes `[metadata] bed_plain_pools`; absent is
/// false (the full open with discovery).
#[cfg(feature = "bed-config-source")]
#[test]
fn pilot_the_bed_config_source_build_takes_bed_plain_pools() {
    let mut v = values("plain-pools");
    v["metadata"]["bed_plain_pools"] = json!(true);
    assert!(parse_t(&file(v, ROLE)).expect("valid").bed_plain_pools);
    assert!(
        !parse_t(&file(values("plain-pools-absent"), ROLE))
            .expect("valid")
            .bed_plain_pools
    );
}

/// S4.32 S5 `storage_peers`, DENY half (XO, operator q134: an interim bed/dev input, no production surface): a build
/// without `bed-config-source` (default, `generic`) refuses `[[storage_peers]]` as an unknown key (exit 78), with the
/// loader's own refusal, so a product config can never open a C4 surface. PRESERVE: the same values without it load.
#[cfg(not(feature = "bed-config-source"))]
#[test]
fn s432_s5_storage_peers_is_refused_outside_a_bed_config_source_build() {
    let mut v = values("no-storage-peers");
    v["storage_peers"] = json!([{ "node": "3d".repeat(16), "addr": "tcp://10.0.0.2:7443" }]);
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
    let mut empty = values("no-storage-peers-empty");
    empty["storage_peers"] = json!([]);
    assert_eq!(
        refused(empty).rule(),
        "DEP_CONFIG_UNKNOWN_KEY",
        "even an empty list is an unknown key in this build"
    );
    assert!(parse_t(&file(values("no-storage-peers-ok"), ROLE)).is_ok());
}

/// S4.32 S5 `storage_peers`, ALLOW half: a `bed-config-source` build parses `[[storage_peers]]` (node and `tcp://` IP
/// address); absent is empty. DENY beside it: a short node, a DNS host, port 0, an unknown field and a node listed
/// twice are refused at load.
#[cfg(feature = "bed-config-source")]
#[test]
fn s432_s5_the_bed_config_source_build_parses_storage_peers() {
    let mut v = values("storage-peers");
    v["storage_peers"] = json!([
        { "node": "3d".repeat(16), "addr": "tcp://10.0.0.2:7443" },
        { "node": "3e".repeat(16), "addr": "tcp://[fd00::3]:7443" }
    ]);
    let c = parse_t(&file(v, ROLE)).expect("valid");
    assert_eq!(c.storage_peers.len(), 2);
    assert_eq!(*c.storage_peers[0].node.as_bytes(), [0x3d; 16]);
    assert_eq!(c.storage_peers[0].addr, "10.0.0.2:7443".parse().unwrap());
    assert_eq!(c.storage_peers[1].addr, "[fd00::3]:7443".parse().unwrap());
    assert!(
        parse_t(&file(values("storage-peers-absent"), ROLE))
            .expect("valid")
            .storage_peers
            .is_empty()
    );
    for (tag, entry) in [
        (
            "short",
            json!({ "node": "3d".repeat(15), "addr": "tcp://10.0.0.2:7443" }),
        ),
        (
            "dns",
            json!({ "node": "3d".repeat(16), "addr": "tcp://peer.example:7443" }),
        ),
        (
            "port0",
            json!({ "node": "3d".repeat(16), "addr": "tcp://10.0.0.2:0" }),
        ),
        (
            "scheme",
            json!({ "node": "3d".repeat(16), "addr": "10.0.0.2:7443" }),
        ),
        (
            "unknown",
            json!({ "node": "3d".repeat(16), "addr": "tcp://10.0.0.2:7443", "x": 1 }),
        ),
    ] {
        let mut v = values(tag);
        v["storage_peers"] = json!([entry]);
        assert!(parse_t(&file(v, ROLE)).is_err(), "{tag} is refused");
    }
    let mut twice = values("twice");
    twice["storage_peers"] = json!([
        { "node": "3d".repeat(16), "addr": "tcp://10.0.0.2:7443" },
        { "node": "3d".repeat(16), "addr": "tcp://10.0.0.3:7443" }
    ]);
    assert!(
        parse_t(&file(twice, ROLE)).is_err(),
        "a node listed twice is refused"
    );
}

/// S4.32 S5 part 3 (item 2), DENY half: a build without `bed-config-source` refuses the node's own `server` key as an
/// unknown key (exit 78), so a product config can never bind a server from config (production keeps no W1 source).
#[cfg(not(feature = "bed-config-source"))]
#[test]
fn s432_s5_a_product_build_refuses_the_server_key() {
    let mut v = values("no-server");
    v["server"] = json!("srv-a");
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
}

/// S4.32 S5 part 3 (item 2), ALLOW half: a bed build takes the node's own `server` label and each `[[storage_peers]]`
/// entry's; the same label names the same `ServerId` on every node, distinct labels distinct ids. PRESERVE: no label
/// anywhere is no binding (`server` None, every peer's None: case U). DENY: a label on some but not all, an empty or
/// over-long label, or one with a byte outside `[A-Za-z0-9._-]`, is refused at load.
#[cfg(feature = "bed-config-source")]
#[test]
fn s432_s5_the_bed_build_binds_servers_from_labels() {
    use crate::config::server_of_label;
    let peers = |b: &str, c: &str| {
        json!([
            { "node": "3d".repeat(16), "addr": "tcp://10.0.0.2:7443", "server": b },
            { "node": "3e".repeat(16), "addr": "tcp://10.0.0.3:7443", "server": c }
        ])
    };
    let mut v = values("servers");
    v["server"] = json!("srv-a");
    v["storage_peers"] = peers("srv-b", "srv-a");
    let c = parse_t(&file(v, ROLE)).expect("valid");
    assert_eq!(c.server, server_of_label("srv-a"));
    assert_eq!(c.storage_peers[0].server, server_of_label("srv-b"));
    assert_eq!(
        c.storage_peers[1].server, c.server,
        "one label, one server id"
    );
    assert_ne!(c.storage_peers[0].server, c.server);
    // PRESERVE: no label anywhere
    let mut none = values("servers-none");
    none["storage_peers"] = json!([{ "node": "3d".repeat(16), "addr": "tcp://10.0.0.2:7443" }]);
    let c = parse_t(&file(none, ROLE)).expect("valid");
    assert_eq!(c.server, None);
    assert_eq!(c.storage_peers[0].server, None);
    // DENY: half labelled, either way round
    let mut own_only = values("servers-own-only");
    own_only["server"] = json!("srv-a");
    own_only["storage_peers"] = json!([{ "node": "3d".repeat(16), "addr": "tcp://10.0.0.2:7443" }]);
    assert!(parse_t(&file(own_only, ROLE)).is_err(), "own label only");
    let mut peer_only = values("servers-peer-only");
    peer_only["storage_peers"] = peers("srv-b", "srv-c");
    assert!(parse_t(&file(peer_only, ROLE)).is_err(), "peer labels only");
    for bad in ["", "srv a", "srv/a", &"x".repeat(65)] {
        let mut v = values("servers-bad");
        v["server"] = json!(bad);
        v["storage_peers"] = peers("srv-b", "srv-c");
        assert!(parse_t(&file(v, ROLE)).is_err(), "own label {bad:?}");
        let mut v = values("servers-bad-peer");
        v["server"] = json!("srv-a");
        v["storage_peers"] = peers(bad, "srv-c");
        assert!(parse_t(&file(v, ROLE)).is_err(), "peer label {bad:?}");
    }
}

/// S6.27 drive write variant, DENY half: a build without `bed-config-source` refuses `[metadata] bed_stripe` as an
/// unknown key (exit 78), so the product's write variant never depends on a bed key.
#[cfg(not(feature = "bed-config-source"))]
#[test]
fn s627_bed_stripe_is_refused_outside_a_bed_config_source_build() {
    let mut v = values("no-bed-stripe");
    v["metadata"]["bed_stripe"] = json!("record");
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
}

/// E5b tail run, DENY half (XO ruling 3, 12 November 2026): a build without `bed-config-source` (default, `generic`)
/// refuses `[metadata] bench_publication_hold_file` as an unknown key (exit 78), so a product config can never hold a
/// publication. PRESERVE: the same values without the key load.
#[cfg(not(feature = "bed-config-source"))]
#[test]
fn e5b_bench_publication_hold_file_is_refused_outside_a_bed_config_source_build() {
    let mut v = values("no-hold");
    v["metadata"]["bench_publication_hold_file"] = json!("/run/nvstx-bed/publication-hold");
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
    assert!(parse_t(&file(values("no-hold-ok"), ROLE)).is_ok());
}

/// E5b tail run, ALLOW half: a `bed-config-source` build takes an absolute hold file path; absent is `None` (nothing
/// held); a relative path is refused, never read as absent.
#[cfg(feature = "bed-config-source")]
#[test]
fn e5b_the_bed_build_takes_an_absolute_bench_publication_hold_file() {
    let mut v = values("hold");
    v["metadata"]["bench_publication_hold_file"] = json!("/run/nvstx-bed/publication-hold");
    assert_eq!(
        parse_t(&file(v, ROLE))
            .expect("valid")
            .bench_publication_hold_file,
        Some(PathBuf::from("/run/nvstx-bed/publication-hold"))
    );
    assert_eq!(
        parse_t(&file(values("hold-absent"), ROLE))
            .expect("valid")
            .bench_publication_hold_file,
        None
    );
    let mut v = values("hold-relative");
    v["metadata"]["bench_publication_hold_file"] = json!("run/publication-hold");
    let e = parse_t(&file(v, ROLE)).expect_err("a relative path");
    assert!(
        e.to_string().contains(BENCH_PUBLICATION_HOLD_FILE_KEY),
        "{e}"
    );
}

/// S6.27 drive write variant, bed build: `record` and `batch` load, absent is `batch` (the product default), and any
/// other word is refused rather than read as the default.
#[cfg(feature = "bed-config-source")]
#[test]
fn s627_the_bed_build_takes_bed_stripe_record_or_batch() {
    use nv_stx_object_io::pipeline::put::StripeMode;
    for (word, want) in [("record", StripeMode::Record), ("batch", StripeMode::Batch)] {
        let mut v = values("bed-stripe");
        v["metadata"]["bed_stripe"] = json!(word);
        assert_eq!(parse_t(&file(v, ROLE)).expect("valid").bed_stripe, want);
    }
    assert_eq!(
        parse_t(&file(values("bed-stripe-absent"), ROLE))
            .expect("valid")
            .bed_stripe,
        StripeMode::Batch
    );
    let mut v = values("bed-stripe-bad");
    v["metadata"]["bed_stripe"] = json!("object");
    let e = parse_t(&file(v, ROLE)).expect_err("an unknown variant");
    assert!(e.to_string().contains(BED_STRIPE_KEY), "{e}");
}

/// S5.13 spans v2 follow-up, DENY half: a build without `bed-config-source` refuses `[metadata] bed_span_spool_mib`
/// as an unknown key (exit 78), so a product config can never size the span spool.
#[cfg(not(feature = "bed-config-source"))]
#[test]
fn s513_bed_span_spool_mib_is_refused_outside_a_bed_config_source_build() {
    let mut v = values("no-span-spool");
    v["metadata"]["bed_span_spool_mib"] = json!(8);
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
}

/// S5.13 spans v2 follow-up, bed build: `bed_span_spool_mib = 8` makes the span file rotate at 8 MiB; absent is the
/// compiled 2 MiB; 0 and 33 are refused, never clamped.
#[cfg(feature = "bed-config-source")]
#[test]
fn s513_the_bed_build_sizes_the_span_spool_in_mib() {
    let mut v = values("span-spool");
    v["metadata"]["bed_span_spool_mib"] = json!(8);
    assert_eq!(
        parse_t(&file(v, ROLE)).expect("valid").bed_span_file_cap,
        8 << 20
    );
    assert_eq!(
        parse_t(&file(values("span-spool-absent"), ROLE))
            .expect("valid")
            .bed_span_file_cap,
        crate::exec::spans::SPAN_FILE_CAP
    );
    for bad in [0, 33] {
        let mut v = values("span-spool-bad");
        v["metadata"]["bed_span_spool_mib"] = json!(bad);
        let e = parse_t(&file(v, ROLE)).expect_err("out of range");
        assert!(e.to_string().contains(BED_SPAN_SPOOL_KEY), "{e}");
    }
}

/// PILOT per-namespace GET digest switch, outside a bed build: `[namespace_profiles]` is an unknown key (exit 78), so a
/// product config can never turn the digest off.
#[cfg(not(feature = "bed-config-source"))]
#[test]
fn pilot_namespace_profiles_is_refused_outside_a_bed_config_source_build() {
    let mut v = values("no-ns-profiles");
    v["namespace_profiles"] = json!({"get_whole_digest_on": []});
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
}

/// PILOT per-namespace GET digest switch (B2, OFF by default): a `bed-config-source` build takes
/// `namespace_profiles.get_whole_digest_on`, a list of canonical namespace IDs; absent means OFF for every namespace.
/// DENY: a namespace ID that is not in its canonical text is refused (exit 78), never ignored; the retired
/// `get_whole_digest_off` key is refused as unknown, so an old config cannot silently mean the opposite.
#[cfg(feature = "bed-config-source")]
#[test]
fn pilot_the_bed_build_takes_the_per_namespace_get_digest_switch() {
    let ns = nv_stx_types::id::NamespaceId::from_bytes([0x22; 16]).expect("a namespace ID");
    let mut v = values("ns-profiles");
    v["namespace_profiles"] = json!({"get_whole_digest_on": [ns.to_text()]});
    let on = parse_t(&file(v, ROLE)).expect("valid").get_whole_digest_on;
    assert_eq!(on.into_iter().collect::<Vec<_>>(), vec![ns]);
    assert!(
        parse_t(&file(values("ns-profiles-absent"), ROLE))
            .expect("valid")
            .get_whole_digest_on
            .is_empty(),
        "absent: OFF in every namespace"
    );
    let mut v = values("ns-profiles-bad");
    v["namespace_profiles"] = json!({"get_whole_digest_on": ["not-a-namespace"]});
    assert_eq!(refused(v).rule(), "DEP_CONFIG_INVALID");
    let mut v = values("ns-profiles-retired");
    v["namespace_profiles"] = json!({"get_whole_digest_off": [ns.to_text()]});
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
}

/// B4 (PILOT, XO 7 November 2026): a `bed-config-source` build takes `namespace_profiles.inline_max_bytes`, 0 to
/// 131,072; absent keeps the engine default. DENY: above SEAM-03's `INLINE_PAYLOAD_MAX` is refused (exit 78), never
/// clamped.
#[cfg(feature = "bed-config-source")]
#[test]
fn pilot_the_bed_build_takes_the_inline_threshold() {
    for n in [0u64, 16_384, 131_072] {
        let mut v = values("inline-max");
        v["namespace_profiles"] = json!({"inline_max_bytes": n});
        assert_eq!(parse_t(&file(v, ROLE)).expect("valid").inline_max, Some(n));
    }
    assert_eq!(
        parse_t(&file(values("inline-max-absent"), ROLE))
            .expect("valid")
            .inline_max,
        None,
        "absent: the engine default"
    );
    let mut v = values("inline-max-big");
    v["namespace_profiles"] = json!({"inline_max_bytes": 131_073});
    assert_eq!(refused(v).rule(), "DEP_CONFIG_INVALID");
}

/// S4.2 slice (d): a `bed-config-source` build takes `namespace_profiles.content_type_index`; absent is off (no path
/// changes). DENY: a value that is not a boolean is refused (exit 78), never read as off.
#[cfg(feature = "bed-config-source")]
#[test]
fn s42d_the_bed_build_takes_the_content_type_index_switch() {
    assert!(
        !parse_t(&file(values("ct-index-absent"), ROLE))
            .expect("valid")
            .content_type_index,
        "absent: off"
    );
    for on in [true, false] {
        let mut v = values("ct-index");
        v["namespace_profiles"] = json!({ "content_type_index": on });
        assert_eq!(
            parse_t(&file(v, ROLE)).expect("valid").content_type_index,
            on
        );
    }
    let mut v = values("ct-index-bad");
    v["namespace_profiles"] = json!({"content_type_index": "yes"});
    assert!(parse_t(&file(v, ROLE)).is_err(), "a string is refused");
}

/// S4.2 (h): `namespace_profiles.size_index` beside `content_type_index`, each on its own; absent is off. DENY: a value
/// that is not a boolean is refused (exit 78), never read as off.
#[cfg(feature = "bed-config-source")]
#[test]
fn s42h_the_bed_build_takes_the_size_index_switch() {
    let absent = parse_t(&file(values("size-index-absent"), ROLE)).expect("valid");
    assert!(
        !absent.size_index && !absent.content_type_index,
        "absent: off"
    );
    for (ct, size) in [(false, true), (true, true), (true, false)] {
        let mut v = values("size-index");
        v["namespace_profiles"] = json!({ "content_type_index": ct, "size_index": size });
        let got = parse_t(&file(v, ROLE)).expect("valid");
        assert_eq!((got.content_type_index, got.size_index), (ct, size));
    }
    let mut v = values("size-index-bad");
    v["namespace_profiles"] = json!({"size_index": 1});
    assert!(parse_t(&file(v, ROLE)).is_err(), "a number is refused");
}

/// S4.6 (XO ruling, 9 November 2026): `namespace_profiles.writer_lock_acquire` is off when absent (every acquire refused
/// until slice 3) and on only when set true. DENY: a value that is not a boolean is refused (exit 78), never read as on.
#[cfg(feature = "bed-config-source")]
#[test]
fn s46_writer_lock_acquire_is_off_unless_set() {
    assert!(
        !parse_t(&file(values("wl-absent"), ROLE))
            .expect("valid")
            .writer_lock_acquire,
        "absent: off"
    );
    for on in [true, false] {
        let mut v = values("wl");
        v[OBJECT_META_ONE_SYNC_KEY] = json!(false);
        v["namespace_profiles"] = json!({ "writer_lock_acquire": on });
        assert_eq!(
            parse_t(&file(v, ROLE)).expect("valid").writer_lock_acquire,
            on
        );
    }
    let mut v = values("wl-bad");
    v["namespace_profiles"] = json!({"writer_lock_acquire": "yes"});
    assert!(parse_t(&file(v, ROLE)).is_err(), "a string is refused");
}

/// S6.25 (XO ruling, 9 November 2026; §9.12.4 item 2, S6.19): writer-lock acquire with one-sync on never refuses the
/// start; since slice 1 only the locked keys take two-sync (the permit view's `KeyLock`, `put_tests`
/// `s625_h1_a_put_to_a_locked_key_is_never_answered_one_sync`), no longer the whole process, on any number of storage
/// nodes since slice 2b (`exec::writer_lock::lock_change` drains them all). PRESERVE: both on,
/// one-sync explicitly or by its q76 default, load; acquire on with one-sync off loads; the default config (acquire off,
/// one-sync on) loads as before.
#[cfg(feature = "bed-config-source")]
#[test]
fn s625_writer_lock_acquire_with_one_sync_on_starts() {
    for explicit in [true, false] {
        let mut v = values("wl-1sync");
        if explicit {
            v[OBJECT_META_ONE_SYNC_KEY] = json!(true);
        }
        v["namespace_profiles"] = json!({ "writer_lock_acquire": true });
        let c = parse_t(&file(v, ROLE)).expect("both on: the start goes on (two-sync fallback)");
        assert!(c.writer_lock_acquire && c.object_meta_one_sync);
    }
    let mut v = values("wl-2sync");
    v[OBJECT_META_ONE_SYNC_KEY] = json!(false);
    v["namespace_profiles"] = json!({ "writer_lock_acquire": true });
    let c = parse_t(&file(v, ROLE)).expect("locks on, one-sync off: starts");
    assert!(c.writer_lock_acquire && !c.object_meta_one_sync);
    let d = parse_t(&file(values("wl-default"), ROLE)).expect("the default config starts");
    assert!(!d.writer_lock_acquire && d.object_meta_one_sync);
}

/// S6.27 (XO, 12 November 2026): `drive_writers` is ON when absent, after the i4i re-run's win at N=4 and no loss at
/// N=1. `false` still loads as off: every PUT writes inline and more than one open pool hosts no engine
/// (`pools::tests::drive_writers_off_keeps_the_one_pool_rule`). ALLOW: `true` and `false` both load as given.
#[cfg(feature = "data-path")]
#[test]
fn s627_drive_writers_is_on_by_default() {
    let d = parse_t(&file(values("dw-default"), ROLE)).expect("the default config starts");
    assert!(d.drive_writers, "drive_writers must default on");
    for on in [true, false] {
        let mut v = values("dw-set");
        v[DRIVE_WRITERS_KEY] = json!(on);
        let c = parse_t(&file(v, ROLE)).expect("drive_writers loads");
        assert_eq!(c.drive_writers, on);
    }
}

/// S6.27 (the PUT copy-cut; XO GO of 13 November 2026 after two x86 A/Bs, and the XO ruling on #2086 the same day):
/// `put_zero_copy` is ON when absent in an x86_64 build, so a start without it takes the copy-cut PUT path, and OFF
/// when absent in an aarch64 (BF3) build until an aarch64 A/B is measured. ALLOW: `true` and `false` both load as given
/// on every arch (an explicit `false` keeps the copying path). DENY: a wrongly typed value refuses the start (exit 78),
/// never read as either.
#[cfg(feature = "data-path")]
#[test]
fn s627_put_zero_copy_defaults_on_for_x86_64_only() {
    let d = parse_t(&file(values("pzc-default"), ROLE)).expect("the default config starts");
    #[cfg(target_arch = "x86_64")]
    assert!(
        d.put_zero_copy,
        "put_zero_copy must default on in an x86_64 build"
    );
    #[cfg(target_arch = "aarch64")]
    assert!(
        !d.put_zero_copy,
        "put_zero_copy must default off in an aarch64 build until it is measured there"
    );
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    assert!(
        !d.put_zero_copy,
        "put_zero_copy must default off on an unmeasured arch"
    );
    for on in [true, false] {
        let mut v = values("pzc-set");
        v[PUT_ZERO_COPY_KEY] = json!(on);
        let c = parse_t(&file(v, ROLE)).expect("put_zero_copy loads");
        assert_eq!(c.put_zero_copy, on);
    }
    for bad in [json!("yes"), json!(1)] {
        let mut v = values("pzc-bad");
        v[PUT_ZERO_COPY_KEY] = bad;
        let _ = refused(v);
    }
}

/// S6.27 (operator decision q116, 13 November 2026, "idle malloc_trim"; ruling q118): `idle_trim_after_s` is 60 (on)
/// when absent, so a start without it trims once after each 60 s idle period. ALLOW: 0 (off), 1, 30 and the bound 3600
/// load as given. DENY: 3601, a negative number, 2^32, a string and a boolean refuse the start (exit 78), never clamped
/// or read as the default.
#[cfg(feature = "data-path")]
#[test]
fn s627_idle_trim_after_s_is_on_at_60_s_by_default_and_bounded() {
    let d = parse_t(&file(values("itrim-default"), ROLE)).expect("the default config starts");
    assert_eq!(
        (d.idle_trim_after_s, DEFAULT_IDLE_TRIM_AFTER_S),
        (60, 60),
        "the idle trim must default on at 60 s (q118)"
    );
    for ok in [0u32, 1, 30, MAX_IDLE_TRIM_AFTER_S] {
        let mut v = values("itrim-set");
        v[IDLE_TRIM_AFTER_S_KEY] = json!(ok);
        let c = parse_t(&file(v, ROLE)).expect("idle_trim_after_s loads");
        assert_eq!(c.idle_trim_after_s, ok);
    }
    let mut v = values("itrim-over");
    v[IDLE_TRIM_AFTER_S_KEY] = json!(MAX_IDLE_TRIM_AFTER_S + 1);
    assert!(
        matches!(
            refused(v),
            StorageConfigError::Field { key, .. } if key == IDLE_TRIM_AFTER_S_KEY
        ),
        "3601 must be refused with the key's name"
    );
    // (a fraction never reaches the parse: the effective config's canonical JSON has integers only)
    for bad in [json!(-1), json!(1u64 << 32), json!("30"), json!(true)] {
        let mut v = values("itrim-bad");
        v[IDLE_TRIM_AFTER_S_KEY] = bad;
        let _ = refused(v);
    }
}

/// S6.27 (XO, 22 November 2026, the drive-thread A/B): `drive_threads` is 4 when absent, the generic profile's value,
/// so a start without it runs as before. ALLOW: 1, 8, 16 and the bound 64 load as given. DENY: 0, 65, a negative
/// number, a string and a boolean refuse the start (exit 78), never clamped or read as the default.
#[cfg(feature = "data-path")]
#[test]
fn s627_drive_threads_is_4_by_default_and_bounded() {
    let d = parse_t(&file(values("dthr-default"), ROLE)).expect("the default config starts");
    assert_eq!(
        (d.drive_threads, crate::drives::DriveConfig::GENERIC.threads),
        (4, 4),
        "drive_threads must default to the generic profile's 4"
    );
    for ok in [1u32, 8, 16, MAX_DRIVE_THREADS] {
        let mut v = values("dthr-set");
        v[DRIVE_THREADS_KEY] = json!(ok);
        let c = parse_t(&file(v, ROLE)).expect("drive_threads loads");
        assert_eq!(c.drive_threads, ok as usize);
    }
    for over in [0u32, MAX_DRIVE_THREADS + 1] {
        let mut v = values("dthr-out");
        v[DRIVE_THREADS_KEY] = json!(over);
        assert!(
            matches!(
                refused(v),
                StorageConfigError::Field { key, .. } if key == DRIVE_THREADS_KEY
            ),
            "{over} must be refused with the key's name"
        );
    }
    for bad in [json!(-1), json!("8"), json!(true)] {
        let mut v = values("dthr-bad");
        v[DRIVE_THREADS_KEY] = bad;
        let _ = refused(v);
    }
}

/// S4.4 slice 2: `[scrub] bytes_per_s` is 0 (off) when the table or the key is absent. ALLOW: 0 and a rate load as
/// given. DENY: a negative number, a string, a boolean and an unknown key in the table refuse the start (exit 78).
#[cfg(feature = "data-path")]
#[test]
fn s44_scrub_is_off_by_default_and_refuses_a_bad_rate() {
    let d = parse_t(&file(values("scrub-default"), ROLE)).expect("the default config starts");
    assert_eq!(d.scrub_bytes_per_s, 0, "scrub is off by default");
    for (table, want) in [
        (json!({}), 0),
        (json!({ "bytes_per_s": 0 }), 0),
        (json!({ "bytes_per_s": 8_388_608 }), 8_388_608),
    ] {
        let mut v = values("scrub-set");
        v["scrub"] = table;
        let c = parse_t(&file(v, ROLE)).expect("[scrub] loads");
        assert_eq!(c.scrub_bytes_per_s, want);
    }
    for bad in [
        json!({ "bytes_per_s": -1 }),
        json!({ "bytes_per_s": "1000" }),
        json!({ "bytes_per_s": true }),
        json!({ "rate": 1000 }),
    ] {
        let mut v = values("scrub-bad");
        v["scrub"] = bad;
        let _ = refused(v);
    }
}

/// S3.8: `[plugins] capabilities`, the operator's grant to bound workers on the product binding route. Absent: none
/// (every host call denied). ALLOW: `state.private`, `log.emit` and `metric.emit` load as given. DENY: the webhook
/// egress (no destinations on this route), an unknown or misspelt name, a name twice, a non-list and an unknown key in
/// the table refuse the start (exit 78), never dropped.
#[cfg(feature = "data-path")]
#[test]
fn s3_8_plugins_capabilities_are_the_operators_grant() {
    let d = parse_t(&file(values("plugins-default"), ROLE)).expect("the default config starts");
    assert!(d.plugin_capabilities.is_empty(), "no grant by default");
    let mut v = values("plugins-set");
    v["plugins"] = json!({ "capabilities": ["state.private", "log.emit", "metric.emit"] });
    let c = parse_t(&file(v, ROLE)).expect("[plugins] loads");
    assert_eq!(
        c.plugin_capabilities,
        ["state.private", "log.emit", "metric.emit"]
    );
    for bad in [
        json!({ "capabilities": ["egress:https-webhook-v1"] }),
        json!({ "capabilities": ["state.privat"] }),
        json!({ "capabilities": ["state.private", "state.private"] }),
        json!({ "capabilities": "state.private" }),
        json!({ "grant": ["state.private"] }),
    ] {
        let mut v = values("plugins-bad");
        v["plugins"] = bad;
        let _ = refused(v);
    }
}

/// S3.9 product (SEAM-16 INV-EXT-14, INV-EXT-31): the job-lease-bounded `derived.create` and `source.read` join the
/// operator's grant. ALLOW: both load as given, beside the S3.8 names. DENY: the webhook egress is still refused,
/// alone or beside them, and so is `catalog.snapshot` (no `job.requested` feed on a product start): the start refuses
/// (exit 78), never dropping the name.
#[cfg(feature = "data-path")]
#[test]
fn s39_plugins_capabilities_admit_derived_create_and_source_read_never_egress() {
    let mut v = values("plugins-s39");
    v["plugins"] = json!({ "capabilities": ["derived.create", "source.read"] });
    let c = parse_t(&file(v, ROLE)).expect("derived.create and source.read load");
    assert_eq!(c.plugin_capabilities, ["derived.create", "source.read"]);
    let mut v = values("plugins-s39-all");
    v["plugins"] =
        json!({ "capabilities": ["log.emit", "source.read", "state.private", "derived.create"] });
    let c = parse_t(&file(v, ROLE)).expect("with the S3.8 names");
    assert_eq!(
        c.plugin_capabilities,
        ["log.emit", "source.read", "state.private", "derived.create"]
    );
    for bad in [
        json!({ "capabilities": ["egress:https-webhook-v1"] }),
        json!({ "capabilities": ["derived.create", "source.read", "egress:https-webhook-v1"] }),
        json!({ "capabilities": ["source.read", "catalog.snapshot"] }),
        json!({ "capabilities": ["derived.create", "derived.create"] }),
    ] {
        let mut v = values("plugins-s39-bad");
        v["plugins"] = bad;
        let _ = refused(v);
    }
}

/// S6.29 (XO-approved design): the three data I/O keys. Absent: `buffered` reads, write advice on, 1 MiB (CP-014's
/// default since Rob's correction of 13 November 2026: "bypass page cache" meant PUTs, not GETs). ALLOW: every
/// read-mode word, both booleans (an explicit `false` turns the default off) and both threshold bounds load as given.
/// DENY: any other word, a threshold outside 4096..=64 MiB and a wrongly typed value refuse the start (exit 78), never
/// clamped.
#[cfg(feature = "data-path")]
#[test]
fn s629_the_data_io_keys_default_to_buffered_reads_and_refuse_anything_else() {
    use nv_stx_cp_014_xfs_store::data_io::{DataIo, ReadMode};
    let d = parse_t(&file(values("dio-default"), ROLE)).expect("the default config starts");
    assert_eq!(d.data_io, DataIo::default());
    assert_eq!(
        (
            d.data_io.read_mode,
            d.data_io.write_dontneed,
            d.data_io.direct_min_bytes
        ),
        (ReadMode::Buffered, true, 1 << 20)
    );
    // the 12 Nov direct-read default stays one explicit key away, and write advice one more
    let mut v = values("dio-direct-off");
    v[DATA_READ_MODE_KEY] = json!("direct");
    v[DATA_WRITE_DONTNEED_KEY] = json!(false);
    let old = parse_t(&file(v, ROLE)).expect("loads").data_io;
    assert_eq!(
        (old.read_mode, old.write_dontneed),
        (ReadMode::Direct, false)
    );
    for (word, mode) in [
        ("buffered", ReadMode::Buffered),
        ("dontneed", ReadMode::DontNeed),
        ("direct", ReadMode::Direct),
    ] {
        let mut v = values("dio-mode");
        v[DATA_READ_MODE_KEY] = json!(word);
        assert_eq!(parse_t(&file(v, ROLE)).expect(word).data_io.read_mode, mode);
    }
    for on in [true, false] {
        let mut v = values("dio-wdn");
        v[DATA_WRITE_DONTNEED_KEY] = json!(on);
        assert_eq!(
            parse_t(&file(v, ROLE))
                .expect("loads")
                .data_io
                .write_dontneed,
            on
        );
    }
    for n in [4096u64, 1 << 20, 64 << 20] {
        let mut v = values("dio-min");
        v[DATA_DIRECT_MIN_BYTES_KEY] = json!(n);
        assert_eq!(
            parse_t(&file(v, ROLE))
                .expect("loads")
                .data_io
                .direct_min_bytes,
            n
        );
    }
    // the field refusal (exit 78) for a word or a number outside the key's set
    for bad in ["Direct", "mmap", "", "dont-need"] {
        let mut v = values("dio-mode-bad");
        v[DATA_READ_MODE_KEY] = json!(bad);
        let e = refused(v);
        assert_eq!(e.rule(), "DEP_CONFIG_INVALID", "{bad}");
        assert_eq!(
            e.to_string(),
            "`data_read_mode`: buffered, dontneed or direct"
        );
    }
    for bad in [0u64, 4095, (64 << 20) + 1, u64::MAX] {
        let mut v = values("dio-min-bad");
        v[DATA_DIRECT_MIN_BYTES_KEY] = json!(bad);
        let e = refused(v);
        assert_eq!(e.rule(), "DEP_CONFIG_INVALID", "{bad}");
        assert_eq!(
            e.to_string(),
            "`data_direct_min_bytes`: 4096 to 67108864 (64 MiB)"
        );
    }
    // a wrongly typed value is refused by the decoder, before any field rule
    for (key, bad) in [
        (DATA_READ_MODE_KEY, json!(1)),
        (DATA_DIRECT_MIN_BYTES_KEY, json!(-1)),
        (DATA_DIRECT_MIN_BYTES_KEY, json!("4096")),
        (DATA_WRITE_DONTNEED_KEY, json!("yes")),
    ] {
        let mut v = values("dio-type-bad");
        v[key] = bad;
        let _ = refused(v);
    }
}

/// S6.27 c): `data_write_direct` is ON when absent (Rob, 13 November 2026: "bypass page cache" meant PUTs), so a start
/// without it writes large records `O_DIRECT`. ALLOW: `true` and `false` load as given (`false` is the buffered PUT
/// path), with the other data I/O keys unchanged. DENY: a wrongly typed value refuses the start (exit 78), never read
/// as either.
#[cfg(feature = "data-path")]
#[test]
fn s627c_data_write_direct_is_on_by_default() {
    let d = parse_t(&file(values("wd-default"), ROLE)).expect("the default config starts");
    assert!(d.data_io.write_direct, "data_write_direct must default on");
    for on in [true, false] {
        let mut v = values("wd-set");
        v[DATA_WRITE_DIRECT_KEY] = json!(on);
        let c = parse_t(&file(v, ROLE)).expect("data_write_direct loads");
        assert_eq!(c.data_io.write_direct, on);
        assert_eq!(
            c.data_io.direct_min_bytes,
            1 << 20,
            "the threshold keeps its default"
        );
    }
    for bad in [json!("yes"), json!(1)] {
        let mut v = values("wd-bad");
        v[DATA_WRITE_DIRECT_KEY] = bad;
        let _ = refused(v);
    }
}

/// S6.29 q121: `data_direct_min_object_bytes`, the PUT size gate. Absent is the engine's per-arch default, read back
/// as the measured number (64 MiB on x86_64, off elsewhere; q121g). ALLOW: 0 (off), one record (4 MiB), 64 MiB, 1 GiB and S3's largest PUT (5 GiB) load as given, with the
/// per-record keys unchanged. DENY: 1, one byte under 4 MiB, one byte over 5 GiB and `u64::MAX` refuse the start
/// (exit 78), never clamped; a wrongly typed value is refused by the decoder.
#[cfg(feature = "data-path")]
#[test]
fn s629_the_put_size_gate_key_loads_its_bounds_and_refuses_anything_else() {
    use nv_stx_object_io::pipeline::engine::EngineLimits;
    let d = parse_t(&file(values("sg-default"), ROLE)).expect("the default config starts");
    assert_eq!(
        d.direct_min_object_bytes,
        EngineLimits::DEFAULT.direct_min_object_bytes
    );
    let measured: u64 = if cfg!(target_arch = "x86_64") {
        67_108_864
    } else {
        0
    };
    assert_eq!(
        d.direct_min_object_bytes, measured,
        "absent reads back the measured per-arch default"
    );
    for n in [0u64, 4 << 20, 64 << 20, 1 << 30, 5 << 30] {
        let mut v = values("sg-set");
        v[DATA_DIRECT_MIN_OBJECT_BYTES_KEY] = json!(n);
        let c = parse_t(&file(v, ROLE)).expect("the size gate loads");
        assert_eq!(c.direct_min_object_bytes, n);
        assert_eq!(
            (c.data_io.write_direct, c.data_io.direct_min_bytes),
            (d.data_io.write_direct, d.data_io.direct_min_bytes),
            "the per-record keys keep their values"
        );
    }
    for bad in [1u64, (4 << 20) - 1, (5 << 30) + 1, u64::MAX] {
        let mut v = values("sg-bad");
        v[DATA_DIRECT_MIN_OBJECT_BYTES_KEY] = json!(bad);
        let e = refused(v);
        assert_eq!(e.rule(), "DEP_CONFIG_INVALID", "{bad}");
        assert_eq!(
            e.to_string(),
            "`data_direct_min_object_bytes`: 0 (off) or 4194304 (4 MiB) to 5368709120 (5 GiB)"
        );
    }
    for bad in [json!(-1), json!("64MiB"), json!(true)] {
        let mut v = values("sg-type-bad");
        v[DATA_DIRECT_MIN_OBJECT_BYTES_KEY] = bad;
        let _ = refused(v);
    }
}

/// S6.28 P1 DIAGNOSTIC: `data_zero_ahead_off` is OFF when absent, so a start without it keeps zero-ahead on as today.
/// ALLOW: `true` turns zero-ahead off and `false` keeps it on, with the other data I/O keys unchanged. DENY: a wrongly
/// typed value refuses the start (exit 78), never read as either.
#[cfg(feature = "data-path")]
#[test]
fn s628_data_zero_ahead_off_is_off_by_default() {
    let d = parse_t(&file(values("za-default"), ROLE)).expect("the default config starts");
    assert!(d.data_io.zero_ahead, "zero-ahead must stay on by default");
    for off in [true, false] {
        let mut v = values("za-set");
        v["data_zero_ahead_off"] = json!(off);
        let c = parse_t(&file(v, ROLE)).expect("data_zero_ahead_off loads");
        assert_eq!(c.data_io.zero_ahead, !off);
        assert_eq!(
            c.data_io.write_direct, d.data_io.write_direct,
            "write_direct keeps its default"
        );
    }
    for bad in [json!("yes"), json!(1)] {
        let mut v = values("za-bad");
        v["data_zero_ahead_off"] = bad;
        let _ = refused(v);
    }
}

/// q121 (XO order of 13 November 2026): `data_read_advice` takes the architecture default when absent (`sequential` on
/// aarch64, `none` elsewhere). ALLOW: `none`, `sequential` and `random` (S6.18 L2) load as given, with the read mode
/// unchanged. DENY: any other word, or a wrongly typed value, refuses the start (exit 78), never read as any of them.
#[cfg(feature = "data-path")]
#[test]
fn q121_data_read_advice_defaults_by_architecture_and_takes_its_three_words() {
    use nv_stx_cp_014_xfs_store::data_io::{ReadAdvice, ReadMode};
    let d = parse_t(&file(values("ra-default"), ROLE)).expect("the default config starts");
    let want = if cfg!(target_arch = "aarch64") {
        ReadAdvice::Sequential
    } else {
        ReadAdvice::None
    };
    assert_eq!(d.data_io.read_advice, want);
    for (word, advice) in [
        ("none", ReadAdvice::None),
        ("sequential", ReadAdvice::Sequential),
        ("random", ReadAdvice::Random),
    ] {
        let mut v = values("ra-set");
        v[DATA_READ_ADVICE_KEY] = json!(word);
        let c = parse_t(&file(v, ROLE)).expect(word);
        assert_eq!(c.data_io.read_advice, advice, "{word}");
        assert_eq!(c.data_io.read_mode, ReadMode::Buffered, "{word}");
    }
    for bad in ["Sequential", "Random", "noreuse", "", "seq"] {
        let mut v = values("ra-bad");
        v[DATA_READ_ADVICE_KEY] = json!(bad);
        let e = refused(v);
        assert_eq!(e.rule(), "DEP_CONFIG_INVALID", "{bad}");
        assert_eq!(
            e.to_string(),
            "`data_read_advice`: none, sequential or random"
        );
    }
    for bad in [json!(1), json!(true)] {
        let mut v = values("ra-type-bad");
        v[DATA_READ_ADVICE_KEY] = bad;
        let _ = refused(v);
    }
}

/// S6.18 L2: `data_random_below_bytes` is 1 MiB when absent. ALLOW: 0 (off), 65536 and 64 MiB load as given, with the
/// read advice unchanged. DENY: above 64 MiB, negative or wrongly typed refuses the start (exit 78), never clamped.
#[cfg(feature = "data-path")]
#[test]
fn s618_data_random_below_bytes_defaults_to_1_mib_and_is_bounded() {
    let d = parse_t(&file(values("rb-default"), ROLE)).expect("the default config starts");
    assert_eq!(d.data_io.random_below_bytes, 1 << 20);
    for n in [0u64, 65_536, 64 << 20] {
        let mut v = values("rb-set");
        v[DATA_RANDOM_BELOW_BYTES_KEY] = json!(n);
        let c = parse_t(&file(v, ROLE)).expect("in bounds");
        assert_eq!(c.data_io.random_below_bytes, n);
        assert_eq!(c.data_io.read_advice, d.data_io.read_advice, "{n}");
    }
    let mut v = values("rb-bad");
    v[DATA_RANDOM_BELOW_BYTES_KEY] = json!((64u64 << 20) + 1);
    let e = refused(v);
    assert_eq!(e.rule(), "DEP_CONFIG_INVALID");
    assert_eq!(
        e.to_string(),
        "`data_random_below_bytes`: 0 (off) to 67108864 (64 MiB)"
    );
    for bad in [json!(-1), json!("1MiB"), json!(true)] {
        let mut v = values("rb-type-bad");
        v[DATA_RANDOM_BELOW_BYTES_KEY] = bad;
        let _ = refused(v);
    }
}

/// S6.27 read depth: `data_read_prefetch_bytes` is CP-014's architecture default when absent (4 MiB on x86_64, off
/// elsewhere). ALLOW: 0 (off), 1 MiB and 64 MiB load as given, nothing else changing. DENY: above 64 MiB, negative or
/// wrongly typed refuses the start (exit 78), never clamped.
#[cfg(feature = "data-path")]
#[test]
fn s627_data_read_prefetch_bytes_defaults_by_architecture_and_is_bounded() {
    let d = parse_t(&file(values("rp-default"), ROLE)).expect("the default config starts");
    let want = if cfg!(target_arch = "x86_64") {
        4 << 20
    } else {
        0
    };
    assert_eq!(d.data_io.read_prefetch_bytes, want);
    for n in [0u64, 1 << 20, 64 << 20] {
        let mut v = values("rp-set");
        v[DATA_READ_PREFETCH_BYTES_KEY] = json!(n);
        let c = parse_t(&file(v, ROLE)).expect("in bounds");
        assert_eq!(c.data_io.read_prefetch_bytes, n);
        assert_eq!(
            nv_stx_cp_014_xfs_store::data_io::DataIo {
                read_prefetch_bytes: d.data_io.read_prefetch_bytes,
                ..c.data_io
            },
            d.data_io,
            "{n}"
        );
    }
    let mut v = values("rp-bad");
    v[DATA_READ_PREFETCH_BYTES_KEY] = json!((64u64 << 20) + 1);
    let e = refused(v);
    assert_eq!(e.rule(), "DEP_CONFIG_INVALID");
    assert_eq!(
        e.to_string(),
        "`data_read_prefetch_bytes`: 0 (off) to 67108864 (64 MiB)"
    );
    for bad in [json!(-1), json!("4MiB"), json!(true)] {
        let mut v = values("rp-type-bad");
        v[DATA_READ_PREFETCH_BYTES_KEY] = bad;
        let _ = refused(v);
    }
}

/// D36 lane fan-out (XO, 10 Nov 2026): every build takes `[metadata] small_record_lanes`, 1 to 8; absent is `None`,
/// each pool's media-class default (CP-014). DENY: 0 and 9 are refused (exit 78), never clamped; the old bed-only
/// key `bed_small_record_lanes` is an unknown key.
#[test]
fn the_storage_config_takes_the_small_record_lane_count() {
    for n in [1u8, 2, 8] {
        let mut v = values("lanes");
        v["metadata"]["small_record_lanes"] = json!(n);
        assert_eq!(
            parse_t(&file(v, ROLE)).expect("valid").small_record_lanes,
            Some(n)
        );
    }
    assert_eq!(
        parse_t(&file(values("lanes-absent"), ROLE))
            .expect("valid")
            .small_record_lanes,
        None,
        "absent: each pool's media-class default"
    );
    for n in [0u8, 9] {
        let mut v = values("lanes-bad");
        v["metadata"]["small_record_lanes"] = json!(n);
        assert_eq!(refused(v).rule(), "DEP_CONFIG_INVALID", "{n}");
    }
    let mut v = values("lanes-old");
    v["metadata"]["bed_small_record_lanes"] = json!(2);
    assert_eq!(
        refused(v).rule(),
        "DEP_CONFIG_UNKNOWN_KEY",
        "the old bed-only key"
    );
}

/// `[metadata] large_record_lanes` is a product key (XO ruling, 14 Nov 2026). ALLOW: every build takes it, 1 to 8 (1
/// and 8 the bounds); absent is 4, the measured default. DENY: 0 and 9 are refused (exit 78) naming the key, never
/// clamped; the old bed-only name `bench_large_record_lanes` is an unknown key in every build (no alias).
#[test]
fn the_storage_config_takes_the_large_record_lane_count_default_4() {
    assert_eq!(DEFAULT_LARGE_RECORD_LANES, 4);
    assert_eq!(
        parse_t(&file(values("large-lanes-absent"), ROLE))
            .expect("valid")
            .large_record_lanes,
        4,
        "absent: the measured default"
    );
    for n in [1u8, 2, 4, 8] {
        let mut v = values("large-lanes");
        v["metadata"]["large_record_lanes"] = json!(n);
        assert_eq!(
            parse_t(&file(v, ROLE)).expect("valid").large_record_lanes,
            n
        );
    }
    for n in [0u8, 9] {
        let mut v = values("large-lanes-bad");
        v["metadata"]["large_record_lanes"] = json!(n);
        let e = refused(v);
        assert_eq!(e.rule(), "DEP_CONFIG_INVALID", "{n}");
        assert!(e.to_string().contains(LARGE_RECORD_LANES_KEY), "{e}");
    }
    let mut v = values("large-lanes-old");
    v["metadata"]["bench_large_record_lanes"] = json!(2);
    assert_eq!(
        refused(v).rule(),
        "DEP_CONFIG_UNKNOWN_KEY",
        "the old bed-only name"
    );
}

/// Q8, condition (1), PRESERVE half at the parser: a `bed-config-source` build takes `[metadata] bed_source` as an
/// absolute path, and its absence builds no META host (`None`). DENY: a relative path and a `..` component.
#[cfg(feature = "bed-config-source")]
#[test]
fn the_bed_config_source_build_takes_the_bed_source_path() {
    let mut v = values("bed-source");
    v["metadata"]["bed_source"] = json!("/etc/nvstx-bed/bed-metadata-source.json");
    let c = parse_t(&file(v, ROLE)).expect("valid");
    assert_eq!(
        c.bed_source,
        Some(PathBuf::from("/etc/nvstx-bed/bed-metadata-source.json"))
    );
    // PRESERVE: absent is no source (no META host, bit 15 not offered)
    let c = parse_t(&file(values("bed-source-absent"), ROLE)).expect("valid");
    assert_eq!(c.bed_source, None);
    for bad in ["bed-metadata-source.json", "/etc/nvstx-bed/../x.json"] {
        let mut v = values("bed-source-bad");
        v["metadata"]["bed_source"] = json!(bad);
        assert!(
            matches!(
                refused(v),
                StorageConfigError::Field {
                    key: BED_SOURCE_KEY,
                    ..
                }
            ),
            "{bad}"
        );
    }
}

/// S4.2, ALLOW and PRESERVE: a `bed-config-source` build with CP-018 linked takes `authz.cp018_provider`, the lb's
/// form; the oracle is the bed tool's `BED_CP018` text and SEAM-02's `ProviderRef` layout (package 16, release 16,
/// digest 32 bytes, no header). Absent admits no provider (`None`). DENY: a short value, uppercase hex, an all-zero
/// package ID and an unknown key in the table are refused (exit 78), never read as "no provider".
#[cfg(all(feature = "bed-config-source", feature = "provider-cp-018"))]
#[test]
fn s42_the_bed_build_takes_the_cp018_provider_release() {
    let bed = format!("{}{}{}", "18".repeat(16), "19".repeat(16), "1a".repeat(32));
    let mut v = values("cp018");
    v["authz"] = json!({ "cp018_provider": bed });
    let want = nv_stx_types::profile::ProviderRef {
        package: nv_stx_types::id::PackageId::from_bytes([0x18; 16]).expect("an ID"),
        release: nv_stx_types::id::ReleaseId::from_bytes([0x19; 16]).expect("an ID"),
        release_digest: nv_stx_types::ArtifactDigest::from_cbe([0x1a; 32]),
    };
    assert_eq!(
        parse_t(&file(v, ROLE)).expect("valid").cp018_provider,
        Some(want)
    );
    assert_eq!(
        parse_t(&file(values("cp018-absent"), ROLE))
            .expect("valid")
            .cp018_provider,
        None,
        "absent: no provider admitted"
    );
    for bad in [
        bed[..126].to_owned(),
        format!("{}{}{}", "18".repeat(16), "19".repeat(16), "1A".repeat(32)),
        format!("{}{}{}", "00".repeat(16), "19".repeat(16), "1a".repeat(32)),
        format!("{bed}00"),
    ] {
        let mut v = values("cp018-bad");
        v["authz"] = json!({ "cp018_provider": bad });
        assert!(
            matches!(
                refused(v),
                StorageConfigError::Field {
                    key: CP018_PROVIDER_KEY,
                    ..
                }
            ),
            "{bad}"
        );
    }
    let mut v = values("cp018-unknown");
    v["authz"] = json!({ "cp018_provider": bed, "default": "allow" });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
}

/// S1.17 (WP-D0-17), ALLOW and PRESERVE: a product build with CP-018 linked (`default`, `generic`: no
/// `bed-config-source`) takes `authz.cp018_provider` with the bed's key, parser and meaning; the oracle is the bed test's
/// above. Absent admits no provider (`None`). DENY: the same malformed values and an unknown key in the table are
/// refused at load (exit 78), never read as "no provider".
#[cfg(all(feature = "provider-cp-018", not(feature = "bed-config-source")))]
#[test]
fn s117_a_product_build_takes_the_cp018_provider_release() {
    let bed = format!("{}{}{}", "18".repeat(16), "19".repeat(16), "1a".repeat(32));
    let mut v = values("p-cp018");
    v["authz"] = json!({ "cp018_provider": bed });
    let want = nv_stx_types::profile::ProviderRef {
        package: nv_stx_types::id::PackageId::from_bytes([0x18; 16]).expect("an ID"),
        release: nv_stx_types::id::ReleaseId::from_bytes([0x19; 16]).expect("an ID"),
        release_digest: nv_stx_types::ArtifactDigest::from_cbe([0x1a; 32]),
    };
    assert_eq!(
        parse_t(&file(v, ROLE)).expect("valid").cp018_provider,
        Some(want)
    );
    assert_eq!(
        parse_t(&file(values("p-cp018-absent"), ROLE))
            .expect("valid")
            .cp018_provider,
        None,
        "absent: no provider admitted"
    );
    for bad in [
        bed[..126].to_owned(),
        format!("{}{}{}", "18".repeat(16), "19".repeat(16), "1A".repeat(32)),
        format!("{}{}{}", "00".repeat(16), "19".repeat(16), "1a".repeat(32)),
        format!("{bed}00"),
    ] {
        let mut v = values("p-cp018-bad");
        v["authz"] = json!({ "cp018_provider": bad });
        assert!(
            matches!(
                refused(v),
                StorageConfigError::Field {
                    key: CP018_PROVIDER_KEY,
                    ..
                }
            ),
            "{bad}"
        );
    }
    let mut v = values("p-cp018-unknown");
    v["authz"] = json!({ "cp018_provider": bed, "default": "allow" });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
}

/// S4.2, DENY at the parser: a build without CP-018 linked (S1.17: before it, every build without `bed-config-source`)
/// has nothing to admit and refuses `[authz]` as an unknown key (exit 78). PRESERVE: the same values without it load.
#[cfg(not(feature = "provider-cp-018"))]
#[test]
fn s42_authz_is_refused_outside_a_bed_config_source_build() {
    let mut v = values("no-authz");
    v["authz"] = json!({ "cp018_provider": "18".repeat(64) });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
    assert!(parse_t(&file(values("no-authz-ok"), ROLE)).is_ok());
}

/// Q8, condition (2): `identity.files.metadata_trust_bundle` is required with `metadata_cert_chain` in a
/// `bed-file-identity` build. DENY: the chain present and the bundle absent, and a relative bundle path. PRESERVE: both
/// present. (Its symlink and FIFO refusals are on the file as read at start: `acceptor::tests` and
/// `tests/storage_acceptor.rs`.)
#[cfg(feature = "bed-file-identity")]
#[test]
fn the_metadata_trust_bundle_is_required_with_the_meta_chain() {
    // PRESERVE: both present
    let c = parse_t(&file(values("mtb-ok"), ROLE)).expect("valid");
    assert_eq!(
        c.identity.metadata_trust_bundle.path(),
        std::path::Path::new("/etc/nvstx-bed/meta-ca.pem")
    );
    assert!(c.identity.metadata_cert_chain.is_absolute());
    // DENY: the chain present, the bundle absent
    let mut v = values("mtb-absent");
    v["identity"]["files"]
        .as_object_mut()
        .expect("table")
        .remove("metadata_trust_bundle");
    assert!(v["identity"]["files"]["metadata_cert_chain"].is_string());
    assert!(matches!(refused(v), StorageConfigError::Effective(_)));
    // DENY: a relative path
    let mut v = values("mtb-rel");
    v["identity"]["files"]["metadata_trust_bundle"] = json!("meta-ca.pem");
    assert_eq!(
        refused(v),
        StorageConfigError::Field {
            key: "identity.files.metadata_trust_bundle",
            rule: "must be an absolute path"
        }
    );
}

/// Q8: a production build refuses `metadata_trust_bundle` with the rest of the identity table (an unknown key).
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn a_production_build_refuses_the_metadata_trust_bundle() {
    let mut v = values("prod-mtb");
    v["identity"] = json!({ "files": { "metadata_trust_bundle": "/etc/nvstx-bed/meta-ca.pem" } });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
}

/// BENCH CEILING, the hard gate's config half (a): every build without `bench-ack-before-publish` (default, generic,
/// the bed builds) refuses `bench_ack_before_publish` as an unknown key (exit 78), true or false, so no product config
/// can ask for an answer before publication. PRESERVE pair: the same values without the key load.
#[cfg(not(feature = "bench-ack-before-publish"))]
#[test]
fn the_bench_ceiling_key_is_an_unknown_key_without_the_feature() {
    for on in [true, false] {
        let mut v = values("no-bench");
        v["bench_ack_before_publish"] = json!(on);
        assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
    }
    assert!(parse_t(&file(values("no-bench-ok"), ROLE)).is_ok());
}

/// BENCH CEILING: a `bench-ack-before-publish` build takes the key (the environment marker is checked at start,
/// `exec::bench_ack::gate`); absent is off. DENY: a value that is not a boolean is refused.
#[cfg(feature = "bench-ack-before-publish")]
#[test]
fn the_bench_build_takes_the_bench_ceiling_key() {
    let mut v = values("bench");
    v[BENCH_ACK_KEY] = json!(true);
    assert!(
        parse_t(&file(v, ROLE))
            .expect("valid")
            .bench_ack_before_publish
    );
    assert!(
        !parse_t(&file(values("bench-absent"), ROLE))
            .expect("valid")
            .bench_ack_before_publish
    );
    let mut v = values("bench-bad");
    v[BENCH_ACK_KEY] = json!("yes");
    assert!(matches!(refused(v), StorageConfigError::Effective(_)));
}

/// Option (A) left the bench flag (XO, 9 November 2026): the removed bench keys (`bench_object_meta`, its 2-sync form,
/// and `bench_object_meta_one_sync`) are unknown keys in every build (exit 78), true or false; and a build without the
/// data path refuses `object_meta_one_sync` the same way. PRESERVE pair: the same values without them load.
#[test]
fn the_old_bench_object_meta_keys_are_unknown_keys_in_every_build() {
    let mut keys = vec!["bench_object_meta", "bench_object_meta_one_sync"];
    if cfg!(not(feature = "data-path")) {
        keys.push("object_meta_one_sync");
        // S6.20 E3b-3: the reserve budget is a data-path key too
        keys.push("one_sync_audit_reserve_events");
        // q79 and S6.21 gap 3d': the multi-record, chained and multipart-parts one-sync keys are data-path keys too
        keys.push("object_meta_one_sync_multi_record");
        keys.push("object_meta_one_sync_chained");
        keys.push("object_meta_one_sync_multipart_parts");
        // S6.21 gap 3e: and the conditional one-sync key
        keys.push("object_meta_one_sync_conditional");
    }
    for on in [true, false] {
        for key in &keys {
            let mut v = values("no-ometa");
            v[*key] = json!(on);
            assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY", "{key}");
        }
    }
    assert!(parse_t(&file(values("no-ometa-ok"), ROLE)).is_ok());
}

/// S6.25 item 1(b) (SEAM-25 §3.22.4, owner ruling STOP-4): a data-path build takes `[billing] metering_enabled`.
/// ALLOW: absent, an empty `[billing]` and `false` are off; `true` is on. DENY: another key inside `[billing]` is an
/// unknown key (exit 78), and a value that is not a boolean is refused.
#[cfg(feature = "bed-config-source")]
#[test]
fn the_data_path_build_takes_the_metering_switch_and_it_is_off_by_default() {
    assert!(
        !parse_t(&file(values("meter-absent"), ROLE))
            .expect("valid")
            .metering_enabled
    );
    for (tag, billing, on) in [
        ("meter-empty", json!({}), false),
        ("meter-off", json!({ "metering_enabled": false }), false),
        ("meter-on", json!({ "metering_enabled": true }), true),
    ] {
        let mut v = values(tag);
        v["billing"] = billing;
        assert_eq!(
            parse_t(&file(v, ROLE)).expect("valid").metering_enabled,
            on,
            "{tag}"
        );
    }
    let mut v = values("meter-unknown");
    v["billing"] = json!({ "metering_enabled": true, "metering": true });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
    let mut v = values("meter-bad");
    v["billing"] = json!({ "metering_enabled": "yes" });
    assert!(matches!(refused(v), StorageConfigError::Effective(_)));
}

/// S4.19 PR-B (XO, 18 November 2026: metering ON collapses c32 throughput until the owed SEAM-21 fix): lifting the
/// transfer's metering refusal turns nothing on. A default storage configuration (no `[billing]` table, as every shipped
/// configuration in the repo is) starts the host with `Metering::Disabled`, through the same `metering_at_start` the
/// start calls (`serve.rs`). PRESERVE: only an explicit `true` turns it on.
#[cfg(feature = "bed-config-source")]
#[test]
fn s419_prb_a_default_storage_config_starts_with_metering_off() {
    use nv_stx_kernel::resources::metering::Metering;
    let cfg = parse_t(&file(values("s419b-default"), ROLE)).expect("valid");
    assert_eq!(
        crate::exec::route_put::metering_at_start(cfg.metering_enabled),
        Metering::Disabled
    );
    let mut v = values("s419b-on");
    v["billing"] = json!({ "metering_enabled": true });
    let on = parse_t(&file(v, ROLE)).expect("valid");
    assert_eq!(
        crate::exec::route_put::metering_at_start(on.metering_enabled),
        Metering::Enabled
    );
}

/// S4.19, S4.20: a product build (`data-path` without the bed's file identity) takes `[billing] metering_enabled`.
/// ALLOW: absent and an empty `[billing]` are ON (S4.20, the XO's ruling of 19 November 2026: CP-023's intake now
/// reads and acks the evidence, so the trim releases it); an explicit `false` is off; `true` is on. DENY: a value that
/// is not a boolean is refused, and another key inside `[billing]` is an unknown key; every refusal is `main::run`'s
/// exit 78 (`EXIT_CONFIG`), never read as on or off.
#[cfg(all(feature = "data-path", not(feature = "bed-file-identity")))]
#[test]
fn product_config_takes_the_metering_switch_default_on() {
    assert!(
        parse_t(&file(values("p-meter-absent"), ROLE))
            .expect("valid")
            .metering_enabled,
        "S4.20: absent is on in product now that CP-023's intake reads the evidence"
    );
    for (tag, billing, on) in [
        ("p-meter-empty", json!({}), true),
        ("p-meter-off", json!({ "metering_enabled": false }), false),
        ("p-meter-on", json!({ "metering_enabled": true }), true),
    ] {
        let mut v = values(tag);
        v["billing"] = billing;
        assert_eq!(
            parse_t(&file(v, ROLE)).expect("valid").metering_enabled,
            on,
            "{tag}"
        );
    }
    let mut v = values("p-meter-bad");
    v["billing"] = json!({ "metering_enabled": "yes" });
    assert!(matches!(refused(v), StorageConfigError::Effective(_)));
    let mut v = values("p-meter-unknown");
    v["billing"] = json!({ "metering_enabled": true, "metering": true });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
}

/// S6.29 P5 (q150): a product build reads `namespace_profiles.writer_lock_acquire`. ALLOW: absent and false are off,
/// true is on. DENY: a value that is not a boolean is refused (exit 78), and every other bed switch in the table
/// (`inline_max_bytes`, `get_whole_digest_on`, `content_type_index`, `size_index`) stays an unknown key in a product,
/// never read.
#[cfg(all(feature = "data-path", not(feature = "bed-config-source")))]
#[test]
fn s629_p5_product_config_reads_the_writer_lock_acquire_switch_only() {
    assert!(
        !parse_t(&file(values("p5-absent"), ROLE))
            .expect("valid")
            .writer_lock_acquire,
        "absent is off"
    );
    for (tag, on) in [("p5-off", false), ("p5-on", true)] {
        let mut v = values(tag);
        v["namespace_profiles"] = json!({ "writer_lock_acquire": on });
        assert_eq!(
            parse_t(&file(v, ROLE)).expect("valid").writer_lock_acquire,
            on,
            "{tag}"
        );
    }
    let mut v = values("p5-bad");
    v["namespace_profiles"] = json!({ "writer_lock_acquire": "yes" });
    assert!(matches!(refused(v), StorageConfigError::Effective(_)));
    for (tag, other) in [
        ("p5-inline", json!({ "inline_max_bytes": 0 })),
        ("p5-digest", json!({ "get_whole_digest_on": [] })),
        ("p5-cti", json!({ "content_type_index": true })),
        ("p5-size", json!({ "size_index": true })),
    ] {
        let mut v = values(tag);
        v["namespace_profiles"] = other;
        assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY", "{tag}");
    }
}

/// S6.23 C1 (lane nv-stx3's condition 4): `[membership]` tunes the writer lease. ALLOW: absent, or an empty table, is
/// the defaults (20 000 ms TTL, 5 000 ms renewal); tuned values inside the rule reach the validated config. DENY: a
/// TTL plus 1 s at or above 60 s (SEAM-11 OD-TOP-07's failure-declaration minimum) is refused naming the TTL key; a renewal
/// interval at or above TTL / 2, or 0, is refused naming the renewal key; another key in the table is an unknown key.
#[cfg(feature = "bed-config-source")]
#[test]
fn s623_c1_the_membership_lease_keys_default_and_refuse_both_bounds() {
    let absent = parse_t(&file(values("lease-absent"), ROLE)).expect("valid");
    assert_eq!(
        (
            absent.membership_lease_ttl_ms,
            absent.membership_lease_renew_ms
        ),
        (20_000, 5_000)
    );
    let mut v = values("lease-empty");
    v["membership"] = json!({});
    let empty = parse_t(&file(v, ROLE)).expect("valid");
    assert_eq!(
        (
            empty.membership_lease_ttl_ms,
            empty.membership_lease_renew_ms
        ),
        (20_000, 5_000)
    );
    for (ttl, renew) in [(58_999u32, 29_000u32), (10_000, 4_999), (2_002, 1)] {
        let mut v = values("lease-ok");
        v["membership"] = json!({ "lease_ttl_ms": ttl, "lease_renew_ms": renew });
        let c = parse_t(&file(v, ROLE)).expect("valid");
        assert_eq!(
            (c.membership_lease_ttl_ms, c.membership_lease_renew_ms),
            (ttl, renew)
        );
    }
    // DENY: TTL + 1 s >= 60 s (and a TTL no ack margin fits in)
    for ttl in [59_000u32, 60_000, u32::MAX, 1_000] {
        let mut v = values("lease-ttl-bad");
        v["membership"] = json!({ "lease_ttl_ms": ttl, "lease_renew_ms": 1 });
        assert!(
            matches!(
                refused(v),
                StorageConfigError::Field { key, .. } if key == MEMBERSHIP_LEASE_TTL_KEY
            ),
            "{ttl}"
        );
    }
    // DENY: renew >= TTL / 2, and 0 (the default TTL's half is 10 000)
    for renew in [10_000u32, 15_000, 20_000, 0] {
        let mut v = values("lease-renew-bad");
        v["membership"] = json!({ "lease_renew_ms": renew });
        assert!(
            matches!(
                refused(v),
                StorageConfigError::Field { key, .. } if key == MEMBERSHIP_LEASE_RENEW_KEY
            ),
            "{renew}"
        );
    }
    let mut v = values("lease-unknown");
    v["membership"] = json!({ "lease_ttl_ms": 20_000, "lease_ms": 5 });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
}

/// S6.23 M6a (R2, B2): `membership.release_after_ms` defaults to 600 000; ALLOW 60 000 with the default TTL, and a value
/// above TTL - 1 s + 10 s with a long TTL. DENY (refused naming the key, never clamped): below 60 000 (59 999, 0), and a
/// value at or below the self-fence bound plus the margin (TTL 58 999: L = 57 999, so 67 999 is refused, 60 000 too).
#[cfg(feature = "bed-config-source")]
#[test]
fn s623_m6a_release_after_has_a_floor_and_stays_above_the_lease_bound() {
    let absent = parse_t(&file(values("release-absent"), ROLE)).expect("valid");
    assert_eq!(absent.membership_release_after_ms, 600_000);
    for (ttl, release) in [
        (20_000u32, 60_000u64),
        (58_999, 68_000),
        (20_000, 3_600_000),
    ] {
        let mut v = values("release-ok");
        v["membership"] =
            json!({ "lease_ttl_ms": ttl, "lease_renew_ms": 1, "release_after_ms": release });
        assert_eq!(
            parse_t(&file(v, ROLE))
                .expect("valid")
                .membership_release_after_ms,
            release
        );
    }
    for (ttl, release) in [
        (20_000u32, 59_999u64),
        (20_000, 0),
        (58_999, 67_999),
        (58_999, 60_000),
    ] {
        let mut v = values("release-bad");
        v["membership"] =
            json!({ "lease_ttl_ms": ttl, "lease_renew_ms": 1, "release_after_ms": release });
        assert!(
            matches!(
                refused(v),
                StorageConfigError::Field { key, .. } if key == MEMBERSHIP_RELEASE_AFTER_KEY
            ),
            "{ttl} {release}"
        );
    }
}

/// S6.23 C1: a build without the bed source (no cluster one-sync) refuses `[membership]` as an unknown key (exit 78).
/// PRESERVE pair: the same values without it load.
#[cfg(not(feature = "bed-config-source"))]
#[test]
fn a_build_without_the_bed_source_refuses_the_membership_keys() {
    let mut v = values("lease-nobed");
    v["membership"] = json!({ "lease_ttl_ms": 20_000 });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
    assert!(parse_t(&file(values("lease-nobed-ok"), ROLE)).is_ok());
}

/// S6.23 L1 (the XO's ruling Q2, 18 November 2026): a product build (`data-path`, no bed source) takes
/// `[membership] release_after_ms` with the bed's refusals against the writer lease's default TTL (20 s), and defaults
/// it to 10 min, so a product node needs no config. ALLOW: absent is 600 000; 60 000 and an hour load. DENY (refused
/// naming the key, exit 78, never clamped): 59 999 and 0. DENY: the lease keys stay bed-only (unknown key, exit 78),
/// beside a valid `release_after_ms` too.
#[cfg(all(feature = "data-path", not(feature = "bed-config-source")))]
#[test]
fn s623_l1_a_product_build_takes_release_after_with_its_refusals_and_a_default() {
    let absent = parse_t(&file(values("release-product-absent"), ROLE)).expect("valid");
    assert_eq!(absent.membership_release_after_ms, 600_000);
    for release in [60_000u64, 3_600_000] {
        let mut v = values("release-product-ok");
        v["membership"] = json!({ "release_after_ms": release });
        assert_eq!(
            parse_t(&file(v, ROLE))
                .expect("valid")
                .membership_release_after_ms,
            release
        );
    }
    for release in [59_999u64, 0] {
        let mut v = values("release-product-bad");
        v["membership"] = json!({ "release_after_ms": release });
        assert!(
            matches!(
                refused(v),
                StorageConfigError::Field { key, .. } if key == MEMBERSHIP_RELEASE_AFTER_KEY
            ),
            "{release}"
        );
    }
    for lease in [
        json!({ "lease_ttl_ms": 20_000 }),
        json!({ "lease_renew_ms": 5_000 }),
        json!({ "lease_ttl_ms": 20_000, "release_after_ms": 600_000 }),
    ] {
        let mut v = values("release-product-lease");
        v["membership"] = lease.clone();
        assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY", "{lease}");
    }
}

/// q163 = B (the operator's ruling, 20 November 2026): every `data-path` build (bed and product) takes `[membership]
/// unblock_after_ms`, default 24 h, so no node needs config for it. ALLOW: absent is 86 400 000; 1 h (the floor), 24 h and
/// a week load; a value equal to a longer `release_after_ms` loads. DENY (refused naming the key, never clamped):
/// 3 599 999 and 0, and a value below the configured `release_after_ms` (1 h against a 2 h release).
#[cfg(feature = "data-path")]
#[test]
fn q163_b_unblock_after_defaults_to_24_h_and_has_a_floor() {
    let absent = parse_t(&file(values("unblock-absent"), ROLE)).expect("valid");
    assert_eq!(absent.membership_unblock_after_ms, 86_400_000);
    for (release, unblock) in [
        (600_000u64, 3_600_000u64),
        (600_000, 86_400_000),
        (600_000, 604_800_000),
        (7_200_000, 7_200_000),
    ] {
        let mut v = values("unblock-ok");
        v["membership"] = json!({ "release_after_ms": release, "unblock_after_ms": unblock });
        let c = parse_t(&file(v, ROLE)).expect("valid");
        assert_eq!(
            (c.membership_release_after_ms, c.membership_unblock_after_ms),
            (release, unblock)
        );
    }
    for (release, unblock) in [
        (600_000u64, 3_599_999u64),
        (600_000, 0),
        (7_200_000, 3_600_000),
    ] {
        let mut v = values("unblock-bad");
        v["membership"] = json!({ "release_after_ms": release, "unblock_after_ms": unblock });
        assert!(
            matches!(
                refused(v),
                StorageConfigError::Field { key, .. } if key == MEMBERSHIP_UNBLOCK_AFTER_KEY
            ),
            "{release} {unblock}"
        );
    }
}

/// S6.25 item 1(b) (owner ruling STOP-4; S4.19 opened it to every `data-path` build): a build without the data path
/// refuses `[billing]` as an unknown key (exit 78), on or off. PRESERVE pair: the same values without it load.
#[cfg(not(feature = "data-path"))]
#[test]
fn a_build_without_the_data_path_refuses_the_metering_switch() {
    for on in [true, false] {
        let mut v = values("meter-nobed");
        v["billing"] = json!({ "metering_enabled": on });
        assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY", "{on}");
    }
    assert!(parse_t(&file(values("meter-nobed-ok"), ROLE)).is_ok());
}

/// A canonical `tp_` text (an independent spelling: SEAM-02's text form of fixed bytes).
#[cfg(feature = "bed-config-source")]
pub(crate) fn producer_text() -> String {
    nv_stx_types::id::ProducerId::from_bytes([0x3C; 16])
        .expect("producer id")
        .to_text()
}

/// S3.4 T7 follow-up M1 (SEAM-25 owner ruling B2, INV-BIL-30): the bed's `[metering]` table, as nv-stx-lb's.
/// PRESERVE: absent, or an empty table, is no producer; a canonical `tp_` ID and an index 0-65535 are carried. DENY
/// (exit 78, as the lb): another kind's ID, a non-canonical spelling, an empty ID, an index past u16, one field without
/// the other, and an unknown key (the lb's `append` included: this producer has no append path).
#[cfg(feature = "bed-config-source")]
#[test]
fn s34t7_m1_the_bed_metering_table_is_a_canonical_producer_id_and_a_u16_index() {
    let c = parse_t(&file(values("pmeter-absent"), ROLE)).expect("valid");
    assert_eq!(c.metering, None, "absent: no producer");
    let mut v = values("pmeter-empty");
    v["metering"] = json!({});
    assert_eq!(
        parse_t(&file(v, ROLE)).expect("valid").metering,
        None,
        "empty: no producer"
    );
    for index in [0u32, 65_535] {
        let mut v = values(&format!("pmeter-ok-{index}"));
        v["metering"] = json!({ "producer_id": producer_text(), "producer_index": index });
        assert_eq!(
            parse_t(&file(v, ROLE)).expect("valid").metering,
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
    for (what, id) in [
        ("another kind", node_text),
        ("upper case", producer_text().to_uppercase()),
        ("empty", String::new()),
    ] {
        let mut v = values(&format!("pmeter-{}", what.replace(' ', "-")));
        v["metering"] = json!({ "producer_id": id, "producer_index": 0 });
        assert!(
            matches!(
                refused(v),
                StorageConfigError::Field {
                    key: "metering.producer_id",
                    ..
                }
            ),
            "{what}"
        );
    }
    let mut v = values("pmeter-index");
    v["metering"] = json!({ "producer_id": producer_text(), "producer_index": 65_536 });
    assert!(matches!(
        refused(v),
        StorageConfigError::Field {
            key: "metering.producer_index",
            ..
        }
    ));
    let mut v = values("pmeter-no-index");
    v["metering"] = json!({ "producer_id": producer_text() });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_INVALID");
    let mut v = values("pmeter-no-id");
    v["metering"] = json!({ "producer_index": 0 });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_INVALID");
    for unknown in ["append", "boot_seq"] {
        let mut v = values(&format!("pmeter-unknown-{unknown}"));
        v["metering"] = json!({ "producer_id": producer_text(), "producer_index": 0 });
        v["metering"][unknown] = json!(true);
        assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY", "{unknown}");
    }
}

/// S3.4 T7 follow-up M1 (SEAM-25 owner ruling B2): a product build (`default`, `generic`) has no producer assignment
/// input: `[metering]` is an unknown key (exit 78), so no producer is ever built there. PRESERVE: the same values
/// without it load.
#[cfg(not(feature = "bed-config-source"))]
#[test]
fn s34t7_m1_a_product_build_refuses_the_metering_table() {
    let mut v = values("pmeter-product");
    v["metering"] = json!({
        "producer_id": nv_stx_types::id::ProducerId::from_bytes([0x3C; 16])
            .expect("producer id")
            .to_text(),
        "producer_index": 0
    });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
    assert!(parse_t(&file(values("pmeter-product-ok"), ROLE)).is_ok());
}

/// S6.23 slice G (H5): the bed's opener of the S6.26 cross-server one-sync gate. ALLOW: `"open"` opens it. PRESERVE:
/// absent, an empty `[one_sync]` and `"closed"` leave it closed. DENY (exit 78): any other value, a non-string, and an
/// unknown key inside `[one_sync]`.
#[cfg(feature = "bed-config-source")]
#[test]
fn s623_g_the_bed_takes_the_cross_server_gate_opener_closed_by_default() {
    let absent = parse_t(&file(values("gate-absent"), ROLE)).expect("valid");
    assert!(!absent.one_sync_cross_server_gate_open, "absent: closed");
    let mut v = values("gate-empty");
    v["one_sync"] = json!({});
    assert!(
        !parse_t(&file(v, ROLE))
            .expect("valid")
            .one_sync_cross_server_gate_open,
        "empty: closed"
    );
    let mut v = values("gate-closed");
    v["one_sync"] = json!({ "cross_server_gate": "closed" });
    assert!(
        !parse_t(&file(v, ROLE))
            .expect("valid")
            .one_sync_cross_server_gate_open
    );
    let mut v = values("gate-open");
    v["one_sync"] = json!({ "cross_server_gate": "open" });
    assert!(
        parse_t(&file(v, ROLE))
            .expect("valid")
            .one_sync_cross_server_gate_open
    );
    for bad in ["OPEN", "on", "true", ""] {
        let mut v = values("gate-bad");
        v["one_sync"] = json!({ "cross_server_gate": bad });
        assert!(
            matches!(
                refused(v),
                StorageConfigError::Field { key, .. } if key == ONE_SYNC_CROSS_SERVER_GATE_KEY
            ),
            "{bad:?}"
        );
    }
    let mut v = values("gate-bool");
    v["one_sync"] = json!({ "cross_server_gate": true });
    assert!(matches!(refused(v), StorageConfigError::Effective(_)));
    let mut v = values("gate-unknown");
    v["one_sync"] = json!({ "cross_server_gate": "open", "holders": 2 });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
}

/// S6.23 slice G (H5): a build without `bed-config-source` (`default`, `generic`) has no gate opener: `[one_sync]` is
/// an unknown key (exit 78), open or closed. PRESERVE: the same values without it load.
#[cfg(not(feature = "bed-config-source"))]
#[test]
fn s623_g_a_product_build_refuses_the_cross_server_gate_opener() {
    for state in ["open", "closed"] {
        let mut v = values("gate-product");
        v["one_sync"] = json!({ "cross_server_gate": state });
        assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY", "{state}");
    }
    assert!(parse_t(&file(values("gate-product-ok"), ROLE)).is_ok());
}

/// Option (A): a data-path build takes `object_meta_one_sync` with no bench feature and no marker. Operator ruling q76
/// (9 November 2026): absent is ON; only an explicit `false` turns it off.
#[cfg(feature = "data-path")]
#[test]
fn the_data_path_build_takes_the_object_meta_one_sync_key() {
    let mut v = values("ometa");
    v[OBJECT_META_ONE_SYNC_KEY] = json!(true);
    assert!(parse_t(&file(v, ROLE)).expect("valid").object_meta_one_sync);
    let mut off = values("ometa-off");
    off[OBJECT_META_ONE_SYNC_KEY] = json!(false);
    assert!(
        !parse_t(&file(off, ROLE))
            .expect("valid")
            .object_meta_one_sync
    );
}

/// S6.28 step 2: `object_meta_head_in_group` is off when absent (metadata layout 3), and `true` turns it on (layout 4,
/// heads in their object group).
#[cfg(feature = "provider-cp-019")]
#[test]
fn the_head_in_group_key_is_off_by_default_and_true_turns_it_on() {
    let absent = parse_t(&file(values("head-absent"), ROLE)).expect("valid");
    assert!(!absent.object_meta_head_in_group);
    let mut on = values("head-on");
    on[OBJECT_META_HEAD_IN_GROUP_KEY] = json!(true);
    assert!(
        parse_t(&file(on, ROLE))
            .expect("valid")
            .object_meta_head_in_group
    );
}

/// S6.20 E3b-3: `one_sync_audit_reserve_events` defaults to 65,536 (256 × MAX_OUTBOX_READ), takes 1..=2^24, and
/// refuses 0 and 2^24 + 1 (never clamped). PRESERVE: a valid value reaches the validated config.
#[cfg(feature = "bed-config-source")]
#[test]
fn e3b3_the_audit_reserve_budget_defaults_and_is_bounded() {
    let absent = parse_t(&file(values("reserve-absent"), ROLE)).expect("valid");
    assert_eq!(absent.one_sync_audit_reserve_events, 65_536);
    for ok in [1u64, 10, MAX_AUDIT_RESERVE_EVENTS] {
        let mut v = values("reserve-ok");
        v[ONE_SYNC_AUDIT_RESERVE_KEY] = json!(ok);
        assert_eq!(
            parse_t(&file(v, ROLE))
                .expect("valid")
                .one_sync_audit_reserve_events,
            ok
        );
    }
    for bad in [0u64, MAX_AUDIT_RESERVE_EVENTS + 1] {
        let mut v = values("reserve-bad");
        v[ONE_SYNC_AUDIT_RESERVE_KEY] = json!(bad);
        assert!(
            matches!(
                refused(v),
                StorageConfigError::Field { key, .. } if key == ONE_SYNC_AUDIT_RESERVE_KEY
            ),
            "{bad}"
        );
    }
}

/// q76 default ON: values with no `object_meta_one_sync` key turn option (A) on; since q90 Q3 a multi-node bed keeps
/// one-sync under the cross-node window (never a refused start), and a single node needs no window. (A product start
/// keeps no window: its membership rule is `membership_product_tests`'.)
#[cfg(feature = "data-path")]
#[test]
fn q76_absent_key_is_on_and_a_multi_node_bed_keeps_one_sync_under_the_window() {
    let on = parse_t(&file(values("ometa-absent"), ROLE))
        .expect("valid")
        .object_meta_one_sync;
    assert!(on, "q76: absent is on");
    assert!(crate::exec::bench_ack::cluster_window(on, 2));
    assert!(!crate::exec::bench_ack::cluster_window(on, 1));
}

/// S1.23 P3b-2 S6, ALLOW: a product build (`default`, `generic`: `data-path` without the bed's file identity) takes
/// `object_meta_one_sync` beside `[identity.store]`, `[topology]` and the signed catalog, ON when absent (q76, as on the
/// bed) and off only for an explicit `false`; its multi-node and versioning fallbacks are the start's
/// (`bench_ack::catalog_fallback`), never a refused parse. The DENY half (a build without the data path refuses the key)
/// is `the_old_bench_object_meta_keys_are_unknown_keys_in_every_build`.
#[cfg(all(feature = "data-path", not(feature = "bed-file-identity")))]
#[test]
fn product_config_accepts_object_meta_one_sync_default_on() {
    let product = |tag: &str, one_sync: Option<bool>| {
        let mut v = with_catalog(tag, json!(3), "/var/lib/nv-stx/storage/catalog.floor");
        v["identity"] = json!({ "store": store_values() });
        v["topology"] = json!({ "site": "s1", "rack": "r1", "server": "storage-0" });
        if let Some(on) = one_sync {
            v[OBJECT_META_ONE_SYNC_KEY] = json!(on);
        }
        parse_t(&file(v, ROLE)).expect("a valid product config")
    };
    let absent = product("p-1sync-absent", None);
    assert!(absent.identity_store.is_some() && absent.catalog.is_some());
    assert!(absent.object_meta_one_sync, "q76: absent is on in product");
    assert!(product("p-1sync-on", Some(true)).object_meta_one_sync);
    assert!(!product("p-1sync-off", Some(false)).object_meta_one_sync);
}

fn with_catalog(tag: &str, min: Value, floor: &str) -> Value {
    let mut v = values(tag);
    v["metadata"]["catalog"] = json!("/etc/nv-stx/metadata-catalog.cbor");
    v["metadata"]["catalog_min_generation"] = min;
    v["metadata"]["catalog_floor"] = json!(floor);
    v
}

/// S1.23 P6 slice 2, ALLOW: every build takes the three catalog keys together; absent, there is no catalog.
#[test]
fn the_three_catalog_keys_load_together() {
    let c = parse_t(&file(
        with_catalog("cat", json!(3), "/var/lib/nv-stx/storage/catalog.floor"),
        ROLE,
    ))
    .expect("valid");
    assert_eq!(
        c.catalog,
        Some(CatalogConfig {
            path: PathBuf::from("/etc/nv-stx/metadata-catalog.cbor"),
            min_generation: std::num::NonZeroU64::new(3).expect("non-zero"),
            floor: PathBuf::from("/var/lib/nv-stx/storage/catalog.floor"),
        })
    );
    assert_eq!(
        parse_t(&file(values("no-cat"), ROLE))
            .expect("valid")
            .catalog,
        None
    );
}

/// S1.23 P6 slice 2, DENY: a partial set (each key alone and each pair), a minimum of 0 or a negative one, a relative
/// or dotted path, and a floor file equal to the catalog file are refused (exit 78); never defaulted.
#[test]
fn a_partial_or_bad_catalog_key_set_is_refused() {
    for drop in [
        &["catalog"][..],
        &["catalog_min_generation"],
        &["catalog_floor"],
        &["catalog", "catalog_min_generation"],
        &["catalog", "catalog_floor"],
        &["catalog_min_generation", "catalog_floor"],
    ] {
        let mut v = with_catalog("cat-part", json!(1), "/var/lib/nv-stx/catalog.floor");
        for k in drop {
            v["metadata"].as_object_mut().expect("metadata").remove(*k);
        }
        assert_eq!(
            refused(v),
            StorageConfigError::Field {
                key: CATALOG_KEY,
                rule: "metadata.catalog, metadata.catalog_min_generation and metadata.catalog_floor are set together or not at all",
            },
            "{drop:?}"
        );
    }
    assert_eq!(
        refused(with_catalog(
            "cat-0",
            json!(0),
            "/var/lib/nv-stx/catalog.floor"
        )),
        StorageConfigError::Field {
            key: CATALOG_MIN_GENERATION_KEY,
            rule: "must be at least 1",
        }
    );
    assert!(matches!(
        refused(with_catalog(
            "cat-neg",
            json!(-1),
            "/var/lib/nv-stx/catalog.floor"
        )),
        StorageConfigError::Effective(_)
    ));
    for bad in ["catalog.floor", "/var/lib/../catalog.floor"] {
        assert_eq!(
            refused(with_catalog("cat-rel", json!(1), bad)).rule(),
            "DEP_CONFIG_INVALID"
        );
    }
    assert_eq!(
        refused(with_catalog(
            "cat-same",
            json!(1),
            "/etc/nv-stx/metadata-catalog.cbor"
        )),
        StorageConfigError::Field {
            key: CATALOG_FLOOR_KEY,
            rule: "must not be the catalog file",
        }
    );
}

/// S1.23 P6 slice 2, DENY: a bed build refuses a catalog together with `[metadata] bed_source` (one stand-in source,
/// never merged). PRESERVE pair: either alone loads.
#[cfg(feature = "bed-config-source")]
#[test]
fn a_catalog_with_a_bed_source_is_refused() {
    let mut v = with_catalog("cat-bed", json!(1), "/var/lib/nv-stx/catalog.floor");
    v["metadata"]["bed_source"] = json!("/etc/nvstx-bed/bed-metadata-source.json");
    assert_eq!(
        refused(v),
        StorageConfigError::Field {
            key: CATALOG_KEY,
            rule: "must not be set with metadata.bed_source",
        }
    );
    assert!(
        parse_t(&file(
            with_catalog("cat-bed-ok", json!(1), "/var/lib/nv-stx/catalog.floor"),
            ROLE
        ))
        .is_ok()
    );
}

/// WP-D1-07 task 2 t2b: `[dev_worker]` (bed `dev-worker` builds). ALLOW: absolute paths and a 64-digit lower-case hex
/// digest; absent, no worker. DENY (exit 78): a relative exe or scratch, an upper-case or short digest, an unknown key,
/// and the table beside `[dev_gate]` (a process has one put.admit gate).
#[cfg(feature = "dev-worker")]
#[test]
fn the_dev_worker_table_is_checked_and_exclusive_with_the_dev_gate() {
    let d = "5a".repeat(32);
    let ok = json!({"exe": "/opt/w/worker", "scratch": "/var/tmp/w", "release_digest": d});
    let mut v = values("dw");
    v["dev_worker"] = ok.clone();
    let c = parse_t(&file(v, ROLE))
        .expect("valid")
        .dev_worker
        .expect("present");
    assert_eq!(
        (c.exe, c.scratch, c.release_digest),
        (
            PathBuf::from("/opt/w/worker"),
            PathBuf::from("/var/tmp/w"),
            [0x5A; 32]
        )
    );
    assert_eq!(c.slot, None, "no slot_uid: the local-development launch");
    assert!(!c.pre_publish, "absent pre_publish: no object.pre-publish");
    // S3.8 slice 3: `pre_publish = true` turns the worker's object.pre-publish on; a non-boolean is refused
    let mut v = values("dw-pp");
    v["dev_worker"] =
        json!({"exe": "/w", "scratch": "/s", "release_digest": d, "pre_publish": true});
    assert!(
        parse_t(&file(v, ROLE))
            .expect("valid")
            .dev_worker
            .expect("present")
            .pre_publish
    );
    let mut v = values("dw-pp-bad");
    v["dev_worker"] =
        json!({"exe": "/w", "scratch": "/s", "release_digest": d, "pre_publish": "yes"});
    assert!(parse_t(&file(v, ROLE)).is_err());
    // S3.8 slice 4: absent get_admit runs no get.admit, also beside pre_publish; `get_admit = true` turns it on; a
    // non-boolean is refused
    assert!(!c.get_admit, "absent get_admit: no get.admit");
    let mut v = values("dw-pp-only");
    v["dev_worker"] =
        json!({"exe": "/w", "scratch": "/s", "release_digest": d, "pre_publish": true});
    let pp = parse_t(&file(v, ROLE))
        .expect("valid")
        .dev_worker
        .expect("present");
    assert!(
        pp.pre_publish && !pp.get_admit,
        "pre_publish alone: no get.admit"
    );
    let mut v = values("dw-ga");
    v["dev_worker"] = json!({"exe": "/w", "scratch": "/s", "release_digest": d, "get_admit": true});
    let ga = parse_t(&file(v, ROLE))
        .expect("valid")
        .dev_worker
        .expect("present");
    assert!(
        ga.get_admit && !ga.pre_publish,
        "get_admit alone: no pre-publish"
    );
    for bad in [json!("yes"), json!(1)] {
        let mut v = values("dw-ga-bad");
        v["dev_worker"] =
            json!({"exe": "/w", "scratch": "/s", "release_digest": d, "get_admit": bad});
        assert!(parse_t(&file(v, ROLE)).is_err(), "get_admit = {bad}");
    }
    // t2b-2: ALLOW a slot uid at both ends of the range; DENY one outside it (root included)
    for uid in [1_000_000u32, 1_001_023] {
        let mut v = values("dw-slot");
        v["dev_worker"] =
            json!({"exe": "/w", "scratch": "/s", "release_digest": d, "slot_uid": uid});
        let c = parse_t(&file(v, ROLE))
            .expect("valid")
            .dev_worker
            .expect("present");
        assert_eq!(
            c.slot.map(nv_stx_config::worker_slots::SlotUid::get),
            Some(uid)
        );
    }
    for uid in [0u32, 999_999, 1_001_024] {
        let mut v = values("dw-slot-bad");
        v["dev_worker"] =
            json!({"exe": "/w", "scratch": "/s", "release_digest": d, "slot_uid": uid});
        assert!(
            matches!(refused(v), StorageConfigError::Field { key, .. } if key == DEV_WORKER_KEY),
            "slot_uid {uid} was accepted"
        );
    }
    assert!(
        parse_t(&file(values("dw-absent"), ROLE))
            .expect("valid")
            .dev_worker
            .is_none()
    );
    for bad in [
        json!({"exe": "w", "scratch": "/s", "release_digest": d}),
        json!({"exe": "/w", "scratch": "s", "release_digest": d}),
        json!({"exe": "/w", "scratch": "/s", "release_digest": "5A".repeat(32)}),
        json!({"exe": "/w", "scratch": "/s", "release_digest": "5a"}),
        json!({"exe": "/w", "scratch": "/s", "release_digest": d, "pid": 1}),
    ] {
        let mut v = values("dw-bad");
        v["dev_worker"] = bad.clone();
        assert!(parse_t(&file(v, ROLE)).is_err(), "{bad}");
    }
    let mut v = values("dw-both");
    v["dev_worker"] = ok;
    v["dev_gate"] = json!({"socket": "/run/dev.sock", "release_digest": d, "provider_uid": 1000});
    assert!(
        matches!(refused(v), StorageConfigError::Field { key, .. } if key == DEV_WORKER_KEY),
        "both gates were accepted"
    );
}

/// s39cp8 DENY half at the parser: every build without the bed resolver's gate (`dev-failpoints` and `dev-worker`:
/// the default, `generic`, and every bed build lacking either) refuses `[dev_resolver]` as an unknown key (exit 78).
/// PRESERVE: the same values without it load.
#[cfg(not(all(
    feature = "dev-failpoints",
    feature = "dev-worker",
    feature = "dev-gate",
    feature = "bed-config-source"
)))]
#[test]
fn s39cp8_dev_resolver_is_refused_outside_the_bed_resolver_build() {
    let mut v = values("no-dev-resolver");
    v["dev_resolver"] = json!({"releases": "/b/rel", "scratch": "/b/s"});
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
    assert!(parse_t(&file(values("no-dev-resolver-ok"), ROLE)).is_ok());
}

/// s39cp8: `[dev_resolver]` (bed builds with `dev-failpoints` and `dev-worker`). ALLOW: absolute paths and a grant of
/// supervised-worker capabilities parse, byte for byte; absent, none. DENY (exit 78): beside `[dev_gate]`, beside
/// `[dev_worker]`, the webhook egress (a local launch has none), a name no supervised worker implements, a name twice,
/// a relative path, an unknown key.
#[cfg(all(
    feature = "dev-failpoints",
    feature = "dev-worker",
    feature = "dev-gate",
    feature = "bed-config-source"
))]
#[test]
fn s39cp8_the_dev_resolver_table_is_checked_and_exclusive() {
    let ok = json!({"releases": "/b/rel", "scratch": "/b/s", "capabilities": ["derived.create", "source.read"]});
    let mut v = values("dr");
    v["dev_resolver"] = ok.clone();
    assert_eq!(
        parse_t(&file(v, ROLE)).expect("valid").dev_resolver,
        Some(DevResolverConfig {
            releases: PathBuf::from("/b/rel"),
            scratch: PathBuf::from("/b/s"),
            capabilities: vec!["derived.create".to_owned(), "source.read".to_owned()],
        })
    );
    assert!(
        parse_t(&file(values("dr-absent"), ROLE))
            .expect("valid")
            .dev_resolver
            .is_none()
    );
    let d = "5a".repeat(32);
    let dr_key = |v: Value| matches!(refused(v), StorageConfigError::Field { key, .. } if key == DEV_RESOLVER_KEY);
    let mut v = values("dr-gate");
    v["dev_resolver"] = ok.clone();
    v["dev_gate"] = json!({"socket": "/run/dev.sock", "release_digest": d, "provider_uid": 1000});
    assert!(dr_key(v), "accepted beside dev_gate");
    let mut v = values("dr-worker");
    v["dev_resolver"] = ok.clone();
    v["dev_worker"] = json!({"exe": "/w", "scratch": "/s", "release_digest": d});
    assert!(dr_key(v), "accepted beside dev_worker");
    for bad in [
        json!({"releases": "/b/rel", "scratch": "/b/s", "capabilities": ["egress:https-webhook-v1"]}),
        json!({"releases": "/b/rel", "scratch": "/b/s", "capabilities": ["metadata.read"]}),
        json!({"releases": "/b/rel", "scratch": "/b/s", "capabilities": ["source.read", "source.read"]}),
        json!({"releases": "b/rel", "scratch": "/b/s"}),
        json!({"releases": "/b/rel", "scratch": "s"}),
    ] {
        let mut v = values("dr-bad");
        v["dev_resolver"] = bad.clone();
        assert!(dr_key(v), "{bad}");
    }
    let mut v = values("dr-unknown");
    v["dev_resolver"] = json!({"releases": "/b/rel", "scratch": "/b/s", "uid": 0});
    assert!(parse_t(&file(v, ROLE)).is_err());
}

/// S3.2 output methods, `[dev_worker] output_grant` (authz: the destination grant a job worker's outputs publish
/// under). ALLOW: a 32-hex ID names the DestinationGrant, byte for byte; absent names none (the worker's output calls
/// answer `EXT_UNSUPPORTED`). DENY (exit 78): an ID that is short, long, upper-case, not hex or all zero refuses the
/// whole config at `dev_worker.output_grant`, as `[dev_gate] output_grant` does (the same validation).
#[cfg(feature = "dev-worker")]
#[test]
fn dev_worker_output_grant_is_one_grant_id_or_nothing() {
    let d = "5a".repeat(32);
    let id = "000000000000000000000000000000d8";
    let mut v = values("dw-grant");
    v["dev_worker"] = json!({"exe": "/w", "scratch": "/s", "release_digest": d, "committed": true,
        "output_grant": id});
    let c = parse_t(&file(v, ROLE))
        .expect("valid")
        .dev_worker
        .expect("present");
    let mut want = [0u8; 16];
    want[15] = 0xd8;
    assert_eq!(c.output_grant.map(|g| *g.as_bytes()), Some(want));
    let mut v = values("dw-no-grant");
    v["dev_worker"] = json!({"exe": "/w", "scratch": "/s", "release_digest": d, "committed": true});
    assert_eq!(
        parse_t(&file(v, ROLE))
            .expect("valid")
            .dev_worker
            .expect("present")
            .output_grant,
        None
    );
    for bad in [
        id[1..].to_owned(),
        format!("{id}00"),
        id.to_uppercase(),
        "zz".repeat(16),
        "0".repeat(32),
    ] {
        let mut v = values("dw-grant-bad");
        v["dev_worker"] = json!({"exe": "/w", "scratch": "/s", "release_digest": d,
            "output_grant": bad});
        assert!(
            matches!(refused(v), StorageConfigError::Field { key, .. } if key == DEV_WORKER_OUTPUT_GRANT_KEY),
            "{bad} was accepted"
        );
    }
}

/// S4.23 piece B: `[dev_worker]`'s grant and webhook destinations. ALLOW: capabilities a supervised worker implements,
/// with a slot or (S3.9) without one, and destinations with absolute paths, an `ns_` namespace and trust anchors;
/// absent, no grant and no destination. DENY (exit 78): a capability the worker does not implement, the webhook
/// egress without a slot, a destination without trust anchors, a relative key file, a namespace that is not an `ns_`
/// ID, two destinations of one name, an unknown destination key.
#[cfg(feature = "dev-worker")]
#[test]
fn s423_the_dev_worker_grant_and_webhook_destinations_are_checked() {
    let d = "5a".repeat(32);
    let ns = "ns_00000000000000000000000002";
    let dest = |name: &str, key_file: &str, namespace: &str| json!({"name": name, "url": "https://hooks.example.com/in", "key_file": key_file, "namespace": namespace});
    let worker = |extra: serde_json::Value| {
        let mut w =
            json!({"exe": "/w", "scratch": "/s", "release_digest": d, "slot_uid": 1_000_000u32});
        for (k, v) in extra.as_object().unwrap() {
            w[k] = v.clone();
        }
        w
    };
    let mut v = values("dw-grant");
    v["dev_worker"] = worker(json!({
        "capabilities": ["log.emit", "metric.emit", "egress:https-webhook-v1"],
        "webhook_trust_anchors": "/etc/nv-stx/anchors.pem",
        "webhook_destination": [dest("ops-hook", "/etc/nv-stx/ops.key", ns)],
    }));
    let c = parse_t(&file(v, ROLE))
        .expect("valid")
        .dev_worker
        .expect("present");
    assert_eq!(c.capabilities.len(), 3);
    let h = c.webhooks.expect("destinations");
    assert_eq!(h.trust_anchors, PathBuf::from("/etc/nv-stx/anchors.pem"));
    assert_eq!(h.destinations.len(), 1);
    assert_eq!(h.destinations[0].name, "ops-hook");
    assert_eq!(
        h.destinations[0].key_file,
        PathBuf::from("/etc/nv-stx/ops.key")
    );
    assert_eq!(
        h.destinations[0].namespace,
        *nv_stx_types::id::NamespaceId::parse_text(ns)
            .unwrap()
            .as_bytes()
    );
    // the URL never reaches Debug
    assert!(!format!("{:?}", h.destinations[0]).contains("hooks.example.com"));
    // absent: no grant, no destination
    let mut v = values("dw-nogrant");
    v["dev_worker"] = worker(json!({}));
    let c = parse_t(&file(v, ROLE))
        .expect("valid")
        .dev_worker
        .expect("present");
    assert!(c.capabilities.is_empty() && c.webhooks.is_none());
    let anchors = json!("/etc/nv-stx/anchors.pem");
    for bad in [
        json!({"capabilities": ["metadata.read"]}),
        json!({"capabilities": ["egress:s3-replica-v1"]}),
        json!({"webhook_destination": [dest("a", "/k", ns)]}),
        json!({"webhook_trust_anchors": anchors, "webhook_destination": [dest("a", "k", ns)]}),
        json!({"webhook_trust_anchors": "anchors.pem", "webhook_destination": [dest("a", "/k", ns)]}),
        json!({"webhook_trust_anchors": anchors, "webhook_destination": [dest("a", "/k", "tn_00000000000000000000000002")]}),
        json!({"webhook_trust_anchors": anchors, "webhook_destination": [dest("a", "/k", ns), dest("a", "/k2", ns)]}),
    ] {
        let mut v = values("dw-grant-bad");
        v["dev_worker"] = worker(bad.clone());
        assert!(
            matches!(refused(v), StorageConfigError::Field { key, .. } if key == DEV_WORKER_KEY),
            "{bad} was accepted"
        );
    }
    // S3.9: a grant without a slot is the local launch's, which applies it too (derived.create among them); (S3.8)
    // `state.private` too, but the webhook egress is the worker unit route's only
    let mut v = values("dw-grant-noslot");
    v["dev_worker"] = json!({"exe": "/w", "scratch": "/s", "release_digest": d, "capabilities": ["log.emit", "derived.create", "state.private"]});
    let c = parse_t(&file(v, ROLE))
        .expect("valid")
        .dev_worker
        .expect("present");
    assert_eq!(
        c.capabilities,
        ["log.emit", "derived.create", "state.private"]
    );
    let mut v = values("dw-grant-noslot-egress");
    v["dev_worker"] = json!({"exe": "/w", "scratch": "/s", "release_digest": d, "capabilities": ["egress:https-webhook-v1"]});
    assert!(matches!(refused(v), StorageConfigError::Field { key, .. } if key == DEV_WORKER_KEY));
    // an unknown destination key refuses the file
    let mut v = values("dw-grant-unknown");
    let mut extra = dest("a", "/k", ns);
    extra["token"] = json!("x");
    v["dev_worker"] =
        worker(json!({"webhook_trust_anchors": anchors, "webhook_destination": [extra]}));
    assert!(parse_t(&file(v, ROLE)).is_err());
}

/// S4.23 task 5 slice 1c: a product start's `[webhook_egress]`. ALLOW: destinations with absolute paths, an `ns_`
/// namespace and trust anchors, read as `[dev_worker]`'s are; absent or empty, none. DENY (exit 78, keyed to the table):
/// a destination without trust anchors, a relative key file, a namespace that is not an `ns_` ID, two destinations of one
/// name; an unknown key refuses the file.
#[cfg(feature = "data-path")]
#[test]
fn s423_the_product_webhook_egress_table_is_checked() {
    let ns = "ns_00000000000000000000000002";
    let dest = |name: &str, key_file: &str, namespace: &str| json!({"name": name, "url": "https://hooks.example.com/in", "key_file": key_file, "namespace": namespace});
    let anchors = json!("/etc/nv-stx/anchors.pem");
    let mut v = values("we-ok");
    v["webhook_egress"] = json!({
        "webhook_trust_anchors": anchors,
        "webhook_destination": [dest("ops-hook", "/etc/nv-stx/ops.key", ns)],
    });
    let h = parse_t(&file(v, ROLE))
        .expect("valid")
        .webhook_egress
        .expect("destinations");
    assert_eq!(h.trust_anchors, PathBuf::from("/etc/nv-stx/anchors.pem"));
    assert_eq!(h.destinations.len(), 1);
    assert_eq!(h.destinations[0].name, "ops-hook");
    assert_eq!(
        h.destinations[0].namespace,
        *nv_stx_types::id::NamespaceId::parse_text(ns)
            .unwrap()
            .as_bytes()
    );
    for absent in [None, Some(json!({}))] {
        let mut v = values("we-none");
        if let Some(t) = absent {
            v["webhook_egress"] = t;
        }
        assert!(
            parse_t(&file(v, ROLE))
                .expect("valid")
                .webhook_egress
                .is_none()
        );
    }
    for bad in [
        json!({"webhook_destination": [dest("a", "/k", ns)]}),
        json!({"webhook_trust_anchors": anchors, "webhook_destination": [dest("a", "k", ns)]}),
        json!({"webhook_trust_anchors": "anchors.pem", "webhook_destination": [dest("a", "/k", ns)]}),
        json!({"webhook_trust_anchors": anchors, "webhook_destination": [dest("a", "/k", "tn_00000000000000000000000002")]}),
        json!({"webhook_trust_anchors": anchors, "webhook_destination": [dest("a", "/k", ns), dest("a", "/k2", ns)]}),
    ] {
        let mut v = values("we-bad");
        v["webhook_egress"] = bad.clone();
        assert!(
            matches!(refused(v), StorageConfigError::Field { key, .. } if key == WEBHOOK_EGRESS_KEY),
            "{bad} was accepted"
        );
    }
    let mut v = values("we-unknown");
    v["webhook_egress"] = json!({"webhook_trust_anchors": anchors, "capabilities": ["log.emit"]});
    assert!(parse_t(&file(v, ROLE)).is_err());
}

/// WP-D2-05 slice D, `[dev_gate] output_grant`. ALLOW: a 32-hex ID names the DestinationGrant, byte for byte. DENY:
/// absent names none (no default: every output refused), and an ID that is short, upper-case or all zero refuses the
/// whole config (exit 78).
#[cfg(feature = "dev-gate")]
#[test]
fn dev_gate_output_grant_is_one_grant_id_or_nothing() {
    let gate = |grant: Option<&str>| DevGateValues {
        socket: "/run/x.sock".into(),
        release_digest: "ab".repeat(32),
        provider_uid: 1000,
        pre_publish: false,
        buckets: None,
        get_admit: false,
        put_inspect: false,
        part_ready: false,
        optional: Vec::new(),
        binding_generation: None,
        receipt_reuse_ms: None,
        output_grant: grant.map(str::to_owned),
        lineage: false,
        owner_principal: None,
        descriptor: None,
    };
    // (S2.7 task 3 slice 2) the descriptor path: absent is configless, absolute is kept, relative is refused
    assert_eq!(
        super::dev_gate_descriptor(Some(&gate(None))).ok(),
        Some(None)
    );
    let at = |p: &str| DevGateValues {
        descriptor: Some(p.to_owned()),
        ..gate(None)
    };
    assert_eq!(
        super::dev_gate_descriptor(Some(&at("/srv/descriptor.json"))).ok(),
        Some(Some(std::path::PathBuf::from("/srv/descriptor.json")))
    );
    assert!(super::dev_gate_descriptor(Some(&at("descriptor.json"))).is_err());
    let id = "000000000000000000000000000000d8";
    let g = super::output_grant(Some(&gate(Some(id))))
        .expect("valid")
        .expect("named");
    let mut want = [0u8; 16];
    want[15] = 0xd8;
    assert_eq!(*g.as_bytes(), want);
    assert!(
        super::output_grant(Some(&gate(None)))
            .expect("valid")
            .is_none()
    );
    assert!(super::output_grant(None).expect("valid").is_none());
    for bad in [
        &id[1..],
        "000000000000000000000000000000D8",
        "00000000000000000000000000000000",
    ] {
        assert!(
            super::output_grant(Some(&gate(Some(bad)))).is_err(),
            "{bad}"
        );
    }
}

/// S3.5 slice 3b-ii, `[dev_gate] lineage`: OFF when absent (no lineage is written), on only for an explicit `true`; a
/// value that is not a bool refuses the table.
#[cfg(feature = "dev-gate")]
#[test]
fn dev_gate_lineage_is_off_when_absent_and_on_only_when_true() {
    let values = |lineage: Option<Value>| -> Result<DevGateValues, serde_json::Error> {
        let mut v = json!({
            "socket": "/run/g.sock",
            "release_digest": "ab".repeat(32),
            "provider_uid": 1000,
        });
        if let Some(l) = lineage {
            v["lineage"] = l;
        }
        serde_json::from_value(v)
    };
    assert!(!values(None).unwrap().lineage, "off by default");
    assert!(!values(Some(json!(false))).unwrap().lineage);
    assert!(values(Some(json!(true))).unwrap().lineage);
    assert!(values(Some(json!("true"))).is_err(), "a string is no bool");
}

/// S3.5 slice 4 (XO pre-key item 5), `[dev_gate] owner_principal`. DENY: with `lineage = true`, an absent owner, and
/// one that is short, upper-case or all zero, each refuses the table (exit 78), so no binding writes lineage without
/// an owner. ALLOW: a 32-hex PrincipalId with lineage on is the owner, byte for byte; with lineage off there is no
/// lineage and so no owner, whatever the key says.
#[cfg(feature = "dev-gate")]
#[test]
fn s35_dev_gate_lineage_requires_an_owner_principal() {
    let values = |lineage: bool, owner: Option<&str>| -> DevGateValues {
        let mut v = json!({
            "socket": "/run/g.sock",
            "release_digest": "ab".repeat(32),
            "provider_uid": 1000,
            "lineage": lineage,
        });
        if let Some(o) = owner {
            v["owner_principal"] = json!(o);
        }
        serde_json::from_value(v).unwrap()
    };
    let id = "000000000000000000000000000000e1";
    let owner = super::lineage_owner(Some(&values(true, Some(id))))
        .expect("valid")
        .expect("lineage on names its owner");
    let mut want = [0u8; 16];
    want[15] = 0xe1;
    assert_eq!(*owner.as_bytes(), want);
    for bad in [
        None,
        Some(&id[1..]),
        Some("000000000000000000000000000000E1"),
        Some("00000000000000000000000000000000"),
    ] {
        let e = super::lineage_owner(Some(&values(true, bad))).unwrap_err();
        assert!(
            matches!(&e, StorageConfigError::Field { key, .. } if *key == super::OWNER_PRINCIPAL_KEY),
            "{bad:?}: {e:?}"
        );
    }
    assert!(
        super::lineage_owner(Some(&values(false, Some(id))))
            .unwrap()
            .is_none()
    );
    assert!(
        super::lineage_owner(Some(&values(false, None)))
            .unwrap()
            .is_none()
    );
    assert!(super::lineage_owner(None).unwrap().is_none());
}

/// WP-D2-03 task 5: `[dev_gate] optional` names only the bed's gates, each at most once (DENY); a valid list, and no
/// list at all (every gate required), are accepted (ALLOW).
#[cfg(feature = "dev-gate")]
#[test]
fn dev_gate_optional_names_only_known_gates_once() {
    let values = |optional: Value| -> DevGateValues {
        serde_json::from_value(json!({
            "socket": "/run/g.sock",
            "release_digest": "ab".repeat(32),
            "provider_uid": 1000,
            "optional": optional,
        }))
        .unwrap()
    };
    assert_eq!(
        optional_gates(Some(&values(json!(["get.admit", "put.inspect"])))).unwrap(),
        vec!["get.admit", "put.inspect"]
    );
    assert!(optional_gates(Some(&values(json!([])))).unwrap().is_empty());
    assert!(optional_gates(None).unwrap().is_empty());
    for bad in [
        json!(["object.committed"]),
        json!(["put.admitx"]),
        json!(["get.admit", "get.admit"]),
    ] {
        assert!(optional_gates(Some(&values(bad.clone()))).is_err(), "{bad}");
    }
}

/// q193 (b) (operator ruling, option (b)): `object_meta_group_delete` is a product key (every data-path build), OFF when
/// absent and on only for an explicit `true`; it leaves the group publication key alone.
#[cfg(feature = "data-path")]
#[test]
fn group_delete_key_is_off_when_absent_and_on_only_when_true() {
    let absent = parse_t(&file(values("delgroup-absent"), ROLE)).expect("valid");
    assert!(!absent.object_meta_group_delete, "off by default");
    let mut on = values("delgroup-on");
    on[OBJECT_META_GROUP_DELETE_KEY] = json!(true);
    let on = parse_t(&file(on, ROLE)).expect("valid");
    assert!(on.object_meta_group_delete);
    assert!(!on.object_meta_group_publication, "the PUT key unchanged");
    let mut off = values("delgroup-off");
    off[OBJECT_META_GROUP_DELETE_KEY] = json!(false);
    assert!(
        !parse_t(&file(off, ROLE))
            .expect("valid")
            .object_meta_group_delete
    );
}

/// S6.28 L1 (XO, 12 November 2026): `object_meta_group_publication` is a product key (every data-path build, the
/// shipped build included), OFF when absent and on only for an explicit `true`.
#[cfg(feature = "data-path")]
#[test]
fn group_publication_key_is_off_when_absent_and_on_only_when_true() {
    let absent = parse_t(&file(values("group-absent"), ROLE)).expect("valid");
    assert!(!absent.object_meta_group_publication, "off by default");
    assert!(absent.object_meta_one_sync, "one-sync itself unchanged");
    let mut on = values("group-on");
    on[OBJECT_META_GROUP_PUBLICATION_KEY] = json!(true);
    assert!(
        parse_t(&file(on, ROLE))
            .expect("valid")
            .object_meta_group_publication
    );
    let mut off = values("group-off");
    off[OBJECT_META_GROUP_PUBLICATION_KEY] = json!(false);
    assert!(
        !parse_t(&file(off, ROLE))
            .expect("valid")
            .object_meta_group_publication
    );
}

/// q79 slice 4 (the default flip, after lane nv-stx's two conditions on #2180): `object_meta_one_sync_multi_record` is a
/// product key, ON when absent and off only for an explicit `false`; one-sync itself is unchanged.
#[cfg(feature = "data-path")]
#[test]
fn multi_record_one_sync_key_is_on_when_absent_and_off_only_when_false() {
    let absent = parse_t(&file(values("multi-absent"), ROLE)).expect("valid");
    assert!(absent.object_meta_one_sync_multi_record, "on by default");
    assert!(absent.object_meta_one_sync, "one-sync itself unchanged");
    for (tag, v) in [("multi-on", true), ("multi-off", false)] {
        let mut x = values(tag);
        x[OBJECT_META_ONE_SYNC_MULTI_RECORD_KEY] = json!(v);
        assert_eq!(
            parse_t(&file(x, ROLE))
                .expect("valid")
                .object_meta_one_sync_multi_record,
            v
        );
    }
}

/// q79 C10 (design note 2): `object_meta_one_sync_chained` is ON when absent and off only for an explicit `false`.
#[cfg(feature = "data-path")]
#[test]
fn c10_chained_one_sync_key_is_on_when_absent() {
    let absent = parse_t(&file(values("chained-absent"), ROLE)).expect("valid");
    assert!(absent.object_meta_one_sync_chained, "on by default");
    assert!(
        absent.object_meta_one_sync_multi_record,
        "multi-record unchanged"
    );
    for (tag, v) in [("chained-on", true), ("chained-off", false)] {
        let mut x = values(tag);
        x[OBJECT_META_ONE_SYNC_CHAINED_KEY] = json!(v);
        assert_eq!(
            parse_t(&file(x, ROLE))
                .expect("valid")
                .object_meta_one_sync_chained,
            v
        );
    }
}

/// S6.21 gap 3d' (SEAM-05 owner ruling of lane nv-stx): `object_meta_one_sync_multipart_parts` is a product key, OFF
/// when absent and on only for an explicit `true`; one-sync, multi-record and chained one-sync keep their defaults.
/// DENY: a value that is not a boolean refuses the start. (A build without the data path refuses it as an unknown key:
/// `the_old_bench_object_meta_keys_are_unknown_keys_in_every_build`.)
#[cfg(feature = "data-path")]
#[test]
fn s621_3d_multipart_parts_key_is_off_when_absent_and_on_only_when_true() {
    let absent = parse_t(&file(values("parts-absent"), ROLE)).expect("valid");
    assert!(
        !absent.object_meta_one_sync_multipart_parts,
        "off by default"
    );
    assert!(absent.object_meta_one_sync, "one-sync unchanged");
    assert!(
        absent.object_meta_one_sync_multi_record,
        "multi-record unchanged"
    );
    assert!(absent.object_meta_one_sync_chained, "chained unchanged");
    for (tag, v) in [("parts-on", true), ("parts-off", false)] {
        let mut x = values(tag);
        x[OBJECT_META_ONE_SYNC_MULTIPART_PARTS_KEY] = json!(v);
        assert_eq!(
            parse_t(&file(x, ROLE))
                .expect("valid")
                .object_meta_one_sync_multipart_parts,
            v
        );
    }
    let mut x = values("parts-bad");
    x[OBJECT_META_ONE_SYNC_MULTIPART_PARTS_KEY] = json!("yes");
    assert!(parse_t(&file(x, ROLE)).is_err(), "not a boolean");
}

/// S6.21 gap 3e (SEAM-05 owner condition 1): `object_meta_one_sync_conditional` is a product key, OFF when absent and
/// on only for an explicit `true`; the other one-sync keys keep their defaults. DENY: a value that is not a boolean
/// refuses the start. (A build without the data path refuses it as an unknown key:
/// `the_old_bench_object_meta_keys_are_unknown_keys_in_every_build`.)
#[cfg(feature = "data-path")]
#[test]
fn s621_3e_conditional_key_is_off_when_absent_and_on_only_when_true() {
    let absent = parse_t(&file(values("cond-absent"), ROLE)).expect("valid");
    assert!(!absent.object_meta_one_sync_conditional, "off by default");
    assert!(absent.object_meta_one_sync, "one-sync unchanged");
    assert!(
        !absent.object_meta_one_sync_multipart_parts,
        "multipart parts unchanged"
    );
    for (tag, v) in [("cond-on", true), ("cond-off", false)] {
        let mut x = values(tag);
        x[OBJECT_META_ONE_SYNC_CONDITIONAL_KEY] = json!(v);
        assert_eq!(
            parse_t(&file(x, ROLE))
                .expect("valid")
                .object_meta_one_sync_conditional,
            v
        );
    }
    let mut x = values("cond-bad");
    x[OBJECT_META_ONE_SYNC_CONDITIONAL_KEY] = json!("yes");
    assert!(parse_t(&file(x, ROLE)).is_err(), "not a boolean");
}

/// S4.12 slice 1: `ec_layout` is OFF when absent. ALLOW: "4+2" with six pool roots and `drive_writers = true` loads as
/// k 4, m 2. DENY (exit 78, never clamped): a malformed value, k or m of 0, k + m over 16, `drive_writers` off, fewer
/// pool roots than k + m.
#[cfg(feature = "data-path")]
#[test]
fn s412_ec_layout_is_off_by_default_and_checked_against_the_pools() {
    let d = parse_t(&file(values("ec-default"), ROLE)).expect("the default config starts");
    assert!(d.ec_layout.is_none(), "ec_layout must default off");
    let six = json!((0..6).map(|i| format!("/srv/p{i}")).collect::<Vec<_>>());
    let mut v = values("ec-on");
    v["pools"] = six.clone();
    v[DRIVE_WRITERS_KEY] = json!(true);
    v[crate::ec::EC_LAYOUT_KEY] = json!("4+2");
    let c = parse_t(&file(v, ROLE)).expect("ec_layout 4+2 loads");
    assert_eq!(c.ec_layout, Some(crate::ec::EcLayout { k: 4, m: 2 }));
    for (i, (layout, writers, pools, rule)) in [
        ("4-2", true, six.clone(), "\"k+m\""),
        ("0+2", true, six.clone(), "k must be at least 1"),
        ("4+0", true, six.clone(), "m must be at least 1"),
        ("15+2", true, six.clone(), "at most 16"),
        ("4+2", false, six.clone(), "drive_writers = true"),
        ("4+2", true, json!(["/srv/p0", "/srv/p1"]), "pool roots"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut v = values(&format!("ec-deny-{i}"));
        v["pools"] = pools;
        v[DRIVE_WRITERS_KEY] = json!(writers);
        v[crate::ec::EC_LAYOUT_KEY] = json!(layout);
        match refused(v) {
            StorageConfigError::Field { key, rule: r } => {
                assert_eq!(key, crate::ec::EC_LAYOUT_KEY, "case {i}");
                assert!(r.contains(rule), "case {i}: {r}");
            }
            other => panic!("case {i}: {other:?}"),
        }
    }
}

/// S4.32 S4e-3 (SEAM-04 owner ruling OD-PF-14 (b), 21 November 2026): `[ec_provider]` no longer needs `ec_layout`.
/// - ALLOW: `[ec_provider]` alone loads (formerly exit 78) with `ec_layout` off: the read/repair-only decoder, writes
///   copies ([`crate::ec::read_coder_at_start`]); with `ec_layout` it loads as before.
/// - DENY: a malformed `[ec_provider]` without `ec_layout` is still refused (exit 78), never ignored.
/// - PRESERVE: the default configuration names neither key, so no library is named or loaded.
#[cfg(feature = "data-path")]
#[test]
fn s432_s4e3_ec_provider_without_ec_layout_is_the_read_only_decoder() {
    let d = parse_t(&file(values("s4e3-default"), ROLE)).expect("the default config starts");
    assert!(d.ec_layout.is_none() && d.ec_provider.is_none());
    let lib = "/opt/nv-stx/lib/libnv_stx_cp_012_ec.so";
    let mut v = values("s4e3-read");
    v[crate::ec::EC_PROVIDER_KEY] = json!({ "library": lib, "sha256": "5a".repeat(32) });
    let c = parse_t(&file(v, ROLE)).expect("[ec_provider] without ec_layout loads");
    assert!(c.ec_layout.is_none(), "writes stay copies");
    assert_eq!(
        c.ec_provider,
        Some(crate::ec::EcProviderConfig {
            library: std::path::PathBuf::from(lib),
            sha256: [0x5A; 32],
        })
    );
    let mut v = values("s4e3-both");
    v["pools"] = json!((0..6).map(|i| format!("/srv/p{i}")).collect::<Vec<_>>());
    v[DRIVE_WRITERS_KEY] = json!(true);
    v[crate::ec::EC_LAYOUT_KEY] = json!("4+2");
    v[crate::ec::EC_PROVIDER_KEY] = json!({ "library": lib, "sha256": "5a".repeat(32) });
    let c = parse_t(&file(v, ROLE)).expect("ec_layout with [ec_provider] loads");
    assert_eq!(c.ec_layout, Some(crate::ec::EcLayout { k: 4, m: 2 }));
    assert!(c.ec_provider.is_some());
    for (i, (library, sha)) in [
        ("libnv_stx_cp_012_ec.so", "5a".repeat(32)),
        (lib, "5A".repeat(32)),
        (lib, "5a".repeat(31)),
    ]
    .into_iter()
    .enumerate()
    {
        let mut v = values(&format!("s4e3-deny-{i}"));
        v[crate::ec::EC_PROVIDER_KEY] = json!({ "library": library, "sha256": sha });
        match refused(v) {
            StorageConfigError::Field { key, .. } => {
                assert_eq!(key, crate::ec::EC_PROVIDER_KEY, "case {i}");
            }
            other => panic!("case {i}: {other:?}"),
        }
    }
}

/// S5.6-3a slice 1a, ALLOW: `[net]` with the declared compat profile gives the TCP `storage.rpc` listener (the
/// registry port unless overridden); a config without `[net]` has none, as before (PRESERVE).
#[test]
fn net_with_the_declared_profile_gives_the_storage_rpc_listener() {
    let none = parse_t(&file(values("tcp-none"), ROLE)).expect("valid");
    assert_eq!(none.rpc_tcp, None);
    assert!(!none.compat_profile);
    let mut v = values("tcp-ok");
    v["net"] = json!({ "control": { "interface": "eth1", "address": "10.0.0.5" } });
    v["transport"] = json!({ "fallback_profile": "compat-only" });
    let c = parse_t(&file(v.clone(), ROLE)).expect("valid");
    let t = c.rpc_tcp.expect("the listener");
    assert_eq!(t.interface.as_str(), "eth1");
    assert_eq!(
        t.address,
        "10.0.0.5".parse::<std::net::IpAddr>().expect("ip")
    );
    assert_eq!(t.port, None);
    assert!(c.compat_profile);
    v["net"]["listeners"] = json!({ "storage_rpc": { "port": 17450 } });
    let c = parse_t(&file(v, ROLE)).expect("valid");
    assert_eq!(c.rpc_tcp.expect("listener").port, Some(17450));
}

/// S5.6-3a slice 1a, DENY (XO ruling Q1, SEAM-08 `transport.fallback_profile`): `[net]` without the declared profile,
/// another profile name, port 0, port 7451 (`storage.xfer.compat`), a host name or wildcard text for the address, and
/// an unknown key are each refused (exit 78).
#[test]
fn net_is_refused_without_the_profile_or_with_a_bad_address_or_port() {
    let net = json!({ "control": { "interface": "eth1", "address": "10.0.0.5" } });
    let cases: Vec<(Value, Option<Value>, &str)> = vec![
        (net.clone(), None, FALLBACK_PROFILE_KEY),
        (
            net.clone(),
            Some(json!({ "fallback_profile": "generic" })),
            FALLBACK_PROFILE_KEY,
        ),
        (
            json!({ "control": { "interface": "eth1", "address": "10.0.0.5" },
                    "listeners": { "storage_rpc": { "port": 0 } } }),
            Some(json!({ "fallback_profile": "compat-only" })),
            "net.listeners.storage_rpc.port",
        ),
        (
            json!({ "control": { "interface": "eth1", "address": "10.0.0.5" },
                    "listeners": { "storage_rpc": { "port": 7451 } } }),
            Some(json!({ "fallback_profile": "compat-only" })),
            "net.listeners.storage_rpc.port",
        ),
        (
            json!({ "control": { "interface": "eth1", "address": "storage-1.example" } }),
            Some(json!({ "fallback_profile": "compat-only" })),
            "net.control.address",
        ),
        (
            json!({ "control": { "interface": "eth1", "address": "*" } }),
            Some(json!({ "fallback_profile": "compat-only" })),
            "net.control.address",
        ),
    ];
    for (i, (n, t, want)) in cases.into_iter().enumerate() {
        let mut v = values(&format!("tcp-deny-{i}"));
        v["net"] = n;
        if let Some(t) = t {
            v["transport"] = t;
        }
        match refused(v) {
            StorageConfigError::Field { key, .. } => assert_eq!(key, want, "case {i}"),
            other => panic!("case {i}: {other:?}"),
        }
    }
    let mut v = values("tcp-deny-unknown");
    v["net"] = json!({ "control": { "interface": "eth1", "address": "10.0.0.5", "pin": "x" } });
    v["transport"] = json!({ "fallback_profile": "compat-only" });
    assert!(matches!(refused(v), StorageConfigError::Effective(_)));
}

/// A §3.12 identity URI with `role` for the `[kms]` tests.
#[cfg(feature = "data-path")]
fn kms_uri(role: &str) -> String {
    format!(
        "nvstx://dev-bed/{}/node/{}/role/{role}",
        nv_stx_types::id::ClusterId::from_bytes([0x11; 16])
            .expect("cluster")
            .to_text(),
        nv_stx_types::id::NodeId::from_bytes([0x22; 16])
            .expect("node")
            .to_text()
    )
}

/// A complete `[kms]` table.
#[cfg(feature = "data-path")]
fn kms_table() -> Value {
    json!({
        "socket": "/run/nv-stx/kms/local.sock",
        "pinned_root": "/etc/nvstx-bed/kms-root.pem",
        "expected_kms_uri": kms_uri("kms"),
        "io_timeout_ms": 5000,
        "call_deadline_ms": 2000
    })
}

/// WP-M0-20 task 4c, `[kms]` (keys: SEAM-15 §3.9). ALLOW: absent is `None` (the provider stays `Absent`, as before);
/// all five keys load as written. DENY (exit 78): every partial table (each key left out in turn, and an empty
/// table), a relative or `..` path, a URI outside the §3.12 grammar or naming another role or a qualifier, a timeout or
/// deadline of 0 or over 60000, and an unknown key.
#[cfg(feature = "data-path")]
#[test]
fn kms_table_is_all_or_none_and_refuses_malformed_values() {
    let none = parse_t(&file(values("kms-none"), ROLE)).expect("no [kms] starts");
    assert_eq!(none.kms, None);
    let mut v = values("kms-ok");
    v[KMS_KEY] = kms_table();
    let c = parse_t(&file(v, ROLE)).expect("a complete [kms] loads");
    assert_eq!(
        c.kms,
        Some(KmsConfig {
            socket: PathBuf::from("/run/nv-stx/kms/local.sock"),
            pinned_root: PathBuf::from("/etc/nvstx-bed/kms-root.pem"),
            expected_kms_uri: kms_uri("kms"),
            io_timeout: std::time::Duration::from_millis(5000),
            call_deadline_ms: 2000,
        })
    );
    // partial: each key left out in turn, then the empty table
    let keys = [
        "socket",
        "pinned_root",
        "expected_kms_uri",
        "io_timeout_ms",
        "call_deadline_ms",
    ];
    let mut partial: Vec<Value> = keys
        .iter()
        .map(|k| {
            let mut t = kms_table();
            t.as_object_mut().expect("table").remove(*k);
            t
        })
        .collect();
    partial.push(json!({}));
    for (i, t) in partial.into_iter().enumerate() {
        let mut v = values(&format!("kms-partial-{i}"));
        v[KMS_KEY] = t;
        match refused(v) {
            StorageConfigError::Field { key, rule } => {
                assert_eq!(key, KMS_KEY, "partial case {i}");
                assert!(rule.contains("set together"), "partial case {i}: {rule}");
            }
            other => panic!("partial case {i}: {other:?}"),
        }
    }
    // malformed values, each refused under its own key
    for (i, (k, value, refused_key)) in [
        ("socket", json!("run/kms/local.sock"), "kms.socket"),
        ("socket", json!("/run/nv-stx/../kms.sock"), "kms.socket"),
        ("pinned_root", json!("kms-root.pem"), "kms.pinned_root"),
        (
            "pinned_root",
            json!("/etc/./kms-root.pem"),
            "kms.pinned_root",
        ),
        (
            "expected_kms_uri",
            json!("https://kms.local"),
            "kms.expected_kms_uri",
        ),
        (
            "expected_kms_uri",
            json!(kms_uri("storage")),
            "kms.expected_kms_uri",
        ),
        (
            "expected_kms_uri",
            json!(format!("{}/q/x1", kms_uri("kms"))),
            "kms.expected_kms_uri",
        ),
        ("io_timeout_ms", json!(0), "kms.io_timeout_ms"),
        ("io_timeout_ms", json!(60_001), "kms.io_timeout_ms"),
        ("call_deadline_ms", json!(0), "kms.call_deadline_ms"),
        ("call_deadline_ms", json!(60_001), "kms.call_deadline_ms"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut v = values(&format!("kms-bad-{i}"));
        let mut t = kms_table();
        t[k] = value;
        v[KMS_KEY] = t;
        match refused(v) {
            StorageConfigError::Field { key, .. } => assert_eq!(key, refused_key, "case {i}"),
            other => panic!("case {i}: {other:?}"),
        }
    }
    // an unknown key in the table: the values shape is refused (SEAM-19 INV-DEP-41)
    let mut v = values("kms-unknown");
    let mut t = kms_table();
    t["client_key"] = json!("/etc/nvstx-bed/storage.key");
    v[KMS_KEY] = t;
    assert!(
        matches!(refused(v), StorageConfigError::Effective(_)),
        "an unknown [kms] key is refused"
    );
}

/// S4.18 T2-0: `[recovery_provider]`, CP-005's session, in every build. ALLOW: an absolute socket, a 64-digit
/// lower-case digest and a uid, byte for byte; absent, no session. DENY (exit 78), each at load: a relative socket, one
/// with `..`, one longer than `sun_path`, an upper-case, short or all-zero digest, the invalid uid, a uid that is no
/// u32, a missing key and an unknown key.
#[test]
fn the_recovery_provider_table_is_checked_at_load() {
    let d = "5a".repeat(32);
    let mut v = values("rp");
    v["recovery_provider"] = json!({
        "socket": "/run/nv-stx/providers/cp-005/nvpv.sock",
        "release_digest": d,
        "provider_uid": 990
    });
    let c = parse_t(&file(v, ROLE))
        .expect("valid")
        .recovery_provider
        .expect("present");
    assert_eq!(
        c,
        RecoveryProviderConfig {
            socket: PathBuf::from("/run/nv-stx/providers/cp-005/nvpv.sock"),
            release_digest: [0x5A; 32],
            provider_uid: 990,
        }
    );
    assert!(
        parse_t(&file(values("rp-absent"), ROLE))
            .expect("valid")
            .recovery_provider
            .is_none(),
        "absent: no session"
    );
    let long = format!("/{}", "s".repeat(107));
    for (bad, field_rule) in [
        (
            json!({"socket": "run/cp005.sock", "release_digest": d, "provider_uid": 990}),
            true,
        ),
        (
            json!({"socket": "/run/../cp005.sock", "release_digest": d, "provider_uid": 990}),
            true,
        ),
        (
            json!({"socket": long, "release_digest": d, "provider_uid": 990}),
            true,
        ),
        (
            json!({"socket": "/run/c.sock", "release_digest": "5A".repeat(32), "provider_uid": 990}),
            true,
        ),
        (
            json!({"socket": "/run/c.sock", "release_digest": "5a", "provider_uid": 990}),
            true,
        ),
        (
            json!({"socket": "/run/c.sock", "release_digest": "0".repeat(64), "provider_uid": 990}),
            true,
        ),
        (
            json!({"socket": "/run/c.sock", "release_digest": d, "provider_uid": u32::MAX}),
            true,
        ),
        (
            json!({"socket": "/run/c.sock", "release_digest": d, "provider_uid": -1}),
            false,
        ),
        (
            json!({"socket": "/run/c.sock", "release_digest": d, "provider_uid": "990"}),
            false,
        ),
        (json!({"socket": "/run/c.sock", "release_digest": d}), false),
        (
            json!({"socket": "/run/c.sock", "release_digest": d, "provider_uid": 990, "uid": 1}),
            false,
        ),
    ] {
        let mut v = values("rp-bad");
        v["recovery_provider"] = bad.clone();
        let e = refused(v);
        if field_rule {
            assert!(
                matches!(e, StorageConfigError::Field { key, .. } if key == RECOVERY_PROVIDER_KEY),
                "{bad}: {e}"
            );
        }
    }
}

/// S4.13 slice 2 (R34 (1)), ALLOW and PRESERVE: a build with CP-015 takes `accelerators.shim_release`, an artifact
/// digest's text (the oracle: SEAM-02's `ArtifactDigest` text form, `"sha256:"` + 64 lowercase hex); absent selects
/// no shim (`None`). DENY: uppercase hex, a short digest, no prefix, a table without the key and an unknown key in the
/// table are refused at load (exit 78), never read as "no shim". `parse` alone names no admitted-native file; `load`
/// names `admitted-native.json` beside the `--config` file it read.
#[cfg(feature = "provider-cp-015")]
#[test]
fn s413_a_cp015_build_takes_the_shim_release_selector() {
    let digest = format!("sha256:{}", "5a".repeat(32));
    let mut v = values("shim");
    v["accelerators"] = json!({ "shim_release": digest });
    let c = parse_t(&file(v, ROLE)).expect("valid");
    assert_eq!(
        c.shim_release,
        Some(nv_stx_types::ArtifactDigest([0x5a; 32]))
    );
    assert_eq!(c.admitted_native, None, "parse alone reads no path");
    assert_eq!(
        parse_t(&file(values("shim-absent"), ROLE))
            .expect("valid")
            .shim_release,
        None,
        "absent: no shim selected"
    );
    for bad in [
        format!("sha256:{}", "5A".repeat(32)),
        format!("sha256:{}", "5a".repeat(31)),
        "5a".repeat(32),
        format!("sha256:{} ", "5a".repeat(32)),
    ] {
        let mut v = values("shim-bad");
        v["accelerators"] = json!({ "shim_release": bad });
        assert!(
            matches!(
                refused(v),
                StorageConfigError::Field {
                    key: SHIM_RELEASE_KEY,
                    ..
                }
            ),
            "{bad}"
        );
    }
    let mut v = values("shim-empty-table");
    v["accelerators"] = json!({});
    assert!(matches!(refused(v), StorageConfigError::Effective(_)));
    let mut v = values("shim-unknown");
    v["accelerators"] = json!({ "shim_release": digest, "devices": ["mlx5_0"] });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
    // load names the document beside the file it read
    let dir = std::env::temp_dir().join(format!("nvstx-s413-load-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let mut ok = values("shim-load");
    ok["accelerators"] = json!({ "shim_release": digest });
    std::fs::write(dir.join("current.json"), file(ok, ROLE)).expect("write");
    #[cfg(not(feature = "bed-file-identity"))]
    {
        let loaded = load(&dir.join("current.json")).expect("loads");
        assert_eq!(
            loaded.admitted_native,
            Some(dir.join(nv_stx_config::admitted_native::FILE_NAME))
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// (S3.9 slice 5) `[jobs] requested_events`: absent (no table, or a table without the key) is off; `true` turns it
/// on; a non-boolean and an unknown key are refused.
#[cfg(feature = "dev-gate")]
#[test]
fn s39_5_requested_events_is_off_unless_set() {
    assert!(
        !parse_t(&file(values("jobs-absent"), ROLE))
            .expect("valid")
            .requested_events
    );
    let mut v = values("jobs-empty");
    v["jobs"] = json!({});
    assert!(!parse_t(&file(v, ROLE)).expect("valid").requested_events);
    let mut v = values("jobs-on");
    v["jobs"] = json!({"requested_events": true});
    assert!(parse_t(&file(v, ROLE)).expect("valid").requested_events);
    for bad in [
        json!({"requested_events": "yes"}),
        json!({"requested": true}),
    ] {
        let mut v = values("jobs-bad");
        v["jobs"] = bad.clone();
        assert!(parse_t(&file(v, ROLE)).is_err(), "{bad}");
    }
}
