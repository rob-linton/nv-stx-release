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
fn with_identity(mut v: Value, _tag: &str, _key_mode: u32) -> Value {
    // S1.23: a product start dials storage too, so its HELLO topology is required in every build
    v["topology"] = json!({ "site": "site-a", "rack": "rack-1", "server": "lb-1" });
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
    assert_eq!(c.lb_s3_per_source, None, "the per-source cap's default");
    // the per-source cap, carried as configured (1 and 8,192 are its bounds)
    for n in [1u32, 256, 8_192] {
        let mut v = values("per-source");
        v["net"]["listeners"]["lb_s3"]["max_connections_per_source"] = json!(n);
        let c = parse_mapped(&file(v, ROLE)).expect("a per-source cap");
        assert_eq!(c.lb_s3_per_source, Some(usize::try_from(n).unwrap()));
    }
    assert_eq!(c.runtime_dir, PathBuf::from("/run/nv-stx"));
    // S6.27: `md5_workers` absent leaves the pool to size itself; 1 and 16 (the bounds) are carried
    assert_eq!(c.md5_workers, None);
    for n in [1_usize, 16] {
        let mut v = values(&format!("md5-{n}"));
        v["md5_workers"] = json!(n);
        assert_eq!(
            parse_mapped(&file(v, ROLE))
                .expect("md5_workers")
                .md5_workers,
            Some(n)
        );
    }
}

/// The second lb on one storage: `lbs_per_storage` sizes each lb's part of storage's sessions (40 on a card, 56 on a
/// generic host), so every lb on it forms its whole pool; a share no exec session fits, or past 7, is refused at load
/// (78), never a start storage closes at once.
#[test]
fn lbs_per_storage_sizes_each_lbs_share_of_storages_sessions() {
    // the sizing, hand-computed: (storage - 1) / share, less the 4 META-only sessions, at most the profile's pool
    let card = [(1, 32), (2, 15), (3, 9), (4, 5), (5, 3), (6, 2), (7, 1)];
    let generic = [(1, 48), (2, 23), (3, 14), (4, 9), (5, 7), (6, 5), (7, 3)];
    for (storage, pool, table) in [(40, 32, card), (56, 48, generic)] {
        for (share, exec) in table {
            assert_eq!(
                exec_sessions_sized(share, storage, pool),
                Some(exec),
                "{storage}: share {share}"
            );
            // the start's own rule (main `meta_sessions`): a lone session carries META, so it gets no META-only ones
            let meta = if exec > 1 { 4 } else { 0 };
            assert!(
                share * (exec + meta) < storage,
                "{storage}: share {share}: {share} lbs × {} sessions leave storage no slot for a re-established one",
                exec + meta
            );
        }
        // DENY: no exec session fits 0 lbs, and the key stops at 7 in both profiles
        for share in [0, 8, 9, 39, 40, u32::MAX] {
            assert_eq!(
                exec_sessions_sized(share, storage, pool),
                None,
                "{storage}: share {share}"
            );
        }
    }
    // this build sizes as its own profile
    let (storage, pool, table) = if GENERIC_HOST {
        (56, 48, generic)
    } else {
        (40, 32, card)
    };
    assert_eq!((STORAGE_MAX_SESSIONS, MAX_EXEC_SESSIONS), (storage, pool));
    for (share, exec) in table {
        assert_eq!(exec_sessions_for(share), Some(exec), "share {share}");
    }
    for share in [0, 8, u32::MAX] {
        assert_eq!(exec_sessions_for(share), None, "share {share}");
    }
    // PRESERVE: absent is one lb per storage, the pool unchanged
    let c = parse_mapped(&file(values("share-absent"), ROLE)).expect("valid");
    assert_eq!(
        (c.lbs_per_storage, c.exec_sessions),
        (1, default_exec_sessions())
    );
    // ALLOW: every share 1-7 is carried, with its pool
    for share in 1..=MAX_LBS_PER_STORAGE {
        let mut v = values(&format!("share-{share}"));
        v["lbs_per_storage"] = json!(share);
        let c = parse_mapped(&file(v, ROLE)).expect("lbs_per_storage 1-7");
        assert_eq!(c.lbs_per_storage, share);
        assert_eq!(
            Some(c.exec_sessions),
            exec_sessions_here(share).map(|s| s.min(default_exec_sessions())),
            "{share}"
        );
    }
    // DENY: the refusal names the key and its range
    for share in [0, 8] {
        let mut v = values(&format!("share-bad-{share}"));
        v["lbs_per_storage"] = json!(share);
        let e = refused(v);
        assert!(
            matches!(e, LbConfigError::Field { key: "lbs_per_storage", rule } if rule.contains("1-7")),
            "{share}: {e:?}"
        );
        assert_eq!(e.rule(), "DEP_CONFIG_INVALID");
    }
    // the bed's `exec_sessions` and the share: the smaller wins
    #[cfg(feature = "bed-file-identity")]
    for (exec_key, share) in [(8, 2), (32, 3), (1, 7), (20, 1)] {
        let want = exec_key.min(exec_sessions_here(share).unwrap());
        let mut v = values(&format!("share-exec-{exec_key}-{share}"));
        v["exec_sessions"] = json!(exec_key);
        v["lbs_per_storage"] = json!(share);
        let c = parse_mapped(&file(v, ROLE)).expect("valid");
        assert_eq!(
            c.exec_sessions, want,
            "exec_sessions {exec_key}, share {share}"
        );
    }
}

#[test]
fn quiet_placement_is_off_unless_configured_and_its_rules_refuse() {
    // PRESERVE: no `placement` table is off; a quiet list with its tunables is carried
    let c = parse_mapped(&file(values("qp-off"), ROLE)).expect("valid");
    assert_eq!(c.placement, None);
    let mut v = values("qp-on");
    v["placement"] =
        json!({"quiet_cpus": "0-1,32-33", "quiet_threshold_count": 2, "quiet_settle_ms": 300});
    let p = parse_mapped(&file(v, ROLE))
        .expect("valid")
        .placement
        .expect("on");
    assert_eq!(
        (p.cpus, p.threshold, p.settle_ms),
        (vec![0, 1, 32, 33], 2, 300)
    );
    // DENY: a tunable without quiet_cpus, a bad list, an unknown key in the table
    for (bad, key) in [
        (json!({"quiet_settle_ms": 300}), "placement"),
        (json!({"quiet_cpus": "3,1"}), "placement.quiet_cpus"),
        (
            json!({"quiet_cpus": "0", "quiet_threshold_count": 0}),
            "placement.quiet_threshold_count",
        ),
    ] {
        let mut v = values("qp-bad");
        v["placement"] = bad;
        assert!(
            matches!(refused(v), LbConfigError::Field { key: k, .. } if k == key),
            "{key}"
        );
    }
    let mut v = values("qp-unknown");
    v["placement"] = json!({"quiet_cpus": "0", "quiet": 1});
    assert!(matches!(refused(v), LbConfigError::Effective(_)));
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
        ("per-source 0", |v| v["net"]["listeners"]["lb_s3"]["max_connections_per_source"] = json!(0), "net.listeners.lb_s3.max_connections_per_source"),
        ("per-source 8193", |v| v["net"]["listeners"]["lb_s3"]["max_connections_per_source"] = json!(8_193), "net.listeners.lb_s3.max_connections_per_source"),
        ("relative runtime_dir", |v| v["runtime_dir"] = json!("run/nv-stx"), "runtime_dir"),
        ("md5_workers 0", |v| v["md5_workers"] = json!(0), "md5_workers"),
        ("md5_workers 17", |v| v["md5_workers"] = json!(17), "md5_workers"),
        ("lbs_per_storage 0", |v| v["lbs_per_storage"] = json!(0), "lbs_per_storage"),
        ("lbs_per_storage 8", |v| v["lbs_per_storage"] = json!(8), "lbs_per_storage"),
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

/// Every build (S1.23: a product start dials storage too, so the table is required in a product build as in the bed,
/// where a product build used to refuse it as an unknown key).
#[test]
fn every_build_carries_the_topology_labels() {
    // PRESERVE: the three labels reach the HELLO inputs, 1 and 63 bytes included
    let mut v = values("topo");
    v["topology"]["site"] = json!("bed");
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

/// Plan §5 M8, as S1.23 changed it: a product build starts the storage client on `[identity.store]` only. PRESERVE: the
/// configuration without the table is valid. DENY: the start refuses, exit 78 naming `identity.store` (never 75, a
/// restart loop, and never 0 before READY), before the storage account, the clock, any HELLO or any bind: the bed's
/// `identity.files`, resolver and clock are never its fallback (they are not in this build).
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn m8_a_production_build_refuses_to_start_the_storage_client() {
    let c = parse_mapped(&file(values("m8"), ROLE)).expect("a valid configuration");
    assert!(c.identity_store.is_none());
    assert_eq!(crate::start_client(&c, &never_past_the_store()), 78);
}

/// A product start whose account lookup and clocks fail the test if read: a refusal it gives is earlier than both.
#[cfg(not(feature = "bed-file-identity"))]
fn never_past_the_store() -> crate::Start {
    product_start(
        || panic!("the storage account was read after the identity.store refusal"),
        || panic!("the kernel clock was read after the identity.store refusal"),
        || panic!("the identity clock was read after the identity.store refusal"),
    )
}

/// A view in which this process runs as another uid than the one the kernel reports for it (and for the in-process
/// storage acceptor): the lb's account, distinct from storage's.
#[cfg(not(feature = "bed-file-identity"))]
fn lb_view(key: &'static str) -> Result<ProcessIds, LbConfigError> {
    let me = process_uids(key)?.euid;
    Ok(ProcessIds {
        euid: me.wrapping_add(1),
        overflow: u32::MAX,
    })
}

/// A product start on these sources, the lb's view [`lb_view`], a 10 s session budget.
#[cfg(not(feature = "bed-file-identity"))]
fn product_start(
    storage_uid: fn() -> Result<u32, proc_ids::AccountRefusal>,
    read: crate::kernel_time::KernelRead,
    identity_clock: crate::admission::Clock,
) -> crate::Start {
    crate::Start {
        session: crate::session::StartParams {
            budget: std::time::Duration::from_secs(10),
            session: nv_stx_rpc::machine::SessionConfig::default(),
            uids: lb_view,
        },
        product: crate::ProductSources {
            read,
            identity_clock,
            storage_uid,
        },
        ..Default::default()
    }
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

/// P3a, `[identity.store]` in a product build. ALLOW: the five keys parse. DENY (S1.23): without the five
/// `endpoint_*` keys the start refuses with 78 (no `lb.s3` certificate), before the storage account, the clock, any
/// HELLO or any bind. DENY: a pin that is not 64 lowercase hex digits, a relative or `..` path, an unknown key.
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
    assert!(st.endpoint.is_none());
    assert_eq!(crate::start_client(&c, &never_past_the_store()), 78);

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

/// P4b, the `identity.store.endpoint_*` keys in a product build. ALLOW: all five parse into the endpoint (the key store is
/// the store's). DENY: any four of the five, a pin that is not 64 lowercase hex digits, a relative CA path.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn a_production_build_takes_the_endpoint_keys_all_or_none() {
    let endpoint = |st: &mut Value| {
        st["endpoint_ca_spki_sha256"] = json!("cd".repeat(32));
        st["endpoint_ca"] = json!("/etc/nv-stx/endpoint/ca.pem");
        st["endpoint_cert_chain"] = json!("/etc/nv-stx/endpoint/chain.pem");
        st["endpoint_key_name"] = json!("endpoint");
        st["endpoint_alias"] = json!("ns-a.s3.example.test");
    };
    let mut st = store_values();
    endpoint(&mut st);
    let mut v = values("endpoint");
    v["identity"] = json!({ "store": st });
    let c = parse_mapped(&file(v, ROLE)).expect("valid");
    let ep = c
        .identity_store
        .and_then(|s| s.endpoint)
        .expect("an endpoint");
    assert_eq!(ep.ca_spki_sha256, [0xCD; 32]);
    assert_eq!(ep.alias, "ns-a.s3.example.test");
    assert_eq!(ep.key_name, "endpoint");

    for key in [
        "endpoint_ca_spki_sha256",
        "endpoint_ca",
        "endpoint_cert_chain",
        "endpoint_key_name",
        "endpoint_alias",
    ] {
        let mut st = store_values();
        endpoint(&mut st);
        st.as_object_mut().expect("an object").remove(key);
        let mut v = values("endpoint-partial");
        v["identity"] = json!({ "store": st });
        assert_eq!(refused(v).rule(), "DEP_CONFIG_INVALID", "without {key}");
    }
    for (key, bad) in [
        ("endpoint_ca_spki_sha256", json!("CD".repeat(32))),
        ("endpoint_ca", json!("etc/ca.pem")),
    ] {
        let mut st = store_values();
        endpoint(&mut st);
        st[key] = bad;
        let mut v = values("endpoint-bad");
        v["identity"] = json!({ "store": st });
        assert_eq!(refused(v).rule(), "DEP_CONFIG_INVALID", "{key}");
    }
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

/// WP-D3-17 L2b: the lb's `[identity.feed]`, in nv-stx-config's one shape and validation (the SEAM-19 key owner's
/// conditions 1 and 3). ALLOW: a feed with one voter parses, defaults applied; absent is no feed. DENY: a threshold at
/// TTL_MAX (259200 s) is refused by its own reason, an unknown key in the table is refused.
#[cfg(feature = "bed-file-identity")]
#[test]
fn l2b_the_bed_build_takes_the_feed_and_refuses_a_threshold_at_ttl_max() {
    let node = nv_stx_types::id::NodeId::from_bytes([0x11; 16])
        .expect("node")
        .to_text();
    let with_feed = |tag: &str, staleness: Option<u64>| {
        let mut v = values(tag);
        v["identity"]["feed"] = json!({
            "cluster_id": "c1".repeat(16),
            "voters": [{ "member_id": "4d".repeat(16), "node": node, "addr": "10.0.0.9:7470" }],
        });
        if let Some(s) = staleness {
            v["identity"]["feed"]["max_staleness_s"] = json!(s);
        }
        v
    };
    // ALLOW
    let c = parse_mapped(&file(values("no-feed"), ROLE)).expect("valid");
    assert!(c.identity_feed.is_none());
    let c = parse_mapped(&file(with_feed("feed", None), ROLE)).expect("valid");
    let f = c.identity_feed.expect("the feed");
    assert_eq!(
        (
            f.cluster_id,
            f.voters.len(),
            f.max_staleness_s,
            f.max_clock_skew_s
        ),
        ([0xc1; 16], 1, 120, 300)
    );
    // DENY
    assert_eq!(
        refused(with_feed(
            "ttl",
            Some(nv_stx_config::bootstrap::SERVICE_TTL_MAX_S)
        )),
        LbConfigError::Field {
            key: "identity.feed.max_staleness_s",
            rule: "must be below the service decision TTL_MAX"
        }
    );
    let mut v = with_feed("unknown", None);
    v["identity"]["feed"]["refuse_when_stale"] = json!(true);
    assert_ne!(
        parse_mapped(&file(v, ROLE)).map(|c| c.identity_feed.is_some()),
        Ok(true),
        "a key outside the one shape never parses"
    );
}

/// WP-D3-17 L2b (the XO's HIGH 2; the SEAM-19 key owner's condition (c)): a product build parses `[identity.feed]`
/// with the same one parser ([`nv_stx_config::bootstrap::FeedValues::validate`]). ALLOW: beside `[identity.store]`,
/// defaults applied. DENY: a bed-only key (`identity.files` beside it, `admission_signers` inside the table) is an
/// unknown key; a threshold at TTL_MAX is refused by its own reason.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn l2b_a_production_build_parses_the_feed_with_the_one_parser() {
    let node = nv_stx_types::id::NodeId::from_bytes([0x11; 16])
        .expect("node")
        .to_text();
    let with_feed = |tag: &str| {
        let mut v = values(tag);
        v["identity"] = json!({
            "store": store_values(),
            "feed": {
                "cluster_id": "c1".repeat(16),
                "voters": [{ "member_id": "4d".repeat(16), "node": node, "addr": "10.0.0.9:7470" }],
            },
        });
        v
    };
    // ALLOW
    let c = parse_mapped(&file(with_feed("prod-feed"), ROLE)).expect("valid");
    let f = c.identity_feed.expect("the feed, in a product build");
    assert_eq!(
        (
            f.cluster_id,
            f.voters.len(),
            f.max_staleness_s,
            f.max_clock_skew_s
        ),
        ([0xc1; 16], 1, 120, 300)
    );
    assert!(c.identity_store.is_some());
    // DENY (c): the bed's identity table beside the feed
    let mut v = with_feed("prod-feed-files");
    v["identity"]["files"] = json!({ "admission_signers": "/etc/nvstx-bed/signers.cbor" });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
    // DENY (c): a bed-only key inside the feed table
    let mut v = with_feed("prod-feed-signers");
    v["identity"]["feed"]["admission_signers"] = json!("/etc/nvstx-bed/signers.cbor");
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
    // DENY: the threshold at TTL_MAX
    let mut v = with_feed("prod-feed-ttl");
    v["identity"]["feed"]["max_staleness_s"] = json!(nv_stx_config::bootstrap::SERVICE_TTL_MAX_S);
    assert_eq!(
        refused(v),
        LbConfigError::Field {
            key: "identity.feed.max_staleness_s",
            rule: "must be below the service decision TTL_MAX"
        }
    );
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
    // directory, so it exits 75 when its start budget (shortened here) runs out (plan §0); a production build without
    // `[identity.store]` refuses to start the client (78, M8). `run` reads the file through the real uid view, so a bed
    // build in an unmapped user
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
#[cfg(any(feature = "provider-cp-021", not(feature = "bed-file-identity")))]
#[derive(Clone, Default)]
struct StartLog(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

#[cfg(any(feature = "provider-cp-021", not(feature = "bed-file-identity")))]
struct Fields(String);

#[cfg(any(feature = "provider-cp-021", not(feature = "bed-file-identity")))]
impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn core::fmt::Debug) {
        self.0.push_str(&format!("{}={v:?};", f.name()));
    }
}

#[cfg(any(feature = "provider-cp-021", not(feature = "bed-file-identity")))]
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

/// `start_client(cfg, start)` with its events captured: the exit and the lines.
#[cfg(not(feature = "bed-file-identity"))]
fn captured_start(cfg: &LbConfig, start: &crate::Start) -> (u8, Vec<String>) {
    let log = StartLog::default();
    crate::log::hold_a_second_dispatcher();
    let code = tracing::subscriber::with_default(log.clone(), || {
        // harness: a callsite another test thread hit first, with no subscriber in place, keeps a cached "never"
        // interest; recompute every callsite's interest with this scoped subscriber in place
        tracing::callsite::rebuild_interest_cache();
        crate::start_client(cfg, start)
    });
    let lines = log.0.lock().expect("log").clone();
    (code, lines)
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
        crate::log::hold_a_second_dispatcher();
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

/// E4b, S5.6 (every build): ALLOW: absent `storage_targets` is the one registry socket; two absolute sockets are both
/// dialled, in order (a product build: one set of session inputs per socket, each with the `nvstx-storage` peer rule).
/// DENY: an empty list, five sockets, a relative path, a `..` and a repeated socket.
#[test]
fn e4b_storage_targets_name_each_nodes_socket() {
    let c = parse_mapped(&file(values("targets-none"), ROLE)).expect("absent");
    assert_eq!(
        c.storage_rpc_sockets(),
        vec![PathBuf::from("/run/nvstx-bed/storage/rpc.sock")]
    );
    let mut v = values("targets-two");
    v["storage_targets"] = json!(["/run/a/storage/rpc.sock", "/run/b/storage/rpc.sock"]);
    let c = parse_mapped(&file(v, ROLE)).expect("two");
    assert_eq!(
        c.storage_rpc_sockets(),
        vec![
            PathBuf::from("/run/a/storage/rpc.sock"),
            PathBuf::from("/run/b/storage/rpc.sock")
        ]
    );
    // S5.6: the product start's session inputs, one per target, in order, each dialling its socket as `nvstx-storage`
    #[cfg(not(feature = "bed-file-identity"))]
    {
        let inputs = crate::session::Inputs::product_targets(&c, &[], 4_243);
        let shown: Vec<String> = inputs.iter().map(|i| format!("{i:?}")).collect();
        assert_eq!(shown.len(), 2, "{shown:?}");
        for (s, sock) in shown
            .iter()
            .zip(["/run/a/storage/rpc.sock", "/run/b/storage/rpc.sock"])
        {
            assert!(
                s.contains(sock) && s.contains("Account { uid: 4243 }"),
                "{s}"
            );
        }
        let one = parse_mapped(&file(values("targets-none-product"), ROLE)).expect("absent");
        assert_eq!(
            crate::session::Inputs::product_targets(&one, &[], 4_243).len(),
            1
        );
    }
    let five: Vec<String> = (0..5).map(|i| format!("/run/{i}/rpc.sock")).collect();
    for (tag, bad) in [
        ("empty", json!([])),
        ("five", json!(five)),
        ("relative", json!(["run/a/rpc.sock"])),
        ("dotdot", json!(["/run/a/../b/rpc.sock"])),
        ("repeat", json!(["/run/a/rpc.sock", "/run/a/rpc.sock"])),
    ] {
        let mut v = values(&format!("targets-{tag}"));
        v["storage_targets"] = bad;
        assert!(
            matches!(
                refused(v),
                LbConfigError::Field {
                    key: "storage_targets",
                    ..
                }
            ),
            "{tag}"
        );
    }
}

/// S5.6-3a slice 1a, ALLOW: `storage_targets` takes `unix:/abs/path`, the bare absolute path (as before) and, with the
/// compat profile declared, `tcp://host:port` (IPv4, bracketed IPv6, a DNS name lowercased); a `tcp://` target carries
/// the address only, and its label is the URL.
#[test]
fn s56_storage_targets_take_unix_and_tcp_with_the_declared_profile() {
    use crate::config::{StorageTarget, TcpHost};
    let mut v = values("targets-tcp-ok");
    v["storage_targets"] = json!([
        "unix:/run/a/storage/rpc.sock",
        "/run/b/storage/rpc.sock",
        "tcp://10.0.0.5:7450",
        "tcp://[fd00::5]:7450"
    ]);
    v["transport"] = json!({ "fallback_profile": "compat-only" });
    let c = parse_mapped(&file(v, ROLE)).expect("valid");
    assert!(c.compat_profile);
    assert_eq!(
        c.storage_targets,
        vec![
            StorageTarget::Unix("/run/a/storage/rpc.sock".into()),
            StorageTarget::Unix("/run/b/storage/rpc.sock".into()),
            StorageTarget::Tcp {
                host: TcpHost::Ip("10.0.0.5".parse().expect("ip")),
                port: 7450
            },
            StorageTarget::Tcp {
                host: TcpHost::Ip("fd00::5".parse().expect("ip")),
                port: 7450
            },
        ]
    );
    assert_eq!(
        c.storage_rpc_sockets()[2],
        std::path::PathBuf::from("tcp://10.0.0.5:7450")
    );
    assert_eq!(
        StorageTarget::parse("tcp://Storage-1.Example:17450"),
        Ok(StorageTarget::Tcp {
            host: TcpHost::Name("storage-1.example".into()),
            port: 17450
        })
    );
}

/// S5.6-3a slice 1a, DENY: a `tcp://` target without the declared profile (XO ruling Q1), another profile name, a bad
/// host (a wildcard, a host with a path, an underscore, an unbracketed IPv6), a bad port (absent, 0, over 65535,
/// 7451 `storage.xfer.compat`), and mixed duplicates (`unix:/x` beside `/x`, one host in two cases).
#[test]
fn s56_storage_targets_refuse_bad_tcp_and_mixed_duplicates() {
    let declared = json!({ "fallback_profile": "compat-only" });
    let cases: Vec<(&str, Value, Option<Value>, &str)> = vec![
        (
            "undeclared",
            json!(["tcp://10.0.0.5:7450"]),
            None,
            "transport.fallback_profile",
        ),
        (
            "profile",
            json!(["tcp://10.0.0.5:7450"]),
            Some(json!({ "fallback_profile": "generic" })),
            "transport.fallback_profile",
        ),
        (
            "wildcard",
            json!(["tcp://0.0.0.0:7450"]),
            Some(declared.clone()),
            "storage_targets",
        ),
        (
            "path",
            json!(["tcp://10.0.0.5:7450/x"]),
            Some(declared.clone()),
            "storage_targets",
        ),
        (
            "underscore",
            json!(["tcp://st_1:7450"]),
            Some(declared.clone()),
            "storage_targets",
        ),
        (
            "v6-bare",
            json!(["tcp://fd00::5:7450"]),
            Some(declared.clone()),
            "storage_targets",
        ),
        (
            "no-port",
            json!(["tcp://10.0.0.5"]),
            Some(declared.clone()),
            "storage_targets",
        ),
        (
            "port-0",
            json!(["tcp://10.0.0.5:0"]),
            Some(declared.clone()),
            "storage_targets",
        ),
        (
            "port-big",
            json!(["tcp://10.0.0.5:65536"]),
            Some(declared.clone()),
            "storage_targets",
        ),
        (
            "port-7451",
            json!(["tcp://10.0.0.5:7451"]),
            Some(declared.clone()),
            "storage_targets",
        ),
        (
            "dup-unix",
            json!(["unix:/run/a/rpc.sock", "/run/a/rpc.sock"]),
            None,
            "storage_targets",
        ),
        (
            "dup-tcp",
            json!(["tcp://st.example:7450", "tcp://ST.example:7450"]),
            Some(declared.clone()),
            "storage_targets",
        ),
        (
            "scheme",
            json!(["http://10.0.0.5:7450"]),
            Some(declared),
            "storage_targets",
        ),
    ];
    for (tag, targets, transport, want) in cases {
        let mut v = values(&format!("targets-tcp-{tag}"));
        v["storage_targets"] = targets;
        if let Some(t) = transport {
            v["transport"] = t;
        }
        match refused(v) {
            LbConfigError::Field { key, .. } => assert_eq!(key, want, "{tag}"),
            other => panic!("{tag}: {other:?}"),
        }
    }
}

/// S2.7 `[dev_worker]` (dev-worker builds): ALLOW absolute paths and a 64-digit lower-case hex digest, which reach the
/// config as given; absent is no worker (the zero-plugin gate). DENY a relative path, an upper-case, short or non-hex
/// digest, and an unknown key.
#[cfg(feature = "dev-worker")]
#[test]
fn the_dev_worker_table_is_absolute_paths_and_a_lower_case_digest() {
    let ok = json!({
        "exe": "/opt/nvstx-bed/seccomp_worker",
        "scratch": "/var/lib/nvstx-bed/w",
        "release_digest": "0a".repeat(32)
    });
    let mut v = values("dw-ok");
    v["dev_worker"] = ok.clone();
    let c = parse_mapped(&file(v, ROLE)).expect("ALLOW: a valid dev_worker table");
    assert_eq!(
        c.dev_worker,
        Some(DevWorkerConfig {
            exe: PathBuf::from("/opt/nvstx-bed/seccomp_worker"),
            scratch: PathBuf::from("/var/lib/nvstx-bed/w"),
            release_digest: [0x0A; 32],
            slot: None,
        })
    );
    // ALLOW: both edges of the lb slot range select the systemd unit route
    for uid in [1_065_536_u32, 1_069_631] {
        let mut w = ok.clone();
        w["slot_uid"] = json!(uid);
        let mut v = values(&format!("dw-slot-{uid}"));
        v["dev_worker"] = w;
        let c = parse_mapped(&file(v, ROLE)).expect("ALLOW: an lb slot");
        assert_eq!(
            c.dev_worker.and_then(|d| d.slot).map(|s| s.get()),
            Some(uid)
        );
    }
    let none = parse_mapped(&file(values("dw-none"), ROLE)).expect("valid");
    assert_eq!(none.dev_worker, None, "PRESERVE: absent is no worker");
    type M = fn(&mut Value);
    #[rustfmt::skip]
    let deny: &[(&str, M)] = &[
        ("relative exe", |w| w["exe"] = json!("seccomp_worker")),
        ("relative scratch", |w| w["scratch"] = json!("w")),
        ("upper-case digest", |w| w["release_digest"] = json!("0A".repeat(32))),
        ("short digest", |w| w["release_digest"] = json!("0a".repeat(31))),
        ("non-hex digest", |w| w["release_digest"] = json!("zz".repeat(32))),
        // DENY: a storage slot, root and the uids next to the lb range are not lb slots
        ("storage slot", |w| w["slot_uid"] = json!(1_000_000)),
        ("root slot", |w| w["slot_uid"] = json!(0)),
        ("below the lb range", |w| w["slot_uid"] = json!(1_065_535)),
        ("above the lb range", |w| w["slot_uid"] = json!(1_069_632)),
    ];
    for (what, m) in deny {
        let mut w = ok.clone();
        m(&mut w);
        let mut v = values(what.replace(' ', "-").as_str());
        v["dev_worker"] = w;
        let e = refused(v);
        assert!(
            matches!(e, LbConfigError::Field { key: k, .. } if k == "dev_worker"),
            "{what}: {e:?}"
        );
    }
    let mut w = ok;
    w["slot"] = json!(1);
    let mut v = values("dw-unknown");
    v["dev_worker"] = w;
    assert_eq!(
        refused(v).rule(),
        "DEP_CONFIG_UNKNOWN_KEY",
        "DENY: an unknown key"
    );
}

/// S6.29-AIS-L1 option C: `put_local_preference`, in every build (this test runs in the product build, with no bed
/// feature, and in the bed builds alike). Absent is off (the operator's "always measure first": the locality preference
/// is unmeasured), and `true` and `false` are both accepted and carried; a value that is not a boolean is refused.
#[test]
fn put_local_preference_is_off_unless_the_file_turns_it_on() {
    let c = parse_mapped(&file(values("plp-absent"), ROLE)).expect("valid");
    assert!(!c.put_local_preference, "absent: off");
    for on in [false, true] {
        let mut v = values(&format!("plp-{on}"));
        v["put_local_preference"] = json!(on);
        assert_eq!(
            parse_mapped(&file(v, ROLE))
                .expect("put_local_preference")
                .put_local_preference,
            on
        );
    }
    let mut v = values("plp-text");
    v["put_local_preference"] = json!("on");
    assert!(
        parse_mapped(&file(v, ROLE)).is_err(),
        "a non-boolean is refused"
    );
}

/// S6.27 lever (e) D1: `md5_self_requeue`, in every build. Absent is off (main's pool behaviour until the A/B), `true`
/// and `false` are both accepted and carried, and a value that is not a boolean is refused.
#[test]
fn md5_self_requeue_is_off_unless_the_file_turns_it_on() {
    let c = parse_mapped(&file(values("msr-absent"), ROLE)).expect("valid");
    assert!(!c.md5_self_requeue, "absent: off");
    for on in [false, true] {
        let mut v = values(&format!("msr-{on}"));
        v["md5_self_requeue"] = json!(on);
        assert_eq!(
            parse_mapped(&file(v, ROLE))
                .expect("md5_self_requeue")
                .md5_self_requeue,
            on
        );
    }
    for wrong in [json!("on"), json!(1)] {
        let mut v = values("msr-wrong");
        v["md5_self_requeue"] = wrong.clone();
        assert!(
            parse_mapped(&file(v, ROLE)).is_err(),
            "DENY: {wrong} is not a boolean"
        );
    }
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

/// S4.20: `metering.append` is a product key in every build, default on since the hot-path A/B (XO ruling, 17 November
/// 2026). ALLOW: an absent table, an empty table and `append = true` are on, `append = false` is off; either is carried
/// with or without (inert) a producer assignment. DENY: a non-boolean `append`, and an unknown key beside it.
#[test]
fn metering_append_is_a_boolean_key_in_every_build_default_on() {
    let c = parse_mapped(&file(values("append-absent"), ROLE)).expect("valid");
    assert!(c.metering_append, "absent table: on");
    for (tag, table, want) in [
        ("append-empty", json!({}), true),
        ("append-false", json!({ "append": false }), false),
        ("append-true", json!({ "append": true }), true),
    ] {
        let mut v = values(tag);
        v["metering"] = table;
        let c = parse_mapped(&file(v, ROLE)).expect("valid");
        assert_eq!(c.metering_append, want, "{tag}");
        // no producer assignment: append alone builds no producer (SEAM-25 owner ruling B2)
        #[cfg(feature = "bed-file-identity")]
        assert_eq!(c.metering, None, "{tag}");
    }
    let mut v = values("append-text");
    v["metering"] = json!({ "append": "yes" });
    assert!(parse_mapped(&file(v, ROLE)).is_err(), "a non-boolean");
    let mut v = values("append-unknown");
    v["metering"] = json!({ "append": true, "flush": true });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
}

/// S4.20, bed build: `append` beside the producer assignment is carried with it. DENY: half an assignment (only one of
/// `producer_id` and `producer_index`) is refused, with or without `append`.
#[cfg(feature = "bed-file-identity")]
#[test]
fn the_bed_metering_table_carries_append_beside_its_producer() {
    let mut v = values("bed-append");
    v["metering"] = json!({ "producer_id": producer_text(), "producer_index": 2, "append": true });
    let c = parse_mapped(&file(v, ROLE)).expect("valid");
    assert!(c.metering_append);
    assert_eq!(
        c.metering,
        Some(MeteringConfig {
            producer_id: nv_stx_types::id::ProducerId::from_bytes([0x3C; 16]).expect("producer id"),
            producer_index: 2,
        })
    );
    let mut v = values("bed-append-half");
    v["metering"] = json!({ "producer_index": 2, "append": true });
    assert!(matches!(
        refused(v),
        LbConfigError::Field {
            key: "metering.producer_id",
            ..
        }
    ));
}

/// S4.20 deny + allow (XO ruling, 16 November 2026): a product build refuses the bed-only producer fields under
/// `deny_unknown_fields` (DENY: `producer_id`, `producer_index`, each alone or beside `append`), and accepts `append`
/// (ALLOW).
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn a_production_build_refuses_producer_fields_and_accepts_append() {
    for (tag, table) in [
        (
            "prod-id",
            json!({ "producer_id": "tp_0000000000000000000000000z" }),
        ),
        ("prod-index", json!({ "producer_index": 0 })),
        (
            "prod-id-append",
            json!({ "producer_id": "tp_0000000000000000000000000z", "append": true }),
        ),
    ] {
        let mut v = values(tag);
        v["metering"] = table;
        assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY", "{tag}");
    }
    let mut v = values("prod-append");
    v["metering"] = json!({ "append": true });
    let c = parse_mapped(&file(v, ROLE)).expect("append is a product key");
    assert!(c.metering_append);
}

/// SEAM-25 owner ruling B2 (INV-BIL-30): a production build has no producer assignment input, so the `metering` table's
/// producer fields are unknown keys (S4.21 5b-2b: its producer comes only from storage's `OwnMeterProducer` answer).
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

// ---- S1.23: the product start (identity.store, the endpoint certificate, the synced clock, the storage account) ----

/// A kernel reading at the product world's `NOW_MS`, synchronised within 20 ms.
#[cfg(not(feature = "bed-file-identity"))]
fn synced_at_now() -> std::io::Result<nv_stx_kernel_clock::KernelClockReading> {
    kernel_at_now(0, 0, 20_000)
}

#[cfg(not(feature = "bed-file-identity"))]
fn kernel_at_now(
    state: i32,
    status: i32,
    max_error_us: i64,
) -> std::io::Result<nv_stx_kernel_clock::KernelClockReading> {
    Ok(nv_stx_kernel_clock::KernelClockReading {
        realtime_ns: i128::from(crate::admission::product_tests::NOW_MS) * 1_000_000,
        state,
        status,
        max_error_us,
        est_error_us: max_error_us / 2,
    })
}

/// The storage account's uid as this process's real uid: what `SO_PEERCRED` reports for the in-process acceptor.
#[cfg(not(feature = "bed-file-identity"))]
fn own_uid() -> Result<u32, proc_ids::AccountRefusal> {
    Ok(rustix::process::geteuid().as_raw())
}

/// A product configuration for one start: the world's `[identity.store]` with its endpoint keys, `lb.s3` on loopback
/// at a port the returned listener holds (so the start's bind is refused, 78, after everything before it), the runtime
/// directory a scratch one (the acceptor's socket goes there).
#[cfg(not(feature = "bed-file-identity"))]
fn product_config(
    tag: &str,
) -> (
    LbConfig,
    std::net::TcpListener,
    crate::admission::product_tests::World,
) {
    use crate::admission::product_tests::World;
    let w = World::new(&format!("start-{tag}"));
    let (store, _) =
        w.with_endpoint(w.lb_store(&w.content(), nv_stx_types::topology::ServiceRole::Lb));
    let held = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .expect("harness: a loopback port");
    let port = held.local_addr().expect("harness: its address").port();
    let d = scratch(&format!("product-{tag}"));
    let mut v = values(&format!("product-{tag}"));
    v["net"]["frontend"] = json!({ "interface": "lo", "address": "127.0.0.1" });
    v["net"]["listeners"]["lb_s3"]["port"] = json!(port);
    v["runtime_dir"] = json!(d.to_str().expect("utf-8"));
    // WP-D3-17 L2b (the SEAM-19 key owner's condition (b)): a `prod` bundle's start needs `[identity.feed]`; the
    // world's one feed-sign member as the voter, at a closed loopback port (the feed stays stale: an advisory)
    v["identity"]["feed"] = l2b_world_feed();
    let mut cfg = parse_mapped(&file(v, ROLE)).expect("harness: a valid product configuration");
    // the store's parse is `a_production_build_takes_the_endpoint_keys_all_or_none`'s; here its files are the world's
    cfg.identity_store = Some(store);
    // harness: the acceptor serves one connection; a product build's own pool is this host's default
    assert_eq!(cfg.exec_sessions, default_exec_sessions());
    cfg.exec_sessions = 1;
    (cfg, held, w)
}

/// WP-D3-17 L2b: the product [`World`](crate::admission::product_tests::World)'s `[identity.feed]`: its cluster and
/// its one feed-sign member (node `0x11..`), read at a loopback port nothing listens on.
#[cfg(not(feature = "bed-file-identity"))]
pub(crate) fn l2b_world_feed() -> Value {
    let node = nv_stx_types::id::NodeId::from_bytes([0x11; 16])
        .expect("node")
        .to_text();
    json!({
        "cluster_id": "5c".repeat(16),
        "voters": [{ "member_id": "4d".repeat(16), "node": node, "addr": "127.0.0.1:9" }],
    })
}

/// WP-D3-17 L2b: a product configuration parsed by the lb's real parser with `feed` as `[identity.feed]` (the
/// session's product tests).
#[cfg(not(feature = "bed-file-identity"))]
pub(crate) fn l2b_parsed_with_feed(feed: Value) -> LbConfig {
    let mut v = values("l2b-session");
    v["identity"]["feed"] = feed;
    parse_mapped(&file(v, ROLE)).expect("harness: a valid product configuration")
}

/// WP-D3-17 L2b, the SEAM-19 key owner's condition (b), through the real product start: a node admitted in the `prod`
/// trust domain whose configuration carries dev-looking strings (its runtime directory and world are named
/// `dev-0123456789abcdef`) and no `[identity.feed]`: exit 78 naming `identity.feed`, no storage session, no bind, never
/// READY. The domain is the verified bundle's, never configuration text. ALLOW: the product start test above, the same
/// configuration with the feed, reaches the lb.s3 bind.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn l2b_a_prod_node_with_dev_looking_config_and_no_feed_refuses_to_start() {
    use crate::admission::product_tests::at_now;
    let (mut cfg, _held, w) = product_config("dev-0123456789abcdef");
    assert!(
        cfg.runtime_dir
            .to_string_lossy()
            .contains("dev-0123456789abcdef"),
        "harness: the configuration carries the dev-looking string"
    );
    cfg.identity_feed = None;
    let agent = l2_agent_for(&cfg, &w);
    let (code, lines) = captured_start(&cfg, &product_start(own_uid, synced_at_now, at_now));
    agent.stop();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("the lb's service decision is the agent's")),
        "harness: the start reached the feed step on a prod identity; {lines:#?}"
    );
    assert_eq!(code, 78, "DENY: no feed in prod; {lines:#?}");
    assert!(
        lines
            .iter()
            .any(|l| l.contains("configuration refused") && l.contains("identity.feed")),
        "DENY: the refusal names identity.feed; {lines:#?}"
    );
    assert!(
        !lines
            .iter()
            .any(|l| l.contains("storage session ready") || l.contains("lb.s3 cannot be bound")),
        "DENY: no session, no bind; {lines:#?}"
    );
    assert!(!lines.iter().any(|l| l.contains("READY=1")), "{lines:#?}");
}

/// WP-D3-17 L2: a fake agent on `cfg`'s runtime directory serving the world's production Lb decision for `cfg`'s
/// store (the start's agent fetch, in place of the provisioned file a `prod` bundle no longer accepts).
#[cfg(not(feature = "bed-file-identity"))]
fn l2_agent_for(
    cfg: &LbConfig,
    w: &crate::admission::product_tests::World,
) -> crate::agent_admission::tests::FakeAgent {
    use crate::agent_admission::tests::{FakeAgent, Reply};
    let s = cfg.identity_store.as_ref().expect("harness: a store");
    let served = w.served_with(s, None, |_| {});
    FakeAgent::spawn(&cfg.runtime_dir, move |_| Reply::Decision(served.clone()))
}

/// WP-D3-17 L2 DENY (the XO's condition: a provisioned `admission_result` bypasses the agent's revocation-checked
/// renewal, so it is never a production source), through the real product start: a `prod` bundle with a provisioned production
/// decision that verifies on its own (the file path loads it), and no agent: exit 75, one WARN naming the readiness
/// reason `service_admission_lb_missing`, no storage session, no bind, never READY. ALLOW pairs: the two product starts
/// above with a fake agent (a `prod` agent-served decision reaches the bind), and the bed starts (`lb_ready`, the
/// `od_lk_25_*` PRESERVE half), whose `dev-*` provisioned file is still accepted.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn l2_a_prod_bundle_with_a_provisioned_file_and_no_agent_does_not_serve_storage_rpc() {
    use crate::admission::product_tests::at_now;
    let (cfg, _held, _w) = product_config("l2-no-agent");
    let store = cfg.identity_store.as_ref().expect("harness: a store");
    assert!(
        crate::admission::load_product(store, at_now, "test").is_ok(),
        "harness: the provisioned production file verifies on its own"
    );
    let (code, lines) = captured_start(&cfg, &product_start(own_uid, synced_at_now, at_now));
    assert!(
        lines.iter().any(
            |l| l.contains("no service decision from the agent at start")
                && l.contains("outcome=\"no_agent\"")
        ),
        "harness: NO DATA, the capture missed the start's agent fetch; {lines:#?}"
    );
    assert_eq!(
        code, 75,
        "DENY: restartable, before any session; {lines:#?}"
    );
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.starts_with("WARN ")
                && l.contains("reason=\"service_admission_lb_missing\"")
                && l.contains("trust_domain=\"prod\""))
            .count(),
        1,
        "DENY: one WARN naming the reason; {lines:#?}"
    );
    assert!(
        !lines.iter().any(|l| l.contains("storage session")
            || l.contains("lb.s3 bound")
            || l.contains("READY=1")),
        "DENY: no session, no bind, never READY; {lines:#?}"
    );
}

/// The body of the item that starts at `marker` in `src`, up to the first line that is `end` (its closing brace).
#[cfg(not(feature = "bed-file-identity"))]
fn item<'a>(src: &'a str, marker: &str, end: &str) -> &'a str {
    let at = src
        .find(marker)
        .unwrap_or_else(|| panic!("harness: no `{marker}`"));
    let rest = &src[at..];
    &rest[..rest
        .find(end)
        .unwrap_or_else(|| panic!("harness: `{marker}` has no end"))]
}

/// S1.23 ALLOW, a product start end to end through `start_client` (what `main` runs once the configuration is valid):
/// it loads the lb's identity from `[identity.store]` and its `lb.s3` endpoint certificate, both on the injected
/// synchronised kernel clock (`kernel-synced`), builds the S3 front end on the same clock (`SyncedClock`) with an
/// empty endpoint directory (one WARN, S1.23 P11), forms the storage session with the in-process acceptor running as
/// the storage account (a uid distinct from the lb's view of its own, SEAM-09 OD-TR-05) and reaches its `lb.s3` bind,
/// which the held port refuses: exit 78 there, never READY.
///
/// DENY, a product build never constructs the bed clock or the bed resolver: nothing the start logs names the bed's
/// clock (`system-bed`) or its file identity, and the product loader's source names neither (the types are not in
/// this build at all: they are `bed-file-identity` only).
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn s1_23_a_product_start_loads_its_identity_endpoint_and_clock_and_reaches_the_lb_s3_bind() {
    use crate::admission::product_tests::at_now;
    use crate::session::product_tests::{acceptor, product_storage};
    let (cfg, _held, w) = product_config("allow");
    // WP-D3-17 L2 (the XO's condition): a `prod` bundle takes its decision from the agent, never the provisioned file
    let agent = l2_agent_for(&cfg, &w);
    let storage = product_storage(&w);
    let mut script = acceptor::Script::conformant(&storage);
    // the world's bundle generation, which both sides send and sign with
    script.trust_bundle_generation = 3;
    let h = acceptor::spawn(&cfg.storage_rpc_socket(), storage, script);
    let (code, lines) = captured_start(&cfg, &product_start(own_uid, synced_at_now, at_now));
    let r = h.join().expect("harness: the acceptor thread");
    agent.stop();
    let has = |what: &str| lines.iter().any(|l| l.contains(what));
    assert!(
        has("the lb's service decision is the agent's"),
        "L2 ALLOW: a prod agent-served decision; {lines:#?}"
    );
    assert!(
        has("configuration") || has("product identity"),
        "harness: NO DATA, the capture missed the start path; {lines:#?}"
    );
    assert_eq!(
        code, 78,
        "ALLOW: the start reached the held lb.s3 port; {lines:#?}"
    );
    assert!(
        lines.iter().any(|l| l.starts_with("INFO ")
            && l.contains("product identity and lb.s3 endpoint certificate verified at load")
            && l.contains("clock=\"kernel-synced\"")),
        "ALLOW: identity and endpoint verified on the synced clock; {lines:#?}"
    );
    assert!(
        r.accepted && r.hello_seen && r.finish_verified == Some(true),
        "ALLOW: storage's side saw the whole handshake and verified the lb's proof: {r:?}"
    );
    assert!(
        has("storage session ready"),
        "ALLOW: the session formed; {lines:#?}"
    );
    assert!(
        lines.iter().any(|l| l.starts_with("ERROR ")
            && l.contains("lb.s3 cannot be bound")
            && l.contains("NET_BIND_PORT_IN_USE")),
        "ALLOW: the start reached its lb.s3 bind; {lines:#?}"
    );
    assert!(!has("READY=1"), "never READY without lb.s3; {lines:#?}");
    #[cfg(feature = "provider-cp-021")]
    {
        assert!(
            lines.iter().any(|l| l.starts_with("INFO ")
                && l.contains("QualifiedNow producer")
                && l.contains("clock=\"kernel-synced\"")),
            "ALLOW: the S3 front end's producer is the synced clock; {lines:#?}"
        );
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.starts_with("WARN ")
                    && l.contains(
                        "no product endpoint source is configured ([metadata] catalog, S1.23 P11)"
                    ))
                .count(),
            1,
            "S1.23 P11: one WARN, never a 78; {lines:#?}"
        );
    }
    // DENY: no bed clock, no bed file identity, at run time
    assert!(!has("system-bed"), "DENY: the bed clock; {lines:#?}");
    assert!(
        !has("bed file identity") && !has("identity.files"),
        "DENY: the bed's file identity; {lines:#?}"
    );
    // DENY: and in the product loader's source
    let main = include_str!("../main.rs");
    let serve = include_str!("../serve.rs");
    for (what, body) in [
        (
            "load",
            item(
                main,
                "#[cfg(not(feature = \"bed-file-identity\"))]\nfn load(",
                "\n}\n",
            ),
        ),
        ("product_front", item(main, "fn product_front(", "\n}\n")),
        (
            "Inputs::endpoint",
            item(serve, "pub(crate) fn endpoint(", "\n    }\n"),
        ),
    ] {
        for bed in [
            "BedClock",
            "HeadClock::Bed",
            "BedFileResolver",
            "bed_clock",
            "system_now_ms",
            "cfg.identity.",
            "loaded(",
        ] {
            assert!(
                !body.contains(bed),
                "DENY: the product `{what}` names {bed}"
            );
        }
    }
}

/// S1.23 DENY, the storage account (SEAM-09 OD-TR-05, SEAM-19 accounts): a lookup that fails closed (here `Absent`)
/// or names the lb's own uid refuses the start, exit 78, before the kernel clock is read and before any HELLO or
/// bind. ALLOW is the product start test's own uid.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn s1_23_a_product_start_refuses_a_missing_or_shared_storage_account() {
    let (cfg, _held, _w) = product_config("account");
    let never_read: crate::kernel_time::KernelRead =
        || panic!("the kernel clock was read after the account refusal");
    let never_id: crate::admission::Clock =
        || panic!("the identity clock was read after the account refusal");
    let absent: fn() -> Result<u32, proc_ids::AccountRefusal> =
        || Err(proc_ids::AccountRefusal::Absent);
    let lbs_own: fn() -> Result<u32, proc_ids::AccountRefusal> =
        || Ok(rustix::process::geteuid().as_raw().wrapping_add(1));
    for (what, lookup) in [("absent", absent), ("the lb's own uid", lbs_own)] {
        let (code, lines) = captured_start(&cfg, &product_start(lookup, never_read, never_id));
        assert_eq!(code, 78, "DENY {what}; {lines:#?}");
        assert!(
            lines
                .iter()
                .any(|l| l.contains("configuration refused")
                    && l.contains("/etc/passwd nvstx-storage")),
            "DENY {what}: the refusal names the account; {lines:#?}"
        );
        assert!(
            !lines
                .iter()
                .any(|l| l.contains("storage session") || l.contains("lb.s3")),
            "DENY {what}: no HELLO, no bind; {lines:#?}"
        );
    }
}

/// S1.23 DENY, the kernel clock at start (SEAM-06 OD-LK-25 widened, XO ruling): unsynchronised (`STA_UNSYNC`,
/// `TIME_ERROR`), a maximum error over 5 s, or an unreadable clock: exit 75 (restarted), one ERROR naming OD-LK-25,
/// before the identity is judged (its clock is never read), before any HELLO or bind, never READY. ALLOW, the same
/// configuration on a synchronised clock: the product start test above.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn s1_23_an_unsynchronised_clock_at_start_exits_75_before_any_bind() {
    use nv_stx_kernel_clock::{STA_UNSYNC, TIME_ERROR};
    let (cfg, _held, _w) = product_config("unsynced");
    let never_id: crate::admission::Clock =
        || panic!("the identity clock was read after the clock refusal");
    let reads: [(&str, crate::kernel_time::KernelRead); 4] = [
        ("STA_UNSYNC", || kernel_at_now(0, STA_UNSYNC, 20_000)),
        ("TIME_ERROR", || kernel_at_now(TIME_ERROR, 0, 20_000)),
        ("maxerror over 5 s", || kernel_at_now(0, 0, 5_000_001)),
        ("unreadable", || Err(std::io::Error::from_raw_os_error(1))),
    ];
    for (what, read) in reads {
        let (code, lines) = captured_start(&cfg, &product_start(own_uid, read, never_id));
        assert_eq!(code, 75, "DENY {what}: restartable; {lines:#?}");
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.starts_with("ERROR ")
                    && l.contains("od=\"OD-LK-25\"")
                    && l.contains("the kernel clock is not synchronised"))
                .count(),
            1,
            "DENY {what}: one ERROR naming OD-LK-25; {lines:#?}"
        );
        assert!(
            !lines
                .iter()
                .any(|l| l.contains("storage session") || l.contains("lb.s3 bound")),
            "DENY {what}: no HELLO, no bind; {lines:#?}"
        );
        assert!(
            !lines.iter().any(|l| l.contains("READY=1")),
            "DENY {what}: never READY; {lines:#?}"
        );
    }
}

/// S1.23 (XO ruling, 10 November 2026: a product lb that logs its refusals nowhere is a defect), the clock refusal
/// reaches the log. The unsynchronised-clock start above, run under the subscriber `main` installs (`log::subscriber`
/// over a buffer, at the default `info` filter): exit 75 and one `nvstx.log.v1` ERROR line naming OD-LK-25 and the
/// rule, with no file path of the configuration in any line. NEGATIVE: the same start with no subscriber still exits
/// 75 and the buffer takes nothing, so the line comes from the layer (tests/bed_log.rs proves `main` installs it).
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn s1_23_the_clock_refusal_is_an_nvstx_log_v1_error_line_at_the_default_filter() {
    use crate::log::capture::{logged, one_record, unlogged};
    let (cfg, _held, _w) = product_config("unsynced-log");
    let never_id: crate::admission::Clock =
        || panic!("the identity clock was read after the clock refusal");
    let unsynced: crate::kernel_time::KernelRead =
        || kernel_at_now(0, nv_stx_kernel_clock::STA_UNSYNC, 20_000);
    let start = product_start(own_uid, unsynced, never_id);
    let (code, lines) = logged(|| crate::start_client(&cfg, &start));
    assert_eq!(code, 75, "{lines:#?}");
    let r = one_record(&lines, "the kernel clock is not synchronised");
    assert_eq!(r["sev"], "ERROR", "{r}");
    assert_eq!(r["f"]["od"], "OD-LK-25", "{r}");
    assert!(
        r["msg"]
            .as_str()
            .is_some_and(|m| m.contains("READY is withheld") && m.contains("exit 75")),
        "the rule text; {r}"
    );
    // no file value: every path of this configuration (the world's store, the runtime directory) is under temp_dir
    let tmp = std::env::temp_dir();
    let tmp = tmp.to_str().expect("utf-8");
    assert!(
        !lines.iter().any(|l| l.contains(tmp)),
        "no file value; {lines:#?}"
    );
    // NEGATIVE: no subscriber, the same refusal, nothing captured
    let (code, lines) = unlogged(|| crate::start_client(&cfg, &start));
    assert_eq!(code, 75, "the same refusal; {lines:#?}");
    assert!(lines.is_empty(), "NEGATIVE: {lines:#?}");
}

// ---- S1.23 P11: `[metadata] catalog`, the product endpoint directory's source ---------------------------------

/// S1.23 P11, storage's three catalog keys in a product build. ALLOW: all three parse, normalized; none is no
/// catalog; an empty `[metadata]` table too. DENY, each storage's refusal: two of the three, a relative path, a `.` or
/// `..` segment, a minimum of 0, a floor that is the catalog file (also after normalization), an unknown key.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn s1_23_p11_the_catalog_keys_are_all_three_or_none() {
    let with = |tag: &str, m: Value| {
        let mut v = values(tag);
        v["metadata"] = m;
        v
    };
    let c = parse_mapped(&file(
        with(
            "cat-ok",
            json!({
                "catalog": "/var/lib/nv-stx/lb//catalog.cbor",
                "catalog_min_generation": 3,
                "catalog_floor": "/var/lib/nv-stx/lb/catalog.floor/"
            }),
        ),
        ROLE,
    ))
    .expect("ALLOW: the three keys");
    assert_eq!(
        c.catalog,
        Some(CatalogConfig {
            path: PathBuf::from("/var/lib/nv-stx/lb/catalog.cbor"),
            min_generation: core::num::NonZeroU64::new(3).expect("3"),
            floor: PathBuf::from("/var/lib/nv-stx/lb/catalog.floor"),
        })
    );
    let none = parse_mapped(&file(values("cat-none"), ROLE)).expect("ALLOW: no [metadata]");
    assert_eq!(none.catalog, None);
    let empty =
        parse_mapped(&file(with("cat-empty", json!({})), ROLE)).expect("ALLOW: an empty table");
    assert_eq!(empty.catalog, None);
    let good = || {
        json!({
            "catalog": "/var/lib/nv-stx/lb/catalog.cbor",
            "catalog_min_generation": 1,
            "catalog_floor": "/var/lib/nv-stx/lb/catalog.floor"
        })
    };
    let mut cases: Vec<(&str, Value, &str, &str)> = Vec::new();
    for k in ["catalog", "catalog_min_generation", "catalog_floor"] {
        let mut m = good();
        m.as_object_mut().expect("table").remove(k);
        cases.push((
            "two of three",
            m,
            "metadata.catalog",
            "metadata.catalog, metadata.catalog_min_generation and metadata.catalog_floor are set together or not at all",
        ));
    }
    for (key, bad, rule) in [
        (
            "catalog",
            "var/lib/catalog.cbor",
            "must be an absolute path",
        ),
        ("catalog_floor", "catalog.floor", "must be an absolute path"),
        (
            "catalog",
            "/var/lib/../catalog.cbor",
            "must not contain `.` or `..`",
        ),
        (
            "catalog_floor",
            "/var/./lib/catalog.floor",
            "must not contain `.` or `..`",
        ),
    ] {
        let mut m = good();
        m[key] = json!(bad);
        let k = if key == "catalog" {
            "metadata.catalog"
        } else {
            "metadata.catalog_floor"
        };
        cases.push(("a path rule", m, k, rule));
    }
    let mut m = good();
    m["catalog_min_generation"] = json!(0);
    cases.push((
        "a minimum of 0",
        m,
        "metadata.catalog_min_generation",
        "must be at least 1",
    ));
    let mut m = good();
    m["catalog_floor"] = json!("/var/lib/nv-stx/lb//catalog.cbor");
    cases.push((
        "the floor is the catalog",
        m,
        "metadata.catalog_floor",
        "must not be the catalog file",
    ));
    for (i, (what, m, key, rule)) in cases.into_iter().enumerate() {
        let e = refused(with(&format!("cat-deny-{i}"), m));
        assert_eq!(e, LbConfigError::Field { key, rule }, "DENY {what}");
    }
    let mut m = good();
    m["catalog_source"] = json!("/x");
    assert_eq!(
        refused(with("cat-unknown", m)).rule(),
        "DEP_CONFIG_UNKNOWN_KEY"
    );
}

/// S1.23 P11: a bed build keeps its `identity.files.endpoints` directory and refuses `[metadata]` as an unknown key, as
/// before (its endpoint source is the bed file only).
#[cfg(feature = "bed-file-identity")]
#[test]
fn s1_23_p11_a_bed_build_refuses_the_metadata_table() {
    let mut v = values("bed-metadata");
    v["metadata"] = json!({
        "catalog": "/var/lib/nv-stx/lb/catalog.cbor",
        "catalog_min_generation": 1,
        "catalog_floor": "/var/lib/nv-stx/lb/catalog.floor"
    });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
}

/// S1.23 P11 through the real product start (`start_client`), the door between the `[identity.store]` load and the
/// `lb.s3` bind. ALLOW: a root-signed catalog with the certificate's row and another lb's row: one INFO with the counts
/// (one bound, one not, never an alias), the floor file becomes the generation, no refusal, and the start reaches its
/// `lb.s3` bind. DENY (F4, OD-MD-36 C1): the same catalog under another root: exactly one ERROR with the rule and the
/// key and no alias, no floor file, never a 78 of its own: the start still reaches the `lb.s3` bind.
#[cfg(all(feature = "provider-cp-021", not(feature = "bed-file-identity")))]
#[test]
fn s1_23_p11_a_product_start_binds_with_an_accepted_or_a_refused_catalog() {
    use crate::admission::product_tests::{ALIAS, NOW_S, at_now, pki};
    use crate::pipeline::catalog_door::tests::{Row, bundle, document, signed};
    use crate::session::product_tests::{acceptor, product_storage};
    let rows = [
        Row {
            alias: ALIAS,
            endpoint: [0x45; 16],
            namespace: [0x22; 16],
            state: "active",
        },
        Row {
            alias: "ns-b.s3.example.test",
            endpoint: [0x46; 16],
            namespace: [0x23; 16],
            state: "active",
        },
    ];
    for accepted in [true, false] {
        let tag = if accepted { "cat-allow" } else { "cat-deny" };
        let (mut cfg, _held, w) = product_config(tag);
        let b = bundle(&w);
        let doc = document(b.trust_domain(), b.cluster_id(), &rows);
        let signer = if accepted {
            None
        } else {
            Some(pki::new_root(NOW_S - 3600, NOW_S + 86_400).expect("another root"))
        };
        let d = scratch(&format!("{tag}-catalog"));
        let path = d.join("catalog.cbor");
        let floor = d.join("catalog.floor");
        let _ = std::fs::remove_file(&floor);
        std::fs::write(&path, signed(signer.as_ref().unwrap_or(&w.root), 4, &doc)).expect("write");
        cfg.catalog = Some(CatalogConfig {
            path,
            min_generation: core::num::NonZeroU64::MIN,
            floor: floor.clone(),
        });
        // WP-D3-17 L2 (the XO's condition): a `prod` bundle takes its decision from the agent
        let agent = l2_agent_for(&cfg, &w);
        let storage = product_storage(&w);
        let mut script = acceptor::Script::conformant(&storage);
        script.trust_bundle_generation = 3;
        let h = acceptor::spawn(&cfg.storage_rpc_socket(), storage, script);
        let (code, lines) = captured_start(&cfg, &product_start(own_uid, synced_at_now, at_now));
        let _ = h.join().expect("harness: the acceptor thread");
        agent.stop();
        let has = |what: &str| lines.iter().any(|l| l.contains(what));
        assert!(
            has("product identity"),
            "harness: NO DATA, the capture missed the start; {lines:#?}"
        );
        // both: the start goes on to its lb.s3 bind (the held port refuses it: 78 there, never at the door)
        assert_eq!(code, 78, "{tag}; {lines:#?}");
        assert!(
            lines.iter().any(|l| l.starts_with("ERROR ")
                && l.contains("lb.s3 cannot be bound")
                && l.contains("NET_BIND_PORT_IN_USE")),
            "{tag}: the start reached its lb.s3 bind; {lines:#?}"
        );
        assert!(
            !has("configuration refused"),
            "{tag}: the door never refuses the start; {lines:#?}"
        );
        assert!(
            !has("no product endpoint source"),
            "{tag}: a catalog is configured; {lines:#?}"
        );
        let loaded: Vec<&String> = lines
            .iter()
            .filter(|l| l.contains("endpoint directory loaded from the signed metadata catalog"))
            .collect();
        let refusals: Vec<&String> = lines
            .iter()
            .filter(|l| l.starts_with("ERROR ") && l.contains("metadata catalog is refused"))
            .collect();
        // SEAM-07 INV-S3-39: no alias in any line
        assert!(
            !lines
                .iter()
                .any(|l| l.contains(ALIAS) || l.contains("ns-b.s3")),
            "{tag}: no alias; {lines:#?}"
        );
        if accepted {
            assert_eq!(loaded.len(), 1, "ALLOW: one INFO; {lines:#?}");
            assert!(
                loaded[0].starts_with("INFO ")
                    && loaded[0].contains("generation=4")
                    && loaded[0].contains("bound=1")
                    && loaded[0].contains("not_bound=1"),
                "ALLOW: the counts; {lines:#?}"
            );
            assert!(refusals.is_empty(), "ALLOW: no refusal; {lines:#?}");
            assert_eq!(
                std::fs::read(&floor).expect("ALLOW: the floor file"),
                b"4\n"
            );
        } else {
            assert!(loaded.is_empty(), "DENY: nothing loaded; {lines:#?}");
            assert_eq!(refusals.len(), 1, "DENY: exactly one ERROR; {lines:#?}");
            assert!(
                refusals[0].contains("rule=\"ID_CERT_CHAIN_INVALID\"")
                    && refusals[0].contains("setting=\"metadata.catalog\""),
                "DENY: the rule and the key; {lines:#?}"
            );
            assert!(!floor.exists(), "DENY: no floor file");
        }
    }
}

/// q114 (operator decision, 12 November 2026: "48 on big hosts only"): the exec pool per deployment profile. A generic
/// host's build opens 48 exec sessions to a storage of 56; the BlueField card's stays at 32 to a storage of 40, until a
/// card A/B (which resizes the RDMA locked-memory limit first). Both profiles are pinned in every build, and this build
/// is pinned to its own (the `generic` feature).
#[test]
fn the_generic_host_profile_opens_48_exec_sessions_and_the_card_32() {
    // generic host (x86_64 and arm64 generic builds)
    assert_eq!(
        (max_exec_sessions(true), storage_max_sessions(true)),
        (48, 56)
    );
    assert_eq!(
        exec_sessions_sized(1, storage_max_sessions(true), max_exec_sessions(true)),
        Some(48)
    );
    // BlueField card
    assert_eq!(
        (max_exec_sessions(false), storage_max_sessions(false)),
        (32, 40)
    );
    assert_eq!(
        exec_sessions_sized(1, storage_max_sessions(false), max_exec_sessions(false)),
        Some(32)
    );
    // this build
    assert_eq!(GENERIC_HOST, cfg!(feature = "generic"));
    assert_eq!(
        MAX_EXEC_SESSIONS,
        if cfg!(feature = "generic") { 48 } else { 32 }
    );
    // a product start opens this host's default pool (absent lbs_per_storage: 1)
    let c = parse_mapped(&file(values("profile-pool"), ROLE)).expect("valid");
    assert_eq!(c.exec_sessions, default_exec_sessions());
}

/// q114 (panel wfa78699 M2): nv-stx-storage now holds 56 sessions only on a big generic host and 40 on every smaller
/// one, so the lb sizes each share by the same host class. ALLOW: a big generic host keeps the 56/48 shares. DENY: on a
/// small host no share of 1-7 lbs (with their META-only sessions and the re-established slot) exceeds storage's 40.
#[test]
fn q114_lb_shares_fit_the_storage_sessions_of_this_host_class() {
    // ALLOW: big generic host, the 56-session storage: one lb keeps its 48
    assert_eq!(
        exec_sessions_sized(1, storage_max_sessions(true), max_exec_sessions(true)),
        Some(48)
    );
    // DENY: small host (40-session storage): every share's exec + META sessions fit, with one slot spare
    for share in 1..=MAX_LBS_PER_STORAGE {
        let exec =
            exec_sessions_sized(share, storage_max_sessions(false), max_exec_sessions(false))
                .expect("every share fits a small host");
        let meta = if exec > 1 { META_SESSIONS } else { 0 };
        assert!(
            share * (exec + meta) < storage_max_sessions(false),
            "share {share}: {exec} + {meta}"
        );
    }
    // this process: its shares are its own class's
    let big = big_generic_host();
    assert_eq!(big, default_exec_sessions() == 48);
    for share in 1..=MAX_LBS_PER_STORAGE {
        assert_eq!(
            exec_sessions_here(share),
            exec_sessions_sized(share, storage_max_sessions(big), max_exec_sessions(big))
        );
    }
}

/// q114 (Rob: "48 on big hosts only"; option text "Raise to 48 for large generic hosts; the BF3 card stays at 32"):
/// the 48-session pool is a generic host's default only at or above the measured size class (aisf2, i8ge.24xlarge:
/// 96 vCPU, 768 GiB); every smaller host and the card open 32.
#[test]
fn q114_only_a_big_generic_host_defaults_to_48_exec_sessions() {
    let gib = 1024 * 1024;
    // ALLOW: the measured class and above, on a generic build
    for (cpus, mem_kib) in [
        (96, 755 * gib),
        (96, BIG_HOST_MIN_MEM_KIB),
        (192, 1536 * gib),
    ] {
        assert!(host_is_big(cpus, mem_kib), "{cpus} CPUs, {mem_kib} KiB");
        assert_eq!(exec_sessions_default(true, host_is_big(cpus, mem_kib)), 48);
    }
    // DENY: a smaller generic host (fewer CPUs, less memory, either one short, or unreadable as 0) keeps 32
    for (cpus, mem_kib) in [
        (72, 576 * gib),
        (64, 512 * gib),
        (95, 768 * gib),
        (96, BIG_HOST_MIN_MEM_KIB - 1),
        (0, 0),
        (96, 0),
        (0, 768 * gib),
    ] {
        assert!(!host_is_big(cpus, mem_kib), "{cpus} CPUs, {mem_kib} KiB");
        assert_eq!(exec_sessions_default(true, host_is_big(cpus, mem_kib)), 32);
    }
    // DENY: the card's build never takes 48, however big the host reads
    assert_eq!(exec_sessions_default(false, true), 32);
    assert_eq!(exec_sessions_default(false, false), 32);
    // the default never exceeds the build's ceiling (the bed key's range)
    assert!(default_exec_sessions() <= MAX_EXEC_SESSIONS);
    assert!(matches!(default_exec_sessions(), 32 | 48));
    if !GENERIC_HOST {
        assert_eq!(default_exec_sessions(), 32);
    }
}

/// S1.17 (WP-D0-17), ALLOW and PRESERVE, in every build with CP-018 linked (a product build's `default` and `generic`
/// feature sets as well as the bed's): `authz.cp018_provider` is the same key, parser and meaning as the bed's. The
/// oracle is the bed tool's `BED_CP018` text and SEAM-02's `ProviderRef` layout (package 16, release 16, digest 32
/// bytes, no header). Absent admits no provider (`None`). DENY: a short value, uppercase hex, an all-zero package ID
/// and a trailing byte are refused at load (exit 78), never read as "no provider"; an unknown key in the table too.
#[cfg(feature = "provider-cp-018")]
#[test]
fn s117_every_cp018_build_takes_the_cp018_provider_release() {
    let bed = format!("{}{}{}", "18".repeat(16), "19".repeat(16), "1a".repeat(32));
    let mut v = values("cp018");
    v["authz"] = json!({ "cp018_provider": bed });
    let want = nv_stx_types::profile::ProviderRef {
        package: nv_stx_types::id::PackageId::from_bytes([0x18; 16]).expect("an ID"),
        release: nv_stx_types::id::ReleaseId::from_bytes([0x19; 16]).expect("an ID"),
        release_digest: nv_stx_types::ArtifactDigest([0x1a; 32]),
    };
    assert_eq!(
        parse_mapped(&file(v, ROLE)).expect("valid").cp018_provider,
        Some(want)
    );
    assert_eq!(
        parse_mapped(&file(values("cp018-absent"), ROLE))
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
                LbConfigError::Field {
                    key: "authz.cp018_provider",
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

/// S1.17, DENY at the parser: a build without CP-018 linked has nothing to admit and refuses `[authz]` as an unknown key
/// (exit 78). PRESERVE: the same values without it load.
#[cfg(not(feature = "provider-cp-018"))]
#[test]
fn s117_authz_is_refused_without_cp018_linked() {
    let mut v = values("no-authz");
    v["authz"] = json!({ "cp018_provider": "18".repeat(64) });
    assert_eq!(refused(v).rule(), "DEP_CONFIG_UNKNOWN_KEY");
    assert!(parse_mapped(&file(values("no-authz-ok"), ROLE)).is_ok());
}

/// S5.8 slice 6: the ingress group [`with_readiness`] configures.
const READINESS_IG: &str = "ig_0123456789abcdefghjkmnpqrs";

/// S5.8 slice 4: `[readiness]` with `[net.management]` (and an optional `net.listeners.lb_readiness.port`); slice 6:
/// with its `ingress_group`; slice 7: with `allowed_sources`.
fn with_readiness(mut v: Value) -> Value {
    v["net"]["management"] = json!({ "interface": "oob_net0", "address": "192.0.2.10" });
    v["readiness"] = json!({
        "pool": "p_5be0c1",
        "member": "m_a1",
        "ingress_group": READINESS_IG,
        "allowed_sources": ["192.0.2.20", "10.9.0.0/24", "2001:db8:5::/48"],
    });
    v
}

/// S5.8 slice 4: a product build takes `[readiness]` with its Management binding (default port 7444, or the override);
/// each half alone, a bad token, a bad address or port 0 is refused.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn a_production_build_takes_readiness_with_its_management_binding() {
    // PRESERVE: absent, nothing is bound
    let c = parse_mapped(&file(values("rdy-none"), ROLE)).expect("valid");
    assert_eq!(c.readiness, None);
    let c = parse_mapped(&file(with_readiness(values("rdy-ok")), ROLE)).expect("valid");
    let r = c.readiness.expect("readiness");
    assert_eq!(r.management.plane, NetworkPlane::Management);
    assert_eq!(r.management.interface.as_str(), "oob_net0");
    assert_eq!(r.listener.listener, LB_READINESS);
    assert_eq!(r.listener.port, Some(LB_READINESS_DEFAULT_PORT));
    assert_eq!((r.pool.as_str(), r.member.as_str()), ("p_5be0c1", "m_a1"));
    assert_eq!(r.ingress_group.to_text(), READINESS_IG);
    let mut v = with_readiness(values("rdy-port"));
    v["net"]["listeners"]["lb_readiness"] = json!({ "port": 17444 });
    let c = parse_mapped(&file(v, ROLE)).expect("valid");
    assert_eq!(c.readiness.expect("readiness").listener.port, Some(17444));
    // DENY: one rule each
    type Break = fn(&mut Value);
    let cases: [(&str, Break); 7] = [
        ("net.management", |v| {
            v["net"].as_object_mut().expect("net").remove("management");
        }),
        ("net.management", |v| {
            v.as_object_mut().expect("values").remove("readiness");
        }),
        ("readiness.pool", |v| {
            v["readiness"]["pool"] = json!("P_UPPER")
        }),
        ("readiness.member", |v| v["readiness"]["member"] = json!("")),
        ("net.management.address", |v| {
            v["net"]["management"]["address"] = json!("oob")
        }),
        ("net.listeners.lb_readiness.port", |v| {
            v["net"]["listeners"]["lb_readiness"] = json!({ "port": 0 })
        }),
        ("net.management.interface", |v| {
            v["net"]["management"]["interface"] = json!("")
        }),
    ];
    for (key, break_it) in cases {
        let mut v = with_readiness(values("rdy-deny"));
        break_it(&mut v);
        match refused(v) {
            LbConfigError::Field { key: k, .. } => assert_eq!(k, key),
            other => panic!("{key}: {other:?}"),
        }
    }
    // a port override alone is refused too
    let mut v = values("rdy-port-alone");
    v["net"]["listeners"]["lb_readiness"] = json!({ "port": 7444 });
    match refused(v) {
        LbConfigError::Field { key, .. } => assert_eq!(key, "net.listeners.lb_readiness.port"),
        other => panic!("{other:?}"),
    }
}

/// S5.8 slice 6, DENY (SEAM-13 INV-ID-48, nv-stx7's ruling (a)): `[readiness]` without `ingress_group` refuses the
/// start (exit 78): the probe verifier is never built unbound. PRESERVE: the same values with it load.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn readiness_without_an_ingress_group_refuses_the_start() {
    let mut v = with_readiness(values("rdy-ig-missing"));
    v["readiness"]
        .as_object_mut()
        .expect("readiness")
        .remove("ingress_group");
    let e = refused(v);
    assert_eq!(e.rule(), "DEP_CONFIG_INVALID");
    match e {
        LbConfigError::Field { key, .. } => assert_eq!(key, "readiness.ingress_group"),
        other => panic!("{other:?}"),
    }
    assert!(parse_mapped(&file(with_readiness(values("rdy-ig-ok")), ROLE)).is_ok());
}

/// S5.8 slice 6, DENY (nv-stx7's ruling (a), (b)): an `ingress_group` that is not a canonical `IngressGroupId` refuses
/// the start (exit 78): uppercase (no case folding), another kind's prefix, free text, a wrong length, the all-zero
/// ID, an empty string and a non-string.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn readiness_with_a_malformed_ingress_group_refuses_the_start() {
    for bad in [
        json!("IG_0123456789ABCDEFGHJKMNPQRS"),
        json!("ig_0123456789ABCDEFGHJKMNPQRS"),
        json!("fr_0123456789abcdefghjkmnpqrs"),
        json!("ig_test"),
        json!("ig_0123456789abcdefghjkmnpqrs0"),
        json!("ig_00000000000000000000000000"),
        json!(""),
    ] {
        let mut v = with_readiness(values("rdy-ig-bad"));
        v["readiness"]["ingress_group"] = bad.clone();
        match refused(v) {
            LbConfigError::Field { key, .. } => assert_eq!(key, "readiness.ingress_group", "{bad}"),
            other => panic!("{bad}: {other:?}"),
        }
    }
    // a non-string is refused by the parser (exit 78 as well)
    let mut v = with_readiness(values("rdy-ig-int"));
    v["readiness"]["ingress_group"] = json!(7);
    assert!(matches!(refused(v), LbConfigError::Effective(_)));
}

/// S5.8 slice 7, PRESERVE: a valid `allowed_sources` list loads as typed networks, a host as its /32 or /128.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn readiness_takes_a_valid_allowed_sources_list() {
    use nv_stx_net::egress::IpNet;
    let mut v = with_readiness(values("rdy-src-ok"));
    v["readiness"]["allowed_sources"] = json!([
        "192.0.2.20",
        "10.9.0.0/24",
        "2001:db8::7",
        "2001:db8:5::/48"
    ]);
    let c = parse_mapped(&file(v, ROLE)).expect("valid");
    let net = |a: &str, prefix| IpNet {
        addr: a.parse().unwrap(),
        prefix,
    };
    assert_eq!(
        c.readiness.expect("readiness").allowed_sources,
        vec![
            net("192.0.2.20", 32),
            net("10.9.0.0", 24),
            net("2001:db8::7", 128),
            net("2001:db8:5::", 48),
        ]
    );
}

/// S5.8 slice 7, DENY (fail closed): `allowed_sources` missing, empty, malformed or any-source refuses the start (exit
/// 78, `DEP_CONFIG_INVALID`, key `readiness.allowed_sources`): `0.0.0.0/0` and `::/0` are not an allowlist, and
/// neither is a DNS name, a bad prefix, host bits below the prefix, the unspecified address or an IPv4-mapped entry.
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn readiness_without_a_valid_allowed_sources_list_refuses_the_start() {
    let key_of = |v: Value| {
        let e = refused(v);
        assert_eq!(e.rule(), "DEP_CONFIG_INVALID");
        match e {
            LbConfigError::Field { key, .. } => key,
            other => panic!("{other:?}"),
        }
    };
    let mut v = with_readiness(values("rdy-src-missing"));
    v["readiness"]
        .as_object_mut()
        .expect("readiness")
        .remove("allowed_sources");
    assert_eq!(key_of(v), "readiness.allowed_sources");
    for bad in [
        json!([]),
        json!(["0.0.0.0/0"]),
        json!(["::/0"]),
        json!(["192.0.2.20", "0.0.0.0/0"]),
        json!(["10.0.0.0/0"]),
        json!(["haproxy-1.example"]),
        json!(["192.0.2.20/33"]),
        json!(["2001:db8::/129"]),
        json!(["10.9.0.0/"]),
        json!(["10.9.0.0/024"]),
        json!(["10.9.0.0/+24"]),
        json!(["10.9.0.0/24/8"]),
        json!(["10.9.0.1/24"]),
        json!(["0.0.0.0"]),
        json!(["::"]),
        json!(["::ffff:192.0.2.20"]),
        json!([" 192.0.2.20"]),
        json!(["[::1]"]),
        json!([""]),
    ] {
        let mut v = with_readiness(values("rdy-src-bad"));
        v["readiness"]["allowed_sources"] = bad.clone();
        assert_eq!(key_of(v), "readiness.allowed_sources", "{bad}");
    }
    // a non-list is refused by the parser (exit 78 as well)
    let mut v = with_readiness(values("rdy-src-str"));
    v["readiness"]["allowed_sources"] = json!("192.0.2.20");
    assert!(matches!(refused(v), LbConfigError::Effective(_)));
}

/// S5.8 slice 8: `[readiness] drain_s` defaults to 10 s and takes 1 and `DRAIN_S_MAX`; 0, past the ceiling or a
/// value that is not a non-negative integer refuses the start (exit 78; `readiness.drain_s` for a range refusal).
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn readiness_drain_s_defaults_to_10_and_is_bounded() {
    use std::time::Duration;
    let max = crate::config::DRAIN_S_MAX;
    let c = parse_mapped(&file(with_readiness(values("rdy-drain-def")), ROLE)).expect("valid");
    assert_eq!(
        c.readiness.expect("readiness").drain,
        Duration::from_secs(10)
    );
    for ok in [1, 10, max] {
        let mut v = with_readiness(values("rdy-drain-ok"));
        v["readiness"]["drain_s"] = json!(ok);
        let c = parse_mapped(&file(v, ROLE)).expect("valid");
        assert_eq!(
            c.readiness.expect("readiness").drain,
            Duration::from_secs(u64::from(ok))
        );
    }
    for bad in [0, max + 1, nv_stx_net::ingress::MAX_DRAIN_BOUND_S, u32::MAX] {
        let mut v = with_readiness(values("rdy-drain-bad"));
        v["readiness"]["drain_s"] = json!(bad);
        let e = refused(v);
        assert_eq!(e.rule(), "DEP_CONFIG_INVALID", "{bad}");
        match e {
            LbConfigError::Field { key, .. } => assert_eq!(key, "readiness.drain_s", "{bad}"),
            other => panic!("{bad}: {other:?}"),
        }
    }
    // (a fraction never reaches the parser: the canonical effective config refuses non-integer numbers)
    for bad in [json!(-1), json!("10")] {
        let mut v = with_readiness(values("rdy-drain-type"));
        v["readiness"]["drain_s"] = bad.clone();
        assert!(matches!(refused(v), LbConfigError::Effective(_)), "{bad}");
    }
}

/// S5.8 slice 8 (XO MAJOR, 19 Nov): the shipped lb unit's `TimeoutStopSec=` leaves room for the largest drain window
/// plus the stop budget after it, so systemd never SIGKILLs a configured drain. Read from the unit file itself: a unit
/// change that breaks the bound turns this red.
#[test]
fn the_lb_units_stop_timeout_covers_the_largest_drain_window() {
    // the stop budget kept after the window: the final flush and the shutdown
    const STOP_BUDGET_AFTER_DRAIN_S: u32 = 15;
    let unit = format!(
        "{}/../../packaging/lb/systemd/nv-stx-lb.service",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&unit).expect("the lb unit file");
    let values: Vec<&str> = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("TimeoutStopSec="))
        .collect();
    assert_eq!(values.len(), 1, "one TimeoutStopSec= line: {values:?}");
    let v = values[0].trim();
    let secs: u32 = v
        .strip_suffix('s')
        .unwrap_or(v)
        .parse()
        .unwrap_or_else(|e| panic!("TimeoutStopSec={v} is not whole seconds: {e}"));
    assert!(
        crate::config::DRAIN_S_MAX + STOP_BUDGET_AFTER_DRAIN_S <= secs,
        "DRAIN_S_MAX {} + stop budget {} > TimeoutStopSec {secs}",
        crate::config::DRAIN_S_MAX,
        STOP_BUDGET_AFTER_DRAIN_S
    );
}

/// S5.8 slice 4: a bed build refuses `[readiness]` (no frontend plane to verify a probe under).
#[cfg(feature = "bed-file-identity")]
#[test]
fn the_bed_build_refuses_readiness() {
    match refused(with_readiness(values("rdy-bed"))) {
        LbConfigError::Field { key, .. } => assert_eq!(key, "readiness"),
        other => panic!("{other:?}"),
    }
}
