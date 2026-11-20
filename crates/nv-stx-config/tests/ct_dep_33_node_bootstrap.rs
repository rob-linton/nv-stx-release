//! CT-DEP-33 (the bootstrap half; layering, floors and provenance come with the layering engine): `node.toml`,
//! schema `nv-stx.node-bootstrap.v1` (SEAM-19 §3.10, INV-DEP-41, INV-DEP-14).
//! - PRESERVE: the §3.10 example, read from the seam document itself, parses with every value as written; a file with
//!   only the required keys parses to the documented defaults.
//! - DENY: unknown keys at every level (with their exact path), mode and epoch keys, `[enrollment]`, another schema,
//!   wildcard and port-0 binds, bad interfaces, presets, budgets and servo owners are all refused.
//! - The JSON schema in `schemas/config/` declares exactly the parser's keys, and both cover the document's example.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeSet;
use std::net::SocketAddr;

use nv_stx_config::bootstrap::{
    BootstrapError, DECLARED_KEYS, FeedRefusal, FeedValues, IDENTITY_KEYS, IdentityInput,
    NodeBootstrap, SERVICE_TTL_MAX_S,
};

fn root() -> String {
    format!("{}/../..", env!("CARGO_MANIFEST_DIR"))
}

/// The `node.toml` example of SEAM-19 §3.10, taken from the document (the independent source of the format).
fn document_example() -> String {
    let doc = std::fs::read_to_string(format!(
        "{}/PLANS/architecture/seams/SEAM-19-deployment-runtime.md",
        root()
    ))
    .unwrap();
    let start = doc
        .find("```toml\n# /etc/nv-stx/node.toml\n")
        .unwrap_or_else(|| {
            panic!("harness: the §3.10 node.toml example block is not in SEAM-19 (NO DATA)")
        });
    let body = &doc[start + "```toml\n".len()..];
    body[..body
        .find("\n```")
        .expect("harness: unterminated example block")]
        .to_owned()
}

const MINIMAL: &str = r#"
schema = "nv-stx.node-bootstrap.v1"
instance_id = "bf-1"
[management]
bind = ["10.9.1.2:7443"]
interface = "oob_net0"
"#;

/// MINIMAL with one more line appended to the named table (or the top level for "").
fn with(table: &str, line: &str) -> String {
    match table {
        "" => format!("{line}\n{MINIMAL}"),
        "management" => format!("{MINIMAL}{line}\n"),
        t => format!("{MINIMAL}[{t}]\n{line}\n"),
    }
}

fn err(text: &str) -> BootstrapError {
    NodeBootstrap::parse(text).expect_err("must be refused")
}

fn unknown(text: &str) -> String {
    match err(text) {
        BootstrapError::UnknownKey { path } => path,
        e => panic!("expected UnknownKey, got {e:?}"),
    }
}

fn invalid(text: &str) -> String {
    match err(text) {
        BootstrapError::Invalid { path, .. } => path,
        e => panic!("expected Invalid, got {e:?}"),
    }
}

#[test]
fn ct_dep_33_document_example_parses_as_written() {
    let b = NodeBootstrap::parse(&document_example()).unwrap();
    assert_eq!(b.instance_id, "bf-instance-017");
    assert_eq!(b.topology.site.as_deref(), Some("melbourne-dc1"));
    assert_eq!(b.topology.rack.as_deref(), Some("rack-07"));
    assert_eq!(b.topology.server.as_deref(), Some("storage-server-012"));
    assert_eq!(b.topology.power_domain.as_deref(), Some("feed-a-b"));
    assert_eq!(
        b.management.bind,
        vec!["10.9.1.2:7443".parse::<SocketAddr>().unwrap()]
    );
    assert_eq!(b.management.interface, "oob_net0");
    assert!(b.management.local_socket);
    assert_eq!(b.resources.preset.to_string(), "empty-core@2");
    assert_eq!(b.resources.state_budget_bytes.get(), 16_777_216);
    assert_eq!(b.resources.staging_budget_bytes.get(), 2_147_483_648);
    assert!(!b.development.dedicated_card);
    assert_eq!(b.time.servo_owner, "platform");
}

#[test]
fn ct_dep_33_required_keys_only_take_the_documented_defaults() {
    let b = NodeBootstrap::parse(MINIMAL).unwrap();
    // the defaults equal the §3.10 example's values
    let doc = NodeBootstrap::parse(&document_example()).unwrap();
    assert_eq!(b.resources, doc.resources);
    assert_eq!(b.development, doc.development);
    assert_eq!(b.time, doc.time);
    assert!(b.management.local_socket);
    assert_eq!(b.topology, Default::default());
    // DENY: each required key is required
    for (drop, path) in [
        ("instance_id = \"bf-1\"\n", "instance_id"),
        ("bind = [\"10.9.1.2:7443\"]\n", "management.bind"),
        ("interface = \"oob_net0\"\n", "management.interface"),
    ] {
        match err(&MINIMAL.replace(drop, "")) {
            BootstrapError::Missing { path: p } => assert_eq!(p, path),
            e => panic!("{path}: expected Missing, got {e:?}"),
        }
    }
    let no_mgmt = "schema = \"nv-stx.node-bootstrap.v1\"\ninstance_id = \"bf-1\"\n";
    assert!(matches!(err(no_mgmt), BootstrapError::Missing { path } if path == "management"));
}

#[test]
fn ct_dep_33_unknown_keys_are_refused_with_their_path() {
    assert_eq!(unknown(&with("", "colour = \"blue\"")), "colour");
    assert_eq!(
        unknown(&with("management", "bnd = [\"10.9.1.3:7443\"]")),
        "management.bnd"
    );
    assert_eq!(
        unknown(&with("topology", "power_domain = \"x\"")),
        "topology.power_domain"
    );
    assert_eq!(
        unknown(&with("resources", "state_budget = 1")),
        "resources.state_budget"
    );
    assert_eq!(
        unknown(&with("time", "ntp_server = \"x\"")),
        "time.ntp_server"
    );
    // no [enrollment] table: console URL and trust live only in ConsoleBinding 0x8021 (§3.10)
    assert_eq!(
        unknown(&with("enrollment", "console_url = \"https://c\"")),
        "enrollment"
    );
}

/// OQ-D0-17 (B) slice 1, SEAM-13 INV-ID-25: the agent's `node.toml` carries no meta-plane (PD/TiKV) credential; only
/// the CP-019 broker in storage, TiKV and PD hold `meta` identities, and the agent reads PD's view from that broker.
/// DENY: a `[meta_plane]` table (with any key) and a credential key placed at the top level or in `[management]` are
/// refused as unknown, with their path. A second, independent check: no table or key the parser declares names a
/// meta-plane table or a key or certificate file. PRESERVE: the minimal file still parses.
#[test]
fn ct_dep_33_node_toml_carries_no_meta_plane_credential() {
    for line in [
        "client_key_file = \"/etc/nv-stx/meta/client.key\"",
        "client_cert_file = \"/etc/nv-stx/meta/client.pem\"",
        "pd_endpoints = [\"10.0.0.1:2379\"]",
        "ca_file = \"/etc/nv-stx/meta/ca.pem\"",
    ] {
        assert_eq!(unknown(&with("meta_plane", line)), "meta_plane", "{line}");
    }
    assert_eq!(
        unknown(&format!("{MINIMAL}[meta_plane]\n")),
        "meta_plane",
        "an empty [meta_plane] table"
    );
    assert_eq!(
        unknown(&with(
            "",
            "client_key_file = \"/etc/nv-stx/meta/client.key\""
        )),
        "client_key_file"
    );
    assert_eq!(
        unknown(&with(
            "management",
            "client_key_file = \"/etc/nv-stx/meta/client.key\""
        )),
        "management.client_key_file"
    );
    for (table, keys) in DECLARED_KEYS.iter().chain(IDENTITY_KEYS) {
        assert!(!table.contains("meta"), "a declared table {table:?}");
        for k in *keys {
            assert!(
                !k.contains("meta") && !k.ends_with("_file") && !k.contains("key"),
                "a declared key {table}.{k}"
            );
        }
    }
    assert!(NodeBootstrap::parse(MINIMAL).is_ok());
}

/// S1.18 slice 1 (interim `[providers]`, nv-stx-59's ruling Q2). ALLOW: `hosted = ["cp-023"]`, and an absent table,
/// absent key or empty list hosting nothing. DENY: an instance outside the closed list, a repeated one, a non-string
/// entry, a non-array value and an unknown key in `[providers]`, each refused at load with its path.
#[test]
fn ct_dep_33_providers_hosted_is_a_closed_strict_list() {
    let b = NodeBootstrap::parse(&with("providers", "hosted = [\"cp-023\"]")).unwrap();
    assert_eq!(b.providers.hosted, ["cp-023"]);
    assert!(b.providers.hosts("cp-023"));
    assert_eq!(
        b.layer_values()
            .get(&nv_stx_config::layering::KeyPath::new("providers.hosted").unwrap()),
        Some(&nv_stx_config::layering::ConfigValue::StringList(vec![
            "cp-023".to_owned()
        ]))
    );
    // absent table, absent key, empty list: nothing hosted, the empty core unchanged
    for text in [
        MINIMAL.to_owned(),
        with("providers", ""),
        with("providers", "hosted = []"),
    ] {
        let b = NodeBootstrap::parse(&text).unwrap();
        assert!(b.providers.hosted.is_empty(), "{text}");
        assert!(!b.providers.hosts("cp-023"));
        assert!(
            !b.layer_values()
                .keys()
                .any(|k| k.to_string().starts_with("providers")),
            "{text}"
        );
    }
    for bad in [
        "hosted = [\"cp-099\"]",
        "hosted = [\"cp-023\", \"cp-023\"]",
        "hosted = [\"CP-023\"]",
        "hosted = [23]",
        "hosted = \"cp-023\"",
        // WP-D3-21 slice 3: cp-020 is on the closed list only under its exact name, once
        "hosted = [\"cp-020\", \"cp-020\"]",
        "hosted = [\"cp-020\", \"cp-023\", \"cp-020\"]",
        "hosted = [\"CP-020\"]",
        "hosted = [\"cp-20\"]",
        "hosted = [\"cp-020 \"]",
        // S4.22 S2a: cp-006 likewise, only under its exact name, once
        "hosted = [\"cp-006\", \"cp-006\"]",
        "hosted = [\"cp-006\", \"cp-023\", \"cp-006\"]",
        "hosted = [\"CP-006\"]",
        "hosted = [\"cp-6\"]",
        "hosted = [\"cp-006 \"]",
        // WP-D3-07 slice 4b: authn-reference only under its exact name, once
        "hosted = [\"authn-reference\", \"authn-reference\"]",
        "hosted = [\"authn_reference\"]",
        "hosted = [\"Authn-Reference\"]",
        // S4.28 slice 1: nvi-06-dts only under its exact name, once; S4.28 R2: nvi-11-bmc likewise; no other
        // nvi-* adapter is hostable
        "hosted = [\"nvi-06-dts\", \"nvi-06-dts\"]",
        "hosted = [\"NVI-06-DTS\"]",
        "hosted = [\"nvi-06\"]",
        "hosted = [\"nvi-11-bmc\", \"nvi-11-bmc\"]",
        "hosted = [\"NVI-11-BMC\"]",
        "hosted = [\"nvi-11\"]",
        "hosted = [\"nvi-11-bmc \"]",
        "hosted = [\"nvi-07-flow\"]",
    ] {
        assert_eq!(
            invalid(&with("providers", bad)),
            "providers.hosted",
            "{bad}"
        );
    }
    assert_eq!(
        unknown(&with("providers", "enabled = true")),
        "providers.enabled"
    );
    let e = err(&with("providers", "hosted = [\"cp-099\"]"));
    assert!(!e.to_string().contains("cp-099"), "{e}");
}

/// WP-D3-21 slice 3: `cp-020` joins the closed list (the agent supervises its management session; nv-stx-lb stays its
/// data host). ALLOW: alone, and with `cp-023` in either order, kept in file order. The DENY halves for cp-020 are
/// in `ct_dep_33_providers_hosted_is_a_closed_strict_list`.
#[test]
fn ct_dep_33_providers_hosted_accepts_cp020_in_file_order() {
    use nv_stx_config::layering::{ConfigValue, KeyPath};
    for (text, want) in [
        ("hosted = [\"cp-020\"]", &["cp-020"][..]),
        ("hosted = [\"cp-023\", \"cp-020\"]", &["cp-023", "cp-020"]),
        ("hosted = [\"cp-020\", \"cp-023\"]", &["cp-020", "cp-023"]),
    ] {
        let b = NodeBootstrap::parse(&with("providers", text)).unwrap();
        assert_eq!(b.providers.hosted, want, "{text}");
        assert!(b.providers.hosts("cp-020"), "{text}");
        assert_eq!(
            b.providers.hosts("cp-023"),
            want.contains(&"cp-023"),
            "{text}"
        );
        assert_eq!(
            b.layer_values()
                .get(&KeyPath::new("providers.hosted").unwrap()),
            Some(&ConfigValue::StringList(
                want.iter().map(|s| (*s).to_owned()).collect()
            )),
            "{text}"
        );
    }
}

/// S4.22 S2a: `cp-006` joins the closed list (hosted by the agent on its own `nvpv.sock`, SEAM-18 ruling Q11). ALLOW:
/// alone, and with the other two in file order. The DENY halves for cp-006 are in
/// `ct_dep_33_providers_hosted_is_a_closed_strict_list`.
#[test]
fn ct_dep_33_providers_hosted_accepts_cp006_in_file_order() {
    for (text, want) in [
        ("hosted = [\"cp-006\"]", &["cp-006"][..]),
        (
            "hosted = [\"cp-006\", \"cp-023\", \"cp-020\"]",
            &["cp-006", "cp-023", "cp-020"],
        ),
        ("hosted = [\"cp-023\", \"cp-006\"]", &["cp-023", "cp-006"]),
    ] {
        let b = NodeBootstrap::parse(&with("providers", text)).unwrap();
        assert_eq!(b.providers.hosted, want, "{text}");
        assert!(b.providers.hosts("cp-006"), "{text}");
        assert!(!b.providers.hosts("nvi-06-dts"), "{text}");
        assert_eq!(
            b.providers.hosts("cp-020"),
            want.contains(&"cp-020"),
            "{text}"
        );
    }
}

/// The closed list has two sources that must agree: the parser's `HOSTABLE_PROVIDERS` and the JSON schema's
/// `providers.hosted` item enum, read from the file (same members, same order, no repeat).
#[test]
fn ct_dep_33_the_schema_enum_is_the_hostable_list() {
    use nv_stx_config::bootstrap::HOSTABLE_PROVIDERS;
    let text = std::fs::read_to_string(format!(
        "{}/schemas/config/node-bootstrap.v1.schema.json",
        root()
    ))
    .unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let hosted = &v["properties"]["providers"]["properties"]["hosted"];
    assert_eq!(hosted["uniqueItems"], true);
    let schema: Vec<&str> = hosted["items"]["enum"]
        .as_array()
        .expect("harness: providers.hosted.items.enum is not an array (NO DATA)")
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    assert_eq!(schema, HOSTABLE_PROVIDERS);
    assert_eq!(
        schema,
        [
            "cp-023",
            "cp-020",
            "cp-006",
            "cp-005",
            "nvi-06-dts",
            "nvi-11-bmc",
            "authn-reference"
        ]
    );
    // every schema member parses, alone
    for name in schema {
        let b =
            NodeBootstrap::parse(&with("providers", &format!("hosted = [\"{name}\"]"))).unwrap();
        assert!(b.providers.hosts(name));
    }
}

#[test]
fn ct_dep_33_mode_and_epoch_are_never_keys() {
    // SEAM-19 INV-DEP-14: no configuration key can set the mode or the epoch
    assert_eq!(unknown(&with("", "mode = \"development\"")), "mode");
    assert_eq!(
        unknown(&with("", "development_epoch = 2")),
        "development_epoch"
    );
    assert_eq!(
        unknown(&with("development", "mode = \"development\"")),
        "development.mode"
    );
    assert_eq!(
        unknown(&with("development", "allow_unsigned = true")),
        "development.allow_unsigned"
    );
}

#[test]
fn ct_dep_33_schema_tag_is_checked_first() {
    let other = MINIMAL.replace("nv-stx.node-bootstrap.v1", "nv-stx.node-bootstrap.v2");
    assert!(
        matches!(err(&other), BootstrapError::UnsupportedSchema { found: Some(s) } if s == "nv-stx.node-bootstrap.v2")
    );
    // an unknown key under another schema is not reported as unknown: the file is not read as v1 at all
    assert!(matches!(
        err(&format!("{other}\ncolour = 1\n")),
        BootstrapError::UnsupportedSchema { .. }
    ));
    let none = MINIMAL.replace("schema = \"nv-stx.node-bootstrap.v1\"\n", "");
    assert!(matches!(
        err(&none),
        BootstrapError::UnsupportedSchema { found: None }
    ));
    let not_string = MINIMAL.replace("\"nv-stx.node-bootstrap.v1\"", "1");
    assert!(matches!(
        err(&not_string),
        BootstrapError::UnsupportedSchema { found: None }
    ));
}

#[test]
fn ct_dep_33_binds_are_explicit_literals() {
    for bad in [
        "[\"0.0.0.0:7443\"]",
        "[\"[::]:7443\"]",
        "[\"10.9.1.2:0\"]",
        "[\"mgmt.local:7443\"]",
        "[\"10.9.1.2\"]",
        "[]",
        "[\"10.9.1.2:7443\", \"10.9.1.2:7443\"]",
        "\"10.9.1.2:7443\"",
        "[7443]",
    ] {
        let t = MINIMAL.replace("[\"10.9.1.2:7443\"]", bad);
        assert_eq!(invalid(&t), "management.bind", "{bad}");
    }
    // PRESERVE: several explicit binds, IPv6 included
    let ok = MINIMAL.replace(
        "[\"10.9.1.2:7443\"]",
        "[\"10.9.1.2:7443\", \"[fd00::2]:7443\"]",
    );
    assert_eq!(NodeBootstrap::parse(&ok).unwrap().management.bind.len(), 2);
}

/// `management.cluster_bind` (SEAM-12 0x0007): absent binds nothing; present, the `bind` rules plus no `bind` address.
#[test]
fn ct_dep_33_cluster_binds_are_off_by_default_and_distinct() {
    let b = NodeBootstrap::parse(MINIMAL).unwrap();
    assert!(b.management.cluster_bind.is_empty());
    assert!(
        !b.layer_values()
            .keys()
            .any(|k| k.as_str() == "management.cluster_bind")
    );
    for bad in [
        "[]",
        "[\"0.0.0.0:7445\"]",
        "[\"10.9.1.2:0\"]",
        "[\"10.9.1.2:7445\", \"10.9.1.2:7445\"]",
        "[\"10.9.1.2:7443\"]",
    ] {
        let t = with("management", &format!("cluster_bind = {bad}"));
        assert_eq!(invalid(&t), "management.cluster_bind", "{bad}");
    }
    // PRESERVE: the node's address on the cluster port
    let ok = with("management", "cluster_bind = [\"10.9.1.2:7445\"]");
    let b = NodeBootstrap::parse(&ok).unwrap();
    assert_eq!(
        b.management.cluster_bind,
        vec!["10.9.1.2:7445".parse::<std::net::SocketAddr>().unwrap()]
    );
    assert_eq!(b.management.bind.len(), 1);
}

/// S4.21 (XO decision (b)): CP-020's fast-address drop-in is written from node configuration: the first management
/// bind's address (the Management plane) with the port the caller passes (the SEAM-12 row's), never the agent's own
/// port; IPv6 in brackets. DENY: port 0 writes nothing, and a wildcard never reaches it (the bind is refused at parse).
#[test]
fn ct_dep_33_cp020_fast_dropin_is_the_management_address_and_the_given_port() {
    let b = NodeBootstrap::parse(MINIMAL).unwrap();
    assert_eq!(
        b.cp020_fast_addr(7446),
        Some("10.9.1.2:7446".parse::<SocketAddr>().unwrap())
    );
    assert_eq!(
        b.cp020_fast_dropin(7446).as_deref(),
        Some("[Service]\nEnvironment=NVSTX_CP020_FAST_ADDR=10.9.1.2:7446\n")
    );
    assert_eq!(
        nv_stx_config::bootstrap::CP020_FAST_ADDR_ENV,
        "NVSTX_CP020_FAST_ADDR"
    );
    let v6 = MINIMAL.replace("\"10.9.1.2:7443\"", "\"[fd00::2]:7443\", \"10.9.1.2:7443\"");
    let b6 = NodeBootstrap::parse(&v6).unwrap();
    assert_eq!(
        b6.cp020_fast_dropin(7446).as_deref(),
        Some("[Service]\nEnvironment=NVSTX_CP020_FAST_ADDR=[fd00::2]:7446\n")
    );
    // DENY
    assert_eq!(b.cp020_fast_addr(0), None);
    assert_eq!(b.cp020_fast_dropin(0), None);
    assert_eq!(
        invalid(&MINIMAL.replace("10.9.1.2:7443", "0.0.0.0:7443")),
        "management.bind"
    );
}

#[test]
fn ct_dep_33_interface_preset_budget_and_owner_rules() {
    for bad in [
        "\"\"",
        "\"sixteen-bytes-xx\"",
        "\"eth/0\"",
        "\"eth 0\"",
        "\"..\"",
        "1",
    ] {
        let t = MINIMAL.replace("\"oob_net0\"", bad);
        assert_eq!(invalid(&t), "management.interface", "{bad}");
    }
    assert!(NodeBootstrap::parse(&MINIMAL.replace("\"oob_net0\"", "\"fifteen-bytes-x\"")).is_ok());
    for bad in [
        "\"empty-core\"",
        "\"empty-core@0\"",
        "\"Empty@1\"",
        "\"@1\"",
        "\"empty-core@x\"",
        "\"a@1@2\"",
    ] {
        assert_eq!(
            invalid(&with("resources", &format!("preset = {bad}"))),
            "resources.preset",
            "{bad}"
        );
    }
    assert_eq!(
        NodeBootstrap::parse(&with("resources", "preset = \"dev-combined@3\""))
            .unwrap()
            .resources
            .preset
            .to_string(),
        "dev-combined@3"
    );
    for bad in ["16777216.0", "\"16777216\"", "0", "-1"] {
        assert_eq!(
            invalid(&with("resources", &format!("state_budget_bytes = {bad}"))),
            "resources.state_budget_bytes",
            "{bad}"
        );
    }
    assert_eq!(
        invalid(&with("development", "dedicated_card = \"yes\"")),
        "development.dedicated_card"
    );
    assert_eq!(
        invalid(&with("management", "local_socket = 1")),
        "management.local_socket"
    );
    // SEAM-19 INV-DEP-34: nv-stx never owns the clock servo
    for bad in ["\"nv-stx-agent\"", "\"NV-STX\"", "\"\""] {
        assert_eq!(
            invalid(&with("time", &format!("servo_owner = {bad}"))),
            "time.servo_owner",
            "{bad}"
        );
    }
    assert_eq!(
        NodeBootstrap::parse(&with("time", "servo_owner = \"linuxptp\""))
            .unwrap()
            .time
            .servo_owner,
        "linuxptp"
    );
    assert_eq!(invalid(&with("", "topology = \"x\"")), "topology");
    assert_eq!(
        invalid(&with("", "instance_id = \"a\\u0007b\"").replace("instance_id = \"bf-1\"\n", "")),
        "instance_id"
    );
    let long = "x".repeat(129);
    assert_eq!(
        invalid(&with("topology", &format!("site = \"{long}\""))),
        "topology.site"
    );
}

#[test]
fn ct_dep_33_syntax_errors_name_a_position_and_no_content() {
    let text = "schema = \"nv-stx.node-bootstrap.v1\"\ninstance_id = \"secret-ish\n";
    match err(text) {
        BootstrapError::Syntax { line, column } => {
            assert_eq!(line, 2, "column {column}");
            assert!(
                !BootstrapError::Syntax { line, column }
                    .to_string()
                    .contains("secret-ish")
            );
        }
        e => panic!("expected Syntax, got {e:?}"),
    }
}

/// The JSON schema's properties per table.
fn schema_keys() -> BTreeSet<(String, String)> {
    let text = std::fs::read_to_string(format!(
        "{}/schemas/config/node-bootstrap.v1.schema.json",
        root()
    ))
    .unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["x-nv-stx-seam"], "SEAM-19");
    assert_eq!(v["additionalProperties"], false);
    let mut out = BTreeSet::new();
    walk(&v, "", &mut out);
    out
}

/// Every (table path, key) of `node`'s properties, recursing into nested tables and array-of-table items (S4.17's
/// `[identity]` nests `store`, `feed` and `feed.voters`); every table is closed.
fn walk(node: &serde_json::Value, path: &str, out: &mut BTreeSet<(String, String)>) {
    let Some(props) = node.get("properties").and_then(|p| p.as_object()) else {
        return;
    };
    assert_eq!(node["additionalProperties"], false, "{path} must be closed");
    for (k, sub) in props {
        out.insert((path.to_owned(), k.clone()));
        let child = if path.is_empty() {
            k.clone()
        } else {
            format!("{path}.{k}")
        };
        walk(sub, &child, out);
        if let Some(items) = sub.get("items") {
            walk(items, &child, out);
        }
    }
}

#[test]
fn ct_dep_33_json_schema_matches_the_parser_and_the_document() {
    let parser: BTreeSet<(String, String)> = DECLARED_KEYS
        .iter()
        .chain(IDENTITY_KEYS)
        .flat_map(|(t, ks)| ks.iter().map(move |k| ((*t).to_owned(), (*k).to_owned())))
        .collect();
    assert_eq!(schema_keys(), parser);
    // every key of the document's example is declared (the document is the independent source of both)
    let example: toml::Table = document_example().parse().unwrap();
    for (k, v) in &example {
        assert!(parser.contains(&(String::new(), k.clone())), "{k}");
        if let toml::Value::Table(t) = v {
            for kk in t.keys() {
                assert!(parser.contains(&(k.clone(), kk.clone())), "{k}.{kk}");
            }
        }
    }
}

/// WP-D3-07 slice 4b: `authn-reference` joins the closed list (the agent's login broker dials it). ALLOW: alone and
/// beside the others, in file order. Its DENY halves (a repeat, another spelling) are in
/// `ct_dep_33_providers_hosted_is_a_closed_strict_list`, beside the unknown-name refusal.
#[test]
fn ct_dep_33_providers_hosted_accepts_authn_reference() {
    for (text, want) in [
        ("hosted = [\"authn-reference\"]", &["authn-reference"][..]),
        (
            "hosted = [\"cp-023\", \"authn-reference\", \"cp-020\"]",
            &["cp-023", "authn-reference", "cp-020"],
        ),
    ] {
        let b = NodeBootstrap::parse(&with("providers", text)).unwrap();
        assert_eq!(b.providers.hosted, want, "{text}");
        assert!(b.providers.hosts("authn-reference"), "{text}");
    }
    assert!(
        !NodeBootstrap::parse(&with("providers", "hosted = [\"cp-023\"]"))
            .unwrap()
            .providers
            .hosts("authn-reference")
    );
}

/// S4.17 `[identity]`: storage's key names, parsed. ALLOW: both tables set, defaults applied; absent is absent.
#[test]
fn ct_dep_33_identity_store_and_feed_parse_with_storage_names() {
    let node = nv_stx_types::id::NodeId::from_bytes([0x11; 16])
        .unwrap()
        .to_text();
    let text = format!(
        "{MINIMAL}[identity.store]\nroot_spki_sha256 = \"{}\"\ntrust_bundle = \"/var/lib/nv-stx/trust/bundle.cbor\"\n\
         [identity.feed]\ncluster_id = \"{}\"\n[[identity.feed.voters]]\nmember_id = \"{}\"\nnode = \"{node}\"\n\
         addr = \"10.0.0.9:7470\"\n",
        "ab".repeat(32),
        "c1".repeat(16),
        "4d".repeat(16)
    );
    let b = NodeBootstrap::parse(&text).unwrap();
    let IdentityInput::Set(s) = &b.identity.store else {
        panic!("{:?}", b.identity.store)
    };
    assert_eq!(s.root_spki_sha256, [0xab; 32]);
    assert_eq!(
        s.trust_bundle,
        std::path::Path::new("/var/lib/nv-stx/trust/bundle.cbor")
    );
    let IdentityInput::Set(f) = &b.identity.feed else {
        panic!("{:?}", b.identity.feed)
    };
    assert_eq!(f.cluster_id, [0xc1; 16]);
    assert_eq!(f.voters.len(), 1);
    assert_eq!(f.voters[0].member_id, [0x4d; 16]);
    assert_eq!((f.max_staleness_s, f.max_clock_skew_s), (120, 300));
    let b = NodeBootstrap::parse(MINIMAL).unwrap();
    assert_eq!(b.identity.store, IdentityInput::Absent);
    assert_eq!(b.identity.feed, IdentityInput::Absent);
}

/// WP-D3-17 L2b, the SEAM-19 key owner's conditions 1 and 3: `max_staleness_s` is the stale alert's threshold and must
/// sit below TTL_MAX (72 h, 259200 s), refused at configuration time by its own reason. The agent's node.toml (TOML)
/// and storage's and the lb's effective-config JSON (serde into [`FeedValues`]) reach the same validation and the same
/// verdict. DENY: TTL_MAX itself and above, 0, 3601, a negative value. ALLOW: 1, 3600 and the default 120.
#[test]
fn l2b_the_feed_threshold_is_refused_at_or_past_ttl_max_in_every_format() {
    assert_eq!(SERVICE_TTL_MAX_S, 72 * 3600, "q122's 72 h");
    let node = nv_stx_types::id::NodeId::from_bytes([0x11; 16])
        .unwrap()
        .to_text();
    let (cluster, member) = ("c1".repeat(16), "4d".repeat(16));
    // the agent's form
    let toml = |staleness: Option<i64>| -> Result<u64, String> {
        let s = staleness.map_or(String::new(), |s| format!("max_staleness_s = {s}\n"));
        let text = format!(
            "{MINIMAL}[identity.feed]\ncluster_id = \"{cluster}\"\n{s}[[identity.feed.voters]]\n\
             member_id = \"{member}\"\nnode = \"{node}\"\naddr = \"10.0.0.9:7470\"\n"
        );
        match NodeBootstrap::parse(&text).unwrap().identity.feed {
            IdentityInput::Set(f) => Ok(f.max_staleness_s),
            IdentityInput::Refused(BootstrapError::Invalid { path, reason }) => {
                assert_eq!(path, "identity.feed.max_staleness_s");
                Err(reason.to_owned())
            }
            other => panic!("{other:?}"),
        }
    };
    // storage's and the lb's form: the effective-config JSON's `identity.feed` object
    let json = |staleness: Option<i64>| -> Result<u64, String> {
        let mut v = serde_json::json!({
            "cluster_id": cluster,
            "voters": [{ "member_id": member, "node": node, "addr": "10.0.0.9:7470" }],
        });
        if let Some(s) = staleness {
            v["max_staleness_s"] = serde_json::json!(s);
        }
        let Ok(values) = serde_json::from_value::<FeedValues>(v) else {
            // serde refuses a negative u64 before validation: the services map that to their own unknown or
            // invalid key (never accepted)
            return Err("is out of range".to_owned());
        };
        values
            .validate(None)
            .map(|f| f.max_staleness_s)
            .map_err(|r: FeedRefusal| {
                assert_eq!(r.path, "identity.feed.max_staleness_s");
                r.reason.to_owned()
            })
    };
    let ttl = i64::try_from(SERVICE_TTL_MAX_S).unwrap();
    for (input, want) in [
        (None, Ok(120)),
        (Some(1), Ok(1)),
        (Some(3600), Ok(3600)),
        (Some(0), Err("is out of range")),
        (Some(3601), Err("is out of range")),
        (Some(-5), Err("is out of range")),
        (Some(ttl), Err("must be below the service decision TTL_MAX")),
        (
            Some(ttl + 1),
            Err("must be below the service decision TTL_MAX"),
        ),
    ] {
        let want = want.map_err(str::to_owned);
        assert_eq!(toml(input), want, "toml {input:?}");
        assert_eq!(json(input), want, "json {input:?}");
    }
}

/// S4.17, the SEAM-19 owner's rule 1: nothing under `[identity]` fails the parse. DENY (of the input, never of the
/// file): a bad pin, a relative or unnormalized path, a missing key, storage's `metadata_trust_bundle` and any other
/// unknown key, a feed with no voter, a bad skew, and a non-table `identity`, each held as `Refused` with its path.
/// PRESERVE: an unknown key outside `[identity]` still refuses the whole file (DEP 20).
#[test]
fn ct_dep_33_identity_refusals_never_fail_the_parse() {
    let pin = "ab".repeat(32);
    let store = |body: &str| format!("{MINIMAL}[identity.store]\n{body}\n");
    let refused = |text: &str| -> String {
        let b = NodeBootstrap::parse(text).expect("[identity] never fails the parse");
        match (&b.identity.store, &b.identity.feed) {
            (IdentityInput::Refused(e), _) | (_, IdentityInput::Refused(e)) => match e {
                BootstrapError::UnknownKey { path }
                | BootstrapError::Missing { path }
                | BootstrapError::Invalid { path, .. } => path.clone(),
                e => panic!("{e:?}"),
            },
            other => panic!("not refused: {other:?} for {text}"),
        }
    };
    let bundle = "trust_bundle = \"/b\"";
    for (text, path) in [
        (
            store(&format!("root_spki_sha256 = \"zz\"\n{bundle}")),
            "identity.store.root_spki_sha256",
        ),
        (
            store(&format!(
                "root_spki_sha256 = \"{pin}\"\ntrust_bundle = \"b\""
            )),
            "identity.store.trust_bundle",
        ),
        (
            store(&format!(
                "root_spki_sha256 = \"{pin}\"\ntrust_bundle = \"/a/../b\""
            )),
            "identity.store.trust_bundle",
        ),
        (
            store(&format!(
                "root_spki_sha256 = \"{pin}\"\ntrust_bundle = \"/a//b\""
            )),
            "identity.store.trust_bundle",
        ),
        (store(bundle), "identity.store.root_spki_sha256"),
        (
            store(&format!(
                "root_spki_sha256 = \"{pin}\"\n{bundle}\nmetadata_trust_bundle = \"/m\""
            )),
            "identity.store.metadata_trust_bundle",
        ),
        (
            format!(
                "{MINIMAL}[identity.feed]\ncluster_id = \"{}\"\nvoters = []\n",
                "c1".repeat(16)
            ),
            "identity.feed.voters",
        ),
        (
            format!(
                "{MINIMAL}[identity]\nmax_clock_skew_s = 4000\n[identity.feed]\ncluster_id = \"{}\"\nvoters = []\n",
                "c1".repeat(16)
            ),
            "identity.max_clock_skew_s",
        ),
        (
            format!("{MINIMAL}[identity]\nfiles = 1\n"),
            "identity.files",
        ),
        (format!("identity = 1\n{MINIMAL}"), "identity"),
    ] {
        assert_eq!(refused(&text), path, "{text}");
    }
    assert_eq!(
        unknown(&with("time", "trust_bundle = \"/b\"")),
        "time.trust_bundle"
    );
}
