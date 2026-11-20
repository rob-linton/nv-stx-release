//! S1.6 task 5 group 2 through the real handler (`session::respond`): `GET /v1/system/nodes/{node_id}/inventory` and
//! `POST /v1/system/support-bundles` (SEAM-17 owner rulings G2-R1..R5). Every DENY is paired with an ALLOW on the same
//! host: no session is 401; the claim's restricted session and a full `node.read-only` session are 403.

use nv_stx_mgmt_api::inventory::inventory_path;
use nv_stx_mgmt_api::support_bundle::{FILES, SUPPORT_BUNDLES_PATH};
use nv_stx_package::DeploymentProfile;
use nv_stx_topology::report::{ObservedAt, build_generic_report, build_report};

use super::g1::{Gated, assert_denied, ctl, gated, stored_records};
use super::*;
use crate::lifecycle::facts::ProbeSnapshot;
use crate::mgmt::inventory::{InventoryFacts, view};

/// The observation the fixtures use.
const AT: ObservedAt = ObservedAt {
    boot_id: [0xb0; 16],
    monotonic_ns: 0,
    wall_clock_advisory: Some(1_762_400_000_000),
};

/// The fsp01 card's snapshot form (a BF3 B3220 in DPU mode) with its startup MemTotal and interfaces.
fn bluefield_facts(seq: u64) -> InventoryFacts {
    let s = ProbeSnapshot {
        deployment_profile: DeploymentProfile::Bluefield,
        triple: "aarch64-unknown-linux-gnu".to_owned(),
        os: "ubuntu-24.04".to_owned(),
        kernel: "6.8.0-1030-bluefield".to_owned(),
        bsp: "4.16.0-13611".to_owned(),
        card_part_number: "900-9D3B6-00CV-AA0".to_owned(),
        card_psid: "MT_0000000884".to_owned(),
        execution_mode: "dpu".to_owned(),
        firmware: "32.50.1002".to_owned(),
        ..ProbeSnapshot::default()
    };
    let nics = ["oob_net0", "p0", "pf0hpf", "tmfifo_net0"].map(str::to_owned);
    InventoryFacts::from_startup(&s, 16 << 30, nics.to_vec(), seq, AT).with_debug(
        nv_stx_mgmt_api::inventory::DebugQualificationView {
            lockdown: Some("integrity".to_owned()),
            ptrace_scope: Some("1".to_owned()),
            core_pattern: None,
            perf_event_paranoid: Some("2".to_owned()),
            memlock: Some("8388608/8388608".to_owned()),
        },
    )
}

/// A generic x86_64 host's snapshot form, with no card facts.
fn generic_facts(host_class: Option<&str>) -> InventoryFacts {
    let s = ProbeSnapshot {
        deployment_profile: DeploymentProfile::GenericHost,
        host_class: host_class.map(str::to_owned),
        triple: "x86_64-unknown-linux-gnu".to_owned(),
        os: "ubuntu-22.04".to_owned(),
        kernel: "6.8.0-1015-aws".to_owned(),
        cpu_model: Some("AMD EPYC 7R13 Processor".to_owned()),
        ..ProbeSnapshot::default()
    };
    InventoryFacts::from_startup(&s, 8 << 30, vec!["ens5".to_owned(), "lo".to_owned()], 3, AT)
}

fn inventory_host(
    j: &Arc<Mutex<dyn Journal>>,
    n: u8,
    facts: Option<InventoryFacts>,
    log_dir: Option<PathBuf>,
) -> Arc<ClaimHost> {
    Arc::new(
        ClaimHost::open(Arc::clone(j), node(n), 1_762_400_000_000)
            .unwrap()
            .0
            .with_inventory(facts)
            .with_log_dir(log_dir),
    )
}

fn journal(d: &Path, n: u8) -> Arc<Mutex<dyn Journal>> {
    Arc::new(Mutex::new(
        Store::open_settled(&d.join("journal"), *node(n).as_bytes()).unwrap(),
    ))
}

/// SHA-256 of `b`, lowercase hex, computed here, independently of the agent's helper.
fn sha(b: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b)
        .as_ref()
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// `GET /v1/system/nodes/{node_id}/inventory` on a card (G2-R1..R3). DENY: 401; 403 for the restricted and the
/// read-only session, before the source; another node's ID, `nd_` and `x` are the concealed 404, body-equal to an
/// unknown route's. ALLOW: node.admin gets exactly the view of the topology crate's `build_report` over the fixture
/// facts, its `content_digest` the SHA-256 of `canonical_body()`, and the literal fsp01 words (bf3_dpu, dpu mode,
/// the NIC kinds, runtime_observed agent probes, the exact byte count).
#[test]
fn the_node_inventory_is_self_only_and_is_the_topology_report() {
    let d = tmp("g2-inv");
    let j = journal(&d.0, 70);
    let g = gated(&j, &|| {
        inventory_host(&j, 70, Some(bluefield_facts(42)), None)
    });
    let own = node(70).to_text();
    let path = inventory_path(&own);
    assert_denied(&g, &path, "content_digest");
    let (_, _, unknown) = ask(&g.h, &ctl("/v1/system/no-such-route", Some(&g.admin)));
    for other in [node(71).to_text(), "nd_".to_owned(), "x".to_owned()] {
        for t in [&g.admin, &g.reader] {
            let (status, _, body) = ask(&g.h, &ctl(&inventory_path(&other), Some(t)));
            assert_eq!(status, 404, "{other}: {body}");
            assert_eq!(without_request_id(&body), without_request_id(&unknown));
        }
    }
    let (status, head, body) = ask(&g.h, &ctl(&path, Some(&g.admin)));
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("content-type: application/json"), "{head}");
    assert!(!head.to_ascii_lowercase().contains("etag"), "{head}");
    let facts = bluefield_facts(42);
    let report = build_report(
        &facts.probe,
        *node(70).as_bytes(),
        42,
        &facts.agent_build,
        AT,
    );
    report.validate().unwrap();
    let want = serde_json::to_value(view(&report, own.clone(), &facts.debug).unwrap()).unwrap();
    let got = json(&body);
    assert_eq!(got, want);
    // S2.11 task 1: the startup debug qualification is served beside the report, outside its digest
    assert_eq!(
        got["debug_qualification"],
        serde_json::json!({"lockdown": "integrity", "ptrace_scope": "1", "core_pattern": null,
            "perf_event_paranoid": "2", "memlock": "8388608/8388608"})
    );
    // independent oracles: the digest over the topology crate's canonical body, and the literal words
    assert_eq!(
        got["content_digest"],
        format!("sha256:{}", sha(report.canonical_body().as_bytes()))
    );
    assert_eq!(got["schema"], "nv-stx.top.node-inventory-report/1");
    assert_eq!(
        (&got["report_seq"], &got["host"]["memory_bytes"]),
        (&serde_json::json!("42"), &serde_json::json!("17179869184"))
    );
    assert_eq!(got["host"]["machine"], "aarch64");
    assert_eq!(got["host"]["cpu"], "", "a card probes no CPU model");
    assert_eq!(
        (&got["dpu"]["dpu_class"], &got["dpu"]["execution_mode"]),
        (&serde_json::json!("bf3_dpu"), &serde_json::json!("dpu"))
    );
    assert_eq!(got["dpu"]["claim"]["class"], "runtime_observed");
    assert_eq!(got["dpu"]["claim"]["source"], "agent_probe:mlxconfig-flint");
    assert_eq!(
        got["dpu"]["claim"]["observed_at"]["boot_id"],
        "b0".repeat(16)
    );
    assert!(got["host_class"].is_null());
    let kinds: Vec<(&str, &str)> = got["nics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| (n["name"].as_str().unwrap(), n["kind"].as_str().unwrap()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("oob_net0", "management"),
            ("p0", "uplink"),
            ("pf0hpf", "host_pf"),
            ("tmfifo_net0", "rshim")
        ]
    );
}

/// The generic-host inventory (G2-R3): ALLOW: the view of `build_generic_report` with the snapshot's host class, an
/// `administrator_authorized` claim, `dpu` null and every NIC `other`. DENY: a generic snapshot without a host class,
/// facts the report's validation refuses (a NIC name with `=`) and no facts at all are each 503, never a partial
/// report, and only after the guards (the restricted session is still 403).
#[test]
fn the_generic_host_inventory_carries_its_host_class_and_bad_facts_are_503() {
    let d = tmp("g2-inv-generic");
    let j = journal(&d.0, 72);
    let h = inventory_host(
        &j,
        72,
        Some(generic_facts(Some("generic-x86_64-nvme"))),
        None,
    );
    claim(&h, "admin");
    let token = login(&h, "admin");
    let own = node(72).to_text();
    let (status, _, body) = ask(&h, &ctl(&inventory_path(&own), Some(&token)));
    assert_eq!(status, 200, "{body}");
    let facts = generic_facts(Some("generic-x86_64-nvme"));
    let report = build_generic_report(
        &facts.probe,
        "generic-x86_64-nvme",
        0,
        *node(72).as_bytes(),
        3,
        &facts.agent_build,
        AT,
    )
    .unwrap();
    report.validate().unwrap();
    let got = json(&body);
    assert_eq!(
        got,
        serde_json::to_value(view(&report, own.clone(), &facts.debug).unwrap()).unwrap()
    );
    assert!(got["dpu"].is_null());
    assert_eq!(got["host_class"]["value"], "generic-x86_64-nvme");
    assert_eq!(
        got["host_class"]["claim"]["class"],
        "administrator_authorized"
    );
    assert_eq!(got["host"]["cpu"], "AMD EPYC 7R13 Processor");
    assert_eq!(got["host"]["machine"], "x86_64");
    assert!(
        got["nics"]
            .as_array()
            .unwrap()
            .iter()
            .all(|n| n["kind"] == "other")
    );
    assert_eq!(
        got["content_digest"],
        format!("sha256:{}", sha(report.canonical_body().as_bytes()))
    );

    let mut bad_nic = bluefield_facts(1);
    bad_nic.probe.nic_names.push("p=1".to_owned());
    for (tag, facts) in [
        (73u8, Some(generic_facts(None))),
        (74, Some(bad_nic)),
        (75, None),
    ] {
        let d = tmp(&format!("g2-inv-503-{tag}"));
        let j = journal(&d.0, tag);
        let h = inventory_host(&j, tag, facts, None);
        let restricted = claim(&h, "admin");
        let token = login(&h, "admin");
        let p = inventory_path(&node(tag).to_text());
        let (status, _, body) = ask(&h, &ctl(&p, Some(&restricted)));
        assert_eq!(
            (status, detail(&body)),
            (403, "AUZ_DENIED".to_owned()),
            "{tag}"
        );
        let (status, _, body) = ask(&h, &ctl(&p, Some(&token)));
        assert_eq!(
            (status, detail(&body)),
            (503, "ERR_DEPENDENCY_UNAVAILABLE".to_owned()),
            "{tag}: {body}"
        );
        assert!(!body.contains("nics"), "{tag}: {body}");
    }
}

/// The startup snapshot maps into the builder's facts without inventing a value: DPU mode feeds the one text
/// `from_mlxconfig` maps to `Dpu`, any other mode no text (`Unknown`); no CPU model is an empty CPU; the machine is the
/// triple's architecture.
#[test]
fn the_snapshot_maps_into_the_builders_facts_faithfully() {
    let f = bluefield_facts(9);
    assert_eq!(f.probe.mlxconfig, "INTERNAL_CPU_MODEL=EMBEDDED_CPU");
    assert_eq!(
        nv_stx_topology::report::ExecutionMode::from_mlxconfig(&f.probe.mlxconfig),
        nv_stx_topology::report::ExecutionMode::Dpu
    );
    assert_eq!(
        (f.probe.cpu.as_str(), f.probe.machine.as_str()),
        ("", "aarch64")
    );
    assert_eq!(f.probe.memory_bytes, 16 << 30);
    assert_eq!(f.report_seq, 9);
    let g = generic_facts(Some("generic-x86_64-nvme"));
    assert_eq!(g.probe.mlxconfig, "");
    assert_eq!(
        nv_stx_topology::report::ExecutionMode::from_mlxconfig(&g.probe.mlxconfig),
        nv_stx_topology::report::ExecutionMode::Unknown
    );
    assert_eq!(g.probe.machine, "x86_64");
}

fn post(target: &str, t: Option<&str>, body: &str) -> Vec<u8> {
    let auth = t.map_or_else(String::new, |t| format!("authorization: Bearer {t}\r\n"));
    format!(
        "POST {target} HTTP/1.1\r\nhost: node\r\n{auth}content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The emitted bytes of each member of the bundle's `files` object, found by a JSON stream reader over the body (not
/// by the agent's writer).
fn emitted_files(body: &[u8]) -> Vec<(String, Vec<u8>)> {
    let key = br#""files":{"#;
    let mut at = body
        .windows(key.len())
        .position(|w| w == key)
        .unwrap()
        .saturating_add(key.len());
    let mut out = Vec::new();
    while body[at] != b'}' {
        if body[at] == b',' {
            at += 1;
        }
        let mut names = serde_json::Deserializer::from_slice(&body[at..]).into_iter::<String>();
        let name = names.next().unwrap().unwrap();
        at += names.byte_offset();
        assert_eq!(body[at], b':');
        at += 1;
        let mut values =
            serde_json::Deserializer::from_slice(&body[at..]).into_iter::<serde_json::Value>();
        values.next().unwrap().unwrap();
        let len = values.byte_offset();
        out.push((name, body[at..at + len].to_vec()));
        at += len;
    }
    out
}

/// `POST /v1/system/support-bundles` (G2-R4, G2-R5) over records the agent's real sink wrote (one carrying a
/// password field the encoder filters). DENY: 401; 403 for the restricted and the read-only session; a body `{"x":1}`
/// (and `[]`, `null`) is 422 `MGT_FIELD_INVALID`, after the guards. ALLOW: an empty body and `{}` give 200 with a
/// manifest naming exactly the four files, sensitivity `system`, each `bytes`/`sha256` over the file's emitted bytes;
/// `node.json` is the GET node view, `readiness.json` the readiness body, `inventory.json` the inventory route's body,
/// and `logs.json` exactly the logs route's items, byte for byte. The administrator's password, bearer token and the
/// filtered field never appear in the bundle. Without inventory facts the file is absent and marked unavailable;
/// without a log directory the bundle is 503.
#[test]
fn the_support_bundle_carries_exactly_its_four_files_and_no_secret() {
    use crate::log_sink::{LOG_FILE_CAP, LOG_SUBDIR, LogSink, LogSubscriber};
    static SINK: LogSink = LogSink::new(LOG_FILE_CAP);
    let d = tmp("g2-bundle");
    let root = d.0.join("state");
    let dir = root.join(LOG_SUBDIR);
    SINK.attach(&root).unwrap();
    tracing::subscriber::with_default(LogSubscriber::new(&SINK), || {
        tracing::info!(f.password = "hunter2-g2-canary", "g2 first info");
        tracing::warn!("g2 second warn");
        tracing::error!("g2 third error");
    });
    let stored = stored_records(&dir);
    assert_eq!(stored.len(), 3, "{stored:?}");

    let j = journal(&d.0, 76);
    let g: Gated = gated(&j, &|| {
        inventory_host(&j, 76, Some(bluefield_facts(5)), Some(dir.clone()))
    });
    let own = node(76).to_text();
    let (status, _, body) = ask(&g.h, &post(SUPPORT_BUNDLES_PATH, None, ""));
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_TOKEN_INVALID".to_owned())
    );
    for (h, t, who) in [
        (&g.first, &g.restricted, "the restricted session"),
        (&g.h, &g.reader, "node.read-only"),
    ] {
        for b in ["", r#"{"x":1}"#] {
            let (status, _, body) = ask(h, &post(SUPPORT_BUNDLES_PATH, Some(t), b));
            assert_eq!(
                (status, detail(&body)),
                (403, "AUZ_DENIED".to_owned()),
                "{who}: {b}: {body}"
            );
            assert!(!body.contains("manifest"), "{who}: {body}");
        }
    }
    for b in [r#"{"x":1}"#, "[]", "null", "{ }x"] {
        let (status, _, body) = ask(&g.h, &post(SUPPORT_BUNDLES_PATH, Some(&g.admin), b));
        assert_eq!(
            (status, detail(&body)),
            (422, "MGT_FIELD_INVALID".to_owned()),
            "{b}: {body}"
        );
    }

    for b in ["", "{}"] {
        let (status, head, body) = ask(&g.h, &post(SUPPORT_BUNDLES_PATH, Some(&g.admin), b));
        assert_eq!(status, 200, "{b}: {body}");
        assert!(head.contains("content-type: application/json"), "{head}");
        let v = json(&body);
        assert_eq!(v["node_id"], own);
        let names: Vec<&str> = v["manifest"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, FILES);
        let files = emitted_files(body.as_bytes());
        assert_eq!(
            files.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
            FILES
        );
        for (entry, (name, bytes)) in v["manifest"].as_array().unwrap().iter().zip(&files) {
            assert_eq!(entry["sensitivity"], "system", "{name}");
            assert_eq!(entry["bytes"], bytes.len(), "{name}");
            assert_eq!(entry["sha256"], sha(bytes), "{name}");
            assert!(entry.get("unavailable").is_none(), "{name}");
        }
        let file = |n: &str| -> serde_json::Value {
            serde_json::from_slice(&files.iter().find(|(f, _)| f == n).unwrap().1).unwrap()
        };
        // each file is the body its own route serves
        let (_, _, node_body) = ask(
            &g.h,
            &ctl(&format!("/v1/system/nodes/{own}"), Some(&g.admin)),
        );
        assert_eq!(file("node.json"), json(&node_body));
        let (_, _, inv) = ask(&g.h, &ctl(&inventory_path(&own), Some(&g.admin)));
        assert_eq!(file("inventory.json"), json(&inv));
        let mut ready = file("readiness.json");
        let (_, _, r) = ask(&g.h, &ctl(READINESS_PATH, Some(&g.admin)));
        let mut r = json(&r);
        // the one member that moves between the two reads
        ready.as_object_mut().unwrap().remove("as_of");
        r.as_object_mut().unwrap().remove("as_of");
        assert_eq!(ready, r);
        let logs = &files.iter().find(|(f, _)| f == "logs.json").unwrap().1;
        assert_eq!(
            String::from_utf8(logs.clone()).unwrap(),
            format!("[{}]", stored.join(","))
        );
        let (_, _, list) = ask(&g.h, &ctl(nv_stx_mgmt_api::logs::LOGS_PATH, Some(&g.admin)));
        assert_eq!(file("logs.json"), json(&list)["items"]);
        // SEAM-18 INV-TEL-07: no secret; INV-TEL-09 (§3.21): no audit record
        for secret in [PW, g.admin.as_str(), "hunter2-g2-canary"] {
            assert!(!body.contains(secret), "{secret} in the bundle");
        }
        assert!(!body.contains("\"audit"), "{body}");
    }

    // no inventory facts: the file is absent, its entry unavailable; no log directory: 503
    for (tag, log_dir) in [(77u8, Some(dir.clone())), (78, None)] {
        let d2 = tmp(&format!("g2-bundle-bare-{tag}"));
        let j = journal(&d2.0, tag);
        let h = inventory_host(&j, tag, None, log_dir.clone());
        claim(&h, "admin");
        let token = login(&h, "admin");
        let (status, _, body) = ask(&h, &post(SUPPORT_BUNDLES_PATH, Some(&token), ""));
        if log_dir.is_none() {
            assert_eq!(
                (status, detail(&body)),
                (503, "ERR_DEPENDENCY_UNAVAILABLE".to_owned()),
                "{body}"
            );
            continue;
        }
        assert_eq!(status, 200, "{body}");
        let v = json(&body);
        assert_eq!(
            v["manifest"][2],
            serde_json::json!({"name": "inventory.json", "sensitivity": "system", "bytes": 0, "unavailable": true})
        );
        assert!(v["files"].get("inventory.json").is_none(), "{body}");
        assert_eq!(
            emitted_files(body.as_bytes())
                .iter()
                .map(|(n, _)| n.as_str())
                .collect::<Vec<_>>(),
            ["node.json", "readiness.json", "logs.json"]
        );
    }
}
