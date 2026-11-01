//! CT-TOP-37 (unit + golden-fixture) and the unit half of CT-TOP-42 for the WP-M0-14 task 5 inventory report
//! prototype (SEAM-11 §3.4-§3.5). The golden half compares the report built from the WP-M0-01 probe record with the
//! independent reference expectation `schemas/records/top/fixtures/inventory/fsp01-probe-20261101-s1.expect.txt`
//! (`tools/fixture-ref/top_inventory.py`). CT-TOP-42 proper is a real-card test; only its unit half is here.
//! CT-TOP-55 (SEAM-11 0.4, OD-TOP-26) adds the generic-host half: reports built from `host-facts` raw facts of
//! generic hosts against the same reference, and the profile-shape refusals both ways. Generic-host evidence only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_topology::{
    Claimed, DpuClass, DpuFacts, ExecutionMode, HostFacts, InventoryError, NicFacts, NicKind,
    NodeInventoryReport, ObservedAt, ProbeFacts, build_generic_report, build_report, count_nodes,
};
use nv_stx_types::ClaimClass;

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

fn at() -> ObservedAt {
    ObservedAt {
        boot_id: [7u8; 16],
        monotonic_ns: 186_391_000_000_000,
        wall_clock_advisory: None,
    }
}

/// Maps the probe record JSON onto `ProbeFacts` (test harness; the agent will collect these facts itself).
fn probe_facts() -> ProbeFacts {
    let path = format!("{ROOT}/evidence/runs/m0-fsp01-probe-20261101-s1/probe-record.v0.json");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("probe record")).expect("json");
    let f = &v["facts"];
    let s = |p: &serde_json::Value| p.as_str().expect("string").to_owned();
    let mut nic_names: Vec<String> = Vec::new();
    for (k, _) in f["network"]["interfaces"].as_object().expect("interfaces") {
        nic_names.push(k.clone());
    }
    ProbeFacts {
        part_number: s(&f["card"]["part_mlxconfig_name"]),
        psid: s(&f["card"]["psid"]),
        firmware: s(&f["card"]["firmware"])
            .split_whitespace()
            .next()
            .expect("fw")
            .to_owned(),
        mlxconfig: s(&f["card"]["mode"]),
        os: s(&f["os"]["distribution"]),
        kernel: s(&f["os"]["kernel"])
            .split_whitespace()
            .next()
            .expect("kernel")
            .to_owned(),
        bsp_release: s(&f["card"]["bf_release"]),
        cpu: s(&f["card"]["cpu"]),
        memory_bytes: f["card"]["memory_bytes"].as_u64().expect("memory"),
        nic_names,
        // the record's `uname -a`-style kernel string ends with the machine
        machine: s(&f["os"]["kernel"])
            .split_whitespace()
            .last()
            .expect("machine")
            .to_owned(),
    }
}

fn fsp01_report() -> NodeInventoryReport {
    build_report(
        &probe_facts(),
        [0x11; 16],
        1,
        "nv-stx-agent prototype",
        at(),
    )
}

#[test]
fn ct_top_37_fsp01_probe_report_matches_the_reference_expectation() {
    let report = fsp01_report();
    report.validate().expect("valid report");
    let count = count_nodes(std::slice::from_ref(&report));
    let mut got: Vec<String> = report
        .canonical_body()
        .lines()
        .filter(|l| l.starts_with("dpu.") || l.starts_with("nic."))
        .map(str::to_owned)
        .collect();
    got.push(format!("count.nodes={}", count.nodes));
    got.push(format!("count.nics={}", count.nics));
    let path =
        format!("{ROOT}/schemas/records/top/fixtures/inventory/fsp01-probe-20261101-s1.expect.txt");
    let want: Vec<String> = std::fs::read_to_string(path)
        .expect("expectation")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(str::to_owned)
        .collect();
    assert_eq!(got, want, "report differs from the independent reference");
    assert_eq!(count.nodes, 1, "one card is one node");
    assert_eq!(count.nics, 8, "its eight interfaces are NICs, not nodes");
    let dpu = report.dpu.as_ref().expect("a bluefield report carries dpu");
    assert_eq!(dpu.value().dpu_class, DpuClass::Bf3Dpu);
    assert_eq!(dpu.value().execution_mode, ExecutionMode::Dpu);
    assert!(
        report.host_class.is_none(),
        "a bluefield report carries no host_class"
    );
}

fn synthetic(node: u8, part: &str, nics: usize) -> NodeInventoryReport {
    let names: Vec<String> = (0..nics).map(|i| format!("p{i}")).collect();
    let probe = ProbeFacts {
        part_number: part.to_owned(),
        mlxconfig: "INTERNAL_CPU_MODEL=EMBEDDED_CPU".to_owned(),
        nic_names: names,
        ..ProbeFacts::default()
    };
    build_report(&probe, [node; 16], 1, "synthetic", at())
}

#[test]
fn ct_top_37_two_dpus_with_eight_nics_report_two_nodes() {
    let reports = [
        synthetic(1, "900-9D3B6-00CV-A_Ax", 4),
        synthetic(2, "900-9D3B6-00CV-A_Ax", 4),
    ];
    let c = count_nodes(&reports);
    assert_eq!(c.nodes, 2, "2 DPUs are 2 nodes");
    assert_eq!(c.nics, 8, "8 NICs are attributes, not nodes");
    assert_eq!(c.by_class.get(&DpuClass::Bf3Dpu), Some(&2));
    // the same node reported twice is still one node
    let again = [
        synthetic(1, "900-9D3B6-00CV-A_Ax", 4),
        synthetic(1, "900-9D3B6-00CV-A_Ax", 4),
    ];
    assert_eq!(count_nodes(&again).nodes, 1);
}

fn with_class(node: u8, class: DpuClass) -> NodeInventoryReport {
    let mut r = synthetic(node, "test-part", 1);
    r.dpu = Some(Claimed::agent_probe(
        DpuFacts {
            part_number: "test-part".to_owned(),
            psid: String::new(),
            firmware: String::new(),
            execution_mode: ExecutionMode::Dpu,
            dpu_class: class,
        },
        "test",
        at(),
    ));
    r
}

#[test]
fn ct_top_37_bf4_and_vera_stx_are_never_merged_and_names_never_classify() {
    let reports = [
        with_class(1, DpuClass::Bf3Dpu),
        with_class(2, DpuClass::Bf4Dpu),
        with_class(3, DpuClass::VeraBf4StxProcessor),
    ];
    let c = count_nodes(&reports);
    assert_eq!(c.nodes, 3);
    assert_eq!(c.by_class.len(), 3, "three distinct classes, none merged");
    // product names and unqualified parts never classify; only a qualified part number does
    for name in [
        "NVIDIA BlueField-3 B3220 P-Series FHHL DPU",
        "BlueField-4",
        "Vera BF4 STX",
        "",
        "900-9D3B6",
    ] {
        assert_eq!(
            DpuClass::from_part_number(name),
            DpuClass::Unknown,
            "{name:?}"
        );
    }
    assert_eq!(
        DpuClass::from_part_number("900-9D3B6-00CV-A_Ax"),
        DpuClass::Bf3Dpu
    );
}

#[test]
fn ct_top_42_unit_probe_built_fields_are_runtime_observed() {
    let report = fsp01_report();
    assert_eq!(
        report.dpu.as_ref().expect("dpu").class(),
        ClaimClass::RuntimeObserved
    );
    assert!(
        report
            .nics
            .iter()
            .all(|n| n.class() == ClaimClass::RuntimeObserved)
    );
    // the only other constructor yields AdministratorAuthorized; nothing yields HardwareMeasured yet
    let op = Claimed::operator_inventory(
        NicFacts {
            name: "p0".into(),
            kind: NicKind::Uplink,
        },
        7,
        at(),
    );
    assert_eq!(op.class(), ClaimClass::AdministratorAuthorized);
    assert!(
        report
            .canonical_body()
            .lines()
            .filter(|l| l.contains("class_code"))
            .all(|l| l.ends_with("=3"))
    );
    let host: &HostFacts = &report.host;
    assert_eq!(host.memory_bytes, 33_553_887_232);
}

#[test]
fn report_bounds_are_enforced() {
    let mut r = synthetic(1, "900-9D3B6-00CV-A_Ax", 1);
    r.node_id = [0; 16];
    assert!(r.validate().is_err(), "zero node id");
    assert!(synthetic(1, "x", 0).validate().is_err(), "no NIC");
    assert!(
        synthetic(1, "x", 65).validate().is_err(),
        "more than 64 NICs"
    );
    assert!(
        synthetic(1, "x", 64).validate().is_ok(),
        "64 NICs is the bound"
    );
    let mut dup = synthetic(1, "x", 2);
    dup.nics[1] = dup.nics[0].clone();
    assert!(dup.validate().is_err(), "duplicate NIC name");
}

#[test]
fn text_that_could_forge_canonical_lines_is_rejected_and_normal_text_kept() {
    // positive half: the real probe strings (spaces, '#', ':', parentheses) validate
    fsp01_report()
        .validate()
        .expect("real probe text is accepted");
    // negative half: a newline in a free-text field could append a forged line to the canonical body
    let mut forged = fsp01_report();
    forged.host.os = "Ubuntu 22.04.5 LTS\ndpu.dpu_class=bf4_dpu".to_owned();
    assert_eq!(
        forged.validate(),
        Err(nv_stx_topology::InventoryError::UnsafeText { field: "host.os" })
    );
    let mut eq_in_name = synthetic(1, "x", 1);
    eq_in_name.nics[0] = Claimed::agent_probe(
        NicFacts {
            name: "p0=uplink".into(),
            kind: NicKind::Other,
        },
        "test",
        at(),
    );
    assert!(eq_in_name.validate().is_err(), "'=' in a NIC name");
}

/// Maps a `host-facts` raw facts file onto `ProbeFacts` (test harness; the generic agent will collect these itself).
fn generic_probe(path: &str) -> ProbeFacts {
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{ROOT}/{path}")).expect("facts"))
            .expect("json");
    let s = |p: &serde_json::Value| p.as_str().expect("string").to_owned();
    ProbeFacts {
        os: s(&v["os_release"]["PRETTY_NAME"]),
        kernel: s(&v["kernel"]["osrelease"]),
        cpu: s(&v["cpu"]),
        memory_bytes: v["memory_kib"]["total"].as_u64().expect("memory") * 1024,
        nic_names: v["nics"]
            .as_array()
            .expect("nics")
            .iter()
            .map(|n| s(&n["name"]))
            .collect(),
        machine: s(&v["kernel"]["uname_m"]),
        ..ProbeFacts::default()
    }
}

fn generic_hosts() -> Vec<serde_json::Value> {
    let path = format!("{ROOT}/schemas/records/top/fixtures/inventory/generic-hosts.json");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("generic-hosts.json"))
            .expect("json");
    v["hosts"].as_array().expect("hosts").clone()
}

fn generic_report(host: &serde_json::Value) -> NodeInventoryReport {
    build_generic_report(
        &generic_probe(host["facts"].as_str().expect("facts")),
        host["declared_host_class"].as_str().expect("class"),
        1,
        [0x22; 16],
        1,
        "nv-stx-agent prototype",
        at(),
    )
    .expect("a SEAM-19 host class")
}

/// CT-TOP-55 PRESERVE: each generic host's report validates, carries `host_class` (AdministratorAuthorized) and no
/// `dpu`, and its machine, class and NIC lines equal the independent reference expectation.
#[test]
fn ct_top_55_generic_host_reports_match_the_reference_expectation() {
    let hosts = generic_hosts();
    assert!(!hosts.is_empty(), "no generic host fixtures");
    for host in &hosts {
        let report = generic_report(host);
        report.validate().expect("valid generic report");
        assert!(report.dpu.is_none(), "no DPU facts on a generic host");
        let hc = report.host_class.as_ref().expect("host_class");
        assert_eq!(hc.class(), ClaimClass::AdministratorAuthorized);
        assert!(report.nics.iter().all(|n| n.value().kind == NicKind::Other));
        let count = count_nodes(std::slice::from_ref(&report));
        assert!(
            count.by_class.is_empty(),
            "a generic host is never a DPU class"
        );
        let mut got: Vec<String> = report
            .canonical_body()
            .lines()
            .filter(|l| {
                l.starts_with("host.machine=")
                    || l.starts_with("host_class.")
                    || l.starts_with("nic.")
            })
            .map(str::to_owned)
            .collect();
        assert!(!report.canonical_body().contains("\ndpu."), "no dpu lines");
        got.push(format!("count.nodes={}", count.nodes));
        got.push(format!("count.nics={}", count.nics));
        let want: Vec<String> = std::fs::read_to_string(format!(
            "{ROOT}/{}",
            host["expect"].as_str().expect("expect")
        ))
        .expect("expectation")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(str::to_owned)
        .collect();
        assert_eq!(
            got, want,
            "{}: report differs from the reference",
            host["label"]
        );
    }
}

/// CT-TOP-55 both ways: each profile's own shape validates (PRESERVE), and every mixed or mismatched shape is refused
/// with `ProfileMismatch` (DENY).
#[test]
fn ct_top_55_profile_shape_is_enforced_both_ways() {
    let card = fsp01_report();
    let generic = generic_report(&generic_hosts()[0]);
    // PRESERVE
    card.validate().expect("bluefield shape");
    generic.validate().expect("generic shape");
    // DENY: both present
    let mut both = card.clone();
    both.host_class = generic.host_class.clone();
    assert!(matches!(
        both.validate(),
        Err(InventoryError::ProfileMismatch { .. })
    ));
    // DENY: neither present
    let mut neither = generic.clone();
    neither.host_class = None;
    assert!(matches!(
        neither.validate(),
        Err(InventoryError::ProfileMismatch { .. })
    ));
    // DENY: a DPU on a generic report
    let mut dpu_on_generic = generic.clone();
    dpu_on_generic.dpu = card.dpu.clone();
    assert!(matches!(
        dpu_on_generic.validate(),
        Err(InventoryError::ProfileMismatch { .. })
    ));
    // DENY: a class for another architecture than the observed machine
    let other = if generic.host.machine == "x86_64" {
        "generic-aarch64-nvme"
    } else {
        "generic-x86_64-nvme"
    };
    let mut probe = generic_probe(generic_hosts()[0]["facts"].as_str().unwrap());
    probe.machine = generic.host.machine.clone();
    let wrong_arch = build_generic_report(&probe, other, 1, [0x22; 16], 1, "p", at()).unwrap();
    assert!(matches!(
        wrong_arch.validate(),
        Err(InventoryError::ProfileMismatch { .. })
    ));
    // DENY: a class outside SEAM-19 §3.28.1, including a DPU class name and a product name
    for bad in [
        "bf3_dpu",
        "Generic-x86_64-nvme",
        "c7g.4xlarge",
        "",
        "generic-riscv64-nvme",
    ] {
        assert!(
            matches!(
                build_generic_report(&probe, bad, 1, [0x22; 16], 1, "p", at()),
                Err(InventoryError::ProfileMismatch { .. })
            ),
            "{bad:?}"
        );
    }
}
