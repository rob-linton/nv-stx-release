//! WP-M0-04 tasks 1, 5 and 8 (off-card part): an independent check of the outputs of
//! `tests/benchmarks/m0/platform/gen_platform.py`. It does not reuse the generator.
//! - The fsp01 ownership registry draft against the SEAM-26 §3.2 selector grammar, the §3.5 record rules and §3.29
//!   limits.
//! - The port table: the SEAM-12 §3.3 listener defaults are reparsed here and the conflict comparator is
//!   reimplemented here.
//! - The qualify-in-M0 list: every post-upgrade unit is covered exactly once.
//!
//! Every rule has a falsification case: a mutated copy must fail.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn load(name: &str) -> Value {
    let p = root().join("tests/benchmarks/m0/platform").join(name);
    serde_json::from_str(
        &std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display())),
    )
    .unwrap()
}

// ---- SEAM-26 §3.2 selector grammar, hand-written (no regex) --------------------------------------------------

fn sel_char(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || b":./_%-".contains(&c)
}

fn hex_lower(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn digits(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_digit())
}

/// `bdf = 4HEXDIG ":" 2HEXDIG ":" 2HEXDIG "." 1HEXDIG`, canonical lower case with the domain.
fn bdf(s: &str) -> bool {
    let b = s.as_bytes();
    s.len() == 12
        && b[4] == b':'
        && b[7] == b':'
        && b[10] == b'.'
        && hex_lower(&s[0..4], 4)
        && hex_lower(&s[5..7], 2)
        && hex_lower(&s[8..10], 2)
        && hex_lower(&s[11..12], 1)
}

/// `nqn = 1*178(sel-char without "/")` (SEAM-26 0.2): "blk/nvmeof." (11) + 178 + "/" + 10 digits is the 200-byte
/// SEAM-02 §3.7a selector cap; a longer NQN (NVMe allows 223) is refused, never truncated.
fn nqn(s: &str) -> bool {
    (1..=178).contains(&s.len()) && s.bytes().all(|c| sel_char(c) && c != b'/')
}

fn fn_or_sf(s: &str) -> Option<&str> {
    // returns the rest after `fn/<bdf>` or `sf/<bdf>/<sfnum>`
    if let Some(r) = s.strip_prefix("fn/") {
        let (b, rest) = r.split_at(r.len().min(12));
        return bdf(b).then_some(rest);
    }
    if let Some(r) = s.strip_prefix("sf/") {
        let (b, rest) = r.split_at(r.len().min(12));
        let rest = rest.strip_prefix('/')?;
        let n = rest.find('/').unwrap_or(rest.len());
        return (bdf(b) && digits(&rest[..n], 1, 5)).then_some(&rest[n..]);
    }
    None
}

fn selector_ok(s: &str) -> bool {
    if s.is_empty() || s.len() > 200 || !s.bytes().all(sel_char) {
        return false;
    }
    if let Some(r) = s.strip_prefix("lifecycle/card") {
        return r.is_empty() || ["/nic-fw", "/bmc-fw", "/dpu-os", "/uefi", "/power"].contains(&r);
    }
    if let Some(r) = s.strip_prefix("esw/") {
        return bdf(r);
    }
    if let Some(r) = s.strip_prefix("mirror/") {
        return r.len() > 13 && bdf(&r[..12]) && &r[12..13] == "/" && digits(&r[13..], 1, 3);
    }
    if s.starts_with("fn/") || s.starts_with("sf/") {
        return fn_or_sf(s) == Some("");
    }
    if let Some(r) = s.strip_prefix("q/") {
        let Some(rest) = fn_or_sf(r) else {
            return false;
        };
        let Some(class) = rest.strip_prefix('/') else {
            return false;
        };
        return class == "eth"
            || class == "rdma"
            || class.strip_prefix("doca-").is_some_and(|d| {
                (1..=16).contains(&d.len()) && d.bytes().all(|c| c.is_ascii_alphanumeric())
            });
    }
    if let Some(r) = s.strip_prefix("blk/") {
        if let Some(h) = r.strip_prefix("eui.") {
            return hex_lower(h, 16);
        }
        if let Some(h) = r.strip_prefix("nguid.") {
            return hex_lower(h, 32);
        }
        if let Some(h) = r.strip_prefix("wwn.") {
            return (1..=64).contains(&h.len()) && hex_lower(h, h.len());
        }
        for p in ["nvmeof.", "serial."] {
            if let Some(rest) = r.strip_prefix(p) {
                let Some((id, ns)) = rest.rsplit_once('/') else {
                    return false;
                };
                let id_ok = if p == "nvmeof." {
                    nqn(id)
                } else {
                    (1..=64).contains(&id.len())
                };
                return id_ok && digits(ns, 1, 10);
            }
        }
        // the eMMC form of SEAM-26 0.2: `mmc-host = "acpi." 1*8lcalnum ":" 1*16lcalnum / "acpipath." 1*120path-char
        // / "dt." 1*150path-char`, a position (the host controller), never a kernel name or the CID; a host path has
        // no literal "/" (written %2f), so one controller has one selector
        if let Some(h) = r.strip_prefix("mmc.") {
            let lcalnum = |t: &str, max: usize| {
                (1..=max).contains(&t.len())
                    && t.bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            };
            let path = |t: &str, max: usize| {
                (1..=max).contains(&t.len()) && t.bytes().all(|c| sel_char(c) && c != b'/')
            };
            if let Some(a) = h.strip_prefix("acpi.") {
                return a
                    .split_once(':')
                    .is_some_and(|(hid, uid)| lcalnum(hid, 8) && lcalnum(uid, 16));
            }
            if let Some(p) = h.strip_prefix("acpipath.") {
                return path(p, 120);
            }
            if let Some(p) = h.strip_prefix("dt.") {
                return path(p, 150);
            }
        }
        return false;
    }
    if let Some(r) = s.strip_prefix("ctrl/") {
        return bdf(r) || r.strip_prefix("nvmeof.").is_some_and(nqn);
    }
    if s == "clock/system" {
        return true;
    }
    if let Some(r) = s.strip_prefix("clock/phc.") {
        return bdf(r);
    }
    [
        "rec/rshim",
        "rec/bmc-redfish",
        "rec/bmc-console",
        "rec/uart",
    ]
    .contains(&s)
}

const KINDS: [(&str, u64); 10] = [
    ("DeviceLifecycle", 0x0001),
    ("SteeringDomain", 0x0010),
    ("MirrorSession", 0x0011),
    ("NetworkFunction", 0x0020),
    ("SubFunction", 0x0021),
    ("QueueAllocation", 0x0022),
    ("WritableDisk", 0x0030),
    ("StorageController", 0x0031),
    ("ClockServo", 0x0040),
    ("RecoveryChannel", 0x0050),
];

/// Every SEAM-26 rule this draft can be held to; the error names the first broken one.
fn check_registry(reg: &Value) -> Result<(), String> {
    let owners: BTreeSet<u64> = reg["owners"]
        .as_array()
        .ok_or("owners")?
        .iter()
        .map(|o| o["id"].as_u64().unwrap_or(0))
        .collect();
    for o in &owners {
        // owner ranges of SEAM-26 §3.2: 0 and 0xFFFF invalid; 1-3 fixed; 0x0004-0x7FFF cluster; 0x8000-0xFFFE node-local
        if *o == 0 || *o >= 0xFFFF {
            return Err(format!("owner id {o} out of range"));
        }
    }
    let recs = reg["records"].as_array().ok_or("records")?;
    if recs.is_empty() || recs.len() > 512 {
        return Err("record count must be 1..=512 (SEAM-26 §3.29)".into());
    }
    let mut seen = BTreeSet::new();
    for r in recs {
        let id = r["id"].as_str().unwrap_or("?");
        let kind = r["kind"].as_str().ok_or(format!("{id}: kind"))?;
        let code = KINDS
            .iter()
            .find(|(k, _)| *k == kind)
            .ok_or(format!("{id}: unknown kind"))?
            .1;
        if r["kind_code"].as_u64() != Some(code) {
            return Err(format!("{id}: kind_code"));
        }
        match r["selector"].as_str() {
            Some(s) => {
                if !selector_ok(s) {
                    return Err(format!("{id}: selector {s:?} breaks the §3.2 grammar"));
                }
                if !seen.insert((kind.to_owned(), s.to_owned())) {
                    return Err(format!("{id}: duplicate (kind, selector)"));
                }
            }
            None => {
                if r["no_data"].as_str().is_none_or(str::is_empty) {
                    return Err(format!("{id}: null selector without a NO DATA reason"));
                }
            }
        }
        let owner = r["owner"].as_u64().ok_or(format!("{id}: owner"))?;
        match r["state"].as_str() {
            Some("Assigned") if owner == 0 || !owners.contains(&owner) => {
                return Err(format!("{id}: Assigned needs a catalogued owner"));
            }
            Some("Unassigned") if owner != 0 => {
                return Err(format!("{id}: Unassigned has owner 0"));
            }
            Some("Assigned" | "Unassigned") => {}
            other => {
                return Err(format!(
                    "{id}: state {other:?} not expected in the starting registry"
                ));
            }
        }
        let dels = r["delegations"]
            .as_array()
            .ok_or(format!("{id}: delegations"))?;
        if dels.len() > 16 || !dels.is_empty() {
            return Err(format!(
                "{id}: task 1 grants no delegation (≤ 16 in general)"
            ));
        }
        // nothing on fsp01 is production-qualification evidence (INV-NVP-10; design note task 1 step 4)
        if r["qualification_eligible"].as_bool() != Some(false) {
            return Err(format!(
                "{id}: qualification_eligible must be false on fsp01"
            ));
        }
        if r["basis"]["administrator_assigned"]["approval"].is_null()
            && r["approval_pending"].as_bool() != Some(true)
        {
            return Err(format!(
                "{id}: no approval yet, so approval_pending must be true"
            ));
        }
        if r["generation"].as_u64() != Some(1) {
            return Err(format!("{id}: a starting record has generation 1"));
        }
    }
    Ok(())
}

#[test]
fn wp_m0_04_selector_grammar_accepts_canonical_and_refuses_the_rest() {
    for ok in [
        "lifecycle/card",
        "lifecycle/card/nic-fw",
        "esw/0000:03:00.0",
        "mirror/0000:03:00.0/7",
        "fn/0000:03:00.1",
        "sf/0000:03:00.0/1",
        "q/fn/0000:03:00.0/rdma",
        "q/sf/0000:03:00.0/12/doca-flow",
        "blk/eui.0123456789abcdef",
        "blk/nguid.0123456789abcdef0123456789abcdef",
        "blk/nvmeof.nqn.2014-08.org.nvmexpress:uuid:abc/1",
        "ctrl/0000:06:00.0",
        "ctrl/nvmeof.nqn.x",
        "clock/system",
        "clock/phc.0000:03:00.0",
        "rec/rshim",
        "rec/bmc-console",
        // eMMC forms of SEAM-26 0.2. SYNTHETIC: every HID, UID and path here is invented for the grammar test; none
        // is a BF3 or vendor fact (the card's identifier is "qualify in M0", verify on the card)
        "blk/mmc.acpi.test0001:0",
        "blk/mmc.acpipath.%5c_sb_.test0",
        "blk/mmc.dt.%2ftestsoc%2ftestmmc%40e1000000",
    ] {
        assert!(selector_ok(ok), "{ok}");
    }
    // the eMMC form names a position: kernel enumeration names, upper case, the CID, empty parts and a literal "/"
    // inside a host path are refused (synthetic values)
    for bad in [
        "blk/mmc.mmcblk0",
        "blk/mmc.mmc0:0001",
        "blk/mmc.acpi.TEST0001:0",
        "blk/mmc.acpi.:0",
        "blk/mmc.acpi.test0001:",
        "blk/mmc.acpi.test00012:0",
        "blk/mmc.dt./testsoc/testmmc%40e1000000",
        "blk/mmc.acpipath.\\_SB_.TEST0",
        "blk/mmc.acpipath.",
        "blk/mmc.cid.0123456789abcdef0123456789abcdef",
        "blk/mmc.dt.",
    ] {
        assert!(!selector_ok(bad), "{bad}");
    }
    // nqn is bounded at 178 bytes: with the longest nsid that is exactly the 200-byte selector cap (nv-stx review)
    let at = format!("blk/nvmeof.{}/1234567890", "n".repeat(178));
    assert_eq!(at.len(), 200);
    assert!(selector_ok(&at));
    assert!(!selector_ok(&format!("blk/nvmeof.{}/1", "n".repeat(179))));
    assert!(selector_ok(&format!("ctrl/nvmeof.{}", "n".repeat(178))));
    assert!(!selector_ok(&format!("ctrl/nvmeof.{}", "n".repeat(179))));
    assert!(!selector_ok(&format!("blk/mmc.dt.{}", "a".repeat(151))));
    assert!(selector_ok(&format!("blk/mmc.dt.{}", "a".repeat(150))));
    for bad in [
        "esw/0000:03:00.A", // upper case is not canonical
        "esw/03:00.0",      // domain required
        "fn/0000:3:00.0",   // leading zeros kept
        "lifecycle/card/bios",
        "q/fn/0000:03:00.0/doca-",
        "blk/eui.0123",
        "blk/nvmeof.nqn.x", // missing nsid
        "rec/ssh",
        "clock/ptp",
        "Esw/0000:03:00.0",
        "",
    ] {
        assert!(!selector_ok(bad), "{bad}");
    }
    assert!(!selector_ok(&format!("blk/serial.{}/1", "a".repeat(200))));
}

#[test]
fn wp_m0_04_fsp01_registry_draft_follows_seam_26() {
    let reg = load("fsp01-registry.v0.json");
    check_registry(&reg).unwrap();
    // the records the design note fixes: 19, R12/R13 owned by the node-local NVMe-oF target owner 0x8000
    let recs = reg["records"].as_array().unwrap();
    assert_eq!(recs.len(), 19);
    for id in ["R12", "R13"] {
        let r = recs.iter().find(|r| r["id"] == id).unwrap();
        assert_eq!(r["owner"], 0x8000, "{id}");
    }
    // the NO DATA list is exactly the records without a selector
    let no_sel: Vec<&str> = recs
        .iter()
        .filter(|r| r["selector"].is_null())
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    let listed: Vec<&str> = reg["no_data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(no_sel, listed);
    // nv-stx8's WP-M0-09 asks, answered by the 8 Nov 2026 card read: the NVMe-oF SF's parent PF and sfnum, and the
    // post-upgrade RDMA holders of every function with the state of the F13 positive control
    let sf = &reg["nvmeof_sf_backing_function"]["value"];
    assert!(sf["pf"].as_str().is_some_and(bdf), "{sf}");
    assert!(sf["sfnum"].is_u64(), "{sf}");
    assert!(reg["nvmeof_sf_backing_function"]["no_data"].is_null());
    let post = &reg["rdma_holders"]["post_upgrade"];
    for dev in ["mlx5_0", "mlx5_1", "mlx5_2", "mlx5_3", "user_space"] {
        assert!(
            post["value"][dev].as_str().is_some_and(|s| !s.is_empty()),
            "{dev}"
        );
    }
    assert!(
        post["positive_control"]
            .as_str()
            .is_some_and(|s| s.contains("F13"))
    );
    // the function behind the NVMe-oF SF is addressed as that SF, never as its parent PF's `fn/`
    let sf_sel = format!("sf/{}/{}", sf["pf"].as_str().unwrap(), sf["sfnum"]);
    assert!(
        recs.iter()
            .any(|r| r["kind"] == "NetworkFunction" && r["selector"] == sf_sel.as_str())
    );
}

type Mutation = Box<dyn Fn(&mut Value)>;

fn idx(reg: &Value, id: &str) -> usize {
    reg["records"]
        .as_array()
        .unwrap()
        .iter()
        .position(|r| r["id"] == id)
        .unwrap()
}

#[test]
fn wp_m0_04_registry_falsification_each_broken_rule_fails() {
    let good = load("fsp01-registry.v0.json");
    let mutations: Vec<(&str, Mutation)> = vec![
        (
            "qualification",
            Box::new(|r: &mut Value| {
                let i = idx(r, "R12");
                r["records"][i]["qualification_eligible"] = json!(true);
            }),
        ),
        (
            "assigned-owner-0",
            Box::new(|r: &mut Value| {
                let i = idx(r, "R16");
                r["records"][i]["owner"] = json!(0);
            }),
        ),
        (
            "upper-case-bdf",
            Box::new(|r: &mut Value| {
                let i = idx(r, "R2");
                r["records"][i]["selector"] = json!("esw/0000:03:00.A");
            }),
        ),
        (
            "duplicate",
            Box::new(|r: &mut Value| {
                let i = idx(r, "R18");
                r["records"][i]["selector"] = json!("rec/bmc-console");
                r["records"][i]["kind"] = json!("RecoveryChannel");
            }),
        ),
        (
            "null-without-reason",
            Box::new(|r: &mut Value| {
                // R14 (the boot NVMe id) is still NO DATA; R3 has its selector since the 8 Nov card read
                let i = idx(r, "R14");
                r["records"][i].as_object_mut().unwrap().remove("no_data");
            }),
        ),
        (
            "delegation",
            Box::new(|r: &mut Value| {
                let i = idx(r, "R4");
                r["records"][i]["delegations"] = json!([{"id": 1}]);
            }),
        ),
        (
            "unassigned-with-owner",
            Box::new(|r: &mut Value| {
                let i = idx(r, "R15");
                r["records"][i]["owner"] = json!(3);
            }),
        ),
    ];
    for (name, m) in mutations {
        let mut bad = good.clone();
        m(&mut bad);
        assert!(
            check_registry(&bad).is_err(),
            "mutation {name} was not caught"
        );
    }
}

// ---- SEAM-12 §3.3 defaults and the conflict comparator, reimplemented ------------------------------------------

#[derive(Debug, PartialEq, Eq, Clone)]
struct Default_ {
    id: String,
    name: String,
    plane: String,
    port: u64,
    proto: &'static str,
    os_owned: bool,
    off_card: bool,
}

fn seam12_defaults() -> Vec<Default_> {
    let text = std::fs::read_to_string(
        root().join("PLANS/architecture/seams/SEAM-12-network-topology.md"),
    )
    .unwrap();
    let mut out: Vec<Default_> = Vec::new();
    for line in text.lines().filter(|l| l.starts_with("| 0x")) {
        let cells: Vec<&str> = line
            .trim()
            .trim_matches('|')
            .split('|')
            .map(str::trim)
            .collect();
        if cells.len() < 6 {
            continue;
        }
        let (port_s, udp) = match cells[5].strip_suffix("/udp") {
            Some(p) => (p, true),
            None => (cells[5], false),
        };
        if port_s.is_empty() || port_s.len() > 5 || !port_s.bytes().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let name = cells[1].split('`').nth(1).unwrap_or(cells[1]).to_owned();
        let d = Default_ {
            id: cells[0].to_owned(),
            name,
            plane: cells[3].to_owned(),
            port: port_s.parse().unwrap(),
            proto: if udp || cells[4].to_ascii_uppercase().starts_with("UDP") {
                "udp"
            } else {
                "tcp"
            },
            os_owned: cells[2].starts_with("OS"),
            off_card: cells[3].contains("host)"),
        };
        if !out.contains(&d) {
            out.push(d);
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

fn conflicts(
    defaults: &[Default_],
    listeners: &[(&str, &str, u64, &str)],
) -> Vec<(String, u64, String)> {
    let mut out = Vec::new();
    for d in defaults.iter().filter(|d| !d.os_owned && !d.off_card) {
        for (proto, _addr, port, process) in listeners {
            if *proto == d.proto && *port == d.port {
                out.push((d.name.clone(), d.port, (*process).to_owned()));
            }
        }
    }
    out
}

#[test]
fn wp_m0_04_port_table_matches_seam_12_and_is_honest_about_no_data() {
    let table = load("fsp01-port-table.v0.json");
    let mine = seam12_defaults();
    assert!(
        mine.len() >= 15,
        "SEAM-12 §3.3 parse found too few rows: {}",
        mine.len()
    );
    let theirs: Vec<Default_> = table["defaults"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| Default_ {
            id: d["id"].as_str().unwrap().to_owned(),
            name: d["name"].as_str().unwrap().to_owned(),
            plane: d["plane"].as_str().unwrap().to_owned(),
            port: d["port"].as_u64().unwrap(),
            proto: if d["proto"] == "udp" { "udp" } else { "tcp" },
            os_owned: d["os_owned"].as_bool().unwrap(),
            off_card: d["off_card"].as_bool().unwrap(),
        })
        .collect();
    assert_eq!(theirs, mine, "generated defaults drifted from SEAM-12 §3.3");
    // no post-upgrade listener inventory: NO DATA, never "no conflict"
    assert!(table["baseline_listeners"].is_null());
    assert_eq!(table["verdict"], "NO_DATA");
    assert_eq!(table["conflicts"], json!([]));
}

#[test]
fn wp_m0_04_port_comparator_finds_a_planted_conflict_and_only_that() {
    let d = seam12_defaults();
    // design note task 5 falsification: a wildcard bind on 7450 is a storage.rpc conflict
    let c = conflicts(
        &d,
        &[
            ("tcp", "0.0.0.0", 7450, "x"),
            ("tcp", "127.0.0.1", 7999, "y"),
        ],
    );
    assert_eq!(c, vec![("storage.rpc".to_owned(), 7450, "x".to_owned())]);
    // the paired positive: sshd on 22 is the OS's own row, and 7446 over TCP does not hit the UDP listener
    assert!(
        conflicts(
            &d,
            &[
                ("tcp", "0.0.0.0", 22, "sshd"),
                ("tcp", "0.0.0.0", 7446, "z")
            ]
        )
        .is_empty()
    );
    // a UDP bind on 7446 does
    assert_eq!(conflicts(&d, &[("udp", "10.9.1.2", 7446, "w")]).len(), 1);
}

#[test]
fn wp_m0_04_qualify_list_covers_every_unit_once_and_names_real_records() {
    let q = load("fsp01-qualify-list.v0.json");
    let reg = load("fsp01-registry.v0.json");
    let ids: BTreeSet<&str> = reg["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    let units: Vec<&str> = q["services_post_upgrade"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let mut covered: Vec<&str> = Vec::new();
    for row in q["rows"].as_array().unwrap() {
        if let Some(u) = row["units"].as_array() {
            covered.extend(u.iter().map(|v| v.as_str().unwrap()));
        } else {
            assert!(["host", "absent"].contains(&row["units"].as_str().unwrap()));
        }
        for r in row["owns_records"].as_array().unwrap() {
            assert!(ids.contains(r.as_str().unwrap()), "unknown record {r}");
        }
    }
    let mut sorted = covered.clone();
    sorted.sort_unstable();
    let mut want = units.clone();
    want.sort_unstable();
    assert_eq!(sorted, want, "every post-upgrade unit exactly once");
    assert_eq!(q["services_derived"], true);
}
