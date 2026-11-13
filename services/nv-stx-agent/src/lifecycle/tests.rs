//! WP-D0-04 T2d: loading `node.toml` (SEAM-19 §3.12 step 2, CT-DEP-28's exit-78 half), the one-snapshot facts
//! (nv-stx's ruling on #527) and the preflight's exit status (§3.27, §6 `DEP_PLATFORM_UNSUPPORTED`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test module; SEAM-01 §3.11

use std::path::PathBuf;

use nv_stx_config::bom::{BomExpectation, Dimension};
use nv_stx_package::sha256;

use super::bootstrap::{MAX_BOOTSTRAP_BYTES, load};
use super::facts::{ProbeSnapshot, admit};
use super::{EX_CONFIG, EX_UNAVAILABLE, StartupError};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A temp file with `bytes`, unique per test.
fn temp(name: &str, bytes: &[u8]) -> PathBuf {
    let p = std::env::temp_dir().join(format!("nvstx-t2d-{name}-{}", std::process::id()));
    std::fs::write(&p, bytes).unwrap();
    p
}

/// The SEAM-19 §3.10 `node.toml` example, from the document.
fn document_example() -> String {
    let doc = std::fs::read_to_string(
        root().join("PLANS/architecture/seams/SEAM-19-deployment-runtime.md"),
    )
    .unwrap();
    let start = doc
        .find("```toml\n# /etc/nv-stx/node.toml\n")
        .unwrap_or_else(|| {
            panic!("harness: the §3.10 node.toml example is not in SEAM-19 (NO DATA)")
        });
    let body = &doc[start + "```toml\n".len()..];
    body[..body.find("\n```").unwrap()].to_owned()
}

#[test]
fn the_document_example_loads_and_its_digest_is_of_the_exact_bytes() {
    let text = document_example();
    let p = temp("ok", text.as_bytes());
    let loaded = load(&p).unwrap();
    assert_eq!(loaded.config.instance_id, "bf-instance-017");
    assert_eq!(loaded.sha256, sha256(text.as_bytes()));
    // one changed byte, another digest (the record is of these bytes, not of the parsed values)
    let p2 = temp("ok2", format!("{text}\n").as_bytes());
    assert_ne!(load(&p2).unwrap().sha256, loaded.sha256);
    let _ = std::fs::remove_file(p);
    let _ = std::fs::remove_file(p2);
}

#[test]
fn every_bootstrap_failure_is_a_configuration_error_exit_78() {
    // absent
    let missing = std::env::temp_dir().join(format!("nvstx-t2d-missing-{}", std::process::id()));
    let e = load(&missing).unwrap_err();
    assert!(matches!(e, StartupError::Unreadable { .. }), "{e:?}");
    assert_eq!(e.exit_code(), EX_CONFIG);
    // one byte over the bound
    let big = vec![b'#'; usize::try_from(MAX_BOOTSTRAP_BYTES).unwrap() + 1];
    let p = temp("big", &big);
    let e = load(&p).unwrap_err();
    assert!(matches!(e, StartupError::TooLarge), "{e:?}");
    assert_eq!(e.exit_code(), EX_CONFIG);
    let _ = std::fs::remove_file(p);
    // exactly at the bound is read (and refused only by the parser: a comment-only file has no schema)
    let at = vec![b'#'; usize::try_from(MAX_BOOTSTRAP_BYTES).unwrap()];
    let p = temp("at", &at);
    assert!(matches!(load(&p).unwrap_err(), StartupError::Config(_)));
    let _ = std::fs::remove_file(p);
    // not UTF-8
    let p = temp("bin", &[0xff, 0xfe, 0x00]);
    let e = load(&p).unwrap_err();
    assert!(matches!(e, StartupError::NotUtf8), "{e:?}");
    assert_eq!(e.exit_code(), EX_CONFIG);
    let _ = std::fs::remove_file(p);
    // an unknown key: the message names the path, never the value
    let text = format!(
        "{}\nsecret_looking = \"hunter2-value\"\n",
        document_example()
    );
    let p = temp("unknown", text.as_bytes());
    let e = load(&p).unwrap_err();
    assert!(matches!(e, StartupError::Config(_)), "{e:?}");
    assert_eq!(e.exit_code(), EX_CONFIG);
    let shown = e.to_string();
    assert!(
        shown.contains("secret_looking") && !shown.contains("hunter2"),
        "{shown}"
    );
    let _ = std::fs::remove_file(p);
}

/// The fsp01 BOM, revision 3 (r2 with `card.part_number` in the DMI `product_sku` form, #1008), which the default
/// preset `empty-core@2` binds. r1 and r2 stay frozen (their pins, and `empty-core@1`).
/// (The BOM parser's independence from the record is CT-DEP-43's, in nv-stx-config; here the values only seed a probe.)
fn fsp01_bom() -> BomExpectation {
    BomExpectation::from_json(
        &std::fs::read_to_string(root().join("evidence/bom/bf3-b3220-fsp01-dev-r3/bom.json.raw"))
            .unwrap(),
    )
    .unwrap()
}

/// A snapshot of the fsp01 card. It carries no card slug: probes never yield one.
fn fsp01_snapshot() -> ProbeSnapshot {
    let b = fsp01_bom().facts;
    ProbeSnapshot {
        triple: "aarch64-unknown-linux-gnu".into(),
        os: "Ubuntu 24.04.4".into(),
        kernel: b.kernel,
        glibc: b.glibc,
        bsp: b.bsp,
        doca: b.doca,
        card_part_number: b.part_number,
        card_psid: b.psid,
        card_generation: b.generation,
        execution_mode: b.execution_mode,
        firmware: b.firmware,
        systemd: b.systemd,
        cgroup_mode: b.cgroup_mode,
        ..ProbeSnapshot::default()
    }
}

#[test]
fn one_snapshot_gives_both_fact_sets_and_their_shared_fields_agree() {
    let bom = fsp01_bom();
    let snap = fsp01_snapshot();
    let (node, platform) = admit(&bom, &snap).unwrap();
    // the obligation (nv-stx's ruling on #527): the fields both structs carry take the same value
    assert_eq!(node.kernel, platform.kernel);
    assert_eq!(node.glibc, platform.glibc);
    assert_eq!(node.bsp, platform.bsp);
    assert_eq!(node.doca, platform.doca);
    // the card (nv-stx's slug ruling): PlatformFacts.card is the admitting BOM's slug, bound to the part, PSID and
    // generation the preflight compared
    assert_eq!(platform.card, bom.card_slug);
    assert_eq!(platform.card, "bf3-b3220");
    assert_eq!(
        (&node.part_number, &node.psid, &node.generation),
        (
            &bom.facts.part_number,
            &bom.facts.psid,
            &bom.facts.generation
        )
    );
    // the shared fields follow the snapshot together (a BOM qualifying the changed values admits it)
    let mut other = snap.clone();
    other.kernel = "6.8.0-9999-bluefield".into();
    other.doca = None;
    let mut other_bom = bom.clone();
    other_bom.facts.kernel = other.kernel.clone();
    other_bom.facts.doca = None;
    other_bom.card_slug = "bf3-b3220-test".into();
    let (node2, platform2) = admit(&other_bom, &other).unwrap();
    assert_eq!(
        (node2.kernel.as_str(), platform2.kernel.as_str()),
        ("6.8.0-9999-bluefield", "6.8.0-9999-bluefield")
    );
    assert_eq!((node2.doca, platform2.doca), (None, None));
    // and the card follows the admitting BOM, never the snapshot
    assert_eq!(platform2.card, "bf3-b3220-test");
}

#[test]
fn the_preflight_passes_the_bom_card_and_refuses_a_mismatch_with_exit_69() {
    let bom = fsp01_bom();
    let snap = fsp01_snapshot();
    assert!(admit(&bom, &snap).is_ok());
    let mut other = snap;
    other.cgroup_mode = "tmpfs".into();
    // no fact set is produced for a node the BOM does not admit
    let e = admit(&bom, &other).unwrap_err();
    assert_eq!(e.exit_code(), EX_UNAVAILABLE);
    match &e {
        StartupError::Platform(p) => {
            assert_eq!(p.mismatches.len(), 1);
            assert_eq!(p.mismatches[0].dimension, Dimension::CgroupMode);
        }
        other => panic!("expected Platform, got {other:?}"),
    }
    assert!(e.to_string().contains("os.cgroup_mode"), "{e}");
}

/// The b1 generic-host BOM (OD-DEP-32 (a)), as committed beside its preset `dev-generic-c7i-16xlarge@1`.
fn b1_bom() -> BomExpectation {
    BomExpectation::from_json(
        &std::fs::read_to_string(
            root().join("evidence/bom/generic-x86_64-c7i.16xlarge-dev/bom.json.raw"),
        )
        .unwrap(),
    )
    .unwrap()
}

/// A generic-host snapshot of b1 (what `snapshot_for(GenericHost)` reads there): no card facts, host facts set.
fn b1_snapshot() -> ProbeSnapshot {
    let b = b1_bom().facts;
    ProbeSnapshot {
        deployment_profile: nv_stx_package::DeploymentProfile::GenericHost,
        host_class: b.host_class,
        instance_type: b.instance_type,
        cpu_model: b.cpu_model,
        triple: "x86_64-unknown-linux-gnu".into(),
        os: "ubuntu-22.04".into(),
        kernel: b.kernel,
        glibc: b.glibc,
        systemd: b.systemd,
        cgroup_mode: b.cgroup_mode,
        ..ProbeSnapshot::default()
    }
}

/// PRESERVE: the generic preset's BOM admits the generic host, with no card and the host class in `PlatformFacts`.
/// DENY: the card BOM refuses the generic host (69, naming the card and the host class), and the generic BOM refuses
/// the card (69).
#[test]
fn a_generic_bom_admits_the_generic_host_and_never_a_card_and_vice_versa() {
    let (node, platform) = admit(&b1_bom(), &b1_snapshot()).unwrap();
    assert_eq!(platform.card, "", "a generic host has no card");
    assert_eq!(platform.host_class.as_deref(), Some("generic-x86_64-nvme"));
    assert_eq!(node.instance_type.as_deref(), Some("c7i.16xlarge"));

    let e = admit(&fsp01_bom(), &b1_snapshot()).unwrap_err();
    assert_eq!(e.exit_code(), EX_UNAVAILABLE);
    let shown = e.to_string();
    assert!(
        shown.contains("card.part_number") && shown.contains("host.host_class"),
        "{shown}"
    );

    let e = admit(&b1_bom(), &fsp01_snapshot()).unwrap_err();
    assert_eq!(e.exit_code(), EX_UNAVAILABLE);
    assert!(e.to_string().contains("host.instance_type"), "{e}");
}

/// The preset the core package ships (`packaging/core/share`, installed at `preset::PRODUCTION_SHARE_DIR` by
/// `xtask package-core`): a fresh install with a minimal `node.toml` selects `empty-core@2` by default, which resolves
/// (no exit 78) to the BOM byte-identical to the committed fsp01 r3 record, and that BOM admits the fsp01 card. DENY: a
/// card the BOM does not qualify is refused with 69, and a shipped BOM whose bytes no longer match its digest with 78.
#[test]
fn the_shipped_default_preset_admits_fsp01_and_refuses_another_card_or_a_changed_bom() {
    let share = root().join("packaging/core/share");
    let minimal = "schema = \"nv-stx.node-bootstrap.v1\"\ninstance_id = \"fsp01-bf3\"\n[management]\n\
                   bind = [\"10.9.1.2:7443\"]\ninterface = \"oob_net0\"\n";
    let p = temp("shipped-preset", minimal.as_bytes());
    let selected = load(&p).unwrap().config.resources.preset;
    let _ = std::fs::remove_file(p);
    assert_eq!(selected.to_string(), "empty-core@2");
    let resolved =
        super::preset::resolve(&share, &selected).unwrap_or_else(|e| panic!("exit 78: {e}"));
    // the shipped default carries no budget: unbudgeted, never a fit, and no node fact is read for it
    assert!(!resolved.preset.is_budgeted());
    let bom = resolved.bom;
    // the independent oracle: the committed evidence record, never the shipped copy
    assert_eq!(bom, fsp01_bom());
    let digest = "c2bd9cecdb0b1619f4f294a9ed9af161e515ad2056083b087ee421cf4ceb626a";
    let shipped = share.join(format!("bom/{digest}.json"));
    assert_eq!(
        std::fs::read(&shipped).unwrap(),
        std::fs::read(root().join("evidence/bom/bf3-b3220-fsp01-dev-r3/bom.json.raw")).unwrap()
    );
    let snap = fsp01_snapshot();
    assert!(admit(&bom, &snap).is_ok());
    // DENY 69: another card's PSID
    let mut other = snap;
    other.card_psid = "MT_0000000001".into();
    let e = admit(&bom, &other).unwrap_err();
    assert_eq!(e.exit_code(), EX_UNAVAILABLE, "{e}");
    // DENY 78: the shipped preset over a BOM whose bytes changed (a qualified kernel edited in place)
    let dir = std::env::temp_dir().join(format!("nvstx-shipped-preset-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("presets")).unwrap();
    std::fs::create_dir_all(dir.join("bom")).unwrap();
    std::fs::copy(
        share.join("presets/empty-core@2.json"),
        dir.join("presets/empty-core@2.json"),
    )
    .unwrap();
    let text = std::fs::read_to_string(&shipped).unwrap();
    assert!(text.contains("6.8.0-1030-bluefield"), "harness: r3 kernel");
    std::fs::write(
        dir.join(format!("bom/{digest}.json")),
        text.replace("6.8.0-1030-bluefield", "6.8.0-1031-bluefield"),
    )
    .unwrap();
    let e = super::preset::resolve(&dir, &selected).unwrap_err();
    assert_eq!(StartupError::Preset(e).exit_code(), EX_CONFIG);
    let _ = std::fs::remove_dir_all(&dir);
}
