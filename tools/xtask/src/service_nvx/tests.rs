//! `package-service --nvx` tests. The oracle is the real verifier (`nv_stx_package::verify_slice` through
//! `provider_nvx::production_verify`), never a re-implementation. Signing, the `fixture`-class policy copy and the
//! dist fixture are `package-provider`'s test helpers, so both producers are judged by the same harness.

use super::*;
use crate::provider_nvx::tests::{
    Edit, dist_with, fixture_policy, ids, inventory, keys, opts, refusal, scratch, sign, tree,
    verdict,
};
use nv_stx_build::record::BuildRecord;
use nv_stx_package::dsse::b64_decode;
use nv_stx_package::manifest::ArtifactKind;
use nv_stx_package::{DepCode, ProvenanceStatus, SignatureStatus};
use serde_json::Value;

const KMS: &str = "nv-stx-kms";

fn kms() -> &'static Role {
    role("kms").unwrap()
}

/// A clean generic-host x86_64 release record of `nv-stx-kms`, bound to its bytes (the provider harness's fixture,
/// without the inventory a service release does not carry).
fn kms_dist_with(edit: impl FnOnce(&mut BuildRecord)) -> DistOutput {
    dist_with((KMS, KMS), inventory(KMS, json!([]), json!([])), edit).dist
}

fn kms_dist() -> DistOutput {
    kms_dist_with(|_| {})
}

/// What the producer writes from `d` with the template edited by `edit`: (unsigned `.nvx`, request, `.nvx` name).
fn produce(d: &DistOutput, tag: &str, edit: impl FnOnce(&mut Value)) -> (Vec<u8>, Value, String) {
    produce_role(kms(), d, tag, edit)
}

/// [`produce`] for role `r`.
fn produce_role(
    r: &Role,
    d: &DistOutput,
    tag: &str,
    edit: impl FnOnce(&mut Value),
) -> (Vec<u8>, Value, String) {
    let out = scratch(&format!("svc-{tag}"));
    let launcher = r.launcher.map(|bin| launcher_dist(r.package, bin, |_| {}));
    let worker_ctl = r
        .worker_ctl
        .map(|bin| launcher_dist(r.package, bin, |_| {}));
    let (template, files) = assemble(
        r,
        d,
        launcher.as_ref(),
        worker_ctl.as_ref(),
        &ids(),
        &opts(),
    )
    .unwrap();
    let name = file_name(&template).unwrap();
    let mut v = serde_json::to_value(&template).unwrap();
    edit(&mut v);
    let template: ArtifactManifest = serde_json::from_value(v).unwrap();
    crate::core_nvx::write_unsigned(&out, &name, template, &files, &ids(), "package-service")
        .unwrap();
    let nvx = std::fs::read(out.join(&name)).unwrap();
    let req: Value =
        serde_json::from_slice(&std::fs::read(out.join("signing-request.json")).unwrap()).unwrap();
    let _ = std::fs::remove_dir_all(&out);
    (nvx, req, name)
}

/// (S4.23 task 5) A clean release record of `pkg`'s launcher `bin` from the same build as the harness's dist fixture.
fn launcher_dist(pkg: &str, bin: &str, edit: impl FnOnce(&mut BuildRecord)) -> DistOutput {
    dist_with((pkg, bin), inventory(bin, json!([]), json!([])), edit).dist
}

/// The kms row is the one `nv-stx-helper`'s `ROLE_UNITS` holds (spelled out here: xtask may not link the agent,
/// SEAM-01 INV-WS-56), and its unit is the shipped file byte for byte.
#[test]
fn the_kms_row_matches_the_helper_role_and_the_shipped_unit() {
    let r = kms();
    assert_eq!(
        (r.package, r.kind, r.class, unit_name(r)),
        (KMS, "kms-service", "kms-service", "nv-stx-kms.service")
    );
    assert_eq!(
        unit_text(r),
        std::fs::read(tree("packaging/kms/systemd/nv-stx-kms.service")).unwrap()
    );
}

/// The role's unit name (every row has one since S5.4 P2).
fn unit_name(r: &Role) -> &'static str {
    r.unit.expect("a role unit").0
}

/// The role's unit text.
fn unit_text(r: &Role) -> &'static [u8] {
    r.unit.expect("a role unit").1
}

const STORAGE: &str = "nv-stx-storage";

/// S5.3 T1: the storage row is `nv-stx-helper`'s storage `ROLE_UNITS` row (data-service, entrypoint `nv-stx-storage`,
/// unit `nv-stx-storage.service`), and its unit is the shipped file byte for byte.
#[test]
fn the_storage_row_matches_the_helper_role_and_the_shipped_unit() {
    let r = role("storage").unwrap();
    assert_eq!(
        (r.package, r.kind, r.class, unit_name(r)),
        (
            STORAGE,
            "data-service",
            "data-service",
            "nv-stx-storage.service"
        )
    );
    assert_eq!(
        unit_text(r),
        std::fs::read(tree("packaging/storage/systemd/nv-stx-storage.service")).unwrap()
    );
}

/// S4.22: the lb row is `nv-stx-helper`'s lb `ROLE_UNITS` row (data-service, entrypoint `nv-stx-lb`, unit
/// `nv-stx-lb.service`; spelled out here, xtask may not link the agent), its unit is the shipped file byte for byte, and
/// it lists only its own role unit, so the data-service service upgrade resolves its release to the lb alone.
#[test]
fn the_lb_row_matches_the_helper_role_and_the_shipped_unit() {
    let r = role("lb").unwrap();
    assert_eq!(
        (r.package, r.kind, r.class, unit_name(r)),
        (
            "nv-stx-lb",
            "data-service",
            "data-service",
            "nv-stx-lb.service"
        )
    );
    assert_eq!(
        unit_text(r),
        std::fs::read(tree("packaging/lb/systemd/nv-stx-lb.service")).unwrap()
    );
    // DENY: storage's row is never the lb's: their units differ, so no release names both roles
    assert_ne!(unit_name(role("storage").unwrap()), unit_name(r));
}

/// S5.3 T1. ALLOW: a clean release record of `nv-stx-storage`, produced and signed as `nvx-sign.py` signs, is admitted
/// in production mode as a data-service release with its role unit listed and bound. DENY: the same release unsigned
/// is refused (`DEP_SIGNATURE_REQUIRED`); a dist of another binary, and one recording a bed-only feature, are refused
/// before anything is written.
#[test]
fn the_produced_and_signed_storage_release_is_admitted_and_its_mutants_are_not() {
    let r = role("storage").unwrap();
    let d = dist_with(
        (STORAGE, STORAGE),
        inventory(STORAGE, json!([]), json!([])),
        |_| {},
    )
    .dist;
    assert!(check_dist(&d, r, None).ok());
    let k = keys();
    let (_, policy) = fixture_policy(&k);
    let (unsigned, req, name) = produce_role(r, &d, "storage", |_| {});
    assert!(name.contains("nv-stx-storage"), "{name}");
    let v =
        verdict(&sign(&req, &unsigned, &k), &policy).unwrap_or_else(|e| panic!("refused: {e:?}"));
    assert_eq!(v.signature_status, SignatureStatus::Verified);
    assert_eq!(v.provenance_status, ProvenanceStatus::Verified);
    assert_eq!(v.manifest.artifact_kind, ArtifactKind::DataService);
    let m: Value =
        serde_json::from_slice(&b64_decode(req["manifest"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(m["execution_class"], "data-service");
    assert_eq!(m["entrypoints"][0]["path"], "bin/nv-stx-storage");
    // S4.23 task 5 (nv-stx2's condition 12): the trusted worker launcher beside it, executable, with its own record
    assert_eq!(
        m["entrypoints"][1],
        json!({"name": "nv-stx-worker-launch", "path": "bin/nv-stx-worker-launch", "kind": "tool"})
    );
    assert!(
        m["files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["path"] == "bin/nv-stx-worker-launch" && f["mode"] == "0555"),
        "{}",
        m["files"]
    );
    assert_eq!(
        m["build"]["records"][1],
        json!({"entrypoint": "nv-stx-worker-launch", "path": "share/build-record.nv-stx-worker-launch.json"})
    );
    assert_eq!(
        m["units"],
        json!([{"unit": "nv-stx-storage.service", "path": "units/nv-stx-storage.service",
                "sha256": sha256_hex(unit_text(r))}])
    );
    let (code, detail) = refusal(verdict(&unsigned, &policy));
    assert_eq!(code, DepCode::SignatureRequired, "{detail}");

    let other = kms_dist();
    assert!(
        !check_dist(&other, r, None).ok(),
        "a kms dist is not a storage release"
    );
    let bed = dist_with(
        (STORAGE, STORAGE),
        inventory(STORAGE, json!([]), json!([])),
        |rec| rec.features = vec!["default".into(), "bed-config-source".into()],
    )
    .dist;
    let f = check_dist(&bed, r, None);
    assert!(
        f.errors.iter().any(|e| e.contains(BED_FEATURE_REFUSED)),
        "{:?}",
        f.errors
    );
}

/// S5.3 T1, the next rows: lb (data-service, its role unit), verifier and console (management-service; console's role
/// unit, and since S5.4 P2 the verifier's), each against SEAM-19 §3.2's process table and the shipped unit
/// byte for byte. The five rows are the five service packages, once each.
#[test]
fn the_lb_verifier_and_console_rows_match_seam_19_and_the_shipped_units() {
    let lb = role("lb").unwrap();
    assert_eq!(
        (lb.package, lb.kind, lb.class, unit_name(lb)),
        (
            "nv-stx-lb",
            "data-service",
            "data-service",
            "nv-stx-lb.service"
        )
    );
    assert_eq!(
        unit_text(lb),
        std::fs::read(tree("packaging/lb/systemd/nv-stx-lb.service")).unwrap()
    );
    let co = role("console").unwrap();
    assert_eq!(
        (co.package, co.kind, co.class, unit_name(co)),
        (
            "nv-stx-console",
            "management-service",
            "management-service",
            "nv-stx-console.service"
        )
    );
    assert_eq!(
        unit_text(co),
        std::fs::read(tree("packaging/console/systemd/nv-stx-console.service")).unwrap()
    );
    // S5.4 P2: the verifier's release carries its shipped role unit (SEAM-19 §3.2 nv-stx-verifier.service)
    let ve = role("verifier").unwrap();
    assert_eq!(
        (ve.package, ve.kind, ve.class, unit_name(ve)),
        (
            "nv-stx-verifier",
            "management-service",
            "management-service",
            "nv-stx-verifier.service"
        )
    );
    assert_eq!(
        unit_text(ve),
        std::fs::read(tree("packaging/verifier/systemd/nv-stx-verifier.service")).unwrap()
    );
    // every row now packs its role unit
    assert!(ROLES.iter().all(|r| r.unit.is_some()));
    let names: Vec<&str> = ROLES.iter().map(|r| r.name).collect();
    assert_eq!(names, ["kms", "storage", "lb", "verifier", "console"]);
    let mut pkgs: Vec<&str> = ROLES.iter().map(|r| r.package).collect();
    pkgs.sort_unstable();
    pkgs.dedup();
    assert_eq!(pkgs.len(), ROLES.len(), "one row per service package");
    assert!(role("core").is_none() && role("nv-stx-lb").is_none());
    // only the console is pinned to a host: package-console's own pair
    let pinned: Vec<(&str, Option<(&str, &str)>)> = ROLES
        .iter()
        .filter(|r| r.host.is_some())
        .map(|r| (r.name, r.host))
        .collect();
    assert_eq!(
        pinned,
        [(
            "console",
            Some((
                crate::package_console::DEPLOYMENT_PROFILE,
                crate::package_console::TARGET
            ))
        )]
    );
}

/// S5.3 T1, pilot review H1 (SEAM-19 §3.28.1 INV-DEP-58, OD-DEP-16, D29 (4)). ALLOW: a generic-host x86_64 console
/// dist is a console release (the test above admits it signed). DENY: a console dist built for bluefield (the profile
/// absent), for aarch64, or for generic-host aarch64 is refused before anything is written, as `package-console`
/// refuses it.
#[test]
fn deny_a_console_release_for_any_host_but_the_x86_64_generic_mgmt_host() {
    let r = role("console").unwrap();
    let pkg = r.package;
    let mk = |edit: &dyn Fn(&mut BuildRecord)| {
        dist_with((pkg, pkg), inventory(pkg, json!([]), json!([])), |rec| {
            edit(rec)
        })
        .dist
    };
    assert!(
        check_dist(&mk(&|_| {}), r, None).ok(),
        "generic-host x86_64"
    );
    for (what, edit) in [
        (
            "bluefield aarch64",
            &(|rec: &mut BuildRecord| {
                rec.deployment_profile = None;
                rec.target = "aarch64-unknown-linux-gnu".into();
            }) as &dyn Fn(&mut BuildRecord),
        ),
        ("bluefield x86_64", &|rec: &mut BuildRecord| {
            rec.deployment_profile = None
        }),
        ("generic-host aarch64", &|rec: &mut BuildRecord| {
            rec.target = "aarch64-unknown-linux-gnu".into()
        }),
    ] {
        let f = check_dist(&mk(edit), r, None);
        assert!(
            f.errors.iter().any(|e| e.contains(
                "a console release is built for generic-host x86_64-unknown-linux-gnu only"
            )),
            "{what}: {:?}",
            f.errors
        );
    }
}

/// S5.3 T1. ALLOW: a clean release record of each of `nv-stx-lb`, `nv-stx-verifier` and `nv-stx-console`, produced and
/// signed as `nvx-sign.py` signs, is admitted in production mode with its role's kind, class, entrypoint and units (lb,
/// console and, since S5.4 P2, the verifier their unit, bound by digest). DENY: each unsigned is refused
/// (`DEP_SIGNATURE_REQUIRED`); a dist of another role's binary, and one recording a bed-only feature, are refused before
/// anything is written.
#[test]
fn the_produced_and_signed_lb_verifier_and_console_releases_are_admitted_and_their_mutants_are_not()
{
    let k = keys();
    let (_, policy) = fixture_policy(&k);
    for (name, kind) in [
        ("lb", ArtifactKind::DataService),
        ("verifier", ArtifactKind::ManagementService),
        ("console", ArtifactKind::ManagementService),
    ] {
        let r = role(name).unwrap();
        let d = dist_with(
            (r.package, r.package),
            inventory(r.package, json!([]), json!([])),
            |_| {},
        )
        .dist;
        assert!(check_dist(&d, r, None).ok(), "{name}");
        let (unsigned, req, file) = produce_role(r, &d, name, |_| {});
        assert!(file.contains(r.package), "{file}");
        let v = verdict(&sign(&req, &unsigned, &k), &policy)
            .unwrap_or_else(|e| panic!("{name} refused: {e:?}"));
        assert_eq!(v.signature_status, SignatureStatus::Verified, "{name}");
        assert_eq!(v.provenance_status, ProvenanceStatus::Verified, "{name}");
        assert_eq!(v.manifest.artifact_kind, kind, "{name}");
        let m: Value =
            serde_json::from_slice(&b64_decode(req["manifest"].as_str().unwrap()).unwrap())
                .unwrap();
        assert_eq!(m["execution_class"], r.class, "{name}");
        assert_eq!(m["entrypoints"][0]["path"], format!("bin/{}", r.package));
        let units = match r.unit {
            Some((u, text)) => {
                json!([{"unit": u, "path": format!("units/{u}"), "sha256": sha256_hex(text)}])
            }
            None => json!([]),
        };
        assert_eq!(m["units"], units, "{name}");
        let (code, detail) = refusal(verdict(&unsigned, &policy));
        assert_eq!(code, DepCode::SignatureRequired, "{name}: {detail}");

        assert!(
            !check_dist(&kms_dist(), r, None).ok(),
            "a kms dist is not a {name} release"
        );
        let bed = dist_with(
            (r.package, r.package),
            inventory(r.package, json!([]), json!([])),
            |rec| rec.features = vec!["default".into(), "dev-host-verifier".into()],
        )
        .dist;
        let f = check_dist(&bed, r, None);
        assert!(
            f.errors.iter().any(|e| e.contains(BED_FEATURE_REFUSED)),
            "{name}: {:?}",
            f.errors
        );
    }
}

/// ALLOW: the produced kms-service release, signed as `nvx-sign.py` signs, is admitted in production mode, with its
/// role unit listed and bound. DENY: the same release unsigned is refused at step 10 (`DEP_SIGNATURE_REQUIRED`), and
/// a manifest whose unit digest is not the packed unit's is refused (`DEP_ARTIFACT_DIGEST_MISMATCH`).
#[test]
fn the_produced_and_signed_kms_release_is_admitted_and_its_mutants_are_not() {
    let k = keys();
    let (_, policy) = fixture_policy(&k);
    let (unsigned, req, name) = produce(&kms_dist(), "ok", |_| {});
    assert_eq!(
        name,
        format!("nv-stx-kms_{}_amd64.nvx", kms_dist().record.version)
    );
    let signed = sign(&req, &unsigned, &k);
    let v = verdict(&signed, &policy).unwrap_or_else(|e| panic!("refused: {e:?}"));
    assert_eq!(
        v.artifact_digest_text(),
        req["artifact_digest"].as_str().unwrap()
    );
    assert_eq!(v.signature_status, SignatureStatus::Verified);
    assert_eq!(v.provenance_status, ProvenanceStatus::Verified);
    assert_eq!(v.manifest.artifact_kind, ArtifactKind::KmsService);
    let m: Value =
        serde_json::from_slice(&b64_decode(req["manifest"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(m["execution_class"], "kms-service");
    assert_eq!(m["entrypoints"][0]["path"], "bin/nv-stx-kms");
    assert_eq!(
        m["units"],
        json!([{"unit": "nv-stx-kms.service", "path": "units/nv-stx-kms.service",
                "sha256": sha256_hex(unit_text(kms()))}])
    );
    assert!(
        m["files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["path"] == "units/nv-stx-kms.service" && f["mode"] == "0444"),
        "{m}"
    );
    assert!(m.get("extension").is_none() && m["privileges"] == json!({}));

    let (code, detail) = refusal(verdict(&unsigned, &policy));
    assert_eq!(code, DepCode::SignatureRequired, "{detail}");

    let (bad, bad_req, _) = produce(&kms_dist(), "unit", |v| {
        v["units"][0]["sha256"] = json!("00".repeat(32));
    });
    let (code, detail) = refusal(verdict(&sign(&bad_req, &bad, &k), &policy));
    assert_eq!(code, DepCode::ArtifactDigestMismatch, "{detail}");
    assert!(detail.contains("unit nv-stx-kms.service"), "{detail}");
}

/// The producer refuses a dist output it must not release. PRESERVE: the clean record, and a matching flag.
#[test]
fn the_producer_refuses_a_dist_output_it_must_not_release() {
    assert!(check_dist(&kms_dist(), kms(), None).ok(), "PRESERVE");
    assert!(
        check_dist(&kms_dist(), kms(), Some("generic-host")).ok(),
        "PRESERVE: a matching flag"
    );
    let cases: [(&str, Edit<BuildRecord>); 5] = [
        (
            "a kms-service release takes clean release builds only",
            |r| r.source.dirty = true,
        ),
        ("clean release builds only", |r| r.profile = "dev".into()),
        ("development_only", |r| {
            r.features = vec!["failpoints".into()]
        }),
        ("expected nv-stx-kms/nv-stx-kms", |r| {
            r.package = "nv-stx-storage".into()
        }),
        ("binary.sha256", |r| r.binary.sha256 = "00".repeat(32)),
    ];
    for (want, edit) in cases {
        let f = check_dist(&kms_dist_with(edit), kms(), None);
        assert!(f.has(want), "want {want:?} in {:?}", f.errors);
    }
    let f = check_dist(&kms_dist(), kms(), Some("bluefield"));
    assert!(
        f.has("is not the build record's generic-host"),
        "{:?}",
        f.errors
    );
}

/// DENY (XO ruling on #2577): a dist whose recorded features hold a bed-only or development feature is refused with
/// the named error, for each listed feature, beside release features, and for an unlisted `bed-*`/`dev-*` one. (S4.18
/// F1, nv-stx's ruling) storage's `backup-loopback` is listed, so it is refused as `dev-gate` is.
#[test]
fn deny_a_dist_recording_a_bed_only_or_dev_feature_is_refused_by_name() {
    for feat in ["dev-gate", "backup-loopback"] {
        assert!(BED_ONLY_FEATURES.contains(&feat), "{feat} is not listed");
    }
    let mut feats: Vec<&str> = BED_ONLY_FEATURES.to_vec();
    feats.extend(["bed-files", "dev-new-signers"]);
    for feat in feats {
        let d = kms_dist_with(|r| {
            r.features = vec!["default".into(), "provider-cp-022".into(), feat.into()]
        });
        let f = check_dist(&d, kms(), None);
        assert!(
            f.has(&format!(
                "{BED_FEATURE_REFUSED}: nv-stx-kms: feature {feat}"
            )),
            "{feat}: {:?}",
            f.errors
        );
        let named = f
            .errors
            .iter()
            .filter(|e| e.contains(BED_FEATURE_REFUSED))
            .count();
        assert_eq!(
            named, 1,
            "{feat}: the release features are not refused: {:?}",
            f.errors
        );
    }
}

/// The storage dist fixture with `binary` in place of its bytes, its record still clean and bound to them.
fn storage_dist_of(binary: Vec<u8>) -> DistOutput {
    let mut d = storage_dist();
    d.record.binary.sha256 = crate::util::sha256_hex(&binary);
    d.record.binary.size_bytes = binary.len() as u64;
    d.record_bytes = serde_json::to_vec(&d.record).unwrap();
    d.binary = binary;
    d
}

/// s39cp8 (the XO's condition; nv-stx's SEAM-01 conditions (4)-(6)): the shipped storage can never reach the bed slot
/// launcher. DENY: a synthetic storage binary holding the marker, under a clean release record (no bed or development
/// feature named), is refused by name, for the bluefield (`default`) and the `generic` profile alike. PRESERVE: the
/// same binary without the marker passes. The oracle is the binary's bytes, never the record.
#[test]
fn s39cp8_deny_a_storage_binary_holding_the_bed_launcher_marker_preserve_one_without() {
    let r = role("storage").unwrap();
    let elf = storage_dist().binary;
    let mut marked = elf.clone();
    marked.extend_from_slice(b"\0tracing field ");
    marked.extend_from_slice(BED_SLOT_LAUNCH_MARKER.as_bytes());
    marked.extend_from_slice(b"\0");
    let mut tail = elf.clone();
    tail.extend_from_slice(b"\0tracing field BED_SLOT_LAUNCH_MARKER 6f1c2b7e\0");
    for features in [vec!["default"], vec!["default", "generic"]] {
        let with = |binary: Vec<u8>| {
            let mut d = storage_dist_of(binary);
            d.record.features = features.iter().map(|f| (*f).to_string()).collect();
            d.record_bytes = serde_json::to_vec(&d.record).unwrap();
            d
        };
        let f = check_dist(&with(marked.clone()), r, None);
        assert!(
            f.has(&format!("{BED_LAUNCHER_REFUSED}: {STORAGE}:")),
            "{features:?}: {:?}",
            f.errors
        );
        assert_eq!(
            f.errors.len(),
            1,
            "{features:?}: only the marker: {:?}",
            f.errors
        );
        // PRESERVE: the same binary without the marker (a prefix of it included) passes
        for clean in [elf.clone(), tail.clone()] {
            let f = check_dist(&with(clean), r, None);
            assert!(f.ok(), "{features:?}: {:?}", f.errors);
        }
    }
}

/// s39cp8: xtask's marker is storage's, byte for byte (the `ROLE_SYSUSERS_PATH` precedent: spelled out on both sides,
/// pinned by a test), and a fixed UUID makes it a literal nothing else contains.
#[test]
fn s39cp8_the_bed_launcher_marker_is_storages_byte_for_byte() {
    const BED: &str = include_str!("../../../../services/nv-stx-storage/src/exec/resolver/bed.rs");
    let decl = "pub(crate) const BED_SLOT_LAUNCH_MARKER: &str =";
    let at = BED.find(decl).expect("storage declares the marker") + decl.len();
    let rest = BED[at..].trim_start();
    let lit = rest
        .strip_prefix('"')
        .and_then(|r| r.split_once('"'))
        .map(|(l, _)| l)
        .expect("a string literal");
    assert_eq!(lit.as_bytes(), BED_SLOT_LAUNCH_MARKER.as_bytes());
    assert_eq!(BED.matches(decl).count(), 1);
    // the s39cp8 kit greps a bed binary for the name; the fixed UUID after it is what no other text holds
    let (uuid, _) = BED_SLOT_LAUNCH_MARKER
        .strip_prefix("BED_SLOT_LAUNCH_MARKER ")
        .and_then(|r| r.split_once(':'))
        .expect("the name, then the UUID");
    let groups: Vec<usize> = uuid.split('-').map(str::len).collect();
    assert_eq!(groups, [8, 4, 4, 4, 12], "{uuid}");
    assert!(
        uuid.chars().all(|c| c == '-' || c.is_ascii_hexdigit()),
        "{uuid}"
    );
}

/// A clean generic-host x86_64 release record of `nv-stx-lb` with `features`.
fn lb_dist(features: &[&str]) -> DistOutput {
    dist_with(
        ("nv-stx-lb", "nv-stx-lb"),
        inventory("nv-stx-lb", json!([]), json!([])),
        |r| r.features = features.iter().map(|f| (*f).to_string()).collect(),
    )
    .dist
}

/// DENY (#2814 review L2): an lb dist recording the DEVELOPMENT-ONLY cuObject direct-client provider is refused by
/// name beside its release features. ALLOW: the lb's release features alone (`default`, `generic`, and the
/// non-development `provider-fabric`) pass the check.
#[test]
fn deny_an_lb_dist_with_the_development_cuobject_provider_allow_its_release_features() {
    let lb = role("lb").unwrap();
    let f = check_dist(
        &lb_dist(&["default", "generic", "provider-cuobject-rdma"]),
        lb,
        None,
    );
    assert!(
        f.has(&format!(
            "{BED_FEATURE_REFUSED}: nv-stx-lb: feature provider-cuobject-rdma"
        )),
        "{:?}",
        f.errors
    );
    assert_eq!(
        f.errors
            .iter()
            .filter(|e| e.contains(BED_FEATURE_REFUSED))
            .count(),
        1,
        "only the development feature is refused: {:?}",
        f.errors
    );
    let f = check_dist(
        &lb_dist(&["default", "generic", "provider-fabric"]),
        lb,
        None,
    );
    assert!(f.ok(), "{:?}", f.errors);
}

/// ALLOW: the KMS's release features (`default`, `generic`, `provider-cp-022`) pass, and the release built from that
/// record is produced, signed and admitted.
#[test]
fn allow_a_dist_with_release_features_is_packaged_and_admitted() {
    let release = |r: &mut BuildRecord| {
        r.features = vec!["default".into(), "generic".into(), "provider-cp-022".into()]
    };
    for feat in ["default", "generic", "provider-cp-022"] {
        assert!(!bed_only_feature(feat), "{feat}");
    }
    let d = kms_dist_with(release);
    let f = check_dist(&d, kms(), None);
    assert!(f.ok(), "{:?}", f.errors);
    let k = keys();
    let (_, policy) = fixture_policy(&k);
    let (unsigned, req, _) = produce(&d, "release-features", |_| {});
    let v =
        verdict(&sign(&req, &unsigned, &k), &policy).unwrap_or_else(|e| panic!("refused: {e:?}"));
    assert_eq!(v.signature_status, SignatureStatus::Verified);
}

/// S4.23 task 5 (nv-stx2's SEAM-19 condition 12, 19 November 2026): a storage release carries its trusted worker
/// launcher from the same build. ALLOW: the launcher dist of the same revision, tree, lockfile, target, profile and
/// features. DENY: no launcher; one from another revision, source tree, target, deployment profile or feature set;
/// a dist of another bin in its place (the storage binary itself, or the lb's launcher); a dirty launcher build; a
/// launcher for a role that carries none (kms).
#[test]
fn s423_a_storage_release_carries_its_own_builds_worker_launcher() {
    const LAUNCH: &str = "nv-stx-worker-launch";
    let r = role("storage").unwrap();
    assert_eq!(r.launcher, Some(LAUNCH));
    let d = dist_with(
        (STORAGE, STORAGE),
        inventory(STORAGE, json!([]), json!([])),
        |_| {},
    )
    .dist;
    // ALLOW
    let l = launcher_dist(STORAGE, LAUNCH, |_| {});
    let f = check_launcher(&d, Some(&l), r);
    assert!(f.ok(), "{:?}", f.errors);
    // DENY: none
    let f = check_launcher(&d, None, r);
    assert!(
        f.errors.iter().any(|e| e.contains("--launcher-dist")),
        "{:?}",
        f.errors
    );
    // DENY: another build
    type Edit = (&'static str, fn(&mut BuildRecord));
    let edits: [Edit; 6] = [
        ("source revision", |b| b.source.revision = "f".repeat(40)),
        ("source tree", |b| b.source.tree_sha256 = "e".repeat(64)),
        ("target", |b| b.target = "aarch64-unknown-linux-gnu".into()),
        ("deployment profile", |b| {
            b.deployment_profile = Some("bluefield".into())
        }),
        ("features", |b| b.features.push("provider-fabric".into())),
        ("lockfile", |b| b.lockfile_sha256 = "d".repeat(64)),
    ];
    for (what, edit) in edits {
        let l = launcher_dist(STORAGE, LAUNCH, edit);
        let f = check_launcher(&d, Some(&l), r);
        assert!(
            f.errors
                .iter()
                .any(|e| e.contains(&format!("its {what} is not"))),
            "{what}: {:?}",
            f.errors
        );
    }
    // DENY: another bin in its place, and a dirty build
    for (pkg, bin) in [(STORAGE, STORAGE), ("nv-stx-lb", "nv-stx-lb-worker-launch")] {
        let l = launcher_dist(pkg, bin, |_| {});
        assert!(!check_launcher(&d, Some(&l), r).ok(), "{pkg}/{bin}");
    }
    let dirty = launcher_dist(STORAGE, LAUNCH, |b| b.source.dirty = true);
    assert!(!check_launcher(&d, Some(&dirty), r).ok());
    // DENY: a role with no launcher takes none; PRESERVE: and needs none
    let k = kms();
    let kd = kms_dist();
    assert!(!check_launcher(&kd, Some(&l), k).ok());
    assert!(check_launcher(&kd, None, k).ok());
}

/// EX-D0-08 (the XO's q134; nv-stx3's SEAM-19 ruling option (2)): the storage and lb releases carry their role's
/// shipped `sysusers.d` fragment, byte for byte, 0444, at the one path `nv-stx-helper`'s InstallRelease reads
/// (`share/sysusers.d/nv-stx-role.conf`, spelled out here), and the signed release is still admitted; kms, verifier
/// and console carry none.
#[test]
fn ex_d0_08_the_storage_and_lb_releases_carry_their_shipped_account_fragment() {
    for (name, shipped) in [
        (
            "storage",
            &include_bytes!("../../../../packaging/storage/sysusers.d/nv-stx-storage.conf")[..],
        ),
        (
            "lb",
            &include_bytes!("../../../../packaging/lb/sysusers.d/nv-stx-lb.conf")[..],
        ),
    ] {
        let r = role(name).unwrap();
        assert_eq!(r.sysusers, Some(shipped), "{name}");
        let d = dist_with(
            (r.package, r.package),
            inventory(r.package, json!([]), json!([])),
            |_| {},
        )
        .dist;
        let launcher = r.launcher.map(|bin| launcher_dist(r.package, bin, |_| {}));
        let worker_ctl = r
            .worker_ctl
            .map(|bin| launcher_dist(r.package, bin, |_| {}));
        let (_, files) = assemble(
            r,
            &d,
            launcher.as_ref(),
            worker_ctl.as_ref(),
            &ids(),
            &opts(),
        )
        .unwrap();
        let packed: Vec<_> = files
            .iter()
            .filter(|(p, _, _)| p == "share/sysusers.d/nv-stx-role.conf")
            .collect();
        assert_eq!(packed.len(), 1, "{name}");
        assert_eq!(packed[0].1, FileMode::ReadOnly, "{name}");
        assert_eq!(packed[0].2, shipped, "{name}");
        let k = keys();
        let (_, policy) = fixture_policy(&k);
        // a scratch tag of its own: the tests run in parallel in one process, and two other tests pack `storage`
        // and `lb` under the bare name (one removed the other's scratch directory mid-read on 22 Nov 2026)
        let (unsigned, req, _) = produce_role(r, &d, &format!("sysusers-{name}"), |_| {});
        let v = verdict(&sign(&req, &unsigned, &k), &policy)
            .unwrap_or_else(|e| panic!("{name} refused: {e:?}"));
        assert!(
            v.manifest
                .files
                .iter()
                .any(|f| f.path == ROLE_SYSUSERS_PATH && f.mode == FileMode::ReadOnly),
            "{name}"
        );
    }
    for name in ["kms", "verifier", "console"] {
        assert_eq!(role(name).unwrap().sysusers, None, "{name}");
    }
}

/// EX-D0-08 PR 2 (nv-stx3's SEAM-19 ruling Q5): the storage and lb releases carry their role's shipped `tmpfiles.d`
/// fragment, byte for byte, 0444, at the one path `nv-stx-helper` reads (`share/tmpfiles.d/nv-stx-role.conf`, spelled
/// out here), beside the sysusers fragment, and the signed release is still admitted; kms, verifier and console carry
/// none.
#[test]
fn ex_d0_08_the_storage_and_lb_releases_carry_their_shipped_tmpfiles_fragment() {
    assert_eq!(ROLE_TMPFILES_PATH, "share/tmpfiles.d/nv-stx-role.conf");
    for (name, shipped) in [
        (
            "storage",
            &include_bytes!("../../../../packaging/storage/tmpfiles.d/nv-stx-storage.conf")[..],
        ),
        (
            "lb",
            &include_bytes!("../../../../packaging/lb/tmpfiles.d/nv-stx-lb.conf")[..],
        ),
    ] {
        let r = role(name).unwrap();
        assert_eq!(r.tmpfiles, Some(shipped), "{name}");
        let d = dist_with(
            (r.package, r.package),
            inventory(r.package, json!([]), json!([])),
            |_| {},
        )
        .dist;
        let launcher = r.launcher.map(|bin| launcher_dist(r.package, bin, |_| {}));
        let worker_ctl = r
            .worker_ctl
            .map(|bin| launcher_dist(r.package, bin, |_| {}));
        let (_, files) = assemble(
            r,
            &d,
            launcher.as_ref(),
            worker_ctl.as_ref(),
            &ids(),
            &opts(),
        )
        .unwrap();
        let packed: Vec<_> = files
            .iter()
            .filter(|(p, _, _)| p == "share/tmpfiles.d/nv-stx-role.conf")
            .collect();
        assert_eq!(packed.len(), 1, "{name}");
        assert_eq!(packed[0].1, FileMode::ReadOnly, "{name}");
        assert_eq!(packed[0].2, shipped, "{name}");
        assert!(
            files
                .iter()
                .any(|(p, _, _)| p == "share/sysusers.d/nv-stx-role.conf"),
            "{name}"
        );
        let k = keys();
        let (_, policy) = fixture_policy(&k);
        // a scratch tag of its own: the tests run in parallel in one process, and another test packs `<name>`
        let (unsigned, req, _) = produce_role(r, &d, &format!("tmpfiles-{name}"), |_| {});
        let v = verdict(&sign(&req, &unsigned, &k), &policy)
            .unwrap_or_else(|e| panic!("{name} refused: {e:?}"));
        assert!(
            v.manifest
                .files
                .iter()
                .any(|f| f.path == "share/tmpfiles.d/nv-stx-role.conf"
                    && f.mode == FileMode::ReadOnly),
            "{name}"
        );
    }
    for name in ["kms", "verifier", "console"] {
        assert_eq!(role(name).unwrap().tmpfiles, None, "{name}");
    }
}

/// (S4.23 T2 P3) storage's worker-unit plumbing, written out here (not read from [`STORAGE_ROLE_FILES`]): each file's
/// path in the release, its `packaging/` source and its release mode.
const P3_ROLE_FILES: [(&str, &str, &str); 7] = [
    (
        "role-files/nv-stx-storage.service",
        "packaging/storage/systemd/nv-stx-storage.service",
        "0444",
    ),
    (
        "role-files/nv-stx-worker-slots.service",
        "packaging/storage/systemd/nv-stx-worker-slots.service",
        "0444",
    ),
    (
        "role-files/nv-stx-worker-ctl-storage.socket",
        "packaging/storage/systemd/nv-stx-worker-ctl-storage.socket",
        "0444",
    ),
    (
        "role-files/nv-stx-worker-ctl-storage+.service",
        "packaging/storage/systemd/nv-stx-worker-ctl-storage@.service",
        "0444",
    ),
    (
        "role-files/nvstx-worker+.service",
        "packaging/storage/systemd/nvstx-worker@.service",
        "0444",
    ),
    (
        "role-files/50-nv-stx-worker.rules",
        "packaging/storage/polkit-1/rules.d/50-nv-stx-worker.rules",
        "0444",
    ),
    (
        "role-files/nv-stx-worker-slots-userdb",
        "packaging/storage/libexec/nv-stx-worker-slots-userdb",
        "0555",
    ),
];

const WORKER_CTL: &str = "nv-stx-worker-ctl";

/// A clean storage release record (the harness's dist fixture).
fn storage_dist() -> DistOutput {
    dist_with(
        (STORAGE, STORAGE),
        inventory(STORAGE, json!([]), json!([])),
        |_| {},
    )
    .dist
}

/// The `.nvx` tar entries: (header offset, end offset past the padded data, name). Stops at the first zero block.
fn tar_entries(nvx: &[u8]) -> Vec<(usize, usize, String)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 512 <= nvx.len() && nvx[at..at + 512].iter().any(|b| *b != 0) {
        let h = &nvx[at..at + 512];
        let name_end = h[..100].iter().position(|b| *b == 0).unwrap_or(100);
        let name = String::from_utf8(h[..name_end].to_vec()).unwrap();
        let size_text = std::str::from_utf8(&h[124..136]).unwrap();
        let size =
            usize::from_str_radix(size_text.trim_matches(|c: char| c == '\0' || c == ' '), 8)
                .unwrap();
        let end = at + 512 + size.div_ceil(512) * 512;
        out.push((at, end, name));
        at = end;
    }
    out
}

/// The tar entry of `path` in `nvx`: (header offset, end offset).
fn tar_entry_of(nvx: &[u8], path: &str) -> (usize, usize) {
    let e = tar_entries(nvx);
    let (start, end, _) = e
        .iter()
        .find(|(_, _, n)| n == path)
        .unwrap_or_else(|| panic!("{path} is not an entry of the .nvx: {:?}", e));
    (*start, *end)
}

/// S4.23 T2 P3 (MINOR-LOG 2026-11-21, the XO's q134): the storage release carries each of its seven worker-unit files
/// under `role-files/`, byte for byte the `packaging/` file (read from the tree at test time) at its mode, and nothing
/// else there; it carries the worker control helper as a 0555 `tool` entrypoint `bin/nv-stx-worker-ctl` with its own
/// build record and SBOM. Every other role carries neither.
#[test]
fn s423_p3_the_storage_release_carries_its_worker_plumbing_and_worker_ctl() {
    let r = role("storage").unwrap();
    assert_eq!(r.worker_ctl, Some(WORKER_CTL));
    assert_eq!(ROLE_FILES_DIR, "role-files");
    let d = storage_dist();
    let (_, req, _) = produce_role(r, &d, "p3-files", |_| {});
    let m: Value =
        serde_json::from_slice(&b64_decode(req["manifest"].as_str().unwrap()).unwrap()).unwrap();
    let files = m["files"].as_array().unwrap();
    for (path, src, mode) in P3_ROLE_FILES {
        let shipped = std::fs::read(tree(src)).unwrap();
        let listed: Vec<&Value> = files.iter().filter(|f| f["path"] == path).collect();
        assert_eq!(listed.len(), 1, "{path}: {m}");
        assert_eq!(listed[0]["mode"], mode, "{path}");
        assert_eq!(listed[0]["size"], shipped.len(), "{path}");
        assert_eq!(listed[0]["sha256"], sha256_hex(&shipped), "{path}");
    }
    let under: Vec<&str> = files
        .iter()
        .filter_map(|f| f["path"].as_str())
        .filter(|p| p.starts_with("role-files/"))
        .collect();
    assert_eq!(
        under,
        P3_ROLE_FILES.map(|(p, _, _)| p),
        "exactly the seven files, nothing else, in order"
    );
    // the packed bytes themselves, not only the manifest's digests
    let (_, packed) = assemble(
        r,
        &d,
        Some(&launcher_dist(STORAGE, "nv-stx-worker-launch", |_| {})),
        Some(&launcher_dist(STORAGE, WORKER_CTL, |_| {})),
        &ids(),
        &opts(),
    )
    .unwrap();
    for (path, src, mode) in P3_ROLE_FILES {
        let (_, fm, bytes) = packed.iter().find(|(p, _, _)| p == path).unwrap();
        assert_eq!(bytes, &std::fs::read(tree(src)).unwrap(), "{path}");
        let want = if mode == "0555" {
            FileMode::Executable
        } else {
            FileMode::ReadOnly
        };
        assert_eq!(*fm, want, "{path}");
    }
    // the worker control helper, from its own dist output, beside the launcher
    assert_eq!(
        m["entrypoints"][2],
        json!({"name": WORKER_CTL, "path": "bin/nv-stx-worker-ctl", "kind": "tool"})
    );
    assert_eq!(
        m["build"]["records"][2],
        json!({"entrypoint": WORKER_CTL, "path": "share/build-record.nv-stx-worker-ctl.json"})
    );
    for (path, mode) in [
        ("bin/nv-stx-worker-ctl", "0555"),
        ("share/build-record.nv-stx-worker-ctl.json", "0444"),
        ("share/sbom.nv-stx-worker-ctl.cdx.json", "0444"),
    ] {
        assert!(
            files.iter().any(|f| f["path"] == path && f["mode"] == mode),
            "{path}: {m}"
        );
    }
    // the role unit stays the one `units[]` row, at units/
    assert_eq!(
        m["units"],
        json!([{"unit": "nv-stx-storage.service", "path": "units/nv-stx-storage.service",
                "sha256": sha256_hex(unit_text(r))}])
    );
    // (S5.8) the lb carries its own set (`s58_the_lb_release_carries_its_role_unit_and_worker_plumbing`)
    for name in ["kms", "verifier", "console"] {
        let o = role(name).unwrap();
        assert!(o.role_files.is_empty(), "{name}");
        assert_eq!(o.worker_ctl, None, "{name}");
    }
    assert_eq!(role("lb").unwrap().worker_ctl, None);
}

/// S4.23 T2 P3. ALLOW: the storage release with its worker-unit plumbing and worker control helper, signed as
/// `nvx-sign.py` signs, is admitted in production mode, its manifest listing each role file at its mode. DENY: the same
/// signed release with one byte of one role file changed in the archive is refused `DEP_ARTIFACT_DIGEST_MISMATCH`
/// (`<path>: sha256`), and with one role file's entry missing from the archive `DEP_ARTIFACT_LAYOUT_INVALID` (the next
/// entry streams where `<path>` is listed), for each of the seven files.
#[test]
fn s423_p3_the_signed_storage_release_is_admitted_and_its_role_file_mutants_are_not() {
    let r = role("storage").unwrap();
    let k = keys();
    let (_, policy) = fixture_policy(&k);
    let (unsigned, req, _) = produce_role(r, &storage_dist(), "p3-signed", |_| {});
    let v =
        verdict(&sign(&req, &unsigned, &k), &policy).unwrap_or_else(|e| panic!("refused: {e:?}"));
    assert_eq!(v.signature_status, SignatureStatus::Verified);
    assert_eq!(v.manifest.artifact_kind, ArtifactKind::DataService);
    for (path, _, mode) in P3_ROLE_FILES {
        let want = if mode == "0555" {
            FileMode::Executable
        } else {
            FileMode::ReadOnly
        };
        assert!(
            v.manifest
                .files
                .iter()
                .any(|f| f.path == path && f.mode == want),
            "{path}"
        );
    }
    assert!(
        v.manifest
            .files
            .iter()
            .any(|f| f.path == "bin/nv-stx-worker-ctl")
    );
    for (path, _, _) in P3_ROLE_FILES {
        let (start, end) = tar_entry_of(&unsigned, path);
        // one byte changed
        let mut flipped = unsigned.clone();
        flipped[start + 512] ^= 0x01;
        let (code, detail) = refusal(verdict(&sign(&req, &flipped, &k), &policy));
        assert_eq!(code, DepCode::ArtifactDigestMismatch, "{path}: {detail}");
        assert!(
            detail.contains(&format!("{path}: sha256")),
            "{path}: {detail}"
        );
        // the file missing: the archive streams the next entry where the manifest lists this one
        let mut missing = unsigned[..start].to_vec();
        missing.extend_from_slice(&unsigned[end..]);
        let (code, detail) = refusal(verdict(&sign(&req, &missing, &k), &policy));
        assert_eq!(code, DepCode::ArtifactLayoutInvalid, "{path}: {detail}");
        assert!(
            detail.contains(&format!("where \"{path}\" is listed")),
            "{path}: {detail}"
        );
    }
}

/// S4.23 T2 P3: a storage release carries the worker control helper from its own build, by the launcher's same-build
/// rule. ALLOW: the helper's dist of the same revision, tree, lockfile, target, profile and features. DENY: none; one
/// from another revision, source tree, target, deployment profile, feature set or lockfile; another bin in its place
/// (the launcher); a dirty build; a helper for a role that carries none (kms).
#[test]
fn s423_p3_a_storage_release_carries_its_own_builds_worker_ctl() {
    let r = role("storage").unwrap();
    let d = storage_dist();
    // ALLOW
    let w = launcher_dist(STORAGE, WORKER_CTL, |_| {});
    let f = check_worker_ctl(&d, Some(&w), r);
    assert!(f.ok(), "{:?}", f.errors);
    // DENY: none
    let f = check_worker_ctl(&d, None, r);
    assert!(
        f.errors.iter().any(|e| e.contains("--worker-ctl-dist")),
        "{:?}",
        f.errors
    );
    // DENY: another build
    type Edit = (&'static str, fn(&mut BuildRecord));
    let edits: [Edit; 6] = [
        ("source revision", |b| b.source.revision = "f".repeat(40)),
        ("source tree", |b| b.source.tree_sha256 = "e".repeat(64)),
        ("target", |b| b.target = "aarch64-unknown-linux-gnu".into()),
        ("deployment profile", |b| {
            b.deployment_profile = Some("bluefield".into())
        }),
        ("features", |b| b.features.push("provider-fabric".into())),
        ("lockfile", |b| b.lockfile_sha256 = "d".repeat(64)),
    ];
    for (what, edit) in edits {
        let w = launcher_dist(STORAGE, WORKER_CTL, edit);
        let f = check_worker_ctl(&d, Some(&w), r);
        assert!(
            f.errors
                .iter()
                .any(|e| e.contains(&format!("its {what} is not"))),
            "{what}: {:?}",
            f.errors
        );
    }
    // DENY: another bin in its place, and a dirty build
    let other = launcher_dist(STORAGE, "nv-stx-worker-launch", |_| {});
    assert!(!check_worker_ctl(&d, Some(&other), r).ok());
    let dirty = launcher_dist(STORAGE, WORKER_CTL, |b| b.source.dirty = true);
    assert!(!check_worker_ctl(&d, Some(&dirty), r).ok());
    // DENY: a role with none takes none; PRESERVE: and needs none
    let kd = kms_dist();
    assert!(!check_worker_ctl(&kd, Some(&w), kms()).ok());
    assert!(check_worker_ctl(&kd, None, kms()).ok());
}

/// (S5.8) the lb's role unit and worker-unit plumbing, written out here (not read from [`LB_ROLE_FILES`]): each file's
/// path in the release, its `packaging/` source and its release mode.
const S58_LB_FILES: [(&str, &str, &str); 8] = [
    (
        "role-files/nv-stx-lb.service",
        "packaging/lb/systemd/nv-stx-lb.service",
        "0444",
    ),
    (
        "role-files/nv-stx-lbworker-slots.service",
        "packaging/lb/systemd/nv-stx-lbworker-slots.service",
        "0444",
    ),
    (
        "role-files/nv-stx-worker-ctl-lb.socket",
        "packaging/lb/systemd/nv-stx-worker-ctl-lb.socket",
        "0444",
    ),
    (
        "role-files/nv-stx-worker-ctl-lb+.service",
        "packaging/lb/systemd/nv-stx-worker-ctl-lb@.service",
        "0444",
    ),
    (
        "role-files/nvstx-lbworker+.service",
        "packaging/lb/systemd/nvstx-lbworker@.service",
        "0444",
    ),
    (
        "role-files/nvstx-data-workers-lb.slice",
        "packaging/lb/systemd/nvstx-data-workers-lb.slice",
        "0444",
    ),
    (
        "role-files/51-nv-stx-lbworker.rules",
        "packaging/lb/polkit-1/rules.d/51-nv-stx-lbworker.rules",
        "0444",
    ),
    (
        "role-files/nv-stx-worker-slots-userdb",
        "packaging/storage/libexec/nv-stx-worker-slots-userdb",
        "0555",
    ),
];

/// S5.8 (the XO's G1: no product path installed `nv-stx-lb.service`): the lb release carries each of its eight role
/// files under `role-files/`, byte for byte the `packaging/` file (read from the tree at test time) at its mode, in
/// order, and nothing else there (no storage row); its packed bytes are those files; its role unit stays the one
/// `units[]` row. ALLOW: signed as `nvx-sign.py` signs, it is admitted in production mode. DENY: one byte of one role
/// file changed in the archive is refused `DEP_ARTIFACT_DIGEST_MISMATCH`, for each of the eight.
#[test]
fn s58_the_lb_release_carries_its_role_unit_and_worker_plumbing() {
    let r = role("lb").unwrap();
    let d = lb_dist(&["default", "generic"]);
    let (unsigned, req, _) = produce_role(r, &d, "s58-lb", |_| {});
    let m: Value =
        serde_json::from_slice(&b64_decode(req["manifest"].as_str().unwrap()).unwrap()).unwrap();
    let files = m["files"].as_array().unwrap();
    for (path, src, mode) in S58_LB_FILES {
        let shipped = std::fs::read(tree(src)).unwrap();
        let listed: Vec<&Value> = files.iter().filter(|f| f["path"] == path).collect();
        assert_eq!(listed.len(), 1, "{path}: {m}");
        assert_eq!(listed[0]["mode"], mode, "{path}");
        assert_eq!(listed[0]["size"], shipped.len(), "{path}");
        assert_eq!(listed[0]["sha256"], sha256_hex(&shipped), "{path}");
    }
    let under: Vec<&str> = files
        .iter()
        .filter_map(|f| f["path"].as_str())
        .filter(|p| p.starts_with("role-files/"))
        .collect();
    assert_eq!(
        under,
        S58_LB_FILES.map(|(p, _, _)| p),
        "exactly the eight files, nothing else, in order"
    );
    let (_, packed) = assemble(r, &d, None, None, &ids(), &opts()).unwrap();
    for (path, src, mode) in S58_LB_FILES {
        let (_, fm, bytes) = packed.iter().find(|(p, _, _)| p == path).unwrap();
        assert_eq!(bytes, &std::fs::read(tree(src)).unwrap(), "{path}");
        let want = if mode == "0555" {
            FileMode::Executable
        } else {
            FileMode::ReadOnly
        };
        assert_eq!(*fm, want, "{path}");
    }
    assert_eq!(
        m["units"],
        json!([{"unit": "nv-stx-lb.service", "path": "units/nv-stx-lb.service",
                "sha256": sha256_hex(unit_text(r))}])
    );
    // ALLOW: admitted, signed
    let k = keys();
    let (_, policy) = fixture_policy(&k);
    let v =
        verdict(&sign(&req, &unsigned, &k), &policy).unwrap_or_else(|e| panic!("refused: {e:?}"));
    assert_eq!(v.signature_status, SignatureStatus::Verified);
    assert_eq!(v.manifest.artifact_kind, ArtifactKind::DataService);
    // DENY: a changed role file in the archive
    for (path, _, _) in S58_LB_FILES {
        let (start, _) = tar_entry_of(&unsigned, path);
        let mut flipped = unsigned.clone();
        flipped[start + 512] ^= 0x01;
        let (code, detail) = refusal(verdict(&sign(&req, &flipped, &k), &policy));
        assert_eq!(code, DepCode::ArtifactDigestMismatch, "{path}: {detail}");
        assert!(
            detail.contains(&format!("{path}: sha256")),
            "{path}: {detail}"
        );
    }
}

/// The cp-012-ec native-dependency `.nvx` for `arch`, written by `package-native-dep --dist`'s producer, read back
/// as a pin with the package verifier (`profile_nvx::read_pin`, the digest the card computes).
fn ec_pin(arch: crate::cdylib_nvx::tests::Arch, tag: &str) -> crate::profile_nvx::Pin {
    let cd = crate::cdylib_nvx::tests::dist(arch, None, |_| {});
    let row = crate::cdylib_nvx::cdylib_dep("cp-012-ec").unwrap();
    let (template, files) = crate::cdylib_nvx::assemble(row, &cd, &ids(), &opts()).unwrap();
    let out = scratch(&format!("pin-{tag}"));
    crate::core_nvx::write_unsigned(&out, "ec.nvx", template, &files, &ids(), "test").unwrap();
    let pin = crate::profile_nvx::read_pin(&out.join("ec.nvx")).unwrap();
    let _ = std::fs::remove_dir_all(&out);
    pin
}

/// ALLOW (CP-012 PR 3a, the SEAM-19 owner's ruling P1 and condition 3): `--pin-native` on the generic-host x86_64
/// storage release writes exactly one `dependencies[]` entry naming the cp-012-ec native-dependency by its ARTIFACT
/// digest (the pin's manifest identity, never the library's file digest), and the pinned release still passes the
/// target-independent verifier. DENY: a pin on another role, a pin built for another triple, and a pin that is not a
/// native-dependency storage may pin are each refused before anything is written.
#[test]
fn storage_pins_the_cp012_native_dependency_by_artifact_digest() {
    use crate::cdylib_nvx::tests::Arch;
    let r = role("storage").unwrap();
    let d = dist_with(
        (STORAGE, STORAGE),
        inventory(STORAGE, json!([]), json!([])),
        |_| {},
    )
    .dist;
    let pin = ec_pin(Arch::X86, "x86");
    assert!(
        check_pin(r, &d, &pin).ok(),
        "{:?}",
        check_pin(r, &d, &pin).errors
    );
    let (template, files) = assemble(r, &d, None, None, &ids(), &opts()).unwrap();
    let pinned = pinning(template, &pin).unwrap();
    let v = serde_json::to_value(&pinned).unwrap();
    assert_eq!(
        v["dependencies"],
        json!([{"name": "cp-012-ec", "artifact_kind": "native-dependency",
                "artifact_digest": pin.digest.to_string()}])
    );
    // condition 3: the pin is not the library's file digest
    let lib = pin
        .manifest
        .files
        .iter()
        .find(|f| f.path == "lib/libnv_stx_cp_012_ec.so")
        .unwrap();
    assert_ne!(pin.digest.to_string(), format!("sha256:{}", lib.sha256));
    let out = scratch("pinned-storage");
    crate::core_nvx::write_unsigned(&out, "s.nvx", pinned, &files, &ids(), "test").unwrap();
    let back = crate::profile_nvx::read_pin(&out.join("s.nvx")).unwrap();
    let _ = std::fs::remove_dir_all(&out);
    assert_eq!(back.manifest.dependencies.len(), 1);

    // DENY: another role
    let kd = kms_dist();
    assert!(!check_pin(kms(), &kd, &pin).ok());
    // DENY: a pin built for aarch64 on the x86_64 release
    let arm = ec_pin(Arch::Arm, "arm");
    let f = check_pin(r, &d, &arm);
    assert!(
        f.errors
            .iter()
            .any(|e| e.contains("built for aarch64-unknown-linux-gnu")),
        "{:?}",
        f.errors
    );
    // DENY: a pin that is not a native-dependency storage may pin
    let mut other = pin.clone();
    other.manifest.name = "nvidia-shim".into();
    assert!(!check_pin(r, &d, &other).ok());
}
