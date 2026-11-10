//! S1.23 P11: the lb's catalog door and `EndpointDirectory::from_catalog`, on catalogs signed as storage's tests sign
//! them (nv-stx-identity's `tests/support/cluster_pki.rs` `sign_catalog`, under the product world's root). Every DENY
//! departs from its ALLOW by one input. The fixtures are shared with the front end's tests (`pipeline/tests.rs`,
//! `catalog_tests.rs`), which run them through the pipeline.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests"
)]

use nv_stx_identity::trust::{VerifiedTrustBundle, verify_trust_bundle};
use nv_stx_metadata::catalog::SCHEMA;
use nv_stx_types::id::{ClusterId, EndpointId, NamespaceId, NamespaceProfileId, TenantId};

use crate::admission::product_tests::{NOW_S, World, pki};

/// The tenant of every fixture row.
pub(crate) const TENANT: [u8; 16] = [0x11; 16];
/// The `front` rows' advisory `policy_generation`.
pub(crate) const FRONT_POLICY_GENERATION: u64 = 4;
/// The namespace rows' `namespace_authority.profile_id` byte, and its other values: each differs from the SEAM-03
/// golden `PolicyStateAnswer.namespace_authority` the front end's storage double answers, so a test can tell which
/// source an envelope took (nv-stx8's F1).
pub(crate) const PROFILE: [u8; 16] = [0x61; 16];
pub(crate) const PROFILE_VERSION: u64 = 7;
pub(crate) const NAMESPACE_EPOCH: u64 = 8;
pub(crate) const STORAGE_FORMAT_VERSION: u64 = 9;

/// One `endpoints[]` row with a `front` object.
#[derive(Clone, Copy)]
pub(crate) struct Row<'a> {
    pub(crate) alias: &'a str,
    pub(crate) endpoint: [u8; 16],
    pub(crate) namespace: [u8; 16],
    pub(crate) state: &'a str,
}

/// A complete v1 catalog document of `trust_domain` and `cluster` with `rows` (generation 1 each) and one namespace row
/// per distinct namespace.
pub(crate) fn document(
    trust_domain: &str,
    cluster: [u8; 16],
    rows: &[Row<'_>],
) -> serde_json::Value {
    let tenant = TenantId::from_bytes(TENANT).unwrap().to_text();
    let endpoints: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "endpoint": EndpointId::from_bytes(r.endpoint).unwrap().to_text(),
                "generation": 1,
                "tenant": tenant,
                "namespace": NamespaceId::from_bytes(r.namespace).unwrap().to_text(),
                "front": {
                    "alias": r.alias,
                    "signing_region": "us-east-1",
                    "state": r.state,
                    "policy_generation": FRONT_POLICY_GENERATION,
                },
            })
        })
        .collect();
    let mut seen: Vec<[u8; 16]> = Vec::new();
    let namespaces: Vec<serde_json::Value> = rows
        .iter()
        .filter(|r| {
            let new = !seen.contains(&r.namespace);
            seen.push(r.namespace);
            new
        })
        .map(|r| {
            serde_json::json!({
                "tenant": tenant,
                "namespace": NamespaceId::from_bytes(r.namespace).unwrap().to_text(),
                "tenant_mirror": 2,
                "default_bucket_profile": "none",
                "namespace_authority": {
                    "profile_id": NamespaceProfileId::from_bytes(PROFILE).unwrap().to_text(),
                    "profile_version": PROFILE_VERSION,
                    "trust_class": "trusted-infrastructure",
                    "namespace_epoch": NAMESPACE_EPOCH,
                    "storage_format_version": STORAGE_FORMAT_VERSION,
                    "authz_selection": "0001",
                    "read_audit": "not-required",
                    "storage_provider_profile_generation": 5,
                },
            })
        })
        .collect();
    serde_json::json!({
        "schema": SCHEMA,
        "trust_domain": trust_domain,
        "cluster": ClusterId::from_bytes(cluster).unwrap().to_text(),
        "endpoints": endpoints,
        "namespaces": namespaces,
    })
}

/// The world's trust bundle, verified under its root pin (what `load_product` verified at start).
pub(crate) fn bundle(w: &World) -> VerifiedTrustBundle {
    let signed = w.root.sign_bundle(&w.content()).unwrap();
    verify_trust_bundle(&signed, &w.root.pin().unwrap()).unwrap()
}

/// `doc` signed by `signer` as a v1 metadata catalog at `generation`.
pub(crate) fn signed(signer: &pki::Ca, generation: u64, doc: &serde_json::Value) -> Vec<u8> {
    signer
        .sign_catalog(generation, &serde_json::to_vec(doc).unwrap())
        .unwrap()
}

/// The front end's directory of `rows`, signed by `w`'s root at generation 4 and accepted by the door at floor 1, for
/// an lb whose certificate serves `covered`.
pub(crate) fn directory_of(
    w: &World,
    rows: &[Row<'_>],
    covered: &str,
) -> (crate::pipeline::EndpointDirectory, usize) {
    let b = bundle(w);
    let doc = document(b.trust_domain(), b.cluster_id(), rows);
    let catalog = super::accept(&signed(&w.root, 4, &doc), &b, 1).expect("the fixture catalog");
    crate::pipeline::EndpointDirectory::from_catalog(&catalog, covered).expect("the fixture rows")
}

/// The door's refusal codes, one per trust or document rule: another root, a generation below the floor, a floor of 0,
/// another trust domain and another cluster. ALLOW: the same catalog under the world's root at the floor.
#[test]
fn the_door_verifies_under_the_bundles_root_pin_and_its_values() {
    let w = World::new("door-accept");
    let b = bundle(&w);
    let rows = [Row {
        alias: "a.example.test",
        endpoint: [0x45; 16],
        namespace: [0x22; 16],
        state: "active",
    }];
    let doc = document(b.trust_domain(), b.cluster_id(), &rows);
    // ALLOW: the generation is the signed one
    let c =
        super::accept(&signed(&w.root, 4, &doc), &b, 4).expect("accepted at its own generation");
    assert_eq!(c.generation(), Some(4));
    assert_eq!(c.front_endpoints().len(), 1);
    let other = pki::new_root(NOW_S - 3600, NOW_S + 86_400).unwrap();
    let rule = |r: Result<nv_stx_metadata::catalog::Catalog, super::CatalogRefusal>| match r {
        Ok(_) => panic!("accepted"),
        Err(e) => e.rule(),
    };
    // DENY: another root (its own pin is not the bundle's), below the floor, a floor of 0
    assert_eq!(
        rule(super::accept(&signed(&other, 4, &doc), &b, 1)),
        "ID_CERT_CHAIN_INVALID"
    );
    assert_eq!(
        rule(super::accept(&signed(&w.root, 4, &doc), &b, 5)),
        "ID_FLOOR_ROLLBACK"
    );
    assert_eq!(
        rule(super::accept(&signed(&w.root, 4, &doc), &b, 0)),
        "ID_FLOOR_ROLLBACK"
    );
    // DENY: a trust bundle presented as a catalog
    let bundle_bytes = w.root.sign_bundle(&w.content()).unwrap();
    assert_eq!(
        rule(super::accept(&bundle_bytes, &b, 1)),
        "ID_CERT_CHAIN_INVALID"
    );
    // DENY: another trust domain, another cluster
    let td = document("prod-other", b.cluster_id(), &rows);
    assert_eq!(
        rule(super::accept(&signed(&w.root, 4, &td), &b, 1)),
        "ID_TRUST_DOMAIN_MISMATCH"
    );
    let cluster = document(b.trust_domain(), [0x5D; 16], &rows);
    assert_eq!(
        rule(super::accept(&signed(&w.root, 4, &cluster), &b, 1)),
        "DEP_CONFIG_INVALID"
    );
}

/// `from_catalog` builds the bed parser's `Endpoint` from a `front` row and its namespace row, and maps every state.
#[test]
fn from_catalog_builds_the_endpoint_of_the_row_and_its_namespace() {
    use nv_stx_s3::adapter::EndpointStateView;
    let w = World::new("door-rows");
    for (state, view) in [
        ("active", EndpointStateView::Active),
        ("pending", EndpointStateView::Pending),
        ("suspended", EndpointStateView::Suspended),
        ("retired", EndpointStateView::Retired),
    ] {
        let rows = [Row {
            alias: "a.example.test",
            endpoint: [0x45; 16],
            namespace: [0x22; 16],
            state,
        }];
        let (dir, unbound) = directory_of(&w, &rows, "a.example.test");
        assert_eq!((dir.len(), unbound), (1, 0), "{state}");
        let e = dir.lookup("a.example.test").expect("bound");
        assert_eq!(e.state, view, "{state}");
        assert_eq!(e.alias, "a.example.test");
        assert_eq!(e.region.as_str(), "us-east-1");
        assert_eq!(*e.binding.binding.endpoint.as_bytes(), [0x45; 16]);
        assert_eq!(e.binding.binding.generation.get(), 1);
        assert_eq!(*e.binding.scope.tenant.as_bytes(), TENANT);
        assert_eq!(*e.binding.scope.namespace.as_bytes(), [0x22; 16]);
        assert_eq!(
            e.scope,
            nv_stx_rpc::proto::EnvelopeScope {
                tenant: TENANT.to_vec(),
                namespace: [0x22; 16].to_vec(),
                profile_id: PROFILE.to_vec(),
                profile_version: PROFILE_VERSION,
                policy_generation: FRONT_POLICY_GENERATION,
                namespace_epoch: NAMESPACE_EPOCH,
                storage_format_version: u32::try_from(STORAGE_FORMAT_VERSION).unwrap(),
            },
            "{state}: the namespace row's authority values and the row's policy generation"
        );
    }
}

// ---- the product door: the floor file and the start's directory (product builds) -----------------------------

#[cfg(not(feature = "bed-file-identity"))]
mod product {
    use std::fs;
    use std::path::PathBuf;

    use super::*;
    use crate::admission::product_tests::ALIAS;
    use crate::config::CatalogConfig;
    use crate::pipeline::catalog_door::{directory, load};

    /// The covered row (the world's endpoint certificate serves `ALIAS`).
    const COVERED: Row<'static> = Row {
        alias: ALIAS,
        endpoint: [0x45; 16],
        namespace: [0x22; 16],
        state: "active",
    };
    /// A row of another lb's endpoint (namespace B).
    const OTHER: Row<'static> = Row {
        alias: "ns-b.s3.example.test",
        endpoint: [0x46; 16],
        namespace: [0x23; 16],
        state: "active",
    };

    /// A scratch directory for one test.
    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nvlb-door-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// `[metadata]` for `signed` written beside an absent floor file, minimum 1.
    fn cfg(tag: &str, signed: &[u8]) -> CatalogConfig {
        let d = scratch(tag);
        let path = d.join("catalog.cbor");
        fs::write(&path, signed).unwrap();
        CatalogConfig {
            path,
            min_generation: core::num::NonZeroU64::MIN,
            floor: d.join("catalog.floor"),
        }
    }

    /// ALLOW: a root-signed catalog with one `front` row for the certificate's alias resolves it, with the envelope of
    /// the namespace row, and the floor file becomes the generation (0600, canonical decimal and a newline).
    #[test]
    fn allow_a_root_signed_catalog_binds_the_certificates_alias_and_raises_the_floor() {
        use std::os::unix::fs::PermissionsExt as _;
        let w = World::new("door-allow");
        let b = bundle(&w);
        let doc = document(b.trust_domain(), b.cluster_id(), &[COVERED]);
        let c = cfg("allow", &signed(&w.root, 4, &doc));
        let dir = directory(Some(&c), &b, ALIAS);
        assert_eq!(dir.len(), 1);
        let e = dir.lookup(ALIAS).expect("the certificate's alias resolves");
        assert_eq!(*e.binding.scope.namespace.as_bytes(), [0x22; 16]);
        assert_eq!(e.scope.profile_id, PROFILE.to_vec());
        assert_eq!(
            (
                e.scope.profile_version,
                e.scope.namespace_epoch,
                e.scope.storage_format_version
            ),
            (PROFILE_VERSION, NAMESPACE_EPOCH, 9)
        );
        assert_eq!(fs::read(&c.floor).unwrap(), b"4\n");
        assert_eq!(
            fs::metadata(&c.floor).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // PRESERVE: the next start at the same generation is accepted and leaves the floor as it is
        assert_eq!(directory(Some(&c), &b, ALIAS).len(), 1);
        assert_eq!(fs::read(&c.floor).unwrap(), b"4\n");
    }

    /// F4 DENY: a catalog under another root, and one below the floor, each give an EMPTY directory (every SNI 421)
    /// and leave the floor file as it was; the refusal is the rule, never a 78 (the start goes on: the start test).
    #[test]
    fn deny_another_root_or_a_catalog_below_the_floor_is_an_empty_directory_and_no_floor_change() {
        let w = World::new("door-deny");
        let b = bundle(&w);
        let doc = document(b.trust_domain(), b.cluster_id(), &[COVERED]);
        // another root
        let other = pki::new_root(NOW_S - 3600, NOW_S + 86_400).unwrap();
        let c = cfg("deny-root", &signed(&other, 4, &doc));
        assert_eq!(directory(Some(&c), &b, ALIAS).len(), 0);
        assert!(directory(Some(&c), &b, ALIAS).lookup(ALIAS).is_none());
        assert!(
            !c.floor.exists(),
            "DENY: no floor is written for a refused catalog"
        );
        assert_eq!(
            load(&c, &b, ALIAS).unwrap_err().rule(),
            "ID_CERT_CHAIN_INVALID"
        );
        // below the floor: the floor file holds 9, the catalog is generation 4
        let c = cfg("deny-floor", &signed(&w.root, 4, &doc));
        fs::write(&c.floor, b"9\n").unwrap();
        assert_eq!(directory(Some(&c), &b, ALIAS).len(), 0);
        assert_eq!(
            fs::read(&c.floor).unwrap(),
            b"9\n",
            "DENY: the floor is unchanged"
        );
        let e = load(&c, &b, ALIAS).unwrap_err();
        assert_eq!(
            (e.rule(), e.key()),
            ("ID_FLOOR_ROLLBACK", "metadata.catalog")
        );
        // and below the configured minimum with no floor file
        let mut c = cfg("deny-min", &signed(&w.root, 4, &doc));
        c.min_generation = core::num::NonZeroU64::new(5).unwrap();
        assert_eq!(directory(Some(&c), &b, ALIAS).len(), 0);
        assert!(!c.floor.exists());
        // a floor file that holds no generation refuses, never reads as 0
        let c = cfg("deny-floor-file", &signed(&w.root, 4, &doc));
        for bad in [&b"0\n"[..], b"04\n", b"4", b"", b"x\n"] {
            fs::write(&c.floor, bad).unwrap();
            let e = load(&c, &b, ALIAS).unwrap_err();
            assert_eq!(
                (e.rule(), e.key()),
                ("MD_VALUE_MALFORMED", "metadata.catalog_floor")
            );
            assert_eq!(
                fs::read(&c.floor).unwrap(),
                bad,
                "the floor file is unchanged"
            );
        }
        // a symlinked catalog is refused (O_NOFOLLOW)
        let c = cfg("deny-link", &signed(&w.root, 4, &doc));
        let link = c.path.with_file_name("link.cbor");
        std::os::unix::fs::symlink(&c.path, &link).unwrap();
        let linked = CatalogConfig {
            path: link,
            ..c.clone()
        };
        assert_eq!(
            load(&linked, &b, ALIAS).unwrap_err().rule(),
            "DEP_CONFIG_INVALID"
        );
        assert!(!c.floor.exists());
        // PRESERVE: the same catalog, opened directly
        assert_eq!(directory(Some(&c), &b, ALIAS).len(), 1);
        assert_eq!(fs::read(&c.floor).unwrap(), b"4\n");
    }

    /// S1.23 (XO ruling, 10 November 2026: a product lb that logs its refusals nowhere is a defect), the door's refusal
    /// reaches the log. Another root's catalog at the door, run under the subscriber `main` installs (`log::subscriber`
    /// over a buffer, at the default `info` filter): an empty directory and the door's one `nvstx.log.v1` ERROR line,
    /// carrying the rule (`ID_CERT_CHAIN_INVALID`) and the refusal's reason, and no file value (neither file's path,
    /// no alias). NEGATIVE: the same door with no subscriber still refuses and the buffer takes nothing, so the line
    /// comes from the layer (tests/bed_log.rs proves `main` installs it).
    #[test]
    fn the_doors_refusal_is_one_nvstx_log_v1_error_line_at_the_default_filter() {
        use crate::log::capture::{logged, one_record, unlogged};
        let w = World::new("door-log");
        let b = bundle(&w);
        let doc = document(b.trust_domain(), b.cluster_id(), &[COVERED]);
        let other = pki::new_root(NOW_S - 3600, NOW_S + 86_400).unwrap();
        let c = cfg("log-root", &signed(&other, 4, &doc));
        let (n, lines) = logged(|| directory(Some(&c), &b, ALIAS).len());
        assert_eq!(n, 0, "{lines:#?}");
        assert_eq!(lines.len(), 1, "the one ERROR line; {lines:#?}");
        let r = one_record(&lines, "the metadata catalog is refused");
        assert_eq!(r["sev"], "ERROR", "{r}");
        assert_eq!(r["f"]["rule"], "ID_CERT_CHAIN_INVALID", "{r}");
        // the configuration key it refers to survives the encoder's `key`-segment redaction
        assert!(
            r["f"]["setting"]
                .as_str()
                .is_some_and(|s| s.starts_with("metadata.catalog")),
            "{r}"
        );
        assert_eq!(
            r["f"]["reason"],
            "not a metadata catalog signed by the trust bundle's root: ID_CERT_CHAIN_INVALID",
            "{r}"
        );
        // no file value
        let dir = c.path.parent().unwrap().to_str().unwrap();
        assert!(
            !lines[0].contains(dir) && !lines[0].contains(ALIAS),
            "no file value; {r}"
        );
        assert!(!c.floor.exists(), "no floor for a refused catalog");
        // NEGATIVE: no subscriber, the same refusal, nothing captured
        let (n, lines) = unlogged(|| directory(Some(&c), &b, ALIAS).len());
        assert_eq!(n, 0, "the same refusal; {lines:#?}");
        assert!(lines.is_empty(), "NEGATIVE: {lines:#?}");
    }

    /// The XO's pair for the uncovered-alias rule. ALLOW: a catalog with two `front` rows, one whose alias the lb's
    /// endpoint certificate covers and one it does not: the covered alias resolves. DENY: the uncovered alias resolves
    /// to nothing (421), and the catalog is still accepted: the floor is raised and the covered row is bound. A
    /// malformed row still refuses the whole catalog (an empty directory and no floor change).
    #[test]
    fn an_uncovered_alias_is_not_bound_and_the_catalog_is_still_accepted() {
        let w = World::new("door-cover");
        let b = bundle(&w);
        let doc = document(b.trust_domain(), b.cluster_id(), &[COVERED, OTHER]);
        let c = cfg("cover", &signed(&w.root, 4, &doc));
        let (dir, accepted) = load(&c, &b, ALIAS).expect("accepted");
        // ALLOW
        assert_eq!(dir.len(), 1, "only the covered row is bound");
        assert_eq!(
            *dir.lookup(ALIAS)
                .expect("covered")
                .binding
                .scope
                .namespace
                .as_bytes(),
            [0x22; 16]
        );
        // DENY: the other lb's alias is not bound (the pipeline's 421, `ct_s3_50_an_sni_no_alias_matches_is_421...`)
        assert!(dir.lookup(OTHER.alias).is_none());
        assert_eq!(accepted.unbound, 1, "counted, never named");
        assert_eq!(
            (accepted.generation, fs::read(&c.floor).unwrap()),
            (4, b"4\n".to_vec())
        );
        // DENY: a malformed second row (an unknown `front` key) refuses the whole catalog
        let mut bad = doc.clone();
        bad["endpoints"][1]["front"]["port"] = serde_json::json!(443);
        let c = cfg("cover-bad", &signed(&w.root, 4, &bad));
        assert_eq!(
            directory(Some(&c), &b, ALIAS).len(),
            0,
            "never a half-applied directory"
        );
        assert!(!c.floor.exists());
        assert_eq!(
            load(&c, &b, ALIAS).unwrap_err().rule(),
            "DEP_CONFIG_UNKNOWN_KEY"
        );
        // and a catalog that names no row for this lb is accepted with an empty directory
        let c = cfg(
            "cover-none",
            &signed(
                &w.root,
                4,
                &document(b.trust_domain(), b.cluster_id(), &[OTHER]),
            ),
        );
        let (dir, accepted) = load(&c, &b, ALIAS).expect("accepted");
        assert_eq!((dir.len(), accepted.unbound), (0, 1));
        assert_eq!(fs::read(&c.floor).unwrap(), b"4\n");
    }

    /// No `[metadata] catalog`: the empty directory (the start's one WARN is the start test's).
    #[test]
    fn no_catalog_is_the_empty_directory() {
        let w = World::new("door-none");
        assert_eq!(directory(None, &bundle(&w), ALIAS).len(), 0);
    }
}
