//! S1.23 P6 slice 2, both halves of storage's catalog door: a run-scoped cluster PKI (rcgen: a self-signed P-384 root,
//! a trust bundle it signs, verified under its pin), catalogs signed with SEAM-13's `sign_catalog`, and a scratch
//! directory per test for the catalog and floor files. Every DENY departs from the ALLOW by one input, and every DENY
//! checks that the stand-ins hold nothing and the floor file is unchanged.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::num::NonZeroU64;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair};
use nv_stx_cp_019_tikv_metadata::catalog::SCHEMA;
use nv_stx_cp_019_tikv_metadata::lb_adapter::GuardStandIns;
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::trust::{
    BundleMember, Capability, Plane, TrustBundleContent, cert_spki_sha256, sign_catalog,
    sign_trust_bundle, verify_trust_bundle,
};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{
    ClusterId, EndpointId, NamespaceId, NamespaceProfileId, NodeId, PrincipalId, TenantId,
};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType, IsCa, KeyPair,
    KeyUsagePurpose,
};

use super::*;

const CLUSTER: [u8; 16] = [0x31; 16];

/// A cluster root and the trust bundle a node verified under its pin.
struct Cluster {
    root_der: Vec<u8>,
    root_key: EcdsaKeyPair,
    bundle: VerifiedTrustBundle,
}

impl Cluster {
    fn sign(&self, generation: u64) -> Vec<u8> {
        self.sign_doc(generation, &doc())
    }

    /// `doc` at `generation`, root-signed.
    fn sign_doc(&self, generation: u64, doc: &serde_json::Value) -> Vec<u8> {
        sign_catalog(
            generation,
            &serde_json::to_vec(doc).unwrap(),
            &self.root_der,
            |tbs| {
                self.root_key
                    .sign(&SystemRandom::new(), tbs)
                    .ok()
                    .map(|s| s.as_ref().to_vec())
            },
        )
        .unwrap()
    }
}

fn cert(cn: &str, alg: &'static rcgen::SignatureAlgorithm, ca: bool) -> (Vec<u8>, Vec<u8>) {
    let key = KeyPair::generate_for(alg).unwrap();
    let pkcs8 = key.serialize_der();
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    p.distinguished_name = dn;
    if ca {
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    }
    let issuer = CertifiedIssuer::self_signed(p, key).unwrap();
    (issuer.der().to_vec(), pkcs8)
}

fn cluster() -> Cluster {
    let (root_der, root_pkcs8) = cert("root", &rcgen::PKCS_ECDSA_P384_SHA384, true);
    let (svc_ca, _) = cert("svc", &rcgen::PKCS_ECDSA_P256_SHA256, true);
    let (member_cert, _) = cert("member", &rcgen::PKCS_ECDSA_P256_SHA256, false);
    let root_key = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &root_pkcs8).unwrap();
    let content = TrustBundleContent {
        trust_domain: "prod".to_owned(),
        cluster_id: CLUSTER,
        generation: 1,
        issued_at_ms: 1_800_000_000_000,
        planes: vec![(Plane::Svc, vec![svc_ca])],
        members: vec![BundleMember {
            id: [0x4D; 16],
            node: [0x11; 16],
            cert: member_cert.clone(),
            capabilities: vec![Capability::AdmissionSign, Capability::FeedSign],
        }],
        feed_signers: vec![cert_spki_sha256(&member_cert).unwrap()],
        retired: Vec::new(),
        min_peer_bundle: 1,
        nvidia_roots: Vec::new(),
    };
    let pin = cert_spki_sha256(&root_der).unwrap();
    let bytes = sign_trust_bundle(&content, &root_der, |tbs| {
        root_key
            .sign(&SystemRandom::new(), tbs)
            .ok()
            .map(|s| s.as_ref().to_vec())
    })
    .unwrap();
    let bundle = verify_trust_bundle(&bytes, &pin).unwrap();
    Cluster {
        root_der,
        root_key,
        bundle,
    }
}

fn scope() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
    }
}

/// A complete v1 document of the bundle's trust domain and cluster, with no ring rows.
fn doc() -> serde_json::Value {
    let s = scope();
    serde_json::json!({
        "schema": SCHEMA,
        "trust_domain": "prod",
        "cluster": ClusterId::from_bytes(CLUSTER).unwrap().to_text(),
        "endpoints": [{
            "endpoint": EndpointId::from_bytes([0x45; 16]).unwrap().to_text(),
            "generation": 7,
            "tenant": s.tenant.to_text(),
            "namespace": s.namespace.to_text(),
        }],
        "assignments": [{
            "node": NodeId::from_bytes([0x4C; 16]).unwrap().to_text(),
            "tenant": s.tenant.to_text(),
            "namespace": s.namespace.to_text(),
        }],
        "namespaces": [{
            "tenant": s.tenant.to_text(),
            "namespace": s.namespace.to_text(),
            "tenant_mirror": 2,
            "owner": PrincipalId::from_bytes([0x5B; 16]).unwrap().to_text(),
            "default_bucket_profile": "none",
            "namespace_authority": {
                "profile_id": NamespaceProfileId::from_bytes([0x60; 16]).unwrap().to_text(),
                "profile_version": 2,
                "trust_class": "trusted-infrastructure",
                "namespace_epoch": 3,
                "storage_format_version": 1,
                "authz_selection": "0001",
                "read_audit": "not-required",
                "storage_provider_profile_generation": 5,
            },
        }],
    })
}

/// A fresh scratch directory and the config naming its `catalog.cbor` and `catalog.floor`, minimum `min`.
fn scratch(tag: &str, min: u64) -> (PathBuf, CatalogConfig) {
    let dir = std::env::temp_dir().join(format!(
        "nvstx-storage-catalog-{}-{tag}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = CatalogConfig {
        path: dir.join("catalog.cbor"),
        min_generation: NonZeroU64::new(min).unwrap(),
        floor: dir.join("catalog.floor"),
    };
    (dir, cfg)
}

fn floor_file(cfg: &CatalogConfig) -> Option<Vec<u8>> {
    std::fs::read(&cfg.floor).ok()
}

/// The stand-ins hold nothing (NoStandIns: the adapter refuses with `MD_VALUE_MALFORMED` before any snapshot).
fn assert_none(s: &ProductStandIns) {
    assert!(matches!(s, ProductStandIns::None), "{s:?}");
    assert!(s.namespace_authority(&scope()).is_none());
}

fn refusal(cfg: &CatalogConfig, c: &Cluster) -> CatalogRefusal {
    let e = load(cfg, &c.bundle).unwrap_err();
    assert_none(&stand_ins(Some(cfg), &c.bundle));
    e
}

/// ALLOW: a root-signed catalog at the configured minimum loads, answers `namespace_authority`, and creates the floor
/// file at its generation (0600); a later, higher generation raises it, and the same generation reloads unchanged.
#[test]
fn allow_a_signed_catalog_answers_and_raises_the_floor() {
    let c = cluster();
    let (dir, cfg) = scratch("allow", 5);
    std::fs::write(&cfg.path, c.sign(5)).unwrap();
    let s = stand_ins(Some(&cfg), &c.bundle);
    assert!(matches!(s, ProductStandIns::Catalog(_)));
    assert!(s.namespace_authority(&scope()).is_some());
    assert_eq!(floor_file(&cfg).as_deref(), Some(&b"5\n"[..]));
    let mode = std::fs::metadata(&cfg.floor).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    // the same generation again (a restart): accepted, floor unchanged
    assert!(load(&cfg, &c.bundle).is_ok());
    assert_eq!(floor_file(&cfg).as_deref(), Some(&b"5\n"[..]));
    // a newer catalog raises the floor
    std::fs::write(&cfg.path, c.sign(9)).unwrap();
    assert_eq!(load(&cfg, &c.bundle).unwrap().generation(), Some(9));
    assert_eq!(floor_file(&cfg).as_deref(), Some(&b"9\n"[..]));
    assert!(!dir.join(".catalog.floor.tmp").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// P3b-2 S4, ALLOW: a product exec source over a root-signed catalog serves the catalog's assignment rows and its node's
/// pool row (`exec::source::ProductSource`), and nothing for a node the catalog does not name (the DENY half with no
/// catalog is `exec::source::tests`).
#[cfg(feature = "data-path")]
#[test]
fn allow_a_product_exec_source_serves_the_catalogs_rows() {
    use crate::exec::source::{ExecSource, ProductSource};
    use nv_stx_types::id::{InstanceId, PoolId};
    let c = cluster();
    let node = NodeId::from_bytes([0x4C; 16]).unwrap();
    let pool = PoolId::from_bytes([0x70; 16]).unwrap();
    let mut d = doc();
    d["holders"] = serde_json::json!([{
        "node": node.to_text(),
        "instance": InstanceId::from_bytes([0x71; 16]).unwrap().to_text(),
        "instance_generation": 1,
    }]);
    d["pools"] = serde_json::json!([{
        "node": node.to_text(),
        "mount": "/srv/nvstx-pool",
        "pool": pool.to_text(),
        "fs_uuid": "0f0e0d0c-0b0a-4908-8706-050403020100",
        "attachment": "dpu-pcie",
    }]);
    let (dir, cfg) = scratch("exec-source", 5);
    std::fs::write(&cfg.path, c.sign_doc(5, &d)).unwrap();
    let s = stand_ins(Some(&cfg), &c.bundle);
    assert!(matches!(s, ProductStandIns::Catalog(_)), "harness: {s:?}");
    let src = ProductSource::new(
        s,
        std::sync::Arc::new(crate::exec::source::tests::rings_with_active()),
    );
    assert_eq!(src.assigned_namespaces(&node), vec![scope()]);
    assert_eq!(
        src.pool_rows(&node),
        vec![(PathBuf::from("/srv/nvstx-pool"), pool)]
    );
    assert!(src.stand_ins().namespace_authority(&scope()).is_some());
    // DENY: a node the catalog names in no row
    let other = NodeId::from_bytes([0x4D; 16]).unwrap();
    assert!(src.assigned_namespaces(&other).is_empty());
    assert!(src.pool_rows(&other).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

/// q150 P3-2 (rewrites S1.23 P3b-2 S6's `one_sync_falls_back_to_two_sync_on_a_multi_holder_catalog`): on a product
/// node the ClusterMembership record, not the catalog's `holders[]` count, decides who is a one-sync peer
/// (`bench_ack::catalog_fallback` -> `OneSyncFallback::of_membership`; the record's side is `membership_product_tests`).
/// ALLOW: option (A) one-sync on (q76's default) over a root-signed catalog whose `holders[]` names two storage nodes is
/// no process fallback (`process == None`), and the versioning of every namespace the catalog lists is read; with two
/// holders an Enabled bucket stays two-sync in every build (S6.24 slice 1's single-node rule) while an Unversioned one
/// takes an early place. One holder: no process fallback either. DENY (unchanged): no signed catalog keeps `process`
/// set, and nothing is read.
#[cfg(feature = "data-path")]
#[test]
fn q150_p3_2_a_multi_holder_catalog_is_no_process_fallback_and_no_catalog_still_is() {
    use crate::exec::bench_ack::{catalog_fallback, object_meta_gate};
    use nv_stx_metadata::records::policy_state::Versioning;
    use nv_stx_types::id::{BucketId, InstanceId};
    let c = cluster();
    let holder = |n: u8| {
        serde_json::json!({
            "node": NodeId::from_bytes([n; 16]).unwrap().to_text(),
            "instance": InstanceId::from_bytes([n.wrapping_add(0x20); 16]).unwrap().to_text(),
            "instance_generation": 1,
        })
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let (plain, enabled) = ([0x0B; 16], [0x0E; 16]);
    let reads = std::cell::Cell::new(Vec::new());
    for (tag, holders, multi) in [
        ("1sync-two", vec![holder(0x4C), holder(0x4D)], true),
        ("1sync-one", vec![holder(0x4C)], false),
    ] {
        let mut d = doc();
        d["holders"] = serde_json::Value::Array(holders);
        let (dir, cfg) = scratch(tag, 5);
        std::fs::write(&cfg.path, c.sign_doc(5, &d)).unwrap();
        let s = stand_ins(Some(&cfg), &c.bundle);
        assert!(matches!(s, ProductStandIns::Catalog(_)), "harness: {s:?}");
        let f = rt.block_on(catalog_fallback(
            true,
            &s,
            std::time::Duration::from_secs(1),
            |ns| {
                let mut r = reads.take();
                r.push(ns);
                reads.set(r);
                async move {
                    Ok::<_, nv_stx_errors::NvStxError>(vec![
                        (plain.to_vec(), Versioning::Unversioned as i32),
                        (enabled.to_vec(), Versioning::Enabled as i32),
                    ])
                }
            },
        ));
        // ALLOW: no process fallback over holders[], one holder or two
        assert_eq!(f.process, None, "{tag}: a process fallback over holders[]");
        assert_eq!(f.multi_holder, multi, "{tag}");
        assert_eq!(
            reads.take(),
            vec![scope()],
            "{tag}: every namespace the catalog lists is read"
        );
        let ack = object_meta_gate(None, true).expect("on");
        f.apply(&ack);
        assert!(
            ack.admit(BucketId::from_bytes(plain).unwrap(), b"k")
                .is_some(),
            "{tag}: an Unversioned bucket's PUT takes no early place"
        );
        if multi {
            // S6.24 slice 1: with more than one holder an Enabled bucket is two-sync in every build
            assert_eq!(f.buckets, vec![BucketId::from_bytes(enabled).unwrap()]);
            assert!(f.puts_only.is_empty(), "{tag}: puts-only on two holders");
            assert!(
                ack.admit(BucketId::from_bytes(enabled).unwrap(), b"k")
                    .is_none(),
                "{tag}: an Enabled bucket took an early place on two holders"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    // DENY (unchanged): no signed catalog keeps every PUT of the process on two-sync, and nothing is read
    let f = rt.block_on(catalog_fallback(
        true,
        &ProductStandIns::None,
        std::time::Duration::from_secs(1),
        |ns| {
            let mut r = reads.take();
            r.push(ns);
            reads.set(r);
            async { Ok::<_, nv_stx_errors::NvStxError>(Vec::new()) }
        },
    ));
    assert!(
        reads.take().is_empty(),
        "a versioning read without a catalog"
    );
    assert!(
        f.process.as_deref().is_some_and(|w| w.contains("catalog")),
        "no catalog: {:?}",
        f.process
    );
    let ack = object_meta_gate(None, true).expect("on");
    f.apply(&ack);
    assert!(
        ack.admit(BucketId::from_bytes(plain).unwrap(), b"k")
            .is_none(),
        "an early place without a catalog"
    );
}

/// S6.24 slice 2's gate flip, the product start (`bench_ack::catalog_fallback` over a root-signed catalog):
/// - ALLOW: one `holders[]` row and an Enabled bucket: its PUTs take an early place (one-sync, versioned at `T`), its
///   Completes take two-sync; a bucket of the same catalog changed to Enabled at run time is lifted by its known commit;
/// - DENY: a Suspended bucket of the same start is two-sync;
/// - DENY: two `holders[]` rows: no process fallback (q150 P3-2: the membership record decides one-sync peers), but
///   every versioned bucket takes two-sync, the Enabled one's PUTs included, and no run-time change lifts.
#[cfg(feature = "data-path")]
#[test]
fn s624_slice2_a_product_start_keeps_an_enabled_bucket_one_sync_on_one_holder_only() {
    use crate::exec::bench_ack::{catalog_fallback, object_meta_gate, versioning_drain};
    use nv_stx_metadata::records::policy_state::Versioning;
    use nv_stx_types::id::{BucketId, InstanceId};
    let c = cluster();
    let holder = |n: u8| {
        serde_json::json!({
            "node": NodeId::from_bytes([n; 16]).unwrap().to_text(),
            "instance": InstanceId::from_bytes([n.wrapping_add(0x20); 16]).unwrap().to_text(),
            "instance_generation": 1,
        })
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let (enabled, suspended, changed) = (
        BucketId::from_bytes([0x0B; 16]).unwrap(),
        BucketId::from_bytes([0x0C; 16]).unwrap(),
        BucketId::from_bytes([0x0D; 16]).unwrap(),
    );
    for (tag, holders, one_holder) in [
        ("s624-one", vec![holder(0x4C)], true),
        ("s624-two", vec![holder(0x4C), holder(0x4D)], false),
    ] {
        let mut d = doc();
        d["holders"] = serde_json::Value::Array(holders);
        let (dir, cfg) = scratch(tag, 5);
        std::fs::write(&cfg.path, c.sign_doc(5, &d)).unwrap();
        let s = stand_ins(Some(&cfg), &c.bundle);
        assert!(matches!(s, ProductStandIns::Catalog(_)), "harness: {s:?}");
        let f = rt.block_on(catalog_fallback(
            true,
            &s,
            std::time::Duration::from_secs(1),
            |_| async {
                Ok::<_, nv_stx_errors::NvStxError>(vec![
                    (vec![0x0B; 16], Versioning::Enabled as i32),
                    (vec![0x0C; 16], Versioning::Suspended as i32),
                    (vec![0x0D; 16], Versioning::Unversioned as i32),
                ])
            },
        ));
        let ack = object_meta_gate(None, true).expect("on");
        f.apply(&ack);
        let place = |b: BucketId| {
            ack.admit(b, b"k").map(|t| {
                ack.finish(&t);
            })
        };
        let lifted = rt
            .block_on(versioning_drain(
                Some(&ack),
                true,
                changed,
                nv_stx_errors::Deadline::after(
                    std::time::Instant::now(),
                    std::time::Duration::from_millis(200),
                ),
            ))
            .unwrap()
            .expect("a change to hold")
            .lift(Versioning::Enabled);
        if one_holder {
            assert_eq!(f.process, None);
            assert_eq!(
                (f.buckets.clone(), f.puts_only.clone()),
                (vec![suspended], vec![enabled])
            );
            // ALLOW: the Enabled bucket's PUTs are one-sync, its Completes two-sync
            assert!(
                place(enabled).is_some(),
                "Enabled took two-sync on one holder"
            );
            assert!(ack.puts_only(enabled));
            // ALLOW: the run-time change's known commit lifted its bucket
            assert!(lifted, "one holder: not lifted");
            assert!(place(changed).is_some());
            // DENY: Suspended
            assert!(place(suspended).is_none(), "Suspended took an early place");
        } else {
            // q150 P3-2: the membership record, not the catalog's count, decides one-sync peers: no process fallback;
            // the count still keeps every versioned bucket two-sync (`OneSyncFallback::of_membership`)
            assert!(f.process.is_none(), "two holders: no process fallback");
            assert!(f.puts_only.is_empty());
            assert!(
                f.buckets.contains(&enabled),
                "two holders: Enabled not two-sync"
            );
            // DENY: every PUT two-sync, the Enabled bucket's included, and no lift
            assert!(place(enabled).is_none(), "Enabled one-sync on two holders");
            assert!(!lifted, "two holders: lifted");
            assert!(place(changed).is_none());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// S6.23 M9-1, part (3) guard (the window stays SHUT in a product build; the SEAM-03 owner's D3-a condition 3). Over a
/// root-signed catalog: one `holders[]` row and no membership record keeps today's one-sync (no process fallback, no
/// lease, an early place); one row with a declared, joined lease keeps one-sync and the lease is held. q150 P3-2 (the
/// contract changed from "two rows send the process to two-sync"): two rows are no process fallback either, with or
/// without a lease; whether such a node answers one-sync is its ClusterMembership record's decision (the sole
/// ack-capable member only: `membership_product_tests`' `q150_p3_2_*` DENY tests). In every case the process keeps no
/// cross-node window here (`BenchAck::window_kept` is `false`: this harness runs no exec start; S6.29-P4a's start keeps
/// one when the membership-aware holder count is more than one, `exec::node_window_product_tests`).
#[cfg(all(feature = "data-path", not(feature = "bed-config-source")))]
#[test]
fn s623_m9_1_product_window_stays_shut_and_multi_holder_catalogs_are_no_process_fallback() {
    use crate::exec::bench_ack::{catalog_fallback, object_meta_gate};
    use crate::exec::writer_lease::{LeaseCas, LeasePort, WriterLease};
    use nv_stx_types::id::{BucketId, InstanceId};
    struct Rows;
    impl LeasePort for Rows {
        fn acquire(
            &self,
            _: NodeId,
            _: [u8; 16],
            _: u32,
            _: u32,
        ) -> Result<LeaseCas, nv_stx_errors::NvStxError> {
            Ok(LeaseCas::Written {
                generation: 1,
                revision: 1,
                took_over: false,
            })
        }
        fn renew(
            &self,
            _: NodeId,
            _: [u8; 16],
            _: u64,
            _: Option<u64>,
        ) -> Result<LeaseCas, nv_stx_errors::NvStxError> {
            Ok(LeaseCas::Conflict)
        }
    }
    let c = cluster();
    let holder = |n: u8| {
        serde_json::json!({
            "node": NodeId::from_bytes([n; 16]).unwrap().to_text(),
            "instance": InstanceId::from_bytes([n.wrapping_add(0x20); 16]).unwrap().to_text(),
            "instance_generation": 1,
        })
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let bucket = BucketId::from_bytes([0x0B; 16]).unwrap();
    for (tag, holders, with_lease, multi) in [
        ("m9-one", vec![holder(0x4C)], false, false),
        ("m9-one-lease", vec![holder(0x4C)], true, false),
        ("m9-two", vec![holder(0x4C), holder(0x4D)], false, true),
        ("m9-two-lease", vec![holder(0x4C), holder(0x4D)], true, true),
    ] {
        let mut d = doc();
        d["holders"] = serde_json::Value::Array(holders);
        let (dir, cfg) = scratch(tag, 5);
        std::fs::write(&cfg.path, c.sign_doc(5, &d)).unwrap();
        let s = stand_ins(Some(&cfg), &c.bundle);
        assert!(matches!(s, ProductStandIns::Catalog(_)), "harness: {s:?}");
        let f = rt.block_on(catalog_fallback(
            true,
            &s,
            std::time::Duration::from_secs(1),
            |_| async { Ok::<_, nv_stx_errors::NvStxError>(Vec::new()) },
        ));
        let ack = object_meta_gate(None, true).expect("on");
        f.apply(&ack);
        if with_lease {
            // a declared node: its lease acquired and its own entry joined (`membership_product_tests`)
            let lease = WriterLease::new(
                true,
                NodeId::from_bytes([0x4C; 16]).unwrap(),
                [7; 16],
                20_000,
                5_000,
            );
            let _ = lease.renew_once(&Rows);
            ack.set_lease(std::sync::Arc::new(lease));
            assert!(
                ack.lease_held(),
                "{tag}: a declared, joined node holds its lease"
            );
        } else {
            assert!(ack.lease().is_none(), "{tag}: no lease without a record");
            assert!(ack.lease_held(), "{tag}: no lease set: every check passes");
        }
        assert!(!ack.window_kept(), "{tag}: a product build keeps no window");
        if multi {
            // q150 P3-2: no process fallback over holders[]; the membership record decides
            assert_eq!(f.process, None, "{tag}");
            assert!(f.multi_holder, "{tag}");
        } else {
            assert_eq!(f.process, None, "{tag}");
            assert!(
                ack.admit(bucket, b"k").is_some(),
                "{tag}: a single holder keeps one-sync"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// DENY, no catalog: no `[metadata] catalog` is NoStandIns, and nothing is read or written.
#[test]
fn deny_no_catalog_configured_holds_nothing() {
    let c = cluster();
    assert_none(&stand_ins(None, &c.bundle));
}

/// DENY, another root: a catalog signed by another cluster's root is refused under this bundle's pin
/// (`ID_CERT_CHAIN_INVALID`), and the floor file is not created.
#[test]
fn deny_a_catalog_signed_by_another_root() {
    let c = cluster();
    let other = cluster();
    let (dir, cfg) = scratch("other-root", 5);
    std::fs::write(&cfg.path, other.sign(5)).unwrap();
    let e = refusal(&cfg, &c);
    assert!(
        matches!(
            e,
            CatalogRefusal::Catalog(SourceError::Identity(IdCode::CertChainInvalid))
        ),
        "{e:?}"
    );
    assert_eq!(floor_file(&cfg), None);
    // PRESERVE pair: the same file verifies under its own root's bundle
    assert!(load(&cfg, &other.bundle).is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}

/// DENY, older generation: a catalog below the stored floor is refused (`ID_FLOOR_ROLLBACK`), also after a restart
/// that configures a lower minimum; and a catalog below the configured minimum with no floor file is refused too.
#[test]
fn deny_an_older_generation_than_the_floor() {
    let c = cluster();
    let (dir, cfg) = scratch("older", 1);
    std::fs::write(&cfg.path, c.sign(7)).unwrap();
    assert!(load(&cfg, &c.bundle).is_ok());
    assert_eq!(floor_file(&cfg).as_deref(), Some(&b"7\n"[..]));
    // the rollback: generation 6 under minimum 1 and stored floor 7
    std::fs::write(&cfg.path, c.sign(6)).unwrap();
    let e = refusal(&cfg, &c);
    assert!(
        matches!(
            e,
            CatalogRefusal::Catalog(SourceError::Identity(IdCode::FloorRollback))
        ),
        "{e:?}"
    );
    assert_eq!(e.rule(), "ID_FLOOR_ROLLBACK");
    assert_eq!(floor_file(&cfg).as_deref(), Some(&b"7\n"[..]));
    // no floor file yet: the configured minimum is the floor
    let (dir2, cfg2) = scratch("older-min", 8);
    std::fs::write(&cfg2.path, c.sign(7)).unwrap();
    assert!(matches!(
        refusal(&cfg2, &c),
        CatalogRefusal::Catalog(SourceError::Identity(IdCode::FloorRollback))
    ));
    assert_eq!(floor_file(&cfg2), None);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dir2);
}

/// DENY, missing or malformed catalog: an absent file, bytes that are no signed catalog, and an unsigned JSON
/// document are each refused, and no floor file is created.
#[test]
fn deny_a_missing_or_malformed_catalog() {
    let c = cluster();
    let (dir, cfg) = scratch("malformed", 1);
    assert!(matches!(
        refusal(&cfg, &c),
        CatalogRefusal::Catalog(SourceError::File { .. })
    ));
    std::fs::write(&cfg.path, b"\xa0garbage").unwrap();
    assert!(matches!(
        refusal(&cfg, &c),
        CatalogRefusal::Catalog(SourceError::Identity(IdCode::CertChainInvalid))
    ));
    std::fs::write(&cfg.path, serde_json::to_vec(&doc()).unwrap()).unwrap();
    assert!(matches!(
        refusal(&cfg, &c),
        CatalogRefusal::Catalog(SourceError::Identity(IdCode::CertChainInvalid))
    ));
    assert_eq!(floor_file(&cfg), None);
    let _ = std::fs::remove_dir_all(&dir);
}

/// DENY, a broken floor file: a floor file that is empty, `0`, not canonical decimal, oversized or a symlink refuses an
/// otherwise valid catalog (never read as "no floor"), and is left as it was.
#[test]
fn deny_a_broken_floor_file_never_reads_as_no_floor() {
    let c = cluster();
    let (dir, cfg) = scratch("floor", 1);
    std::fs::write(&cfg.path, c.sign(5)).unwrap();
    for bad in [
        &b""[..],
        b"0\n",
        b"5",
        b"05\n",
        b"+5\n",
        b"5\n\n",
        b"abc\n",
        b"18446744073709551616\n",
        b"123456789012345678901\n",
    ] {
        std::fs::write(&cfg.floor, bad).unwrap();
        assert!(
            matches!(refusal(&cfg, &c), CatalogRefusal::Floor(_)),
            "{bad:?}"
        );
        assert_eq!(floor_file(&cfg).as_deref(), Some(bad));
    }
    std::fs::remove_file(&cfg.floor).unwrap();
    let target = dir.join("elsewhere");
    std::fs::write(&target, b"1\n").unwrap();
    std::os::unix::fs::symlink(&target, &cfg.floor).unwrap();
    assert!(matches!(
        refusal(&cfg, &c),
        CatalogRefusal::Floor("is a symlink")
    ));
    // PRESERVE pair: a canonical floor at or below the catalog's generation loads
    std::fs::remove_file(&cfg.floor).unwrap();
    std::fs::write(&cfg.floor, b"5\n").unwrap();
    assert!(load(&cfg, &c.bundle).is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}

/// DENY, an undurable floor: when the floor cannot be written (its directory is gone), the catalog is refused.
#[test]
fn deny_when_the_floor_cannot_be_made_durable() {
    let c = cluster();
    let (dir, mut cfg) = scratch("undurable", 1);
    std::fs::write(&cfg.path, c.sign(5)).unwrap();
    cfg.floor = dir.join("missing-dir").join("catalog.floor");
    assert!(matches!(refusal(&cfg, &c), CatalogRefusal::FloorWrite(_)));
    let _ = std::fs::remove_dir_all(&dir);
}
