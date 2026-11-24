//! The command line's own tests. Adoption itself (every check, the §3.5 protocol, the interruption cases and the
//! golden descriptor bytes) is tested with the library, in CP-014's `src/adopt/tests.rs` (q192 G5 PR1).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::*;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_cp_014_xfs_store::adopt::AdoptOutcome;
use nv_stx_encoded_store::pool::{Attachment, FabricTransport, MediaClass};
use nv_stx_format::desc::{ClonePolicy, FlushProfile, PoolDescriptorV1, Qualification};

// Literal oracle forms, as args.rs's tests: `<prefix>_` + 26 Crockford base32 characters.
const CL: &str = "cl_01jc8k3m4n5p6q7r8s9t0v1w2x";
const ND: &str = "nd_01jc8k3m4n5p6q7r8s9t0v1w2y";
const PL: &str = "pl_01jc8k3m4n5p6q7r8s9t0v1w2z";
const TN: &str = "tn_01jc8k3m4n5p6q7r8s9t0v1w30";
const NS: &str = "ns_01jc8k3m4n5p6q7r8s9t0v1w31";
// A listed synthetic value (test_redact.py CP014_SYNTHETIC), never a real fs UUID.
const UUID: &str = "01020304-0506-0708-090a-0b0c0d0e0f10";

fn argv(mount: &str) -> Vec<String> {
    [
        "--mount",
        mount,
        "--cluster",
        CL,
        "--node",
        ND,
        "--pool",
        PL,
        "--fs-uuid",
        UUID,
        "--attachment",
        "host-exported",
        "--qualification",
        "development-only",
        "--allocation",
        &format!("tenant={TN},namespace={NS},generation=1"),
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect()
}

#[test]
fn c2_drawn_ids_are_distinct_nonzero_and_redrawn_on_zero() {
    let rng = SystemRandom::new();
    let d = draw(16, &mut |b| rng.fill(b).map_err(|_| ())).unwrap();
    let mut all = BTreeSet::from([d.provisioning_policy]);
    for (a, c) in &d.allocations {
        all.insert(*a);
        all.insert(*c);
    }
    assert_eq!(
        all.len(),
        33,
        "1 policy + 16 allocations + 16 capabilities, all distinct"
    );
    assert!(!all.contains(&[0u8; 16]));
    let mut calls = 0;
    let got = draw16(&mut |b| {
        calls += 1;
        b.fill(if calls < 3 { 0 } else { 0x42 });
        Ok(())
    })
    .unwrap();
    assert_eq!(
        (got, calls),
        ([0x42; 16], 3),
        "all-zero draws are drawn again"
    );
    // the redraw is capped: the last allowed draw still succeeds, and a source of only zeros refuses after the cap
    let mut calls = 0;
    let got = draw16(&mut |b| {
        calls += 1;
        b.fill(if calls < MAX_DRAWS { 0 } else { 0x43 });
        Ok(())
    })
    .unwrap();
    assert_eq!((got, calls), ([0x43; 16], MAX_DRAWS));
    let mut calls = 0;
    let e = draw16(&mut |b| {
        calls += 1;
        b.fill(0);
        Ok(())
    })
    .unwrap_err();
    assert_eq!((e.kind, calls), (RefusalKind::RandomFailed, MAX_DRAWS));
    assert_eq!(
        draw(1, &mut |_| Err(())).unwrap_err().kind,
        RefusalKind::RandomFailed
    );
    let mut n = 0u8;
    let dup = draw(1, &mut |b| {
        n += 1;
        b.fill(if n == 3 { 2 } else { n });
        Ok(())
    });
    assert_eq!(
        dup.unwrap_err().kind,
        RefusalKind::RandomFailed,
        "a duplicate draw refuses"
    );
}

/// The flags and the drawn IDs reach the library request field for field.
#[test]
fn r1_the_request_carries_the_flags_and_the_drawn_ids() {
    let args = args::parse(&argv("/mnt/x")).unwrap();
    let ids = DrawnIds {
        provisioning_policy: [0xA0; 16],
        allocations: vec![([0x10; 16], [0xC0; 16])],
    };
    let req = request(&args, &ids).unwrap();
    assert_eq!(req.mount, "/mnt/x");
    assert_eq!(
        (
            req.cluster.to_string(),
            req.node.to_string(),
            req.pool.to_string()
        ),
        (CL.to_string(), ND.to_string(), PL.to_string())
    );
    assert_eq!(req.fs_uuid, args.fs_uuid);
    assert_eq!(req.attachment, args.attachment);
    assert_eq!(
        (req.device_identity_kind, req.device_identity.len()),
        (0, 0)
    );
    assert_eq!(req.provisioning_policy_id, [0xA0; 16]);
    assert_eq!(req.allocations.len(), 1);
    let a = &req.allocations[0];
    assert_eq!(*a.allocation.as_bytes(), [0x10; 16]);
    assert_eq!(
        (a.tenant.to_string(), a.namespace.to_string()),
        (TN.into(), NS.into())
    );
    assert_eq!((a.generation, a.granted_by_capability), (1, [0xC0; 16]));
    // the count mismatch the old plan() refused is still refused
    let none = DrawnIds {
        provisioning_policy: [0xA0; 16],
        allocations: Vec::new(),
    };
    assert_eq!(
        request(&args, &none).unwrap_err().kind,
        RefusalKind::RandomFailed
    );
}

/// The CLI calls through: a usage error is exit 2 with the usage text, and a real-host run on a directory that is not
/// a discovered XFS mount is exit 1 with the `refused (<kind>)` line bed tooling parses, nothing written.
#[test]
fn cli_exit_codes_and_streams() {
    let rng = SystemRandom::new();
    let mut fill = |b: &mut [u8]| rng.fill(b).map_err(|_| ());
    let usage = cli(&["--mount".to_string()], &HostView::card(), &mut fill);
    assert_eq!(usage.code, 2);
    assert!(usage.stdout.is_empty());
    assert!(
        usage.stderr.starts_with("bed-pool-init: "),
        "{}",
        usage.stderr
    );
    assert!(usage.stderr.ends_with(args::USAGE), "{}", usage.stderr);
    let dir = std::env::temp_dir().join(format!("nvstx-bedpool-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let dir = std::fs::canonicalize(&dir).unwrap();
    let out = cli(&argv(dir.to_str().unwrap()), &HostView::card(), &mut fill);
    let empty = std::fs::read_dir(&dir).unwrap().next().is_none();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(out.code, 1, "{}", out.stderr);
    assert!(out.stdout.is_empty());
    assert!(
        out.stderr.starts_with("bed-pool-init: refused ("),
        "{}",
        out.stderr
    );
    assert!(empty, "a refused run wrote into the directory");
    // a failing random source refuses before the library runs
    let drew = cli(&argv("/mnt/x"), &HostView::card(), &mut |_| Err(()));
    assert_eq!(drew.code, 1);
    assert_eq!(
        drew.stderr,
        "bed-pool-init: refused (random-failed): the OS random source failed"
    );
}

/// The report: IDs and labels only (moved from the old p7's tail; the run itself is the library's p7).
#[test]
fn report_json_carries_ids_and_bed_labels() {
    let args = args::parse(&argv("/mnt/x")).unwrap();
    let ids = DrawnIds {
        provisioning_policy: [0xA0; 16],
        allocations: vec![([0x10; 16], [0xC0; 16])],
    };
    let rep = AdoptOutcome {
        pool: PoolDescriptorV1 {
            optional_features: 0,
            cluster_id: *args.cluster.as_bytes(),
            node_id: *args.node.as_bytes(),
            pool_id: *args.pool.as_bytes(),
            fs_uuid: args.fs_uuid,
            media_class: MediaClass::Nvme,
            qualification: Qualification::DevelopmentOnly,
            record_alignment: 4096,
            check_block_size: 65536,
            flush_profile: FlushProfile::DevelopmentUnqualified,
            clone_policy: ClonePolicy::ReflinkBannedInCode,
            pool_generation: 1,
            device_identity_kind: 0,
            device_identity: Vec::new(),
            provisioning_policy_id: [0xA0; 16],
            descriptor_seq: 1,
            tlvs: Vec::new(),
        },
        allocations: Vec::new(),
        media: MediaClass::Nvme,
        attachment: Attachment::HostExported {
            transport: FabricTransport::Rdma,
        },
        warnings: Vec::new(),
    };
    let j: serde_json::Value = serde_json::from_str(&report_json(&args, &ids, &rep)).unwrap();
    assert_eq!(j["label"], "bed-only development-only");
    assert!(
        j["ids_drawn_by"]
            .as_str()
            .unwrap()
            .contains("not the SEAM-02 issuers")
    );
    assert!(
        j["allocations"][0]["allocation"]
            .as_str()
            .unwrap()
            .starts_with("al_")
    );
    assert_eq!(j["warnings"].as_array().unwrap().len(), 0);
    assert_eq!(j["fs_uuid"], "0102030405060708090a0b0c0d0e0f10");
    assert_eq!(j["provisioning_policy_id"], "a0".repeat(16));
    assert_eq!(
        j["allocations"][0]["granted_by_capability"],
        "c0".repeat(16)
    );
}
