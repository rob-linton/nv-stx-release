//! SEAM-24 §3.9.1 destination profiles and the pinned `nvstx-reference-v1` profile (CPD §3 L121; WP-M0-18 task 6).
//! The defaults and the repository root are read from the seam document itself (§3.9.1 struct comments, §3.10.1
//! "Repository root" line), not from the code under test. Each rule is a refused mutation of a profile that passes.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11

use nv_stx_backup::destination::{
    Addressing, DestinationError, DestinationKind, DestinationProfile, DurabilityClass,
    MULTIPART_THRESHOLD, PART_SIZE, repository_root,
};
use nv_stx_types::id::{EgressGrantId, RepositoryId};
use nv_stx_types::name::BucketName;

const SEAM: &str = include_str!("../../../PLANS/architecture/seams/SEAM-24-backup-recovery.md");
const MGT: &str = include_str!("../../../schemas/errors/mgt.v1.toml");

fn grant() -> EgressGrantId {
    EgressGrantId::from_bytes([0x11; 16]).unwrap()
}

fn reference() -> DestinationProfile {
    DestinationProfile::nvstx_reference_v1(
        grant(),
        BucketName::new("nvstx-backups").unwrap(),
        "tenant-a/ns-1",
    )
}

fn field(p: &DestinationProfile) -> Result<(), DestinationError> {
    p.check(false)
}

/// "default 64 MiB" on the seam's struct line for `name`, in bytes.
fn seam_default(name: &str) -> u64 {
    let line = SEAM
        .lines()
        .find(|l| l.contains(&format!("pub {name}: u64")))
        .unwrap();
    let mib: u64 = line
        .split("default ")
        .nth(1)
        .unwrap()
        .split(" MiB")
        .next()
        .unwrap()
        .parse()
        .unwrap();
    mib * 1024 * 1024
}

#[test]
fn the_reference_profile_follows_the_seam_and_passes() {
    assert_eq!(MULTIPART_THRESHOLD, seam_default("multipart_threshold"));
    assert_eq!(PART_SIZE, seam_default("part_size"));
    let p = reference();
    assert_eq!(p.kind, DestinationKind::NvStxCluster);
    assert_eq!(p.durability, DurabilityClass::DestinationCommitted);
    assert!(p.conditional_create);
    assert_eq!(field(&p), Ok(()));
    assert_eq!(p.check(true), Ok(()));
}

#[test]
fn the_repository_root_is_the_seam_layout() {
    // §3.10.1: "Repository root `<bucket>/<prefix>/nvstx-bak/v1/<repository_id>/`"
    let layout = SEAM
        .lines()
        .find_map(|l| l.strip_prefix("Repository root `"))
        .unwrap()
        .split('`')
        .next()
        .unwrap();
    let repo = RepositoryId::from_bytes([0x22; 16]).unwrap();
    let p = reference();
    let want = layout
        .replace("<bucket>", p.bucket.as_str())
        .replace("<prefix>", &p.prefix)
        .replace("<repository_id>", &repo.to_string());
    assert_eq!(
        format!("{}/{}", p.bucket.as_str(), repository_root(&p, repo)),
        want
    );
    assert!(repo.to_string().starts_with("br_"));
    // an empty prefix leaves no empty segment
    let mut bare = reference();
    bare.prefix.clear();
    assert_eq!(
        repository_root(&bare, repo),
        format!("nvstx-bak/v1/{repo}/")
    );
}

#[test]
fn each_rule_refuses_its_mutation() {
    type Mutation = fn(&mut DestinationProfile);
    let cases: [(&str, Mutation); 9] = [
        ("addressing", |p| p.addressing = Addressing::VirtualHost),
        ("conditional_create", |p| p.conditional_create = false),
        ("part_size", |p| p.part_size = 5 * 1024 * 1024 - 1),
        ("part_size", |p| p.part_size = 5 * 1024 * 1024 * 1024 + 1),
        ("multipart_threshold", |p| {
            p.multipart_threshold = p.part_size - 1
        }),
        ("multipart_threshold", |p| {
            p.multipart_threshold = 5 * 1024 * 1024 * 1024 + 1;
        }),
        ("max_object", |p| p.max_object = 0),
        ("max_object", |p| p.max_object = p.part_size * 10_000 + 1),
        ("durability", |p| {
            p.durability = DurabilityClass::QualifiedS3Durable {
                qualification_id: [1; 16],
            };
        }),
    ];
    for (name, mutate) in cases {
        let mut p = reference();
        mutate(&mut p);
        assert_eq!(field(&p), Err(DestinationError::Field(name)), "{name}");
    }
    // the edges that stay allowed
    let mut edge = reference();
    edge.part_size = 5 * 1024 * 1024;
    edge.multipart_threshold = 5 * 1024 * 1024 * 1024;
    edge.max_object = edge.part_size * 10_000;
    assert_eq!(field(&edge), Ok(()));
}

#[test]
fn bucket_and_prefix_names() {
    // Per SEAM-02 §3.3, through the owner's BucketName type (XO ruling on #1006)
    let long = "a".repeat(64);
    for bad in [
        "ab",
        "a_b",
        "-ab",
        "ab-",
        "a..b",
        ".ab",
        "a.-b",
        "a-.b",
        "Backups",
        "192.168.1.1",
        "1.2.3.4",
        long.as_str(),
        "",
    ] {
        assert!(BucketName::new(bad).is_err(), "{bad:?}");
    }
    for good in [
        "abc",
        "a.b-c",
        "0-backups-9",
        "1.2.3",
        "1.2.3.4.5",
        "1.2.3.a",
        &"a".repeat(63),
    ] {
        let mut p = reference();
        p.bucket = BucketName::new(good).unwrap();
        assert_eq!(field(&p), Ok(()), "{good:?}");
    }
    let long = "a".repeat(513);
    for bad in [
        "/a",
        "a/",
        "a//b",
        "..",
        "a/./b",
        "a/../b",
        "a b",
        "a\\b",
        long.as_str(),
        // reserved repository and export segments: a root under another root (INV-BAK-07)
        "nvstx-bak",
        "x/nvstx-bak/v1/br_x",
        "a/nvstx-bak/v1/x",
        "nvstx-exp",
        "a/nvstx-exp",
        "nvstx-exp/b",
    ] {
        let mut p = reference();
        p.prefix = bad.into();
        assert_eq!(field(&p), Err(DestinationError::Field("prefix")), "{bad:?}");
    }
    for good in [
        "",
        "a",
        "tenant-a/ns_1/x.y",
        "nvstx-bakx",
        "x-nvstx-bak",
        "nvstx",
        &"a".repeat(512),
    ] {
        let mut p = reference();
        p.prefix = good.into();
        assert_eq!(field(&p), Ok(()), "{good:?}");
    }
}

#[test]
fn kinds_and_their_qualification() {
    // a loopback destination is development-only (§3.9.1)
    let mut lo = reference();
    lo.kind = DestinationKind::DevelopmentLoopback;
    assert_eq!(lo.check(false), Err(DestinationError::NotQualified));
    assert_eq!(lo.check(true), Ok(()));

    // a qualified third-party S3 service: its own durability class, and its addressing and conditional-create are
    // whatever the qualification says
    let q = [7u8; 16];
    let mut s3 = reference();
    s3.kind = DestinationKind::QualifiedS3 {
        qualification_id: q,
    };
    s3.durability = DurabilityClass::QualifiedS3Durable {
        qualification_id: q,
    };
    s3.addressing = Addressing::VirtualHost;
    s3.conditional_create = false;
    assert_eq!(field(&s3), Ok(()));
    let mut other = s3.clone();
    other.durability = DurabilityClass::QualifiedS3Durable {
        qualification_id: [8; 16],
    };
    assert_eq!(field(&other), Err(DestinationError::NotQualified));
    let mut committed = s3;
    committed.durability = DurabilityClass::DestinationCommitted;
    assert_eq!(
        field(&committed),
        Err(DestinationError::Field("durability"))
    );
}

#[test]
fn refusal_codes_are_the_owners_names() {
    let nq = DestinationError::NotQualified.code();
    assert!(
        SEAM.contains(&format!("| `{nq}` | `unsupported_feature` |")),
        "{nq} in SEAM-24 §6"
    );
    let f = DestinationError::Field("prefix").code();
    assert!(
        MGT.contains(&format!("\"{f}\"")),
        "{f} registered in mgt.v1.toml"
    );
}
