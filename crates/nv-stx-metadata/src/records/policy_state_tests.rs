// Unit tests (SEAM-03 0.16, §3.6.1 / §3.6.11 R13-R16 / §3.16) of the ReadPolicyState read-set bodies and of the
// read-time oracle `assemble_bucket` (owner ruling C2). Golden bytes are in tests/ct_md_04_policy_state_bodies.rs.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;
use crate::records::publication::{decode_body, encode_body};
use nv_stx_types::generation::{BucketGeneration, PipelineGeneration};
use nv_stx_types::id::{BucketEncryptionProfileId, BucketId, SecurityDomainId};
use nv_stx_types::profile::Selection;
use nv_stx_types::{BucketEncryptionSummary, EncryptionSummary};

const BUCKET: [u8; 16] = [0x42; 16];
const OWNER: [u8; 16] = [0x50; 16];
const PROFILE: [u8; 16] = [0x0E; 16];

fn ctx(bucket: [u8; 16], bucket_gen: u64, pipeline_gen: u64, profile: [u8; 16]) -> BucketContext {
    BucketContext {
        bucket: BucketId::from_bytes(bucket).unwrap(),
        bucket_generation: BucketGeneration::new(bucket_gen).unwrap(),
        pipeline_generation: PipelineGeneration::new(pipeline_gen).unwrap(),
        deduplication: Selection::None,
        compression: Selection::None,
        encryption: BucketEncryptionSummary {
            id: BucketEncryptionProfileId::from_bytes(profile).unwrap(),
            mode: EncryptionSummary::None,
            security_domain: SecurityDomainId::from_bytes([0x0C; 16]).unwrap(),
        },
    }
}

fn catalog() -> BucketNameEntry {
    BucketNameEntry {
        bucket_id: BUCKET.to_vec(),
        owner_principal: OWNER.to_vec(),
        generation: 5,
        encryption_profile: PROFILE.to_vec(),
    }
}

fn record() -> BucketRecord {
    BucketRecord {
        bucket_id: BUCKET.to_vec(),
        name: b"photos".to_vec(),
        owner_principal: OWNER.to_vec(),
        created_at_ns: 1_793_000_000_000_000_000,
        versioning: Versioning::Enabled as i32,
        encryption_profile: PROFILE.to_vec(),
        pipeline_generation: 2,
        bucket_policy_generation: 7,
        state: BucketState::Active as i32,
        context: ctx(BUCKET, 5, 2, PROFILE).to_cbe_vec(),
        folders_ever: false,
        require_whole_sha256: false,
        provider_attachment: Vec::new(),
    }
}

// PRESERVE: a consistent catalog entry and record give exactly the stored context
#[test]
fn assemble_bucket_returns_the_stored_context_for_a_consistent_pair() {
    let got = assemble_bucket(b"photos", &catalog(), &record()).unwrap();
    assert_eq!(got.context, ctx(BUCKET, 5, 2, PROFILE));
    // 0.18: and the owner both records name
    assert_eq!(got.owner, PrincipalId::from_bytes(OWNER).unwrap());
}

// DENY: each disagreement between the catalog entry and the record fails closed (owner ruling C2)
#[test]
fn assemble_bucket_refuses_every_disagreement() {
    let other = |f: &dyn Fn(&mut BucketNameEntry, &mut BucketRecord)| {
        let (mut c, mut r) = (catalog(), record());
        f(&mut c, &mut r);
        assemble_bucket(b"photos", &c, &r).unwrap_err()
    };
    // 0.18: another owner in the record than in the catalog entry (an owner change that rewrote only one)
    let e = other(&|_, r| r.owner_principal = vec![0x51; 16]);
    assert!(format!("{e:?}").contains("owner_principal"), "{e:?}");
    // a record of another bucket (with its own consistent context)
    other(&|_, r| {
        r.bucket_id = vec![0x43; 16];
        r.context = ctx([0x43; 16], 5, 2, PROFILE).to_cbe_vec();
    });
    // a stale context: the name was rebound (catalog generation 6) without rewriting 0x03
    other(&|c, _| c.generation = 6);
    // another encryption profile than the catalog's
    other(&|c, _| c.encryption_profile = vec![0x0F; 16]);
    // a record that is not Active
    other(&|_, r| r.state = BucketState::Deleting as i32);
    // a record whose current alias is another name
    other(&|_, r| r.name = b"videos".to_vec());
}

// DENY: R14 refuses a context that is not this record's (a 0xC2 change that did not rewrite 0x03 leaves
// context.pipeline_generation behind the record's)
#[test]
fn r14_refuses_a_context_that_is_not_the_records() {
    let mut r = record();
    r.pipeline_generation = 3;
    assert!(r.check().is_err(), "a stale pipeline generation in context");
    let mut r = record();
    r.context = ctx([0x43; 16], 5, 2, PROFILE).to_cbe_vec();
    assert!(r.check().is_err(), "a context of another bucket");
    let mut r = record();
    r.context = ctx(BUCKET, 5, 2, [0x0F; 16]).to_cbe_vec();
    assert!(
        r.check().is_err(),
        "a context with another encryption profile"
    );
    let mut r = record();
    r.context.push(0);
    assert!(r.check().is_err(), "a context with a trailing byte");
    record().check().unwrap();
}

#[test]
fn bodies_round_trip_through_the_checked_codec() {
    let r = record();
    assert_eq!(
        decode_body::<BucketRecord>(&encode_body(&r).unwrap()).unwrap(),
        r
    );
    let c = catalog();
    assert_eq!(
        decode_body::<BucketNameEntry>(&encode_body(&c).unwrap()).unwrap(),
        c
    );
    let d = PolicyDocument {
        document: br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#.to_vec(),
    };
    assert_eq!(
        decode_body::<PolicyDocument>(&encode_body(&d).unwrap()).unwrap(),
        d
    );
    let k = S3CredentialById {
        access_key_id: b"NXAAAAAAAAAAAAAAAAAA".to_vec(),
    };
    assert_eq!(
        decode_body::<S3CredentialById>(&encode_body(&k).unwrap()).unwrap(),
        k
    );
}

// R15/R16 (SEAM-03 0.16, owner ruling C3): neither the policy document nor the access key ID is ever rendered
#[test]
fn the_document_and_the_access_key_id_are_never_rendered() {
    let d = PolicyDocument {
        document: b"SECRET-POLICY-MARKER".to_vec(),
    };
    let s = format!("{d:?}");
    assert!(
        !s.contains("SECRET-POLICY-MARKER") && !s.contains("83, 69, 67"),
        "{s}"
    );
    assert!(s.contains("document_len: 20"), "{s}");
    let k = S3CredentialById {
        access_key_id: b"NXKEYMARKER".to_vec(),
    };
    let s = format!("{k:?}");
    assert!(!s.contains("NXKEYMARKER") && !s.contains("78, 88"), "{s}");
    assert!(s.contains("access_key_id_len: 11"), "{s}");
}
