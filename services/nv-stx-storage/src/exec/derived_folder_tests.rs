//! S4.7 (SEAM-14 §3.16): a derived output's product and folder decisions. `rights(invocation) = … ∩ principal_rights ∩
//! current_object_acl ∩ destination_grants ∩ …` for the invoking principal (the source version's `owner_principal`).
//!
//! These tests drive `DerivedSink::publish`'s own pre-write stage, `derived::fresh_read` (the fresh read, the product
//! decision of `s3:PutObject`, the FILE_ADD_FILE decision and the publication gate it hands on), over CP-019's real read
//! code (`read_job_facts`, which runs `ReadPolicyState`'s bucket and folder reads and search's product decision) on real
//! encoded records in a `MemPolicyStore`, the core owner-only evaluator or CP-018's real `ProductPolicyEvaluator` (as
//! storage admits it, `meta_serve::cp018_providers`), and CP-018's real `windows_decide`. `DerivedSink` itself cannot
//! be built in a unit test: it is concrete over a `TikvAuthority`, whose client connects to a live PD
//! (bench_replay_tests/metering.rs, `host_wiring_*`). `publish` calls `fresh_read` before its pool is first touched, so
//! a refusal here writes nothing (no commit, no marker); a `Refused` answer dead-letters the job (committed_feed's
//! `deny_a_refused_output_dead_letters_its_job`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::atomic::{AtomicUsize, Ordering};

use nv_stx_auth::windows::{
    Ace, Acl, SecurityDescriptor, Sid, ace_flags, ace_type, control, rights,
};
use nv_stx_cp_019_tikv_metadata::lb_adapter::AuthzProviders;
use nv_stx_cp_019_tikv_metadata::lb_adapter::exec_reads::{JobProduct, read_exec_facts};
use nv_stx_cp_019_tikv_metadata::record_value::encode_owned;
use nv_stx_cp_019_tikv_metadata::test_doubles::{LbAdapterFixture, MemPolicyStore};
use nv_stx_errors::{ErrorCode, auz, ext, io, md};
use nv_stx_extension_api::publication::{
    DerivedOutput, DerivedOutputProposal, JobFence, PublishFailure,
};
use nv_stx_metadata::authority::{
    BucketNameKey, BucketPolicyDocumentKey, BucketRecordKey, FolderSecurityKey, IdentityMappingKey,
    NamespaceKey as _, PolicyStripeKey, PrincipalMirrorKey, SecurityDescriptorKey, SidLookupKey,
    StripeScope,
};
use nv_stx_metadata::records::folder_security::{FolderSecurity, SecurityDescriptorBody};
use nv_stx_metadata::records::identity_mapping::{
    IdentityMapping, SidLookup, SidState, SubjectKind,
};
use nv_stx_metadata::records::policy_state::{
    BucketNameEntry, BucketRecord, BucketState, PolicyDocument,
};
use nv_stx_metadata::records::principal_mirror::PrincipalMirror;
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_object_io::pipeline::publication::{GateFacts, PublishGate as _};
use nv_stx_types::id::{DescriptorId, PrincipalId};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};
use nv_stx_types::profile::{ProviderRef, Selection};

use super::bed_view::{block, bucket_record, job_fixture, store};
use super::{A, BUCKET, ns, tid};
use crate::exec::bed_authority::ExecReads;
use crate::exec::derived::{FolderDecisionGate, TimeWindow, depth_below, fresh_read};

/// The output's key: one implicit folder (`photos/`) below the explicit folder [`FOLDER`].
const OUT: &[u8] = b".nvstx-derived/photos/a.jpg.txt";
const FOLDER: &[u8] = b".nvstx-derived/";
/// The principal whose PUT committed the source version (its `owner_principal`): an Active member of A, mapped to RID
/// 1001, and the bucket's owner unless a test says otherwise.
const INVOKER: [u8; 16] = [0x0C; 16];
/// Another Active member of A: neither the bucket's owner nor mapped to a SID.
const MEMBER: [u8; 16] = [0x0D; 16];
/// A principal with no membership in A.
const STRANGER: [u8; 16] = [0x0E; 16];
/// A bucket owner who is neither of the above.
const ELSE: [u8; 16] = [0x50; 16];
const DESCRIPTOR: u8 = 0x5A;
/// NsPolicy stripe 0's generation in `bed_view::store`.
const STRIPE0: u64 = 4;
/// The trusted-time window every decision here is taken at (inside the mapping's validity, from 1,000 ms on).
const T: TimeWindow = TimeWindow {
    lower_ms: 1_794_510_900_000,
    upper_ms: 1_794_510_900_250,
};

fn acct(rid: u32) -> Sid {
    Sid::new([0, 0, 0, 0, 0, 5], &[21, 111, 222, 333, rid]).unwrap()
}

fn sid_bytes(rid: u32) -> Vec<u8> {
    let mut v = Vec::new();
    acct(rid).encode_into(&mut v);
    v
}

/// The folder's canonical descriptor, owned by RID 500: one container- and object-inheritable allow of `mask` to the
/// invoker's account (RID 1001).
fn canonical(mask: u32) -> Vec<u8> {
    let ace = Ace::new(
        ace_type::ACCESS_ALLOWED,
        ace_flags::CONTAINER_INHERIT | ace_flags::OBJECT_INHERIT,
        mask,
        acct(1001),
    );
    SecurityDescriptor::encode(
        control::SELF_RELATIVE | control::DACL_PRESENT,
        Some(&acct(500)),
        None,
        None,
        Some(&Acl::new(vec![ace])),
    )
    .unwrap()
    .canonical()
    .to_vec()
}

fn put<R: nv_stx_metadata::authority::Record>(m: &mut MemPolicyStore, key: Vec<u8>, r: &R) {
    let value = encode_owned(&ns(A), &key, r).unwrap();
    m.insert(key, value);
}

/// The CP-018 release A selects in the tests that decide on a bucket policy, as storage's config admits it.
fn release() -> ProviderRef {
    ProviderRef {
        package: nv_stx_types::id::PackageId::from_bytes([0x21; 16]).unwrap(),
        release: nv_stx_types::id::ReleaseId::from_bytes([0x22; 16]).unwrap(),
        release_digest: nv_stx_types::ArtifactDigest::from_cbe([0x23; 32]),
    }
}

/// A bucket policy (CP-018's `nv-stx-bucket-policy/1`) allowing `who` `s3:PutObject` under `.nvstx-derived/`.
fn put_grant(who: [u8; 16]) -> Vec<u8> {
    format!(
        r#"{{"version":"nv-stx-bucket-policy/1","statements":[{{"sid":"s","effect":"allow","principals":[{{"principal":"{}"}}],"actions":["s3:PutObject"],"resources":[{{"prefix":".nvstx-derived/"}}]}}]}}"#,
        PrincipalId::from_bytes(who).unwrap().to_text()
    )
    .into_bytes()
}

/// What the store holds beyond `bed_view::store`'s namespace and bucket.
#[derive(Clone)]
struct Seed {
    /// The bucket's BucketRecord says it has had a folder.
    folders_ever: bool,
    /// The explicit folder at [`FOLDER`] with a descriptor granting this mask (`None`: no folder row).
    folder: Option<u32>,
    /// The invoker's IdentityMapping and Active SidLookup rows (RID 1001).
    mapping: bool,
    /// The bucket's owner, in its BucketRecord and its catalog entry.
    owner: [u8; 16],
    /// The bucket's policy generation (its record's and its stripe 0's) and its policy document, if any.
    policy: (u64, Option<Vec<u8>>),
}

/// A bucket the invoker owns, with no policy document.
fn seed(folders_ever: bool, folder: Option<u32>, mapping: bool) -> Seed {
    Seed {
        folders_ever,
        folder,
        mapping,
        owner: INVOKER,
        policy: (1, None),
    }
}

fn seeded(s: Seed) -> MemPolicyStore {
    let mut m = store(BucketState::Active);
    let bucket_key = BucketRecordKey {
        bucket: tid(BUCKET),
    }
    .encode_in(&ns(A))
    .unwrap();
    let record = BucketRecord {
        folders_ever: s.folders_ever,
        owner_principal: s.owner.to_vec(),
        bucket_policy_generation: s.policy.0,
        ..bucket_record(BucketState::Active)
    };
    put(&mut m, bucket_key, &record);
    // the bucket as ReadPolicyState reads it: its catalog entry, its stripe 0 and its policy document
    let catalog_key = BucketNameKey {
        name: record.name.clone(),
    }
    .encode_in(&ns(A))
    .unwrap();
    put(
        &mut m,
        catalog_key,
        &BucketNameEntry {
            bucket_id: record.bucket_id.clone(),
            owner_principal: s.owner.to_vec(),
            generation: record.bucket_context().unwrap().bucket_generation.get(),
            encryption_profile: record.encryption_profile.clone(),
        },
    );
    let bucket_stripe = PolicyStripeKey {
        scope: StripeScope::Bucket(tid(BUCKET)),
        stripe: 0,
    }
    .encode_in(&ns(A))
    .unwrap();
    put(
        &mut m,
        bucket_stripe,
        &PolicyStripe {
            policy_generation: s.policy.0,
        },
    );
    if let Some(document) = s.policy.1 {
        let doc_key = BucketPolicyDocumentKey {
            bucket: tid(BUCKET),
        }
        .encode_in(&ns(A))
        .unwrap();
        put(&mut m, doc_key, &PolicyDocument { document });
    }
    // the invoker's and the other member's namespace mirror rows: Active members homed in A's tenant
    for who in [INVOKER, MEMBER] {
        let p = PrincipalId::from_bytes(who).unwrap();
        let mirror_key = PrincipalMirrorKey { principal: p }
            .encode_in(&ns(A))
            .unwrap();
        put(
            &mut m,
            mirror_key,
            &PrincipalMirror::new(
                &p,
                1,
                PrincipalKind::LocalUser,
                PrincipalHome::Tenant(ns(A).tenant),
                true,
            ),
        );
    }
    if let Some(mask) = s.folder {
        let folder_key = FolderSecurityKey {
            bucket: tid(BUCKET),
            prefix: FOLDER.to_vec(),
        }
        .encode_in(&ns(A))
        .unwrap();
        put(
            &mut m,
            folder_key,
            &FolderSecurity {
                descriptor_id: vec![DESCRIPTOR; 16],
                descriptor_generation: 1,
                guard_generation: 3,
            },
        );
        let descriptor_key = SecurityDescriptorKey {
            descriptor: DescriptorId::from_bytes([DESCRIPTOR; 16]).unwrap(),
        }
        .encode_in(&ns(A))
        .unwrap();
        put(
            &mut m,
            descriptor_key,
            &SecurityDescriptorBody {
                descriptor_id: vec![DESCRIPTOR; 16],
                generation: 1,
                canonical: canonical(mask),
            },
        );
    }
    if s.mapping {
        let subject = IdentityMappingKey {
            kind: SubjectKind::Principal,
            subject: INVOKER,
        }
        .encode_in(&ns(A))
        .unwrap();
        put(
            &mut m,
            subject,
            &IdentityMapping {
                subject_kind: u32::from(SubjectKind::Principal.code()),
                subject_id: INVOKER.to_vec(),
                sid: sid_bytes(1001),
                valid_from_ms: 1_000,
                valid_until_ms: 0,
                admin: vec![0x5B; 16],
                generation: 1,
            },
        );
        let sid_key = SidLookupKey {
            sid: sid_bytes(1001),
        }
        .encode_in(&ns(A))
        .unwrap();
        put(
            &mut m,
            sid_key,
            &SidLookup {
                subject_kind: u32::from(SubjectKind::Principal.code()),
                subject_id: INVOKER.to_vec(),
                mapping_generation: 1,
                state: SidState::Active as u32,
            },
        );
    }
    m
}

/// A folder bucket the invoker owns whose folder grants `mask`, with the invoker mapped.
fn folder_bucket(mask: u32) -> MemPolicyStore {
    seeded(seed(true, Some(mask), true))
}

/// A's owner-only fixture (no provider selected): only the bucket's owner may put.
fn owner_only() -> LbAdapterFixture {
    job_fixture(Selection::None)
}

/// A's fixture selecting [`release`], and the providers storage admits for it (CP-018's evaluator).
fn cp018() -> (LbAdapterFixture, AuthzProviders) {
    (
        job_fixture(Selection::Selected(release())),
        crate::meta_serve::cp018_providers(release()),
    )
}

fn proposal(invoker: Option<[u8; 16]>) -> DerivedOutputProposal {
    DerivedOutputProposal {
        bucket: tid(BUCKET),
        source_key: b"photos/a.jpg".to_vec(),
        // (S3.5 slice 3b-ii, merged) the source version's generation; these sinks write no lineage, so it is not read
        source_generation: [0x5A; 16],
        // (S3.9 P5) the delivery's source version: the null version of an unversioned source
        source_version: Some(nv_stx_types::version::PublicVersionId::Null),
        output: DerivedOutput {
            key: OUT.to_vec(),
            content_type: b"text/plain".to_vec(),
            body: b"hello".to_vec(),
        },
        idempotency: [0x1D; 32],
        job: JobFence {
            job: [0x6A; 16],
            fence: 3,
        },
        invoker: invoker.map(|p| PrincipalId::from_bytes(p).unwrap()),
        grant: nv_stx_extension_api::publication::OutputGrant::Host,
    }
}

/// `fresh_read` of `p` at qualified time [`T`] with no provider admitted: the publication gate it hands on, or its
/// refusal; and how many times it read the clock.
fn decide(
    reads: &ExecReads<MemPolicyStore, &LbAdapterFixture>,
    p: &DerivedOutputProposal,
) -> (Result<FolderDecisionGate, PublishFailure>, usize) {
    decide_with(reads, None, p)
}

/// [`decide`] with `authz` admitted.
fn decide_with(
    reads: &ExecReads<MemPolicyStore, &LbAdapterFixture>,
    authz: Option<&AuthzProviders>,
    p: &DerivedOutputProposal,
) -> (Result<FolderDecisionGate, PublishFailure>, usize) {
    let clock_reads = AtomicUsize::new(0);
    let time = || {
        clock_reads.fetch_add(1, Ordering::SeqCst);
        Some(T)
    };
    let out = block(fresh_read(reads, authz, &ns(A), p, &time)).map(|(_, gate)| gate);
    (out, clock_reads.load(Ordering::SeqCst))
}

/// `gate` on an attempt that read NsPolicy stripe 0 at `stripe` (`None`: absent) and `bucket` (`None`: absent).
fn admit_at(
    gate: &FolderDecisionGate,
    stripe: Option<u64>,
    bucket: Option<&BucketRecord>,
) -> Result<(), ErrorCode> {
    let stripe = stripe.map(|g| PolicyStripe {
        policy_generation: g,
    });
    gate.admit(&GateFacts {
        bucket,
        policy_stripe0: stripe.as_ref(),
    })
    .map_err(|e| e.code())
}

/// The BucketRecord an attempt reads: A's bucket at policy generation `generation`, with `folders_ever`.
fn record_at(generation: u64, folders_ever: bool) -> BucketRecord {
    BucketRecord {
        folders_ever,
        require_whole_sha256: false,
        bucket_policy_generation: generation,
        ..bucket_record(BucketState::Active)
    }
}

const DENIED: PublishFailure = PublishFailure::Refused(ext::EXT_CAPABILITY_DENIED);

/// DENY: the invoking principal has no FILE_ADD_FILE on the output's parent container (the folder grants it read
/// only): the output is refused for good, `EXT_CAPABILITY_DENIED`, before anything is written (the store holds exactly
/// the rows it held), so nothing is visible and the job dead-letters. The same with a grant that does not reach a
/// container (object-inheritable only).
#[test]
fn s47_folder_derived_deny_without_file_add_file_publishes_nothing() {
    let fx = owner_only();
    let reads = ExecReads::new(folder_bucket(rights::FILE_READ_DATA), &fx);
    let before = reads.store().stored_keys();
    let (out, clock_reads) = decide(&reads, &proposal(Some(INVOKER)));
    assert_eq!(out.unwrap_err(), DENIED);
    assert_eq!(clock_reads, 1, "decided at trusted time");
    assert_eq!(reads.store().stored_keys(), before, "nothing written");
    // an object-inheritable-only grant of FILE_ADD_FILE never reaches the parent container
    let mut m = folder_bucket(rights::FILE_WRITE_DATA);
    let oi_only = Ace::new(
        ace_type::ACCESS_ALLOWED,
        ace_flags::OBJECT_INHERIT | ace_flags::INHERIT_ONLY,
        rights::FILE_WRITE_DATA,
        acct(1001),
    );
    let descriptor_key = SecurityDescriptorKey {
        descriptor: DescriptorId::from_bytes([DESCRIPTOR; 16]).unwrap(),
    }
    .encode_in(&ns(A))
    .unwrap();
    put(
        &mut m,
        descriptor_key,
        &SecurityDescriptorBody {
            descriptor_id: vec![DESCRIPTOR; 16],
            generation: 1,
            canonical: SecurityDescriptor::encode(
                control::SELF_RELATIVE | control::DACL_PRESENT,
                Some(&acct(500)),
                None,
                None,
                Some(&Acl::new(vec![oi_only])),
            )
            .unwrap()
            .canonical()
            .to_vec(),
        },
    );
    let reads = ExecReads::new(m, &fx);
    assert_eq!(
        decide(&reads, &proposal(Some(INVOKER))).0.unwrap_err(),
        DENIED
    );
}

/// ALLOW: with FILE_ADD_FILE granted container-inheritably to the invoker's mapping (and the invoker owning the
/// bucket), the output is admitted, at the sampler's qualified time, and the publication is handed a gate pinned to the
/// NsPolicy stripe 0 generation (4) and the bucket policy generation (1) the decision read: it admits an attempt that
/// reads both and refuses one that reads a later stripe (a folder change committed in between) retryably,
/// `IO_PUBLISH_CONFLICT`, as it does an absent stripe. Unqualified time is retried (`AUZ_TIME_UNTRUSTED`), never
/// decided. A folder bucket whose key has no Present ancestor is admitted, still gated.
#[test]
fn s47_folder_derived_allow_with_file_add_file_publishes() {
    let fx = owner_only();
    let reads = ExecReads::new(folder_bucket(rights::FILE_WRITE_DATA), &fx);
    let (out, clock_reads) = decide(&reads, &proposal(Some(INVOKER)));
    let gate = out.unwrap();
    assert_eq!(clock_reads, 1, "trusted time read once, for the folder");
    assert_eq!(
        gate,
        FolderDecisionGate::Decided {
            policy: STRIPE0,
            bucket_policy: 1
        }
    );
    let folders = record_at(1, true);
    assert_eq!(admit_at(&gate, Some(STRIPE0), Some(&folders)), Ok(()));
    assert_eq!(
        admit_at(&gate, Some(STRIPE0 + 1), Some(&folders)),
        Err(io::IO_PUBLISH_CONFLICT)
    );
    assert_eq!(
        admit_at(&gate, None, Some(&folders)),
        Err(io::IO_PUBLISH_CONFLICT)
    );
    // unqualified time: retried, never decided
    let none = || -> Option<TimeWindow> { None };
    let r = block(fresh_read(
        &reads,
        None,
        &ns(A),
        &proposal(Some(INVOKER)),
        &none,
    ));
    assert_eq!(
        r.map(|_| ()).unwrap_err(),
        PublishFailure::Retry(auz::AUZ_TIME_UNTRUSTED)
    );
    // a folder bucket with no Present ancestor of the key: admitted, still gated, no clock read
    let reads = ExecReads::new(seeded(seed(true, None, false)), &fx);
    let (out, clock_reads) = decide(&reads, &proposal(Some(INVOKER)));
    assert_eq!(
        out.unwrap(),
        FolderDecisionGate::Decided {
            policy: STRIPE0,
            bucket_policy: 1
        }
    );
    assert_eq!(clock_reads, 0);
}

/// DENY: in a folder bucket, an invoking principal with no IdentityMapping row (no SID) is refused, even where the
/// folder grants FILE_ADD_FILE to the SID another principal maps to; as is an event whose source version named no
/// principal (no invoker), and a mapping whose SID row names another subject. The other principal's product layer
/// allows (the bucket policy grants it `s3:PutObject`, and the same output in a bucket without folders is admitted), so
/// its refusal is the folder layer's.
#[test]
fn s47_folder_derived_deny_with_no_sid_mapping() {
    let fx = owner_only();
    let unmapped = ExecReads::new(
        seeded(seed(true, Some(rights::FILE_WRITE_DATA), false)),
        &fx,
    );
    let before = unmapped.store().stored_keys();
    assert_eq!(
        decide(&unmapped, &proposal(Some(INVOKER))).0.unwrap_err(),
        DENIED
    );
    assert_eq!(unmapped.store().stored_keys(), before, "nothing written");
    // another principal than the mapped one: its own (absent) mapping is read, never the mapped SID's
    let (pfx, authz) = cp018();
    let granted = |folders_ever: bool| Seed {
        policy: (1, Some(put_grant(MEMBER))),
        ..seed(folders_ever, Some(rights::FILE_WRITE_DATA), true)
    };
    let mapped = ExecReads::new(seeded(granted(true)), &pfx);
    assert_eq!(
        decide_with(&mapped, Some(&authz), &proposal(Some(MEMBER)))
            .0
            .unwrap_err(),
        DENIED
    );
    let no_folders = ExecReads::new(seeded(granted(false)), &pfx);
    assert!(
        decide_with(&no_folders, Some(&authz), &proposal(Some(MEMBER)))
            .0
            .is_ok(),
        "the product layer allows it"
    );
    // no invoker at all
    let mapped = ExecReads::new(folder_bucket(rights::FILE_WRITE_DATA), &fx);
    assert_eq!(decide(&mapped, &proposal(None)).0.unwrap_err(), DENIED);
    // the SID's lookup row names another subject: the mapping confers nothing
    let mut m = folder_bucket(rights::FILE_WRITE_DATA);
    let sid_key = SidLookupKey {
        sid: sid_bytes(1001),
    }
    .encode_in(&ns(A))
    .unwrap();
    put(
        &mut m,
        sid_key,
        &SidLookup {
            subject_kind: u32::from(SubjectKind::Principal.code()),
            subject_id: MEMBER.to_vec(),
            mapping_generation: 1,
            state: SidState::Active as u32,
        },
    );
    let other = ExecReads::new(m, &fx);
    assert_eq!(
        decide(&other, &proposal(Some(INVOKER))).0.unwrap_err(),
        DENIED
    );
}

/// PRESERVE: a bucket that never had a folder decides no folder: admitted with no clock read, even with a folder row
/// present that a read would find (the gate is the flag), in one snapshot whose round trips are the facts' (the
/// product layer's keys join their first batch) plus one, the bucket's name catalog entry the product layer reads as
/// `ReadPolicyState` does; and its facts are those `read_exec_facts` reads of an identical store. Its gate, `NoFolders`,
/// is pinned to the product decision's generations (object-io's
/// `s47_folder_derived_a_bucket_gate_adds_only_the_stripe_key_and_refuses_a_first_folder` proves the publication then
/// reads one key more than an ungated one, stripe 0, in its BucketRecord's batch) and admits the unchanged bucket.
#[test]
fn s47_folder_derived_preserve_a_bucket_without_folders_reads_as_before() {
    let fx = owner_only();
    let closed = seed(false, Some(rights::FILE_READ_DATA), false);
    let baseline = seeded(closed.clone());
    let before = block(read_exec_facts(&baseline, &&fx, &ns(A), Some(tid(BUCKET)))).unwrap();
    let reads = ExecReads::new(seeded(closed.clone()), &fx);
    let (out, clock_reads) = decide(&reads, &proposal(Some(INVOKER)));
    let gate = out.unwrap();
    assert_eq!(
        gate,
        FolderDecisionGate::NoFolders {
            policy: STRIPE0,
            bucket_policy: 1
        }
    );
    assert_eq!(
        admit_at(&gate, Some(STRIPE0), Some(&record_at(1, false))),
        Ok(())
    );
    assert_eq!(clock_reads, 0, "no time read");
    assert_eq!(
        (reads.store().snapshots(), reads.store().trips()),
        (baseline.snapshots(), baseline.trips() + 1),
        "one snapshot; the facts' round trips and the catalog entry's"
    );
    let (facts, folders, product) = block(reads.job_facts(
        None,
        &ns(A),
        tid(BUCKET),
        Some((OUT, Some(PrincipalId::from_bytes(INVOKER).unwrap()))),
    ))
    .unwrap();
    assert_eq!(facts, before);
    assert_eq!(folders, Default::default());
    assert_eq!(
        product,
        JobProduct::Allowed {
            policy_generation: STRIPE0,
            bucket_policy_generation: 1
        }
    );
    // no output asked about: exactly the facts' reads, nothing decided
    let quiet = seeded(closed.clone());
    let reads = ExecReads::new(quiet, &fx);
    let (facts, _, product) = block(reads.job_facts(None, &ns(A), tid(BUCKET), None)).unwrap();
    assert_eq!(facts, before);
    assert_eq!(product, JobProduct::NotAsked);
    assert_eq!(
        (reads.store().snapshots(), reads.store().trips()),
        (baseline.snapshots(), baseline.trips())
    );
    // a failed read is retried, never decided
    let mut down = seeded(closed);
    down.set_down(true);
    let reads = ExecReads::new(down, &fx);
    assert_eq!(
        decide(&reads, &proposal(Some(INVOKER))).0.unwrap_err(),
        PublishFailure::Retry(md::MD_AUTHORITY_UNAVAILABLE)
    );
}

/// DENY: a first folder created between a derived output's fresh read and its publication. The fresh read saw a bucket
/// that never had a folder, so no folder was decided and the publication carries `NoFolders`; the folder's create opened
/// the gate (`folders_ever`, which folder_admin sets with the folder), so the attempt's own BucketRecord read refuses it
/// retryably (`IO_PUBLISH_CONFLICT`: nothing is published on that attempt). The job's next delivery reads afresh and
/// decides with the folder read: denied, as the folder grants the invoker read only.
#[test]
fn s47_folder_derived_deny_a_first_folder_created_before_the_publication() {
    let fx = owner_only();
    let before = ExecReads::new(seeded(seed(false, None, true)), &fx);
    let gate = decide(&before, &proposal(Some(INVOKER))).0.unwrap();
    assert_eq!(
        gate,
        FolderDecisionGate::NoFolders {
            policy: STRIPE0,
            bucket_policy: 1
        }
    );
    // the attempt's own BucketRecord, after the first folder's create (its stripe as the decision read it, so only
    // the flag refuses)
    assert_eq!(
        admit_at(&gate, Some(STRIPE0), Some(&record_at(1, true))),
        Err(io::IO_PUBLISH_CONFLICT)
    );
    // the retry's fresh read decides with the folder read
    let after = ExecReads::new(folder_bucket(rights::FILE_READ_DATA), &fx);
    assert_eq!(
        decide(&after, &proposal(Some(INVOKER))).0.unwrap_err(),
        DENIED
    );
}

/// The depth a derived output is decided at is nv-stx-lb's (`pipeline::authz::depth_below`, whose own cases these
/// are): a trailing '/' is no level, and the depth counts the implicit folders between the explicit one and the key.
#[test]
fn s47_folder_derived_depth_is_the_lbs() {
    assert_eq!(depth_below(b"a/b/", 2), 0);
    assert_eq!(depth_below(b"a/b/c", 2), 1);
    assert_eq!(depth_below(b"a/x", 2), 0);
    assert_eq!(depth_below(OUT, FOLDER.len()), 1);
}

/// SEAM-14 §3.16 DENY: the invoking principal's own product rights bound a derived output, in every bucket. An Active
/// member who neither owns the bucket nor is granted `s3:PutObject` by its policy is refused for good,
/// `EXT_CAPABILITY_DENIED`, before anything is written (no commit, no marker: the store holds exactly the rows it held),
/// so the job dead-letters:
/// - in a bucket without folders (the product layer alone), with no clock read;
/// - in a folder bucket whose folder grants the invoker FILE_ADD_FILE (the same seed admits the bucket's owner), so only
///   the product layer refuses;
/// - under CP-018 with a policy that grants another principal only.
///
/// So are a principal with no membership, an event with no invoker, and a namespace that selects a provider this host
/// has not admitted (never decided owner-only).
#[test]
fn s316_product_deny_a_member_without_put_object_publishes_nothing() {
    let fx = owner_only();
    let not_owned = |folders_ever: bool| Seed {
        owner: ELSE,
        ..seed(folders_ever, Some(rights::FILE_WRITE_DATA), true)
    };
    for folders_ever in [false, true] {
        let reads = ExecReads::new(seeded(not_owned(folders_ever)), &fx);
        let before = reads.store().stored_keys();
        let (out, clock_reads) = decide(&reads, &proposal(Some(INVOKER)));
        assert_eq!(out.unwrap_err(), DENIED, "folders_ever {folders_ever}");
        assert_eq!(
            clock_reads, 0,
            "the product layer refuses before any time is read"
        );
        assert_eq!(reads.store().stored_keys(), before, "nothing written");
        for who in [Some(STRANGER), None] {
            assert_eq!(decide(&reads, &proposal(who)).0.unwrap_err(), DENIED);
        }
    }
    // the folder layer alone would admit it: the same folder bucket, owned by the invoker
    let owned = ExecReads::new(folder_bucket(rights::FILE_WRITE_DATA), &fx);
    assert!(decide(&owned, &proposal(Some(INVOKER))).0.is_ok());
    // CP-018: the bucket policy grants another member, never the invoker
    let (pfx, authz) = cp018();
    for folders_ever in [false, true] {
        let s = Seed {
            policy: (1, Some(put_grant(MEMBER))),
            ..not_owned(folders_ever)
        };
        let reads = ExecReads::new(seeded(s), &pfx);
        assert_eq!(
            decide_with(&reads, Some(&authz), &proposal(Some(INVOKER)))
                .0
                .unwrap_err(),
            DENIED
        );
        // a selected provider this host has not admitted: refused, even for the bucket's owner
        let owned = ExecReads::new(
            seeded(seed(folders_ever, Some(rights::FILE_WRITE_DATA), true)),
            &pfx,
        );
        assert_eq!(
            decide_with(&owned, None, &proposal(Some(INVOKER)))
                .0
                .unwrap_err(),
            DENIED
        );
    }
}

/// SEAM-14 §3.16 ALLOW: the bucket's owner, and a member the bucket's policy grants `s3:PutObject` on the output's
/// prefix (CP-018's evaluator, as storage admits it), each publish in a bucket without folders and in a folder bucket
/// whose folder grants the invoker FILE_ADD_FILE, each gated on the decision's stripe 0 and bucket policy generations.
#[test]
fn s316_product_allow_the_owner_and_a_policy_granted_member_publish() {
    let fx = owner_only();
    let (pfx, authz) = cp018();
    for folders_ever in [false, true] {
        let gate = |policy: u64| {
            if folders_ever {
                FolderDecisionGate::Decided {
                    policy: STRIPE0,
                    bucket_policy: policy,
                }
            } else {
                FolderDecisionGate::NoFolders {
                    policy: STRIPE0,
                    bucket_policy: policy,
                }
            }
        };
        // the owner, owner-only and under CP-018 (beside a policy that names another member: CP-018 refuses to decide
        // on a bucket with no policy document, as nv-stx-lb hands it one, empty)
        let owned = || seed(folders_ever, Some(rights::FILE_WRITE_DATA), true);
        let reads = ExecReads::new(seeded(owned()), &fx);
        assert_eq!(decide(&reads, &proposal(Some(INVOKER))).0.unwrap(), gate(1));
        let s = Seed {
            policy: (1, Some(put_grant(MEMBER))),
            ..owned()
        };
        let reads = ExecReads::new(seeded(s), &pfx);
        assert_eq!(
            decide_with(&reads, Some(&authz), &proposal(Some(INVOKER)))
                .0
                .unwrap(),
            gate(1)
        );
        // a member the policy grants, in a bucket another principal owns
        let s = Seed {
            owner: ELSE,
            policy: (7, Some(put_grant(INVOKER))),
            ..seed(folders_ever, Some(rights::FILE_WRITE_DATA), true)
        };
        let reads = ExecReads::new(seeded(s), &pfx);
        let before = reads.store().stored_keys();
        assert_eq!(
            decide_with(&reads, Some(&authz), &proposal(Some(INVOKER)))
                .0
                .unwrap(),
            gate(7)
        );
        assert_eq!(
            reads.store().stored_keys(),
            before,
            "the decision writes nothing"
        );
    }
}

/// SEAM-14 §3.16 PIN: the product decision is pinned between the fresh read and the commit. A bucket policy change
/// committed in between (its generation 7 → 8) or a namespace policy change (stripe 0 advanced) refuses the attempt
/// retryably, `IO_PUBLISH_CONFLICT`, in a bucket with or without folders, so nothing is published on it; the retry
/// decides afresh on the new policy: refused for good when it no longer grants the invoker, admitted (and pinned to 8)
/// when it still does. The PUT's in-transaction re-run pins the same pair.
#[test]
fn s316_product_pin_a_bucket_policy_change_conflicts_and_the_retry_decides_afresh() {
    let (pfx, authz) = cp018();
    for folders_ever in [false, true] {
        let at = |generation: u64, document: Vec<u8>| Seed {
            owner: ELSE,
            policy: (generation, Some(document)),
            ..seed(folders_ever, Some(rights::FILE_WRITE_DATA), true)
        };
        let reads = ExecReads::new(seeded(at(7, put_grant(INVOKER))), &pfx);
        let gate = decide_with(&reads, Some(&authz), &proposal(Some(INVOKER)))
            .0
            .unwrap();
        // the attempt reads the decision's generations: admitted
        assert_eq!(
            admit_at(&gate, Some(STRIPE0), Some(&record_at(7, folders_ever))),
            Ok(())
        );
        // the bucket's policy changed before the attempt: conflict, retried
        assert_eq!(
            admit_at(&gate, Some(STRIPE0), Some(&record_at(8, folders_ever))),
            Err(io::IO_PUBLISH_CONFLICT)
        );
        // the namespace's policy changed (every stripe advances): conflict, retried
        assert_eq!(
            admit_at(&gate, Some(STRIPE0 + 1), Some(&record_at(7, folders_ever))),
            Err(io::IO_PUBLISH_CONFLICT)
        );
        // the retry's fresh read: the new policy no longer grants the invoker
        let revoked = ExecReads::new(seeded(at(8, put_grant(MEMBER))), &pfx);
        assert_eq!(
            decide_with(&revoked, Some(&authz), &proposal(Some(INVOKER)))
                .0
                .unwrap_err(),
            DENIED
        );
        // or still does: admitted, pinned to the new generation
        let kept = ExecReads::new(seeded(at(8, put_grant(INVOKER))), &pfx);
        let regate = decide_with(&kept, Some(&authz), &proposal(Some(INVOKER)))
            .0
            .unwrap();
        assert_eq!(
            admit_at(&regate, Some(STRIPE0), Some(&record_at(8, folders_ever))),
            Ok(())
        );
        assert_eq!(
            admit_at(&regate, Some(STRIPE0), Some(&record_at(7, folders_ever))),
            Err(io::IO_PUBLISH_CONFLICT)
        );
    }
}
