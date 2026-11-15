//! S4.7 (SEAM-14 §3.16): a derived output's folder decision. `rights(invocation) = … ∩ principal_rights ∩
//! current_object_acl ∩ destination_grants ∩ …` for the invoking principal (the source version's `owner_principal`).
//!
//! These tests drive `DerivedSink::publish`'s own pre-write stage, `derived::fresh_read` (the fresh read, the
//! FILE_ADD_FILE decision and the publication gate it hands on), over CP-019's real read code (`read_job_facts`, which
//! runs `ReadPolicyState`'s `read_folders`) on real encoded records in a `MemPolicyStore`, and CP-018's real
//! `windows_decide`. `DerivedSink` itself cannot be built in a unit test: it is concrete over a `TikvAuthority`, whose
//! client connects to a live PD (bench_replay_tests/metering.rs, `host_wiring_*`). `publish` calls `fresh_read` before
//! its pool is first touched, so a refusal here writes nothing; a `Refused` answer dead-letters the job
//! (committed_feed's `deny_a_refused_output_dead_letters_its_job`).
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
use nv_stx_cp_019_tikv_metadata::lb_adapter::exec_reads::read_exec_facts;
use nv_stx_cp_019_tikv_metadata::record_value::encode_owned;
use nv_stx_cp_019_tikv_metadata::test_doubles::{LbAdapterFixture, MemPolicyStore};
use nv_stx_errors::{auz, ext, io, md};
use nv_stx_extension_api::publication::{
    DerivedOutput, DerivedOutputProposal, JobFence, PublishFailure,
};
use nv_stx_metadata::authority::{
    BucketRecordKey, FolderSecurityKey, IdentityMappingKey, NamespaceKey as _,
    SecurityDescriptorKey, SidLookupKey,
};
use nv_stx_metadata::records::folder_security::{FolderSecurity, SecurityDescriptorBody};
use nv_stx_metadata::records::identity_mapping::{
    IdentityMapping, SidLookup, SidState, SubjectKind,
};
use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState};
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_object_io::pipeline::publication::{GateFacts, PublishGate as _};
use nv_stx_types::id::{DescriptorId, PrincipalId};

use super::bed_view::{block, bucket_record, fixture, store};
use super::{A, BUCKET, ns, tid};
use crate::exec::bed_authority::ExecReads;
use crate::exec::derived::{FolderDecisionGate, TimeWindow, depth_below, fresh_read};

/// The output's key: one implicit folder (`photos/`) below the explicit folder [`FOLDER`].
const OUT: &[u8] = b".nvstx-derived/photos/a.jpg.txt";
const FOLDER: &[u8] = b".nvstx-derived/";
/// The principal whose PUT committed the source version (its `owner_principal`).
const INVOKER: [u8; 16] = [0x0C; 16];
const DESCRIPTOR: u8 = 0x5A;
/// The trusted-time window every decision here is taken at (inside the mapping's validity, from 1,000 ms on).
const T: TimeWindow = TimeWindow {
    lower_ms: 1_794_510_900_000,
    upper_ms: 1_794_510_900_250,
};

type Reads<'a> = ExecReads<MemPolicyStore, &'a LbAdapterFixture>;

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

/// What the store holds beyond `bed_view::store`'s namespace and bucket.
#[derive(Clone, Copy)]
struct Seed {
    /// The bucket's BucketRecord says it has had a folder.
    folders_ever: bool,
    /// The explicit folder at [`FOLDER`] with a descriptor granting this mask (`None`: no folder row).
    folder: Option<u32>,
    /// The invoker's IdentityMapping and Active SidLookup rows (RID 1001).
    mapping: bool,
}

fn seeded(s: Seed) -> MemPolicyStore {
    let mut m = store(BucketState::Active);
    let bucket_key = BucketRecordKey {
        bucket: tid(BUCKET),
    }
    .encode_in(&ns(A))
    .unwrap();
    put(
        &mut m,
        bucket_key,
        &BucketRecord {
            folders_ever: s.folders_ever,
            ..bucket_record(BucketState::Active)
        },
    );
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

/// A folder bucket whose folder grants `mask`, with the invoker mapped.
fn folder_bucket(mask: u32) -> MemPolicyStore {
    seeded(Seed {
        folders_ever: true,
        folder: Some(mask),
        mapping: true,
    })
}

fn proposal(invoker: Option<[u8; 16]>) -> DerivedOutputProposal {
    DerivedOutputProposal {
        bucket: tid(BUCKET),
        source_key: b"photos/a.jpg".to_vec(),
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
    }
}

/// `fresh_read` of `p` at qualified time [`T`]: the publication gate it hands on, or its
/// refusal; and how many times it read the clock.
fn decide(
    reads: &Reads<'_>,
    p: &DerivedOutputProposal,
) -> (Result<FolderDecisionGate, PublishFailure>, usize) {
    let clock_reads = AtomicUsize::new(0);
    let time = || {
        clock_reads.fetch_add(1, Ordering::SeqCst);
        Some(T)
    };
    let out = block(fresh_read(reads, &ns(A), p, &time)).map(|(_, gate)| gate);
    (out, clock_reads.load(Ordering::SeqCst))
}

const DENIED: PublishFailure = PublishFailure::Refused(ext::EXT_CAPABILITY_DENIED);

/// DENY: the invoking principal has no FILE_ADD_FILE on the output's parent container (the folder grants it read
/// only): the output is refused for good, `EXT_CAPABILITY_DENIED`, before anything is written (the store holds exactly
/// the rows it held), so nothing is visible and the job dead-letters. The same with a grant that does not reach a
/// container (object-inheritable only).
#[test]
fn s47_folder_derived_deny_without_file_add_file_publishes_nothing() {
    let fx = fixture();
    let reads = Reads::new(folder_bucket(rights::FILE_READ_DATA), &fx);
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
    let reads = Reads::new(m, &fx);
    assert_eq!(
        decide(&reads, &proposal(Some(INVOKER))).0.unwrap_err(),
        DENIED
    );
}

/// ALLOW: with FILE_ADD_FILE granted container-inheritably to the invoker's mapping, the output is admitted, at the
/// sampler's qualified time, and the publication is handed a gate pinned to the NsPolicy stripe 0 generation the
/// decision read (4): it admits an attempt that reads 4 and refuses one that reads a later generation (a folder change
/// committed in between) retryably, `IO_PUBLISH_CONFLICT`, as it does an absent stripe. Unqualified time is retried
/// (`AUZ_TIME_UNTRUSTED`), never decided. A folder bucket whose key has no Present ancestor is admitted, still gated.
#[test]
fn s47_folder_derived_allow_with_file_add_file_publishes() {
    let fx = fixture();
    let reads = Reads::new(folder_bucket(rights::FILE_WRITE_DATA), &fx);
    let (out, clock_reads) = decide(&reads, &proposal(Some(INVOKER)));
    let gate = out.unwrap();
    assert_eq!(clock_reads, 1, "trusted time read once, for the folder");
    assert_eq!(gate, FolderDecisionGate::Decided { policy: 4 });
    assert!(gate.reads_policy_stripe());
    let at = |g: u64| {
        let stripe = PolicyStripe {
            policy_generation: g,
        };
        gate.admit(&GateFacts {
            bucket: None,
            policy_stripe0: Some(&stripe),
        })
        .map_err(|e| e.code())
    };
    assert_eq!(at(4), Ok(()));
    assert_eq!(at(5), Err(io::IO_PUBLISH_CONFLICT));
    assert_eq!(
        gate.admit(&GateFacts {
            bucket: None,
            policy_stripe0: None,
        })
        .map_err(|e| e.code()),
        Err(io::IO_PUBLISH_CONFLICT)
    );
    // unqualified time: retried, never decided
    let none = || -> Option<TimeWindow> { None };
    let r = block(fresh_read(&reads, &ns(A), &proposal(Some(INVOKER)), &none));
    assert_eq!(
        r.map(|_| ()).unwrap_err(),
        PublishFailure::Retry(auz::AUZ_TIME_UNTRUSTED)
    );
    // a folder bucket with no Present ancestor of the key: admitted, still gated, no clock read
    let reads = Reads::new(
        seeded(Seed {
            folders_ever: true,
            folder: None,
            mapping: false,
        }),
        &fx,
    );
    let (out, clock_reads) = decide(&reads, &proposal(Some(INVOKER)));
    assert_eq!(out.unwrap(), FolderDecisionGate::Decided { policy: 4 });
    assert_eq!(clock_reads, 0);
}

/// DENY: in a folder bucket, an invoking principal with no IdentityMapping row (no SID) is refused, even where the
/// folder grants FILE_ADD_FILE to the SID another principal maps to; as is an event whose source version named no
/// principal (no invoker), and a mapping whose SID row names another subject.
#[test]
fn s47_folder_derived_deny_with_no_sid_mapping() {
    let fx = fixture();
    let unmapped = Reads::new(
        seeded(Seed {
            folders_ever: true,
            folder: Some(rights::FILE_WRITE_DATA),
            mapping: false,
        }),
        &fx,
    );
    let before = unmapped.store().stored_keys();
    assert_eq!(
        decide(&unmapped, &proposal(Some(INVOKER))).0.unwrap_err(),
        DENIED
    );
    assert_eq!(unmapped.store().stored_keys(), before, "nothing written");
    // another principal than the mapped one: its own (absent) mapping is read, never the mapped SID's
    let mapped = Reads::new(folder_bucket(rights::FILE_WRITE_DATA), &fx);
    assert_eq!(
        decide(&mapped, &proposal(Some([0x0D; 16]))).0.unwrap_err(),
        DENIED
    );
    // no invoker at all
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
            subject_id: vec![0x0D; 16],
            mapping_generation: 1,
            state: SidState::Active as u32,
        },
    );
    let other = Reads::new(m, &fx);
    assert_eq!(
        decide(&other, &proposal(Some(INVOKER))).0.unwrap_err(),
        DENIED
    );
}

/// PRESERVE: a bucket that never had a folder publishes as before: admitted with no clock read, in exactly the
/// snapshots and round trips the fresh read took before S4.7 (`read_exec_facts`, an identical store), even with a folder
/// row present that a read would find (the gate is the flag) and with no invoker; and its facts are those. Its gate,
/// `NoFolders`, reads no stripe (object-io's `s47_folder_derived_a_bucket_gate_adds_no_read_and_refuses_a_first_folder`
/// proves the publication then reads exactly what an ungated one does) and admits the unchanged bucket.
#[test]
fn s47_folder_derived_preserve_a_bucket_without_folders_reads_as_before() {
    let fx = fixture();
    let closed = Seed {
        folders_ever: false,
        folder: Some(rights::FILE_READ_DATA),
        mapping: false,
    };
    let baseline = seeded(closed);
    let before = block(read_exec_facts(&baseline, &&fx, &ns(A), Some(tid(BUCKET)))).unwrap();
    for invoker in [Some(INVOKER), None] {
        let reads = Reads::new(seeded(closed), &fx);
        let (out, clock_reads) = decide(&reads, &proposal(invoker));
        let gate = out.unwrap();
        assert_eq!(gate, FolderDecisionGate::NoFolders);
        assert!(
            !gate.reads_policy_stripe(),
            "no read added to the publication"
        );
        let unchanged = bucket_record(BucketState::Active);
        assert_eq!(
            gate.admit(&GateFacts {
                bucket: Some(&unchanged),
                policy_stripe0: None,
            })
            .map_err(|e| e.code()),
            Ok(())
        );
        assert_eq!(clock_reads, 0, "no time read");
        assert_eq!(
            (reads.store().snapshots(), reads.store().trips()),
            (baseline.snapshots(), baseline.trips()),
            "the same snapshots and round trips as before S4.7"
        );
        let (facts, folders) = block(reads.job_facts(
            &ns(A),
            tid(BUCKET),
            Some((OUT, invoker.map(|p| PrincipalId::from_bytes(p).unwrap()))),
        ))
        .unwrap();
        assert_eq!(facts, before);
        assert_eq!(folders, Default::default());
    }
    // a failed read is retried, never decided
    let mut down = seeded(closed);
    down.set_down(true);
    let reads = Reads::new(down, &fx);
    assert_eq!(
        decide(&reads, &proposal(Some(INVOKER))).0.unwrap_err(),
        PublishFailure::Retry(md::MD_AUTHORITY_UNAVAILABLE)
    );
}

/// DENY: a first folder created between a derived output's fresh read and its publication. The fresh read saw a bucket
/// that never had a folder, so nothing was decided and the publication carries `NoFolders`; the folder's create opened
/// the gate (`folders_ever`, which folder_admin sets with the folder), so the attempt's own BucketRecord read refuses it
/// retryably (`IO_PUBLISH_CONFLICT`: nothing is published on that attempt). The job's next delivery reads afresh and
/// decides with the folder read: denied, as the folder grants the invoker read only.
#[test]
fn s47_folder_derived_deny_a_first_folder_created_before_the_publication() {
    let fx = fixture();
    let before = Reads::new(
        seeded(Seed {
            folders_ever: false,
            folder: None,
            mapping: true,
        }),
        &fx,
    );
    let gate = decide(&before, &proposal(Some(INVOKER))).0.unwrap();
    assert_eq!(gate, FolderDecisionGate::NoFolders);
    // the attempt's own BucketRecord, after the first folder's create
    let opened = BucketRecord {
        folders_ever: true,
        ..bucket_record(BucketState::Active)
    };
    assert_eq!(
        gate.admit(&GateFacts {
            bucket: Some(&opened),
            policy_stripe0: None,
        })
        .map_err(|e| e.code()),
        Err(io::IO_PUBLISH_CONFLICT)
    );
    // the retry's fresh read decides with the folder read
    let after = Reads::new(folder_bucket(rights::FILE_READ_DATA), &fx);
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
