//! SEAM-14 CT-AUZ-62, kind 7 `PeerFetch` (S4.32 slice S2f): the peer-fetch token minted through
//! `nv_stx_auth::capability::mint_peer_fetch` and verified with `verify_peer_fetch`, both halves. DENY: a token for
//! another namespace, node, read generation, object generation, purpose or record, a stale read generation (step 6), a renewable kind 7
//! header, malformed bindings at mint, a kind 6 token presented as kind 7, and a kind 7 token presented to `verify`,
//! `verify_replica_write`, `verify_bucket_admin` and `verify_writer_lock`. ALLOW: the fetch the token was minted for,
//! each purpose, and a subset of its records. The issuer's rules (`authority::peer_fetch`, which needs a kernel-minted
//! context) are tested in nv-stx-storage's `fetch_tests`. Lives in nv-stx-kernel because only the kernel enables the
//! minting features (SEAM-01 [mint]).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_auth::capability::{
    BucketAdminTarget, BucketBodyClaim, BucketCurrencyCheck, BucketRequestFacts, CapBodyClaim,
    CapHeader, CapOps, CurrencyCheck, FetchPurpose, HolderBinding, HolderContext, PeerFetchBinding,
    PeerFetchBodyClaim, PeerFetchCurrencyCheck, PeerFetchMintRequest, PeerFetchRequestFacts,
    Refusal, ReplicaAllocation, ReplicaWriteBinding, ReplicaWriteBodyClaim,
    ReplicaWriteCurrencyCheck, ReplicaWriteMintRequest, ReplicaWriteRequestFacts, RequestFacts,
    SeenTable, SessionCapKey, WriterLockBodyClaim, WriterLockCurrencyCheck, WriterLockRequestFacts,
    device_context_digest, mint_peer_fetch, mint_replica_write, verify, verify_bucket_admin,
    verify_peer_fetch, verify_replica_write, verify_writer_lock,
};
use nv_stx_auth::error::AuthError;
use nv_stx_types::context::{AdmissionRef, BoundGeneration, OperationCode};
use nv_stx_types::generation::{AdmissionGeneration, InstanceGeneration, PlacementGeneration};
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::{IdKind, RecordId, ScopedCapabilityId, TypedId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::scope::{BucketScope, NamespaceScope};
use nv_stx_types::topology::{InstanceRef, ServiceInstanceRef, ServiceRole};
use nv_stx_types::version::ObjectIdentity;

fn tid<K: IdKind>(n: u8) -> TypedId<K> {
    let mut b = [0u8; 16];
    b[15] = n;
    TypedId::from_bytes(b).unwrap()
}

fn scope(ns: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: tid::<_>(1),
        namespace: tid::<_>(ns),
    }
}

fn target(node: u8) -> ServiceInstanceRef {
    ServiceInstanceRef {
        node: tid::<_>(node),
        role: ServiceRole::Storage,
    }
}

fn pg(n: u64) -> PlacementGeneration {
    PlacementGeneration::new(n).unwrap()
}

fn records(ns: &[u8]) -> Vec<RecordId> {
    ns.iter().map(|n| tid::<_>(*n)).collect()
}

fn binding(purpose: FetchPurpose) -> PeerFetchBinding {
    PeerFetchBinding {
        scope: scope(2),
        target: target(5),
        read_generation: pg(7),
        generation: tid::<_>(0x70),
        purpose,
        record_ids: records(&[0x61, 0x62, 0x63]),
    }
}

fn device() -> [u8; 16] {
    device_context_digest(&tid::<_>(5), &tid::<_>(6), &[7u8; 32])
}

fn instance() -> InstanceRef {
    InstanceRef {
        id: tid::<_>(40),
        generation: InstanceGeneration::new(3).unwrap(),
    }
}

fn issuer() -> InstanceRef {
    InstanceRef {
        id: tid::<_>(41),
        generation: InstanceGeneration::new(1).unwrap(),
    }
}

fn holder() -> HolderBinding {
    HolderBinding {
        instance: instance(),
        device_context_digest: device(),
    }
}

fn key() -> SessionCapKey {
    SessionCapKey::new(77, [0x5A; 32])
}

fn admission() -> AdmissionRef {
    AdmissionRef {
        admission: tid::<_>(10),
        generation: AdmissionGeneration::new(2).unwrap(),
        service: target(5),
    }
}

fn mint(b: &PeerFetchBinding) -> Result<Vec<u8>, AuthError> {
    mint_peer_fetch(
        &PeerFetchMintRequest {
            capability_id: tid::<_>(99),
            issuer: issuer(),
            holder: holder(),
            issued_at_ms: 0,
            ttl_ms: 30_000,
            binding: b,
            admission: admission(),
        },
        &key(),
    )
}

/// The holder's current read generation (step 6); every other kind's currency passes, so only the kind refuses.
struct Holder {
    placement: u64,
}

impl PeerFetchCurrencyCheck for Holder {
    fn is_current(&self, _: &CapHeader, body: &PeerFetchBodyClaim) -> Result<bool, AuthError> {
        Ok(body.binding.read_generation.get() == self.placement)
    }
    fn is_revoked(&self, _: &ScopedCapabilityId) -> Result<bool, AuthError> {
        Ok(false)
    }
}

impl ReplicaWriteCurrencyCheck for Holder {
    fn is_current(&self, _: &CapHeader, _: &ReplicaWriteBodyClaim) -> Result<bool, AuthError> {
        Ok(true)
    }
    fn is_revoked(&self, _: &ScopedCapabilityId) -> Result<bool, AuthError> {
        Ok(false)
    }
}

impl CurrencyCheck for Holder {
    fn is_current(&self, _: &CapHeader, _: &CapBodyClaim) -> Result<bool, AuthError> {
        Ok(true)
    }
    fn is_revoked(&self, _: &ScopedCapabilityId) -> Result<bool, AuthError> {
        Ok(false)
    }
}

impl BucketCurrencyCheck for Holder {
    fn is_current(&self, _: &CapHeader, _: &BucketBodyClaim) -> Result<bool, AuthError> {
        Ok(true)
    }
    fn is_revoked(&self, _: &ScopedCapabilityId) -> Result<bool, AuthError> {
        Ok(false)
    }
}

impl WriterLockCurrencyCheck for Holder {
    fn is_current(&self, _: &CapHeader, _: &WriterLockBodyClaim) -> Result<bool, AuthError> {
        Ok(true)
    }
    fn is_revoked(&self, _: &ScopedCapabilityId) -> Result<bool, AuthError> {
        Ok(false)
    }
}

fn holder_ctx(key: &SessionCapKey) -> HolderContext<'_> {
    HolderContext {
        key,
        instance: instance(),
        device_context_digest: device(),
        now_ns: 1_000,
        trusted_now_ms: None,
    }
}

/// The fetch the holder presents.
struct Fetch {
    ns: u8,
    node: u8,
    read_generation: u64,
    generation: u8,
    purpose: FetchPurpose,
    records: Vec<u8>,
}

impl Fetch {
    fn ok(purpose: FetchPurpose) -> Self {
        Self {
            ns: 2,
            node: 5,
            read_generation: 7,
            generation: 0x70,
            purpose,
            records: vec![0x61, 0x62, 0x63],
        }
    }
}

fn check(t: &[u8], f: &Fetch, current: u64) -> Result<PeerFetchBodyClaim, Refusal> {
    let key = key();
    let mut seen = SeenTable::new(8);
    let ids = records(&f.records);
    let generation = tid::<_>(f.generation);
    verify_peer_fetch(
        t,
        &holder_ctx(&key),
        &PeerFetchRequestFacts {
            scope: &scope(f.ns),
            target: &target(f.node),
            read_generation: pg(f.read_generation),
            generation: &generation,
            purpose: f.purpose,
            record_ids: &ids,
        },
        &Holder { placement: current },
        &mut seen,
    )
    .map(|v| v.body().clone())
}

fn invalid() -> Refusal {
    Refusal {
        error: AuthError::CapabilityInvalid,
        security_event: false,
    }
}

const PURPOSES: [FetchPurpose; 3] = [
    FetchPurpose::Read,
    FetchPurpose::Reconstruct,
    FetchPurpose::Repair,
];

/// `t` with its MAC recomputed under [`key`]'s bytes after `edit` changed its header or body (HMAC-SHA256 over
/// `NXCAP1` ‖ header ‖ body, SEAM-14 §3.15): valid in every respect but the edit.
fn resign(t: &[u8], edit: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut b = t[..t.len() - 32].to_vec();
    edit(&mut b);
    let k = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &[0x5A; 32]);
    let mut mac = aws_lc_rs::hmac::Context::with_key(&k);
    mac.update(b"NXCAP1");
    mac.update(&b);
    b.extend_from_slice(mac.sign().as_ref());
    b
}

#[test]
fn ct_auz_62_peer_fetch_allow_the_fetch_it_was_minted_for_each_purpose() {
    for p in PURPOSES {
        let t = mint(&binding(p)).unwrap();
        // header: struct code, schema version, CAPABILITY_VERSION, then the kind, then the flags (not renewable)
        assert_eq!((t[5], t[6], t[7]), (7, 0, 0), "{p:?}");
        let body = check(&t, &Fetch::ok(p), 7).unwrap();
        assert_eq!(body.binding, binding(p));
        assert_eq!(body.ops, CapOps::FETCH);
        // PRESERVE: a subset of its records
        let f = Fetch {
            records: vec![0x62],
            ..Fetch::ok(p)
        };
        assert!(check(&t, &f, 7).is_ok(), "{p:?}");
    }
}

#[test]
fn ct_auz_62_peer_fetch_deny_another_namespace_node_generation_purpose_or_record() {
    let t = mint(&binding(FetchPurpose::Read)).unwrap();
    let cases: Vec<(&str, Fetch)> = vec![
        (
            "another namespace",
            Fetch {
                ns: 3,
                ..Fetch::ok(FetchPurpose::Read)
            },
        ),
        (
            "another node",
            Fetch {
                node: 6,
                ..Fetch::ok(FetchPurpose::Read)
            },
        ),
        (
            "another read generation named by the fetch",
            Fetch {
                read_generation: 8,
                ..Fetch::ok(FetchPurpose::Read)
            },
        ),
        (
            "another object generation named by the fetch",
            Fetch {
                generation: 0x71,
                ..Fetch::ok(FetchPurpose::Read)
            },
        ),
        ("Repair", Fetch::ok(FetchPurpose::Repair)),
        ("Reconstruct", Fetch::ok(FetchPurpose::Reconstruct)),
        (
            "a record the token does not name",
            Fetch {
                records: vec![0x61, 0x64],
                ..Fetch::ok(FetchPurpose::Read)
            },
        ),
        (
            "no record",
            Fetch {
                records: vec![],
                ..Fetch::ok(FetchPurpose::Read)
            },
        ),
    ];
    for (what, f) in cases {
        assert_eq!(check(&t, &f, 7).unwrap_err(), invalid(), "{what}");
    }
    // ALLOW on the same token
    assert!(check(&t, &Fetch::ok(FetchPurpose::Read), 7).is_ok());
}

#[test]
fn ct_auz_62_peer_fetch_deny_a_stale_read_generation() {
    // token and fetch name generation 7; the holder has moved to 8: step 6 refuses it as stale
    let t = mint(&binding(FetchPurpose::Read)).unwrap();
    assert_eq!(
        check(&t, &Fetch::ok(FetchPurpose::Read), 8).unwrap_err(),
        Refusal {
            error: AuthError::StaleGeneration,
            security_event: false
        }
    );
    assert!(check(&t, &Fetch::ok(FetchPurpose::Read), 7).is_ok());
}

#[test]
fn ct_auz_62_peer_fetch_deny_a_renewable_header_and_malformed_bindings() {
    // a validly MACed kind 7 token whose header claims renewable (flags bit 1) is refused at step 1
    let t = mint(&binding(FetchPurpose::Read)).unwrap();
    let renewable = resign(&t, |b| b[7] = 0b10);
    assert_eq!(
        resign(&t, |_| ()),
        t,
        "the re-signing oracle reproduces the MAC"
    );
    assert_eq!(
        check(&renewable, &Fetch::ok(FetchPurpose::Read), 7).unwrap_err(),
        invalid()
    );
    // the mint refuses an lb holder, an empty, unsorted or repeated record set and more than 128 records
    let lb = PeerFetchBinding {
        target: ServiceInstanceRef {
            node: tid::<_>(5),
            role: ServiceRole::Lb,
        },
        ..binding(FetchPurpose::Read)
    };
    let empty = PeerFetchBinding {
        record_ids: vec![],
        ..binding(FetchPurpose::Read)
    };
    let unsorted = PeerFetchBinding {
        record_ids: records(&[0x62, 0x61]),
        ..binding(FetchPurpose::Read)
    };
    let repeated = PeerFetchBinding {
        record_ids: records(&[0x61, 0x61]),
        ..binding(FetchPurpose::Read)
    };
    let many = PeerFetchBinding {
        record_ids: (1..=129u16)
            .map(|n| {
                let mut b = [0u8; 16];
                b[14..].copy_from_slice(&n.to_be_bytes());
                TypedId::from_bytes(b).unwrap()
            })
            .collect(),
        ..binding(FetchPurpose::Read)
    };
    for (what, b) in [
        ("lb holder", lb),
        ("empty", empty),
        ("unsorted", unsorted),
        ("repeated", repeated),
        ("129 records", many),
    ] {
        assert_eq!(
            mint(&b).unwrap_err(),
            AuthError::CapabilityInvalid,
            "{what}"
        );
    }
    // PRESERVE: 128 records mint and verify
    let full = PeerFetchBinding {
        record_ids: (1..=128u16)
            .map(|n| {
                let mut b = [0u8; 16];
                b[14..].copy_from_slice(&n.to_be_bytes());
                TypedId::from_bytes(b).unwrap()
            })
            .collect(),
        ..binding(FetchPurpose::Read)
    };
    assert!(mint(&full).is_ok());
}

/// DENY: a kind 6 token presented for a fetch, and a kind 7 token presented to `verify`, `verify_replica_write`,
/// `verify_bucket_admin` and `verify_writer_lock`: each refused AUZ_CAPABILITY_INVALID. ALLOW: each token at its own
/// verifier.
#[test]
fn ct_auz_62_peer_fetch_deny_kind_confusion_both_ways() {
    let fetch = mint(&binding(FetchPurpose::Read)).unwrap();
    let rw = ReplicaWriteBinding {
        scope: scope(2),
        commit_id: tid::<_>(0x30),
        allocation: ReplicaAllocation::Named(tid::<_>(0xA1)),
        target: target(5),
        placement: pg(7),
        record_ids: records(&[0x61, 0x62, 0x63]),
    };
    let stage = mint_replica_write(
        &ReplicaWriteMintRequest {
            capability_id: tid::<_>(98),
            issuer: issuer(),
            holder: holder(),
            issued_at_ms: 0,
            ttl_ms: 30_000,
            binding: &rw,
            admission: admission(),
        },
        &key(),
    )
    .unwrap();
    assert_eq!(
        check(&stage, &Fetch::ok(FetchPurpose::Read), 7).unwrap_err(),
        invalid(),
        "kind 6 for a fetch"
    );
    let key = key();
    let replica = |t: &[u8]| {
        let mut seen = SeenTable::new(8);
        let ids = records(&[0x61]);
        verify_replica_write(
            t,
            &holder_ctx(&key),
            &ReplicaWriteRequestFacts {
                scope: &scope(2),
                commit_id: &tid::<_>(0x30),
                allocation: &ReplicaAllocation::Named(tid::<_>(0xA1)),
                target: &target(5),
                placement: pg(7),
                record_ids: &ids,
            },
            &Holder { placement: 7 },
            &mut seen,
        )
        .map(|_| ())
    };
    assert_eq!(
        replica(&fetch).unwrap_err(),
        invalid(),
        "kind 7 for a stage"
    );
    assert!(replica(&stage).is_ok(), "ALLOW: kind 6 at its own verifier");
    let obj = ObjectIdentity {
        bucket: BucketScope {
            ns: scope(2),
            bucket: tid::<_>(3),
        },
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
    };
    let mut seen = SeenTable::new(8);
    let object = verify(
        &fetch,
        &holder_ctx(&key),
        &RequestFacts {
            object: &obj,
            generation: BoundGeneration::Resolved(tid::<_>(4)),
            range: ByteRange::new(0, 512).unwrap(),
            operation: OperationCode(20),
            ops: CapOps::READ,
        },
        &Holder { placement: 7 },
        &mut seen,
    );
    assert_eq!(
        object.map(|_| ()).unwrap_err(),
        invalid(),
        "kind 7 for an object read"
    );
    let mut seen = SeenTable::new(8);
    let bucket = verify_bucket_admin(
        &fetch,
        &holder_ctx(&key),
        &BucketRequestFacts {
            scope: &scope(2),
            target: &BucketAdminTarget::Create {
                name: b"b".to_vec(),
            },
            operation: OperationCode(2),
        },
        &Holder { placement: 7 },
        &mut seen,
    );
    assert_eq!(
        bucket.map(|_| ()).unwrap_err(),
        invalid(),
        "kind 7 for a bucket admin"
    );
    let mut seen = SeenTable::new(8);
    let lock = verify_writer_lock(
        &fetch,
        &holder_ctx(&key),
        &WriterLockRequestFacts {
            scope: &scope(2),
            bucket: &tid::<_>(3),
            key: b"k",
            operation: OperationCode(58),
            token_fp: None,
            expected_fencing_counter: None,
        },
        &Holder { placement: 7 },
        &mut seen,
    );
    assert_eq!(
        lock.map(|_| ()).unwrap_err(),
        invalid(),
        "kind 7 for a writer lock"
    );
    // ALLOW: kind 7 at its own verifier
    assert!(check(&fetch, &Fetch::ok(FetchPurpose::Read), 7).is_ok());
}
