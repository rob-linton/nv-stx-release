//! S4.3 PR-C slice C1 (nv-stx5's ruling R-S43C1; the XO's DENY/ALLOW list of 16 November 2026): the retirement
//! census over a read-snapshot double that pages its rows through nv-stx-metadata's own census range and page builders
//! (`directory_census_range` / `directory_census_page`, `staging_lease_range` / `staging_lease_page`) and its `0x26`
//! reads through `snapshot_range`, so the cursors, the grouped-family skip, the key checks and the `RetireCensus`
//! family gate are the product code's. Every grant is the kernel's (`mint_retire_census_grant`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use nv_stx_errors::Deadline;
use nv_stx_kernel::authority::{LiveAuthority, LiveNamespace, LocalService};
use nv_stx_kms_client::pool::{KeyDomain, KeyVersion};
use nv_stx_kms_client::provider::KeyPurpose;
use nv_stx_locks::{TimeEvidenceId, UnixMillis};
use nv_stx_metadata::authority::{
    CensusCursor, CensusPage, MdError, Record, RecordDirectoryKey, ScanKey, ScanRows, ScopePurpose,
    SnapshotRecord, StagingLeasePage, SupersedingEnvelopeKey, Versioned, directory_census_page,
    directory_census_range, snapshot_key, snapshot_range, snapshot_scope, staging_lease_page,
    staging_lease_range,
};
use nv_stx_metadata::key::{DomainClass, ScopeHeader};
use nv_stx_metadata::records::record_directory::{
    Placement, ProtectionState, RecordRepresentation, ReprTag,
};
use nv_stx_metadata::value::{ValueHeader, ValueProtection};
use nv_stx_types::context::{AdmissionRef, BucketContext, StorageFormatVersion};
use nv_stx_types::generation::{
    AdmissionGeneration, EndpointGeneration, NamespaceEpoch, PolicyGeneration, ProfileVersion,
    TimePolicyGeneration,
};
use nv_stx_types::id::{
    AdmissionId, BucketId, EndpointId, KeyAuthorityId, KeyId, NamespaceId, NamespaceProfileId,
    NodeId, SecurityDomainId, TenantId,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::profile::{NamespaceProfileRef, TrustClass};
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

use super::*;

const T: [u8; 16] = [0x61; 16];
const N: [u8; 16] = [0x81; 16];
/// The census snapshot's read timestamp.
const SNAP_TS: u64 = 0x0051_0000;
/// The qualified lower bound the caller read (Unix ms).
const NOW_MS: i64 = 1_800_000_000_000;
/// v's version.
const V: u64 = 3;
/// `aes-256-gcm` (SEAM-02 representation codes): a sealed record.
const SEALED_SUITE: u32 = 0x0202;

fn ns() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes(T).unwrap(),
        namespace: NamespaceId::from_bytes(N).unwrap(),
    }
}

fn local() -> LocalService {
    let issuer = ServiceInstanceRef {
        node: NodeId::from_bytes([0x1E; 16]).unwrap(),
        role: ServiceRole::Storage,
    };
    LocalService {
        issuer,
        admission: AdmissionRef {
            admission: AdmissionId::from_bytes([0x1F; 16]).unwrap(),
            generation: AdmissionGeneration::new(2).unwrap(),
            service: issuer,
        },
    }
}

/// The live view of this admitted storage instance and the one Active namespace `ns()`.
struct Live;

impl LiveAuthority for Live {
    fn admission(&self, service: &ServiceInstanceRef) -> Option<AdmissionRef> {
        (*service == local().issuer).then_some(local().admission)
    }
    fn namespace(&self, scope: &NamespaceScope) -> Option<LiveNamespace> {
        (*scope == ns()).then(|| LiveNamespace {
            profile: NamespaceProfileRef {
                profile_id: NamespaceProfileId::from_bytes([0x09; 16]).unwrap(),
                profile_version: ProfileVersion::new(3).unwrap(),
                trust_class: TrustClass::TrustedInfrastructure,
            },
            policy_generation: PolicyGeneration::new(5).unwrap(),
            storage_format: StorageFormatVersion(1),
            namespace_epoch: NamespaceEpoch::new(4).unwrap(),
        })
    }
    fn endpoint(&self, _: &NamespaceScope, _: EndpointId) -> Option<EndpointGeneration> {
        None
    }
    fn bucket(&self, _: &NamespaceScope, _: BucketId) -> Option<BucketContext> {
        None
    }
}

/// A kernel-minted census grant for `ns()`.
fn grant() -> RetireCensusGrant {
    nv_stx_kernel::authority::mint_retire_census_grant(
        &Live,
        &local(),
        ns(),
        Deadline::after(Instant::now(), Duration::from_secs(30)),
    )
    .unwrap()
}

fn qnow(lower_ms: i64) -> QualifiedNow {
    QualifiedNow::new(
        UnixMillis::from_millis(lower_ms),
        UnixMillis::from_millis(lower_ms.max(0) + 5),
        TimePolicyGeneration::new(1).unwrap(),
        TimeEvidenceId::new(1).unwrap(),
        NodeId::from_bytes([0x5A; 16]).unwrap(),
    )
    .unwrap()
}

/// The key `(key_id, version)` of `ns()`'s object-record domain.
fn key(key_id: u8, version: u64) -> KeyRef {
    KeyRef::new(
        KeyAuthorityId::from_bytes([0xA1; 16]).unwrap(),
        KeyDomain::new(
            ns(),
            Some(SecurityDomainId::from_bytes([0x53; 16]).unwrap()),
            KeyPurpose::ObjectRecord,
        )
        .unwrap(),
        KeyId::from_bytes([key_id; 16]).unwrap(),
        KeyVersion::new(version).unwrap(),
    )
}

/// v: key ID 0xB2 at version [`V`].
fn v() -> KeyRef {
    key(0xB2, V)
}

fn rid(record: u8) -> RecordId {
    RecordId::from_bytes([record; 16]).unwrap()
}

/// A valid directory entry of `record` in `state`, created under `key_ref` (empty: no key).
fn entry(record: u8, state: ProtectionState, key_ref: Vec<u8>) -> RecordDirectoryEntry {
    let tag = |code| Some(ReprTag { code, version: 1 });
    RecordDirectoryEntry {
        record_id: vec![record; 16],
        security_domain: vec![0x53; 16],
        representation: Some(RecordRepresentation {
            compression: tag(0x0101),
            encryption: tag(0x0201),
            chunking: tag(0x0301),
            representation_version: 1,
            checksum_code: 1,
        }),
        logical_length: 5,
        stored_length: 4096,
        placements: vec![Placement {
            node_id: vec![0x4E; 16],
            pool_id: vec![0x50; 16],
            locator: vec![0xAA; 80],
            placement_generation: 1,
            allocation_generation: 1,
            flush_profile: 1,
            qualification: 2,
            writer_epoch: 1,
        }],
        protection_state: state as i32,
        live_generation: 1,
        retiring_since_ts: matches!(state, ProtectionState::Retiring | ProtectionState::Retired)
            .then_some(7),
        key_ref,
        ..Default::default()
    }
}

/// The census's own snapshot double, over raw `(key, body)` rows.
struct CensusSnap {
    scope: MetadataScope,
    rows: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Its `census_pin_blocks` answer; `None` answers as a snapshot without the read (`ERR_FEATURE_DISABLED`).
    pin_blocks: Option<bool>,
}

impl ReadSnapshot for CensusSnap {
    fn scope(&self) -> &MetadataScope {
        &self.scope
    }
    fn snapshot_version(&self) -> core::num::NonZeroU64 {
        core::num::NonZeroU64::new(SNAP_TS).unwrap()
    }
    fn get<R: SnapshotRecord>(
        &mut self,
        k: &R::Key,
    ) -> impl Future<Output = Result<Option<Versioned<R>>, MdError>> + Send {
        let out = snapshot_key::<R>(&self.scope, k, Instant::now()).and_then(|key| {
            self.rows
                .get(&key)
                .map(|body| {
                    R::decode_body(body, R::SCHEMA_VERSION).map(|record| Versioned {
                        record,
                        revision: 1,
                    })
                })
                .transpose()
        });
        std::future::ready(out)
    }
    fn scan<R: SnapshotRecord>(
        &mut self,
        r: &ScopedRange<R>,
        limit: u32,
    ) -> impl Future<Output = Result<ScanRows<R>, MdError>> + Send
    where
        R::Key: ScanKey,
    {
        let out = snapshot_range::<R>(&self.scope, r, limit, Instant::now()).and_then(|range| {
            self.rows
                .range(range.start..range.end)
                .take(limit as usize)
                .map(|(k, body)| {
                    let record = R::decode_body(body, R::SCHEMA_VERSION)?;
                    assert!(
                        record.owns_key(k).unwrap(),
                        "harness: R9 holds for a stored row"
                    );
                    Ok((
                        R::Key::decode_under(&self.scope, k)?,
                        Versioned {
                            record,
                            revision: 1,
                        },
                    ))
                })
                .collect()
        });
        std::future::ready(out)
    }
    fn scan_directory_census(
        &mut self,
        part: CensusPart,
        after: Option<CensusCursor>,
        limit: u32,
    ) -> impl Future<Output = Result<CensusPage, MdError>> + Send {
        let out = directory_census_range(&self.scope, part, after.as_ref(), limit, Instant::now())
            .and_then(|range| {
                let pairs = self.pairs(range.start, range.end, limit);
                directory_census_page(&self.scope, part, pairs, limit, |_, body| {
                    <RecordDirectoryEntry as Record>::decode_body(
                        body,
                        <RecordDirectoryEntry as Record>::SCHEMA_VERSION,
                    )
                    .map(|record| Versioned {
                        record,
                        revision: 1,
                    })
                })
            });
        std::future::ready(out)
    }
    fn scan_staging_leases(
        &mut self,
        after: Option<CensusCursor>,
        limit: u32,
    ) -> impl Future<Output = Result<StagingLeasePage, MdError>> + Send {
        let out = staging_lease_range(&self.scope, after.as_ref(), limit, Instant::now()).and_then(
            |range| {
                let pairs = self.pairs(range.start, range.end, limit);
                staging_lease_page(&self.scope, pairs, limit, |_, _| {
                    Ok(ValueHeader {
                        domain: DomainClass::Namespace,
                        family: 0x24,
                        protection: ValueProtection::None,
                        schema_id: 0x0324,
                        schema_version: 1,
                        flags: 0,
                        owner_tenant: T,
                        owner_namespace: N,
                        record_revision: 1,
                        required_caps: Vec::new(),
                        ext: Vec::new(),
                    })
                })
            },
        );
        std::future::ready(out)
    }
    fn census_pin_blocks(&mut self) -> impl Future<Output = Result<bool, MdError>> + Send {
        std::future::ready(
            self.pin_blocks
                .ok_or_else(|| NvStxError::builder(err::ERR_FEATURE_DISABLED).build()),
        )
    }
}

impl CensusSnap {
    fn pairs(&self, start: Vec<u8>, end: Vec<u8>, limit: u32) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.rows
            .range(start..end)
            .take(limit as usize)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

/// The namespace's rows; each snapshot copies them at open (read only: the double has no write path).
#[derive(Default)]
struct Store {
    rows: BTreeMap<Vec<u8>, Vec<u8>>,
    opens: AtomicU32,
    /// Each snapshot's `census_pin_blocks` answer.
    pin_blocks: Option<bool>,
}

impl SnapshotSource for Store {
    type Snap<'a> = CensusSnap;
    fn open_snapshot<'a>(
        &'a self,
        scope: &'a MetadataScope,
    ) -> impl Future<Output = Result<CensusSnap, NvStxError>> + Send + 'a {
        self.opens.fetch_add(1, Ordering::SeqCst);
        std::future::ready(
            snapshot_scope(scope, None, Instant::now()).map(|scope| CensusSnap {
                scope,
                rows: self.rows.clone(),
                pin_blocks: self.pin_blocks,
            }),
        )
    }
}

impl Store {
    /// The scope keys are laid under: a census grant's, as the census reads them.
    fn key_scope() -> MetadataScope {
        MetadataScope::for_retire_census(grant())
    }

    fn header(family: u8) -> Vec<u8> {
        let mut k = ScopeHeader::namespace(&T, &N).unwrap().as_bytes().to_vec();
        k.push(family);
        k
    }

    fn body<R: Record>(r: &R) -> Vec<u8> {
        let mut b = Vec::new();
        r.encode_body(&mut b).unwrap();
        b
    }

    /// A plain `ns ‖ 0x22 ‖ record_id` row.
    fn plain(mut self, e: &RecordDirectoryEntry) -> Self {
        let mut k = Self::header(0x22);
        k.extend_from_slice(&e.record_id);
        self.rows.insert(k, Self::body(e));
        self
    }

    /// The grouped `0x22` row of `e` under object `key`, and (`other`) a row of another grouped family of the same
    /// object, which the census counts toward its bound and never decodes.
    fn grouped(mut self, key: &[u8], e: &RecordDirectoryEntry, other: bool) -> Self {
        let k = snapshot_key::<RecordDirectoryEntry>(
            &Self::key_scope(),
            &RecordDirectoryKey {
                bucket: BucketId::from_bytes([0x42; 16]).unwrap(),
                key: ObjectKey::from_wire_bytes(key).unwrap(),
                record: RecordId::from_bytes(<[u8; 16]>::try_from(e.record_id.as_slice()).unwrap())
                    .unwrap(),
            },
            Instant::now(),
        )
        .unwrap();
        if other {
            // the same object's ObjectVersion-family row: `… ‖ 0x11 ‖ …` in place of `… ‖ 0x22 ‖ record_id`
            let mut o = k[..k.len() - 17].to_vec();
            o.push(0x11);
            o.extend_from_slice(&[0x01; 16]);
            self.rows.insert(o, b"never decoded".to_vec());
        }
        self.rows.insert(k, Self::body(e));
        self
    }

    /// A SupersedingEnvelope `0x26` row of `record` under `to`.
    fn rewrapped(mut self, record: u8, to: &KeyRef) -> Self {
        let k = snapshot_key::<SupersedingEnvelope>(
            &Self::key_scope(),
            &SupersedingEnvelopeKey {
                record: rid(record),
                key_id: *to.key_id().as_bytes(),
                key_version: to.version().get(),
            },
            Instant::now(),
        )
        .unwrap();
        let row = SupersedingEnvelope {
            key_context: vec![0x4B; 40],
            wrapped_dek_value: vec![0x57; 48],
            key_ref: to.to_bytes().to_vec(),
            commit_ts: 9,
            at_ms: 1,
        };
        self.rows.insert(k, Self::body(&row));
        self
    }

    /// An open StagingLease `0x24` row (no body schema: opaque bytes).
    fn staging(mut self, staging: u8) -> Self {
        let mut k = Self::header(0x24);
        k.extend_from_slice(&[staging; 16]);
        self.rows.insert(k, b"opaque staging body".to_vec());
        self
    }
}

/// Pins as the namespace's oldest pin timestamp (`None`: no pin), checked against the census snapshot it is asked in.
struct Pins(Option<u64>);

impl CensusPins for Pins {
    async fn blocks<Sn: ReadSnapshot>(&self, snap: &mut Sn) -> Result<bool, NvStxError> {
        let s = snap.scope();
        assert_eq!(
            (s.tenant_id(), s.namespace_id()),
            (Some(ns().tenant), Some(ns().namespace)),
            "the pins read is the census namespace's"
        );
        assert_eq!(
            s.purpose(),
            ScopePurpose::RetireCensus,
            "in the census snapshot"
        );
        Ok(self
            .0
            .is_some_and(|pin| pin < snap.read_ts().store_version()))
    }
}

/// S4.3 C2: no acknowledged one-sync write pending (a double of the node's set).
struct NoPending;

impl PendingPublications for NoPending {
    fn pending_under(&self, _: &KeyRef) -> bool {
        false
    }
}

fn under(r: &KeyRef) -> Vec<u8> {
    r.to_bytes().to_vec()
}

async fn census(store: &Store) -> Result<RewrapCensus, NvStxError> {
    census_counts(store, grant(), &qnow(NOW_MS), &Pins(None), &NoPending, &v()).await
}

/// DENY (R-S43C1): a record of a noncurrent version still under v counts: the census reads no version row, so the
/// version's state cannot hide its records. A record of the current version under v+1 does not count.
#[tokio::test]
async fn s43c1_census_counts_a_noncurrent_versions_record_under_v() {
    let store = Store::default()
        .grouped(
            b"photos/a.jpg",
            &entry(0x11, ProtectionState::Protected, under(&v())),
            false,
        )
        .grouped(
            b"photos/a.jpg",
            &entry(0x12, ProtectionState::Protected, under(&key(0xB2, V + 1))),
            false,
        );
    let c = census(&store).await.unwrap();
    assert_eq!(c.outstanding, 1, "{c:?}");
}

/// DENY: a staged record, a withdrawn (retiring) record and a retired one under v each count.
#[tokio::test]
async fn s43c1_census_counts_staged_and_withdrawn_records_under_v() {
    let store = Store::default()
        .plain(&entry(0x21, ProtectionState::Staged, under(&v())))
        .plain(&entry(0x22, ProtectionState::Retiring, under(&v())))
        .plain(&entry(0x23, ProtectionState::Retired, under(&v())));
    assert_eq!(census(&store).await.unwrap().outstanding, 3);
}

/// DENY: a grouped-form record under v counts (the grouped range is read), and the same object's row of another
/// grouped family is skipped, not decoded.
#[tokio::test]
async fn s43c1_census_counts_a_grouped_record_under_v() {
    let store = Store::default().grouped(
        b"docs/b.txt",
        &entry(0x31, ProtectionState::Protected, under(&v())),
        true,
    );
    assert_eq!(census(&store).await.unwrap().outstanding, 1);
}

/// DENY (beside R-S43C1, `RewrapCensus.outstanding`'s definition): a record created under v-1 and rewrapped to v has
/// its current envelope under v, so it counts.
#[tokio::test]
async fn s43c1_census_counts_a_record_rewrapped_to_v() {
    let store = Store::default()
        .plain(&entry(
            0x41,
            ProtectionState::Protected,
            under(&key(0xB2, V - 1)),
        ))
        .rewrapped(0x41, &v());
    assert_eq!(census(&store).await.unwrap().outstanding, 1);
}

/// DENY: past the row bound the census is incomplete: `ERR_LIMIT_EXCEEDED`, never a census. The bound counts every
/// raw row read (the grouped range's skipped families included). ALLOW pair: one more row of bound completes it.
#[tokio::test]
async fn s43c1_census_refuses_past_the_row_bound() {
    let store = Store::default()
        .plain(&entry(0x51, ProtectionState::Protected, Vec::new()))
        .plain(&entry(0x52, ProtectionState::Protected, Vec::new()))
        .grouped(
            b"c",
            &entry(0x53, ProtectionState::Protected, Vec::new()),
            true,
        );
    // four raw rows: two plain, the grouped 0x11 and the grouped 0x22
    for bound in [1, 2, 3, 4] {
        let e = census_within(
            &store,
            grant(),
            &qnow(NOW_MS),
            &Pins(None),
            &NoPending,
            &v(),
            bound,
        )
        .await
        .unwrap_err();
        assert_eq!(e.code(), err::ERR_LIMIT_EXCEEDED, "bound {bound}");
    }
    let c = census_within(
        &store,
        grant(),
        &qnow(NOW_MS),
        &Pins(None),
        &NoPending,
        &v(),
        5,
    )
    .await
    .unwrap();
    assert_eq!(c.outstanding, 0);
}

/// DENY: a pin of the namespace older than the census snapshot refuses the census (`ERR_FAILED_PREREQUISITE`); the
/// product's pins (R-S43C1-d: the census snapshot's own `census_pin_blocks`) refuse it when the snapshot answers that a
/// pin blocks, and refuse with the snapshot's error (`ERR_FEATURE_DISABLED`) when it cannot read its pins, never "no
/// pin". ALLOW: a pin at the snapshot's own timestamp or later, or none, does not, nor does the product's pins when the
/// snapshot answers that none blocks.
#[tokio::test]
async fn s43c1_census_refuses_an_older_pin() {
    let store = Store::default().plain(&entry(0x61, ProtectionState::Protected, Vec::new()));
    let older = census_counts(
        &store,
        grant(),
        &qnow(NOW_MS),
        &Pins(Some(SNAP_TS - 1)),
        &NoPending,
        &v(),
    )
    .await
    .unwrap_err();
    assert_eq!(older.code(), err::ERR_FAILED_PREREQUISITE);
    let product = census_counts(
        &store,
        grant(),
        &qnow(NOW_MS),
        &SnapshotPins,
        &NoPending,
        &v(),
    )
    .await
    .unwrap_err();
    assert_eq!(product.code(), err::ERR_FEATURE_DISABLED);
    let blocking = Store {
        pin_blocks: Some(true),
        ..Store::default()
    }
    .plain(&entry(0x61, ProtectionState::Protected, Vec::new()));
    let e = census_counts(
        &blocking,
        grant(),
        &qnow(NOW_MS),
        &SnapshotPins,
        &NoPending,
        &v(),
    )
    .await
    .unwrap_err();
    assert_eq!(e.code(), err::ERR_FAILED_PREREQUISITE);
    let clear = Store {
        pin_blocks: Some(false),
        ..Store::default()
    }
    .plain(&entry(0x61, ProtectionState::Protected, Vec::new()));
    let c = census_counts(
        &clear,
        grant(),
        &qnow(NOW_MS),
        &SnapshotPins,
        &NoPending,
        &v(),
    )
    .await
    .unwrap();
    assert_eq!(c.snapshot_commit_ts, SNAP_TS);
    for pin in [Some(SNAP_TS), Some(SNAP_TS + 1), None] {
        let c = census_counts(&store, grant(), &qnow(NOW_MS), &Pins(pin), &NoPending, &v())
            .await
            .unwrap();
        assert_eq!(c.snapshot_commit_ts, SNAP_TS, "{pin:?}");
    }
}

/// DENY: any open StagingLease row reports `oldest_open_staging_ms = 1` (its age is unknown: older than any stop).
#[tokio::test]
async fn s43c1_census_reports_an_open_staging_lease_as_unknown_age() {
    let store = Store::default()
        .plain(&entry(0x71, ProtectionState::Protected, Vec::new()))
        .staging(0x72);
    let c = census(&store).await.unwrap();
    assert_eq!((c.outstanding, c.oldest_open_staging_ms), (0, 1));
}

/// DENY: a directory `key_ref` that is not a `KeyRef` fails the census (`MD_VALUE_MALFORMED`), never skipped; a key of
/// another namespace and a non-positive qualified time are refused before any snapshot is opened.
#[tokio::test]
async fn s43c1_census_refuses_a_malformed_row_another_namespace_and_no_time() {
    let store = Store::default().plain(&entry(0x81, ProtectionState::Protected, vec![0xFF; 96]));
    assert_eq!(
        census(&store).await.unwrap_err().code(),
        md::MD_VALUE_MALFORMED
    );
    let opened = store.opens.load(Ordering::SeqCst);
    let other = KeyRef::new(
        KeyAuthorityId::from_bytes([0xA1; 16]).unwrap(),
        KeyDomain::new(
            NamespaceScope {
                tenant: TenantId::from_bytes(T).unwrap(),
                namespace: NamespaceId::from_bytes([0x82; 16]).unwrap(),
            },
            Some(SecurityDomainId::from_bytes([0x53; 16]).unwrap()),
            KeyPurpose::ObjectRecord,
        )
        .unwrap(),
        KeyId::from_bytes([0xB2; 16]).unwrap(),
        KeyVersion::new(V).unwrap(),
    );
    let e = census_counts(
        &store,
        grant(),
        &qnow(NOW_MS),
        &Pins(None),
        &NoPending,
        &other,
    )
    .await
    .unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    for ms in [0, -1] {
        let e = census_counts(&store, grant(), &qnow(ms), &Pins(None), &NoPending, &v())
            .await
            .unwrap_err();
        assert_eq!(e.code(), lk::LK_TIME_UNQUALIFIED, "{ms}");
    }
    assert_eq!(
        store.opens.load(Ordering::SeqCst),
        opened,
        "no snapshot opened"
    );
}

/// DENY (C1 review M1): a sealed record with no `key_ref` (sealed before PR-B, or a crash-recovered one-sync PUT) and
/// no `0x26` row has an unknown key, so it is counted; one whose newest `0x26` row is v is counted; ALLOW one whose
/// newest `0x26` row is v+1 of v's key, a plain record with no key, and a sealed one rewrapped to another key.
#[tokio::test]
async fn s43c1_census_counts_a_sealed_record_with_no_key_ref() {
    let sealed = |record| {
        let mut e = entry(record, ProtectionState::Protected, Vec::new());
        e.representation.as_mut().unwrap().encryption = Some(ReprTag {
            code: SEALED_SUITE,
            version: 1,
        });
        e
    };
    let store = Store::default()
        .plain(&sealed(0xA1))
        .plain(&sealed(0xA2))
        .rewrapped(0xA2, &v())
        .plain(&sealed(0xA3))
        .rewrapped(0xA3, &key(0xB2, V + 1))
        .plain(&entry(0xA4, ProtectionState::Protected, Vec::new()))
        .plain(&sealed(0xA5))
        .rewrapped(0xA5, &key(0xC3, V));
    let c = census(&store).await.unwrap();
    assert_eq!(
        c.outstanding, 2,
        "0xA1 (unknown key) and 0xA2 (rewrapped to v)"
    );
}

/// ALLOW: no record's current envelope is under v: a record created under v whose newest `0x26` row is v+1 of the
/// same key, a record of another key under v's version number, a record with no key, and one under v+1. The census
/// is 0 at the snapshot's timestamp and the caller's qualified lower bound, with no staging open.
#[tokio::test]
async fn s43c1_census_allows_zero_when_nothing_is_under_v() {
    let store = Store::default()
        .plain(&entry(0x91, ProtectionState::Protected, under(&v())))
        .rewrapped(0x91, &key(0xB2, V + 1))
        .plain(&entry(
            0x92,
            ProtectionState::Protected,
            under(&key(0xC3, V)),
        ))
        .plain(&entry(0x93, ProtectionState::Protected, Vec::new()))
        .grouped(
            b"photos/a.jpg",
            &entry(0x94, ProtectionState::Protected, under(&key(0xB2, V + 1))),
            true,
        );
    let c = census(&store).await.unwrap();
    assert_eq!(
        c,
        RewrapCensus {
            outstanding: 0,
            snapshot_commit_ts: SNAP_TS,
            census_at_ms: u64::try_from(NOW_MS).unwrap(),
            oldest_open_staging_ms: 0,
            census_until_ms: u64::try_from(NOW_MS + 5).unwrap(),
        }
    );
    assert_eq!(store.opens.load(Ordering::SeqCst), 1, "one snapshot");
}

/// ALLOW (S4.3 C2: the publication guard and the pending one-sync blocker are in place, R-S43C1-b): a complete census
/// of zero, with no older pin (a pins double), no open staging and nothing pending, now passes the guard stage:
/// `retire_census` returns the census itself; the store's rows are unchanged (a snapshot source only, no transaction).
#[tokio::test]
async fn s43c2_retire_census_of_a_complete_zero_census_passes_the_guard_stage() {
    let store = Store::default().plain(&entry(0xA1, ProtectionState::Protected, Vec::new()));
    let before = store.rows.clone();
    let zero = census(&store).await.unwrap();
    assert_eq!((zero.outstanding, zero.oldest_open_staging_ms), (0, 0));
    const { assert!(PUBLICATION_GUARD_IN_PLACE) };
    let c = retire_census(
        &store,
        grant(),
        &qnow(NOW_MS),
        &Pins(None),
        &NoPending,
        &v(),
    )
    .await
    .unwrap();
    assert_eq!(c, zero);
    assert_eq!(store.rows, before, "nothing written");
}

fn bucket() -> BucketId {
    BucketId::from_bytes([0x42; 16]).unwrap()
}

/// DENY (R-S43C1-b): while this node's pending one-sync set (the product's, `BenchAck`) holds an answered, unpublished
/// record under v, the census is refused `ERR_FAILED_PREREQUISITE`, and so is `retire_census`; so it is for a pending
/// sealed record of v's namespace that names no key. ALLOW: once that publication finished, and for a pending record
/// under another version of the key.
#[tokio::test]
async fn s43c2_census_refuses_a_pending_answered_record_under_v() {
    use crate::exec::bench_ack::BenchAck;
    let store = Store::default().plain(&entry(0xA1, ProtectionState::Protected, Vec::new()));
    let ack = BenchAck::default();
    let refused = async |ack: &BenchAck| {
        census_counts(&store, grant(), &qnow(NOW_MS), &Pins(None), ack, &v())
            .await
            .map(|c| c.outstanding)
            .map_err(|e| e.code())
    };
    // under v
    let t = ack.admit(bucket(), b"pending").unwrap();
    ack.note_sealed_for_test(&t, ns(), vec![v().to_bytes()], false);
    assert_eq!(refused(&ack).await, Err(err::ERR_FAILED_PREREQUISITE));
    let e = retire_census(&store, grant(), &qnow(NOW_MS), &Pins(None), &ack, &v())
        .await
        .unwrap_err();
    assert_eq!(e.code(), err::ERR_FAILED_PREREQUISITE);
    // its publication finished (committed): nothing pending
    ack.finish(&t);
    assert_eq!(refused(&ack).await, Ok(0));
    // under v+1 of the same key: not under v
    let t = ack.admit(bucket(), b"pending").unwrap();
    ack.note_sealed_for_test(&t, ns(), vec![key(0xB2, V + 1).to_bytes()], false);
    assert_eq!(refused(&ack).await, Ok(0));
    ack.finish(&t);
    // a sealed record of v's namespace whose key is unknown: counted as under v
    let t = ack.admit(bucket(), b"pending").unwrap();
    ack.note_sealed_for_test(&t, ns(), Vec::new(), true);
    assert_eq!(refused(&ack).await, Err(err::ERR_FAILED_PREREQUISITE));
    ack.finish(&t);
    assert_eq!(refused(&ack).await, Ok(0));
}

/// Restart (R-S43C1-b): after a restart the start's one-sync replay has not yet settled the answered records on disk,
/// whose keys are not known, so the census is refused; once the replay published them (`mark_replayed`) and nothing
/// else is pending, it passes. (That the replay's publication is never lease-guarded and still publishes:
/// `bench_replay_tests::s43c2_a_replayed_answered_record_publishes_unguarded_after_a_restart`.)
#[tokio::test]
async fn s43c2_census_refuses_until_the_restart_replay_settled_the_answered_records() {
    let store = Store::default().plain(&entry(0xA1, ProtectionState::Protected, Vec::new()));
    // a restarted process with one-sync on: the replay has not finished
    let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
    assert!(ack.replay_pending());
    let e = census_counts(&store, grant(), &qnow(NOW_MS), &Pins(None), &*ack, &v())
        .await
        .unwrap_err();
    assert_eq!(e.code(), err::ERR_FAILED_PREREQUISITE);
    ack.mark_replayed();
    let c = retire_census(&store, grant(), &qnow(NOW_MS), &Pins(None), &*ack, &v())
        .await
        .unwrap();
    assert_eq!(c.outstanding, 0);
}
