//! S4.32 S6r: the lost-rows census over a read-snapshot double that pages its rows through nv-stx-metadata's own census
//! range and page builders (`directory_census_range` / `directory_census_page`) and point-reads the StripeDescriptor
//! through `snapshot_key`, so the cursors, the key layout and the `ProtectionCensus` family gate are the product
//! code's. Every grant is the kernel's (`mint_protection_census_grant`); every descriptor is SEAM-04's encoder's.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::atomic::AtomicU32;

use nv_stx_errors::NvStxError;
use nv_stx_format::stripe::{
    CODING_MATRIX_VERSION_1, CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, STRIPE_AUTH_TAG_LEN,
    StripeAuthKey, StripeDescriptorV1, StripeFragment, StripeMember, encode_stripe_descriptor,
    encode_stripe_descriptor_v2,
};
use nv_stx_kernel::authority::{LiveAuthority, LiveNamespace, LocalService};
use nv_stx_metadata::authority::{
    CensusCursor, CensusPage, MdError, Record, RecordDirectoryKey, ScanKey, ScanRows, ScopedRange,
    SnapshotRecord, Versioned, directory_census_page, directory_census_range, snapshot_key,
    snapshot_range, snapshot_scope,
};
use nv_stx_metadata::key::ScopeHeader;
use nv_stx_metadata::records::cluster_membership::Member;
use nv_stx_metadata::records::record_directory::{
    Placement, RecordRepresentation, ReprTag, StripeRef,
};
use nv_stx_types::context::{AdmissionRef, BucketContext, StorageFormatVersion};
use nv_stx_types::generation::{
    AdmissionGeneration, EndpointGeneration, NamespaceEpoch, PolicyGeneration, ProfileVersion,
};
use nv_stx_types::id::{
    AdmissionId, BucketId, EndpointId, NamespaceId, NamespaceProfileId, RecordId, TenantId,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::profile::{NamespaceProfileRef, TrustClass};
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

use super::*;
use crate::exec::outbox_scan::LiveFuture;

const T: [u8; 16] = [0x61; 16];
const N: [u8; 16] = [0x81; 16];
const SNAP_TS: u64 = 0x0062_0000;
/// A live node and a dead one.
const LIVE: u8 = 0x10;
const DEAD: u8 = 0x20;
/// The stripe of the EC cases: k = 2 data members (0, 1), m = 1 parity member (2).
const STRIPE: [u8; 16] = [0x5E; 16];
const MINUTE: Duration = Duration::from_secs(60);

fn ns() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes(T).unwrap(),
        namespace: NamespaceId::from_bytes(N).unwrap(),
    }
}

fn local() -> LocalService {
    let issuer = ServiceInstanceRef {
        node: NodeId::from_bytes([LIVE; 16]).unwrap(),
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

/// The census's grant port over [`Live`].
struct Grants;

impl GrantLive for Grants {
    fn local(&self) -> LocalService {
        local()
    }
    fn live(&self, _: NamespaceScope) -> LiveFuture<'_> {
        Box::pin(std::future::ready(Ok(
            Box::new(Live) as Box<dyn LiveAuthority + Send>
        )))
    }
}

fn grant_until(d: Duration) -> ProtectionCensusGrant {
    nv_stx_kernel::authority::mint_protection_census_grant(
        &Live,
        &local(),
        ns(),
        Deadline::after(Instant::now(), d),
    )
    .unwrap()
}

fn grant() -> ProtectionCensusGrant {
    grant_until(Duration::from_secs(30))
}

/// A valid directory entry of `record` in `state`, one placement per node of `nodes`, member `stripe` if any.
fn entry(
    record: u8,
    state: ProtectionState,
    nodes: &[u8],
    stripe: Option<u32>,
) -> RecordDirectoryEntry {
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
        placements: nodes
            .iter()
            .map(|n| Placement {
                node_id: vec![*n; 16],
                pool_id: vec![0x50; 16],
                locator: vec![0xAA; 80],
                placement_generation: 1,
                allocation_generation: 1,
                flush_profile: 1,
                qualification: 2,
                writer_epoch: 1,
            })
            .collect(),
        protection_state: state as i32,
        live_generation: 1,
        retiring_since_ts: matches!(state, ProtectionState::Retiring | ProtectionState::Retired)
            .then_some(7),
        stripe: stripe.map(|member_index| StripeRef {
            stripe_id: STRIPE.to_vec(),
            member_index,
            member_count: 0,
        }),
        ..Default::default()
    }
}

/// The record ID of member `i` of [`STRIPE`].
fn member(i: u8) -> u8 {
    0xA0 + i
}

/// [`STRIPE`]'s descriptor, k = 2, m = 1, as SEAM-04's encoder writes it.
fn descriptor() -> Vec<u8> {
    descriptor_of(STRIPE)
}

/// A k = 2, m = 1 descriptor of `stripe_id` over [`STRIPE`]'s member records.
fn descriptor_of(stripe_id: [u8; 16]) -> Vec<u8> {
    encode_stripe_descriptor(&shape(stripe_id)).unwrap()
}

/// (P9c) The same stripe sealed: a v2 descriptor (an encrypted security domain's), its tag from a stand-in MAC.
fn descriptor_v2_of(stripe_id: [u8; 16]) -> Vec<u8> {
    let key = StripeAuthKey {
        key_id: [0x4B; 16],
        key_version: 1,
    };
    encode_stripe_descriptor_v2(&shape(stripe_id), key, |_| {
        Ok::<_, ()>([0x7A; STRIPE_AUTH_TAG_LEN])
    })
    .unwrap()
    .unwrap()
}

/// The k = 2, m = 1 shape of `stripe_id` over [`STRIPE`]'s member records.
fn shape(stripe_id: [u8; 16]) -> StripeDescriptorV1 {
    const F: u64 = 4096;
    StripeDescriptorV1 {
        k: 2,
        m: 1,
        coding_scheme: CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL,
        coding_matrix_version: CODING_MATRIX_VERSION_1,
        stripe_id,
        tenant_id: T,
        namespace_id: N,
        security_domain_id: [0x53; 16],
        stripe_generation: 1,
        topology_generation: 1,
        stripe_data_length: 2 * F,
        fragment_length: F,
        members: (0..3u8)
            .map(|i| StripeMember {
                record_id: [member(i); 16],
                group_offset: u64::from(i) * F,
                span: 4096,
            })
            .collect(),
        fragments: (0..3u8)
            .map(|i| StripeFragment {
                fragment_index: i,
                fragment_crc32c: 7,
            })
            .collect(),
        group_sha256: [0x33; 32],
    }
}

/// The census's own snapshot double, over raw `(key, body)` rows.
struct Snap {
    scope: MetadataScope,
    rows: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Every census page fails with this code.
    fail_pages: Option<ErrorCode>,
    /// Descriptor point gets this snapshot served.
    descriptor_gets: Arc<AtomicU32>,
}

impl ReadSnapshot for Snap {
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
        if R::FAMILY == 0x25 {
            self.descriptor_gets.fetch_add(1, Ordering::SeqCst);
        }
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
                    Ok((
                        R::Key::decode_under(&self.scope, k)?,
                        Versioned {
                            record: R::decode_body(body, R::SCHEMA_VERSION)?,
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
        if let Some(code) = self.fail_pages {
            return std::future::ready(Err(NvStxError::builder(code).build()));
        }
        let out = directory_census_range(&self.scope, part, after.as_ref(), limit, Instant::now())
            .and_then(|range| {
                let pairs: Vec<(Vec<u8>, Vec<u8>)> = self
                    .rows
                    .range(range.start..range.end)
                    .take(limit as usize)
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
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
}

/// The namespace's rows; each snapshot copies them at open.
#[derive(Default)]
struct Store {
    rows: BTreeMap<Vec<u8>, Vec<u8>>,
    fail_pages: Option<ErrorCode>,
    descriptor_gets: Arc<AtomicU32>,
}

impl SnapshotSource for Store {
    type Snap<'a> = Snap;
    fn open_snapshot<'a>(
        &'a self,
        scope: &'a MetadataScope,
    ) -> impl Future<Output = Result<Snap, NvStxError>> + Send + 'a {
        assert_eq!(
            scope.purpose(),
            nv_stx_metadata::authority::ScopePurpose::ProtectionCensus
        );
        std::future::ready(
            snapshot_scope(scope, None, Instant::now()).map(|scope| Snap {
                scope,
                rows: self.rows.clone(),
                fail_pages: self.fail_pages,
                descriptor_gets: Arc::clone(&self.descriptor_gets),
            }),
        )
    }
}

impl Store {
    fn key_scope() -> MetadataScope {
        MetadataScope::for_protection_census(grant())
    }

    fn body<R: Record>(r: &R) -> Vec<u8> {
        let mut b = Vec::new();
        r.encode_body(&mut b).unwrap();
        b
    }

    /// A plain `ns ‖ 0x22 ‖ record_id` row.
    fn plain(mut self, e: &RecordDirectoryEntry) -> Self {
        let mut k = ScopeHeader::namespace(&T, &N).unwrap().as_bytes().to_vec();
        k.push(0x22);
        k.extend_from_slice(&e.record_id);
        self.rows.insert(k, Self::body(e));
        self
    }

    /// The grouped `0x22` row of `e` under object `key`.
    fn grouped(mut self, key: &[u8], e: &RecordDirectoryEntry) -> Self {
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
        self.rows.insert(k, Self::body(e));
        self
    }

    /// [`STRIPE`]'s StripeDescriptor `0x25` row holding `bytes`.
    fn stripe_row(mut self, bytes: Vec<u8>) -> Self {
        let k = snapshot_key::<StripeDescriptorBody>(
            &Self::key_scope(),
            &StripeDescriptorKey {
                stripe: EcGroupId::from_bytes(STRIPE).unwrap(),
            },
            Instant::now(),
        )
        .unwrap();
        self.rows
            .insert(k, Self::body(&StripeDescriptorBody::new(bytes).unwrap()));
        self
    }

    /// [`STRIPE`]'s three member rows, member `i` held by `holders[i]`.
    fn stripe_members(self, holders: [u8; 3]) -> Self {
        holders.into_iter().zip(0u8..).fold(self, |s, (node, i)| {
            s.plain(&entry(
                member(i),
                ProtectionState::Protected,
                &[node],
                Some(u32::from(i)),
            ))
        })
    }
}

/// [`LIVE`] live; [`DEAD`] and `0x21` judged dead (M2: a holder neither live nor dead is unknown).
fn live() -> View {
    View {
        members: BTreeSet::from([[LIVE; 16], [DEAD; 16]]),
        live: BTreeSet::from([[LIVE; 16]]),
        dead: BTreeSet::from([[DEAD; 16], [0x21; 16]]),
    }
}

async fn count(store: &Store) -> Count {
    match census_namespace(store, grant(), &live(), CENSUS_MAX_ROWS).await {
        Census::Count(c) => c,
        Census::NoData(code) => panic!("no census: {code}"),
    }
}

/// (a) DENY: a Protected row and an UnderProtected row whose every placement is on a node that is not live are LOST,
/// never under-protected or safe; a Staged and a Retiring row with no live holder are not counted at all.
#[tokio::test]
async fn s432_s6r_a_row_with_no_live_holder_is_lost() {
    let store = Store::default()
        .plain(&entry(0x11, ProtectionState::Protected, &[DEAD], None))
        .plain(&entry(
            0x12,
            ProtectionState::UnderProtected,
            &[DEAD, 0x21],
            None,
        ))
        .plain(&entry(0x13, ProtectionState::Staged, &[DEAD], None))
        .plain(&entry(0x14, ProtectionState::Retiring, &[DEAD], None));
    let c = count(&store).await;
    assert_eq!((c.lost, c.unknown, c.safe), (2, 0, 0), "{c:?}");
    assert_eq!(c.scanned, 4);
    assert_eq!(c.snapshot_ts, SNAP_TS);
}

/// (b) ALLOW: a row with at least one live holder is safe, in the plain and the grouped form alike.
#[tokio::test]
async fn s432_s6r_a_row_with_a_live_holder_is_not_lost() {
    let store = Store::default()
        .plain(&entry(
            0x21,
            ProtectionState::Protected,
            &[DEAD, LIVE],
            None,
        ))
        .plain(&entry(0x22, ProtectionState::UnderProtected, &[LIVE], None))
        .grouped(
            b"photos/a.jpg",
            &entry(0x23, ProtectionState::Protected, &[LIVE], None),
        );
    let c = count(&store).await;
    assert_eq!((c.lost, c.unknown, c.safe), (0, 0, 3), "{c:?}");
}

/// (c) DENY: a stripe with more dead members than m (data member 0 and parity member 2 of k = 2, m = 1) loses its
/// dead data row; its dead parity row is in none of the three, and its live member is safe. The descriptor is read
/// once.
#[tokio::test]
async fn s432_s6r_ec_stripe_beyond_m_loses_its_dead_data_rows_only() {
    let store = Store::default()
        .stripe_members([DEAD, LIVE, DEAD])
        .stripe_row(descriptor());
    let c = count(&store).await;
    assert_eq!((c.lost, c.unknown, c.safe), (1, 0, 1), "{c:?}");
    assert_eq!(store.descriptor_gets.load(Ordering::SeqCst), 1);
}

/// (c) ALLOW: a stripe with at most m dead members is rebuildable, so its dead rows are safe, data or parity.
#[tokio::test]
async fn s432_s6r_ec_stripe_within_m_is_safe() {
    for holders in [[DEAD, LIVE, LIVE], [LIVE, LIVE, DEAD]] {
        let store = Store::default()
            .stripe_members(holders)
            .stripe_row(descriptor());
        let c = count(&store).await;
        assert_eq!((c.lost, c.unknown, c.safe), (0, 0, 3), "{holders:?}: {c:?}");
    }
}

/// (c) DENY: with no descriptor, a descriptor that does not decode, or one that names another stripe, the stripe's
/// dead rows are UNKNOWN, never lost and never safe.
#[tokio::test]
async fn s432_s6r_ec_stripe_without_a_readable_descriptor_is_unknown() {
    // a valid descriptor of another stripe, stored under this stripe's key
    let other = descriptor_of([0x5F; 16]);
    let mut torn = descriptor();
    let last = torn.len() - 1;
    torn[last] ^= 0xFF;
    for store in [
        Store::default().stripe_members([DEAD, LIVE, DEAD]),
        Store::default()
            .stripe_members([DEAD, LIVE, DEAD])
            .stripe_row(torn),
        Store::default()
            .stripe_members([DEAD, LIVE, DEAD])
            .stripe_row(other),
    ] {
        let c = count(&store).await;
        assert_eq!((c.lost, c.unknown, c.safe), (0, 2, 1), "{c:?}");
    }
}

/// (P9c, nv-stx-6e) A sealed stripe's v2 descriptor decodes (tag deliberately unchecked) and its dead data row is
/// counted LOST, not UNKNOWN. DENY: the same v2 descriptor with one byte flipped (its CRC fails) and a v2 descriptor of
/// another stripe under this stripe's key are UNKNOWN, never lost or safe.
#[tokio::test]
async fn s432_s6r_a_sealed_v2_descriptor_counts_and_a_bad_one_is_unknown() {
    let v2 = descriptor_v2_of(STRIPE);
    let store = Store::default()
        .stripe_members([DEAD, LIVE, DEAD])
        .stripe_row(v2.clone());
    let c = count(&store).await;
    assert_eq!((c.lost, c.unknown, c.safe), (1, 0, 1), "v2: {c:?}");
    let mut flipped = v2;
    flipped[40] ^= 0x01;
    for bad in [flipped, descriptor_v2_of([0x5F; 16])] {
        let store = Store::default()
            .stripe_members([DEAD, LIVE, DEAD])
            .stripe_row(bad);
        let c = count(&store).await;
        assert_eq!((c.lost, c.unknown, c.safe), (0, 2, 1), "{c:?}");
    }
}

/// (c) The rule itself: past m, only data indices are lost; an index outside k + m is unknown.
#[test]
fn s432_s6r_rebuild_counts_dead_data_members_past_m_only() {
    assert_eq!(rebuild(4, 2, &[0, 5], &[]), Rebuild::Safe);
    assert_eq!(
        rebuild(4, 2, &[0, 1, 4], &[]),
        Rebuild::Lost {
            lost: 2,
            unknown: 0
        }
    );
    assert_eq!(
        rebuild(4, 2, &[4, 5, 3], &[]),
        Rebuild::Lost {
            lost: 1,
            unknown: 0
        }
    );
    assert_eq!(rebuild(4, 2, &[0, 6], &[]), Rebuild::Unknown(2));
}

fn counted(lost: u64, unknown: u64) -> Census {
    Census::Count(Count {
        lost,
        unknown,
        safe: 9,
        scanned: 12,
        snapshot_ts: SNAP_TS,
    })
}

fn errors(events: &[Event]) -> usize {
    events.iter().filter(|e| e.level() == Level::Error).count()
}

/// (d) One ERROR per transition: raised once, nothing while the count stays above 0 (whatever its value), cleared
/// once, nothing while it stays 0. An unknown count is a WARN on change only.
#[test]
fn s432_s6r_one_error_per_transition() {
    let mut t = Transitions::default();
    let first = t.note(ns(), &counted(2, 0));
    assert!(matches!(first.as_slice(), [Event::Raised(n, c)] if *n == ns() && c.lost == 2));
    assert!(t.any_lost());
    assert!(t.note(ns(), &counted(2, 0)).is_empty());
    assert!(t.note(ns(), &counted(5, 0)).is_empty());
    let cleared = t.note(ns(), &counted(0, 0));
    assert!(matches!(cleared.as_slice(), [Event::Cleared(..)]));
    assert_eq!(errors(&cleared), 1);
    assert!(!t.any_lost());
    assert!(t.note(ns(), &counted(0, 0)).is_empty());
    // a first count of 0 raises nothing
    let mut fresh = Transitions::default();
    assert!(fresh.note(ns(), &counted(0, 0)).is_empty());
    // unknown: a WARN when it changes and is above 0, an INFO when it returns to 0, nothing unchanged
    let u = t.note(ns(), &counted(0, 3));
    assert_eq!(
        u.iter().map(Event::level).collect::<Vec<_>>(),
        [Level::Warn]
    );
    assert!(t.note(ns(), &counted(0, 3)).is_empty());
    let u = t.note(ns(), &counted(0, 0));
    assert_eq!(
        u.iter().map(Event::level).collect::<Vec<_>>(),
        [Level::Info]
    );
}

fn node(b: u8) -> [u8; 16] {
    [b; 16]
}

fn set(nodes: &[u8]) -> BTreeSet<[u8; 16]> {
    nodes.iter().map(|b| node(*b)).collect()
}

fn census(own: u8) -> LostRows {
    LostRows::new(node(own), MINUTE * 10, Arc::new(AtomicBool::new(false)))
}

/// (e) Only the lowest live NodeId counts. DENY: a live node above another live node never runs, however long a member
/// is absent. ALLOW: the lowest live node runs once the absence crosses the threshold; a dead lower node does not
/// make it a non-owner.
#[test]
fn s432_s6r_only_the_owner_counts() {
    let members = set(&[0x10, 0x20, 0x30, 0x40]);
    // 0x10 and 0x20 live with 0x30: 0x40 absent
    let v = view(node(0x20), &members, &set(&[0x10, 0x30]), &set(&[0x40]));
    assert_eq!(role(node(0x20), &v), Role::NotOwner);
    let mut c = census(0x20);
    let mut events = Vec::new();
    for minute in 0..30 {
        assert!(!c.decide(&v, MINUTE * minute, &mut events));
    }
    assert_eq!(events, [Event::NotOwner]);
    // the owner: 0x10 dead, 0x20 the lowest live node
    let v = view(node(0x20), &members, &set(&[0x30, 0x40]), &set(&[0x10]));
    assert_eq!(role(node(0x20), &v), Role::Owner);
    let mut c = census(0x20);
    let mut events = Vec::new();
    assert!(!c.decide(&v, Duration::ZERO, &mut events));
    assert!(c.decide(&v, MINUTE * 10, &mut events));
    assert_eq!(events, [Event::Owner]);
}

/// (f) XO MAJOR: a minority owner counts nothing and raises no ERROR. Five members, two live including this node as the
/// lowest: no run however long the others are absent, no ERROR line, and what it counted before is forgotten with the
/// advisory cleared.
#[test]
fn s432_s6r_a_minority_owner_counts_nothing_and_raises_no_error() {
    let members = set(&[0x10, 0x20, 0x30, 0x40, 0x50]);
    let v = view(node(0x10), &members, &set(&[0x20]), &BTreeSet::new());
    assert_eq!(v.live.len(), 2);
    assert_eq!(role(node(0x10), &v), Role::Minority);
    let mut c = census(0x10);
    // an earlier majority's count with lost rows, its advisory set
    let _ = c.states.note(ns(), &counted(4, 0));
    c.flag.store(true, Ordering::Relaxed);
    let mut events = Vec::new();
    for minute in 0..180 {
        assert!(!c.decide(&v, MINUTE * minute, &mut events));
    }
    assert_eq!(
        events,
        [Event::Minority],
        "one WARN for the change, nothing else"
    );
    assert_eq!(errors(&events), 0);
    assert!(!c.states.any_lost());
    assert!(!c.flag.load(Ordering::Relaxed));
    // exactly half is not a majority either
    let v = view(
        node(0x10),
        &set(&[0x10, 0x20, 0x30, 0x40]),
        &set(&[0x20]),
        &BTreeSet::new(),
    );
    assert_eq!(role(node(0x10), &v), Role::Minority);
}

/// (g) P6 DENY: a failed page, a deadline past and the row bound reached with rows unread are each NO DATA, never a
/// count; NO DATA is one WARN and the last count (and its advisory) stands.
#[tokio::test]
async fn s432_s6r_a_failed_read_is_no_data_and_keeps_the_last_count() {
    let failing = Store {
        fail_pages: Some(md::MD_SNAPSHOT_TOO_OLD),
        ..Store::default()
    }
    .plain(&entry(0x11, ProtectionState::Protected, &[DEAD], None));
    assert_eq!(
        census_namespace(&failing, grant(), &live(), CENSUS_MAX_ROWS).await,
        Census::NoData(md::MD_SNAPSHOT_TOO_OLD)
    );
    let store = Store::default()
        .plain(&entry(0x11, ProtectionState::Protected, &[DEAD], None))
        .plain(&entry(0x12, ProtectionState::Protected, &[DEAD], None))
        .plain(&entry(0x13, ProtectionState::Protected, &[DEAD], None));
    assert_eq!(
        census_namespace(&store, grant(), &live(), 2).await,
        Census::NoData(err::ERR_LIMIT_EXCEEDED)
    );
    let short = grant_until(Duration::from_millis(1));
    std::thread::sleep(Duration::from_millis(5));
    assert!(matches!(
        census_namespace(&store, short, &live(), CENSUS_MAX_ROWS).await,
        Census::NoData(_)
    ));
    // the last count stands
    let mut t = Transitions::default();
    let _ = t.note(ns(), &counted(3, 0));
    let e = t.note(ns(), &Census::NoData(md::MD_DEADLINE));
    assert_eq!(e, [Event::NoData(ns(), md::MD_DEADLINE)]);
    assert_eq!(e[0].level(), Level::Warn);
    assert!(t.any_lost());
    assert!(
        t.note(ns(), &counted(3, 0)).is_empty(),
        "unchanged after NO DATA"
    );
}

/// (h) The trigger: not before `absent_after`; once at the crossing; again only an hour later; once more, to clear,
/// when no member is absent and lost rows are still counted; nothing once cleared.
#[test]
fn s432_s6r_trigger_runs_at_the_crossing_hourly_and_once_to_clear() {
    let after = MINUTE * 10;
    let hour = REPEAT_EVERY;
    let gone = set(&[0x40]);
    let none = BTreeSet::new();
    let mut t = Trigger::default();
    assert!(
        !t.due(Duration::ZERO, &none, false, after, hour),
        "nothing absent"
    );
    assert!(
        !t.due(MINUTE, &gone, false, after, hour),
        "first seen absent"
    );
    assert!(
        !t.due(MINUTE * 10, &gone, false, after, hour),
        "9 min absent"
    );
    assert!(
        t.due(MINUTE * 11, &gone, false, after, hour),
        "the crossing"
    );
    for m in 12..71 {
        assert!(!t.due(MINUTE * m, &gone, true, after, hour), "minute {m}");
    }
    assert!(
        t.due(MINUTE * 71, &gone, true, after, hour),
        "an hour later"
    );
    assert!(!t.due(MINUTE * 72, &gone, true, after, hour));
    // a second member crossing is its own crossing
    let both = set(&[0x40, 0x50]);
    assert!(!t.due(MINUTE * 73, &both, true, after, hour));
    assert!(
        t.due(MINUTE * 83, &both, true, after, hour),
        "0x50's crossing"
    );
    // the members return, lost rows still counted: one run to clear, then nothing
    assert!(t.due(MINUTE * 84, &none, true, after, hour), "to clear");
    assert!(!t.due(MINUTE * 85, &none, true, after, hour));
    assert!(!t.due(MINUTE * 200, &none, true, after, hour));
    // nothing lost when they return: no run
    let mut t = Trigger::default();
    assert!(!t.due(Duration::ZERO, &gone, false, after, hour));
    assert!(t.due(after, &gone, false, after, hour));
    assert!(!t.due(after + MINUTE, &none, false, after, hour));
}

/// The owner's run end to end over the kernel's grant: the count, ONE ERROR, the advisory set; a second run with the
/// same count raises nothing; the rows served again clear it once and the advisory with it.
#[tokio::test]
async fn s432_s6r_the_owner_run_raises_once_and_sets_the_advisory() {
    let lost = Store::default()
        .plain(&entry(0x11, ProtectionState::Protected, &[DEAD], None))
        .plain(&entry(0x12, ProtectionState::Protected, &[LIVE], None));
    let mut c = census(LIVE);
    let mut events = Vec::new();
    c.run(
        &Grants,
        &lost,
        &listing(Some(vec![ns()]), &[]),
        &live(),
        CENSUS_MAX_ROWS,
        &mut events,
    )
    .await;
    assert!(
        matches!(events.as_slice(), [Event::Raised(n, k)] if *n == ns() && k.lost == 1 && k.safe == 1),
        "{events:?}"
    );
    assert!(c.flag.load(Ordering::Relaxed));
    let mut again = Vec::new();
    c.run(
        &Grants,
        &lost,
        &listing(Some(vec![ns()]), &[]),
        &live(),
        CENSUS_MAX_ROWS,
        &mut again,
    )
    .await;
    assert!(again.is_empty(), "{again:?}");
    let served = Store::default().plain(&entry(0x11, ProtectionState::Protected, &[LIVE], None));
    let mut cleared = Vec::new();
    c.run(
        &Grants,
        &served,
        &listing(Some(vec![ns()]), &[]),
        &live(),
        CENSUS_MAX_ROWS,
        &mut cleared,
    )
    .await;
    assert_eq!(errors(&cleared), 1);
    assert!(!c.flag.load(Ordering::Relaxed));
}

/// The members that count: every state but Removed, Drained and Declared-api.
#[test]
fn s432_s6r_members_exclude_removed_drained_and_declared_api() {
    let entry = |n: u8, s: MemberState| Member {
        node: vec![n; 16],
        state: s as i32,
        ..Member::default()
    };
    let rec = ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: 1,
        members: vec![
            entry(1, MemberState::Joining),
            entry(2, MemberState::Active),
            entry(3, MemberState::Draining),
            entry(4, MemberState::DeclaredSeeded),
            entry(5, MemberState::Fenced),
            entry(6, MemberState::Removed),
            entry(7, MemberState::Drained),
            entry(8, MemberState::DeclaredApi),
        ],
        ..ClusterMembership::default()
    };
    assert_eq!(counted_members(&rec), set(&[1, 2, 3, 4, 5]));
}

/// A node no view judges: neither live nor dead (M2).
const UNK: u8 = 0x30;

/// A clock that moves only when slept on.
#[derive(Default)]
struct StepClock(std::sync::Mutex<Duration>);

impl WindowClock for StepClock {
    fn now(&self) -> Duration {
        *self.0.lock().unwrap()
    }
    fn sleep(&self, d: Duration) {
        *self.0.lock().unwrap() += d;
    }
}

/// A membership record and lease rows in memory: a node in `renewing` renews its row on every read.
struct Port {
    rec: ClusterMembership,
    rows: std::sync::Mutex<BTreeMap<[u8; 16], nv_stx_metadata::records::member_lease::MemberLease>>,
    renewing: BTreeSet<[u8; 16]>,
}

impl MembershipPort for Port {
    fn read(&self) -> Result<Option<(ClusterMembership, u64)>, NvStxError> {
        Ok(Some((self.rec.clone(), 1)))
    }
    fn put(&self, _: NodeId, _: Option<u64>, _: &ClusterMembership) -> Result<u64, NvStxError> {
        Err(NvStxError::builder(md::MD_CONFLICT).build())
    }
    fn leases(
        &self,
        nodes: &[NodeId],
    ) -> Result<Vec<Option<nv_stx_metadata::records::member_lease::MemberLease>>, NvStxError> {
        let mut rows = self.rows.lock().unwrap();
        Ok(nodes
            .iter()
            .map(|n| {
                let r = rows.get_mut(n.as_bytes())?;
                if self.renewing.contains(n.as_bytes()) {
                    r.renew_seq += 1;
                }
                Some(r.clone())
            })
            .collect())
    }
    fn add_pending_bucket(
        &self,
        _: NodeId,
        _: BucketId,
        _: u64,
    ) -> Result<nv_stx_cp_019_tikv_metadata::authority::PendingAddOutcome, NvStxError> {
        Err(NvStxError::builder(md::MD_CONFLICT).build())
    }
}

fn lease(n: u8, fenced_at_generation: u64) -> nv_stx_metadata::records::member_lease::MemberLease {
    nv_stx_metadata::records::member_lease::MemberLease {
        node: vec![n; 16],
        instance: vec![n; 16],
        generation: 1,
        renew_seq: 0,
        ttl_ms: 20_000,
        renew_ms: 5_000,
        fenced_at_generation,
    }
}

/// M2 (SEAM-03 owner nv-stx-6e's P6) DENY: a Declared-seeded member with no MemberLease row is UNKNOWN, never dead: a
/// row it alone holds is UNKNOWN, not LOST, and so is a row it holds with a dead node. ALLOW: a member the record lists
/// Fenced, and one whose lease row is fenced, are dead: rows only they hold are LOST as before. The majority counts
/// live members only (an unknown member is not live).
#[tokio::test]
async fn s432_s6r_m2_a_member_with_no_lease_row_is_unknown_and_a_fenced_one_dead() {
    let m = |n: u8, s: MemberState| Member {
        node: vec![n; 16],
        state: s as i32,
        ..Member::default()
    };
    let rec = ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: 1,
        members: vec![
            m(0x10, MemberState::Active),
            m(0x20, MemberState::DeclaredSeeded),
            m(0x30, MemberState::Fenced),
            m(0x40, MemberState::Active),
            m(0x50, MemberState::Active),
            m(0x60, MemberState::Active),
            m(0x70, MemberState::Active),
        ],
        ..ClusterMembership::default()
    };
    let port = Port {
        rec,
        // 0x20 has no row; 0x30's record state alone makes it dead
        rows: std::sync::Mutex::new(BTreeMap::from([
            ([0x40; 16], lease(0x40, 0)),
            ([0x50; 16], lease(0x50, 0)),
            ([0x60; 16], lease(0x60, 1)),
            ([0x70; 16], lease(0x70, 0)),
        ])),
        renewing: set(&[0x40, 0x50, 0x70]),
    };
    let c = census(0x10);
    let v = c
        .observe(&port, &StepClock::default(), Duration::from_secs(10))
        .expect("a view");
    assert_eq!(v.live, set(&[0x10, 0x40, 0x50, 0x70]));
    assert_eq!(v.dead, set(&[0x30, 0x60]));
    assert_eq!(v.liveness(&node(0x20)), Liveness::Unknown);
    assert_eq!(role(node(0x10), &v), Role::Owner, "4 live of 7");
    let store = Store::default()
        .plain(&entry(0x11, ProtectionState::Protected, &[0x20], None))
        .plain(&entry(
            0x12,
            ProtectionState::Protected,
            &[0x20, 0x30],
            None,
        ))
        .plain(&entry(0x13, ProtectionState::Protected, &[0x30], None))
        .plain(&entry(0x14, ProtectionState::UnderProtected, &[0x60], None))
        .plain(&entry(
            0x15,
            ProtectionState::Protected,
            &[0x30, 0x40],
            None,
        ));
    let n = match census_namespace(&store, grant(), &v, CENSUS_MAX_ROWS).await {
        Census::Count(n) => n,
        Census::NoData(code) => panic!("no census: {code}"),
    };
    assert_eq!((n.lost, n.unknown, n.safe), (2, 2, 1), "{n:?}");
    // the majority is of live members: with 0x70 also unrenewed-unknown, 3 live of 7 is a minority
    let v = view(
        node(0x10),
        &v.members,
        &set(&[0x40, 0x50]),
        &set(&[0x30, 0x60]),
    );
    assert_eq!(role(node(0x10), &v), Role::Minority);
}

/// M2: a lease row is dead only when fenced or seen unchanged by reads two TTLs apart; with no row, or watched less
/// than that, it is unknown; seen to change within its TTL it is live. `observe` (the writer lease's) answers the
/// same live set.
#[test]
fn s432_s6r_m2_a_lease_is_dead_only_when_fenced_or_unrenewed_for_two_ttls() {
    let ttl = Duration::from_millis(20_000);
    let (a, b, f) = (
        NodeId::from_bytes([0x40; 16]).unwrap(),
        NodeId::from_bytes([0x50; 16]).unwrap(),
        NodeId::from_bytes([0x60; 16]).unwrap(),
    );
    let w = LeaseWatch::default();
    let nodes = [a, b, f];
    let at = |t: Duration, a_seq: u64, b_row: bool| {
        let mut ra = lease(0x40, 0);
        ra.renew_seq = a_seq;
        let rows = [
            Some(ra),
            b_row.then(|| lease(0x50, 0)),
            Some(lease(0x60, 3)),
        ];
        w.judge(&nodes, &rows, t)
    };
    let j = at(Duration::ZERO, 0, false);
    assert_eq!(j[a.as_bytes()], Liveness::Unknown, "first sighting");
    assert_eq!(j[b.as_bytes()], Liveness::Unknown, "no row");
    assert_eq!(j[f.as_bytes()], Liveness::Dead, "fenced");
    let j = at(ttl, 0, true);
    assert_eq!(j[a.as_bytes()], Liveness::Unknown, "one TTL unchanged");
    let j = at(ttl * 2, 0, true);
    assert_eq!(j[a.as_bytes()], Liveness::Dead, "two TTLs unchanged");
    assert_eq!(j[b.as_bytes()], Liveness::Unknown, "first sighting of b");
    let j = at(ttl * 2 + Duration::from_secs(1), 1, true);
    assert_eq!(j[a.as_bytes()], Liveness::Live, "renewed");
    let mut ra = lease(0x40, 0);
    ra.renew_seq = 2;
    let live = w.observe(
        &nodes,
        &[Some(ra), Some(lease(0x50, 0)), Some(lease(0x60, 3))],
        ttl * 2 + Duration::from_secs(2),
    );
    assert_eq!(live, set(&[0x40]));
}

/// M2 for an erasure-coded stripe (k = 2, m = 1): an unknown member counts toward neither "more than m dead" nor
/// "rebuildable". DENY: one dead and one unknown member (dead within m, dead + unknown above it) makes the dead and
/// unknown data rows UNKNOWN, never LOST; two dead and one unknown loses the dead data row and leaves the unknown one
/// UNKNOWN. ALLOW: one unknown member alone is rebuildable (safe).
#[tokio::test]
async fn s432_s6r_m2_an_unknown_ec_member_counts_toward_neither() {
    for (holders, want) in [
        // data 0 dead, parity 2 unknown: parity counted nowhere, data 0 unknown
        ([DEAD, LIVE, UNK], (0, 1, 1)),
        // data 0 unknown, parity 2 dead
        ([UNK, LIVE, DEAD], (0, 1, 1)),
        // data 0 and parity 2 dead (> m), data 1 unknown
        ([DEAD, UNK, DEAD], (1, 1, 0)),
        ([UNK, LIVE, LIVE], (0, 0, 3)),
    ] {
        let store = Store::default()
            .stripe_members(holders)
            .stripe_row(descriptor());
        let c = count(&store).await;
        assert_eq!((c.lost, c.unknown, c.safe), want, "{holders:?}: {c:?}");
    }
    assert_eq!(rebuild(4, 2, &[0], &[1, 4]), Rebuild::Unknown(2));
    assert_eq!(rebuild(4, 2, &[5], &[1]), Rebuild::Safe);
    assert_eq!(
        rebuild(4, 2, &[0, 1, 5], &[2, 4]),
        Rebuild::Lost {
            lost: 2,
            unknown: 1
        }
    );
    // a plain row: unknown with no live holder, whatever dead holders it also has
    let store = Store::default()
        .plain(&entry(0x11, ProtectionState::Protected, &[UNK], None))
        .plain(&entry(0x12, ProtectionState::Protected, &[DEAD, UNK], None));
    let c = count(&store).await;
    assert_eq!((c.lost, c.unknown, c.safe), (0, 2, 0), "{c:?}");
}

fn other_ns() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes(T).unwrap(),
        namespace: NamespaceId::from_bytes([0x82; 16]).unwrap(),
    }
}

/// M3: the run's namespaces are every listed one, each once, then the pool namespaces the list did not name; with no
/// list, only the pool namespaces, marked unlisted.
#[test]
fn s432_s6r_m3_the_listing_is_every_listed_namespace_and_the_pools_besides() {
    let l = listing(Some(vec![ns(), ns()]), &[other_ns(), ns()]);
    assert_eq!(l.namespaces, [ns(), other_ns()]);
    assert!(l.listed);
    let l = listing(Some(vec![other_ns()]), &[]);
    assert_eq!(l.namespaces, [other_ns()]);
    let l = listing(None, &[ns()]);
    assert_eq!(l.namespaces, [ns()]);
    assert!(!l.listed);
}

/// M3 ALLOW: a listed namespace with no allocation on this node's pools (no pool namespaces at all) is counted: its
/// lost row raises the ERROR and the node total is complete.
#[tokio::test]
async fn s432_s6r_m3_a_namespace_with_no_pool_on_the_owner_is_counted() {
    let store = Store::default().plain(&entry(0x11, ProtectionState::Protected, &[DEAD], None));
    let mut c = census(LIVE);
    let mut events = Vec::new();
    let total = c
        .run(
            &Grants,
            &store,
            &listing(Some(vec![ns()]), &[]),
            &live(),
            CENSUS_MAX_ROWS,
            &mut events,
        )
        .await;
    assert!(
        matches!(events.as_slice(), [Event::Raised(n, k)] if *n == ns() && k.lost == 1),
        "{events:?}"
    );
    assert_eq!(
        total,
        Total {
            lost: 1,
            counted: 1,
            missed: Vec::new(),
            listed: true,
            retry: false,
        }
    );
    assert!(total.complete());
}

/// M3 DENY (nv-stx-6e's second condition): a namespace that was not counted (its live view holds no namespace, so the
/// kernel refuses its grant) is NO DATA for that namespace, never a count of 0; the node total is then a lower bound,
/// and so is a run whose namespace list was not read.
#[tokio::test]
async fn s432_s6r_m3_an_uncounted_namespace_is_no_data_and_the_total_a_lower_bound() {
    let store = Store::default().plain(&entry(0x11, ProtectionState::Protected, &[DEAD], None));
    let mut c = census(LIVE);
    let mut events = Vec::new();
    let total = c
        .run(
            &Grants,
            &store,
            &listing(Some(vec![ns(), other_ns()]), &[]),
            &live(),
            CENSUS_MAX_ROWS,
            &mut events,
        )
        .await;
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::NoData(n, _) if *n == other_ns())),
        "{events:?}"
    );
    assert!(
        !events.iter().any(|e| matches!(
            e,
            Event::Raised(n, _) | Event::Cleared(n, _) | Event::UnknownChanged(n, _) if *n == other_ns()
        )),
        "{events:?}"
    );
    assert_eq!((total.lost, total.counted), (1, 1));
    assert_eq!(total.missed, [other_ns()]);
    assert!(!total.complete(), "a lower bound");
    let total = census(LIVE)
        .run(
            &Grants,
            &store,
            &listing(None, &[ns()]),
            &live(),
            CENSUS_MAX_ROWS,
            &mut Vec::new(),
        )
        .await;
    assert_eq!(
        (total.counted, total.missed.len(), total.listed),
        (1, 0, false)
    );
    assert!(!total.complete(), "no list: a lower bound");
}

/// The namespace list of the M1 cases: `ns()` only.
struct Listed;

impl NamespaceList for Listed {
    fn listed(&self) -> Option<Vec<NamespaceScope>> {
        Some(vec![ns()])
    }
}

/// A store whose every page read fails (NO DATA).
fn failing() -> Store {
    Store {
        fail_pages: Some(md::MD_SNAPSHOT_TOO_OLD),
        ..Store::default()
    }
}

/// Members 0x10 (this node) and 0x15 live, 0x20 ([`DEAD`]) dead: this node owns the census and 0x20 is absent.
fn owned_with_dead() -> View {
    view(
        node(LIVE),
        &set(&[LIVE, 0x15, DEAD]),
        &set(&[0x15]),
        &set(&[DEAD]),
    )
}

async fn tick(
    c: &mut LostRows,
    v: &View,
    at: Duration,
    store: &Store,
    events: &mut Vec<Event>,
) -> Option<Total> {
    c.tick(v, at, &Grants, store, &Listed, &[], CENSUS_MAX_ROWS, events)
        .await
}

/// M1 DENY: the run to clear that answers NO DATA does not end the clear: no Cleared line, the stale count and the
/// advisory stand, and the namespace is counted again on the next tick; once that retry counts, ONE Cleared line and
/// the advisory down; nothing runs after.
#[tokio::test]
async fn s432_s6r_m1_a_no_data_clear_is_retried_on_the_next_tick() {
    let mut c = census(LIVE);
    let _ = c.states.note(ns(), &counted(2, 0));
    c.flag.store(true, Ordering::Relaxed);
    // every member back
    let back = view(
        node(LIVE),
        &set(&[LIVE, 0x15]),
        &set(&[0x15]),
        &BTreeSet::new(),
    );
    let t0 = MINUTE * 100;
    let mut events = Vec::new();
    let total = tick(&mut c, &back, t0, &failing(), &mut events)
        .await
        .expect("the run to clear");
    assert_eq!(total.missed, [ns()]);
    assert_eq!(errors(&events), 0, "{events:?}");
    assert!(c.flag.load(Ordering::Relaxed), "the stale advisory stands");
    let served = Store::default().plain(&entry(0x11, ProtectionState::Protected, &[LIVE], None));
    let mut events = Vec::new();
    let total = tick(&mut c, &back, t0 + TICK, &served, &mut events)
        .await
        .expect("the retry");
    assert!(total.retry && total.missed.is_empty(), "{total:?}");
    assert!(
        matches!(events.as_slice(), [Event::Cleared(n, _)] if *n == ns()),
        "{events:?}"
    );
    assert!(!c.flag.load(Ordering::Relaxed));
    let mut events = Vec::new();
    assert_eq!(
        tick(&mut c, &back, t0 + TICK * 2, &served, &mut events).await,
        None
    );
    assert!(events.is_empty());
}

/// M1 / L5 DENY: a NO DATA at the absence crossing is counted again on the next tick, not an hour later: the retry
/// raises the ERROR. A NO DATA that persists is retried RETRY_FAST times a tick apart, then waits the hour (one WARN an
/// hour, not one a minute); the next scheduled run starts over.
#[tokio::test]
async fn s432_s6r_m1_a_no_data_at_the_crossing_is_retried_on_the_next_tick() {
    let v = owned_with_dead();
    let lost = Store::default().plain(&entry(0x11, ProtectionState::Protected, &[DEAD], None));
    let after = MINUTE * 10;
    let mut c = census(LIVE);
    let mut events = Vec::new();
    assert_eq!(
        tick(&mut c, &v, Duration::ZERO, &failing(), &mut events).await,
        None
    );
    let total = tick(&mut c, &v, after, &failing(), &mut events)
        .await
        .expect("the crossing");
    assert_eq!(total.missed, [ns()]);
    assert_eq!(errors(&events), 0);
    let mut events = Vec::new();
    let total = tick(&mut c, &v, after + TICK, &lost, &mut events)
        .await
        .expect("the retry");
    assert!(total.retry);
    assert!(
        matches!(events.as_slice(), [Event::Raised(n, k)] if *n == ns() && k.lost == 1),
        "{events:?}"
    );
    assert!(c.flag.load(Ordering::Relaxed));
    assert_eq!(
        tick(&mut c, &v, after + TICK * 2, &lost, &mut Vec::new()).await,
        None
    );
    // a NO DATA that persists: RETRY_FAST retries a tick apart, then none until the hour
    let mut c = census(LIVE);
    let _ = tick(&mut c, &v, Duration::ZERO, &failing(), &mut Vec::new()).await;
    assert!(
        tick(&mut c, &v, after, &failing(), &mut Vec::new())
            .await
            .is_some()
    );
    let mut retries = 0;
    for m in 1..=30 {
        if let Some(t) = tick(&mut c, &v, after + MINUTE * m, &failing(), &mut Vec::new()).await {
            assert!(t.retry && t.missed == [ns()], "minute {m}: {t:?}");
            retries += 1;
        }
    }
    assert_eq!(retries, RETRY_FAST);
    // the hourly scheduled run starts the count over
    let total = tick(
        &mut c,
        &v,
        after + REPEAT_EVERY,
        &failing(),
        &mut Vec::new(),
    )
    .await
    .expect("the hourly run");
    assert!(!total.retry);
    assert!(
        tick(
            &mut c,
            &v,
            after + REPEAT_EVERY + TICK,
            &failing(),
            &mut Vec::new()
        )
        .await
        .is_some()
    );
}

/// M1: a node that stops being the owner drops what it owed: it retries nothing.
#[tokio::test]
async fn s432_s6r_m1_a_non_owner_retries_nothing() {
    let v = owned_with_dead();
    let mut c = census(LIVE);
    let _ = tick(&mut c, &v, Duration::ZERO, &failing(), &mut Vec::new()).await;
    assert!(
        tick(&mut c, &v, MINUTE * 10, &failing(), &mut Vec::new())
            .await
            .is_some()
    );
    // 0x05 is live and lower: this node is no longer the owner
    let other = view(
        node(LIVE),
        &set(&[0x05, LIVE, 0x15, DEAD]),
        &set(&[0x05, 0x15]),
        &set(&[DEAD]),
    );
    for m in 11..20 {
        assert_eq!(
            tick(&mut c, &other, MINUTE * m, &failing(), &mut Vec::new()).await,
            None
        );
    }
}

// ---- S4.32 S6r PR C (XO ruling option 1): the per-transition audit record ----

/// The audit port over the in-memory metadata double (its transactions run the real `ScopeGate`, so the
/// `ProtectionAudit` gate row decides what the record may write) and a T1 sealer with a mint port.
struct MemAudit {
    mem: crate::exec::audit_sealer::run_tests::Mem,
    sealer: crate::exec::audit_sealer::AuditSealer,
}

/// A seal mint port that never mints (the sealer then keeps a resumed namespace queued).
struct NoMint;

impl crate::exec::audit_sealer::SealMint for NoMint {
    fn mint(&self, _: NamespaceScope) -> crate::exec::audit_sealer::SealMinted<'_> {
        Box::pin(async { crate::exec::audit_sealer::Minted::Unavailable })
    }
}

impl MemAudit {
    fn new() -> Self {
        let sealer = crate::exec::audit_sealer::AuditSealer::new(
            [LIVE; 16],
            None,
            None,
            crate::stamp::tests::ANY,
        );
        assert!(sealer.set_mint(Box::new(NoMint)));
        Self {
            mem: crate::exec::audit_sealer::run_tests::Mem::default(),
            sealer,
        }
    }

    /// The committed outbox events, decoded by the SEAM-18 codec: (partition, class, event).
    fn records(&self) -> Vec<(u32, String, nv_stx_telemetry::audit::proto::AuditEvent)> {
        self.mem
            .outbox
            .lock()
            .unwrap()
            .values()
            .map(|(_, e)| {
                let d = nv_stx_telemetry::audit::decode(&e.data).expect("a SEAM-18 event");
                (e.partition, e.r#type.clone(), d.event().clone())
            })
            .collect()
    }
}

impl audit::TransitionAudit for MemAudit {
    fn record<'a>(
        &'a self,
        grants: &'a dyn GrantLive,
        ns: NamespaceScope,
        t: audit::Transition,
    ) -> audit::AuditFuture<'a> {
        Box::pin(audit::record(
            &self.mem,
            &self.sealer,
            grants,
            (
                NodeId::from_bytes([LIVE; 16]).unwrap(),
                crate::stamp::tests::ANY,
            ),
            ns,
            t,
        ))
    }
}

/// One census run of `store` over `ns()` by the owner [`LIVE`], its events.
async fn owner_run(c: &mut LostRows, store: &Store) -> Vec<Event> {
    let mut events = Vec::new();
    c.run(
        &Grants,
        store,
        &listing(Some(vec![ns()]), &[]),
        &live(),
        CENSUS_MAX_ROWS,
        &mut events,
    )
    .await;
    events
}

/// The namespace stream's scope of `ns()`, as the event carries it.
fn ns_telemetry_scope() -> nv_stx_telemetry::audit::proto::TelemetryScope {
    nv_stx_telemetry::audit::proto::TelemetryScope {
        kind: nv_stx_telemetry::audit::proto::ScopeKind::Namespace as i32,
        tenant_id: T.to_vec(),
        namespace_id: N.to_vec(),
        ..Default::default()
    }
}

/// ALLOW: the owner's raised transition writes ONE record, kind 0x000D0001 action 155, on the namespace's T1 stream
/// (partition 0, `audit.required`), by the system actor `storage`, targeting the namespace, no details, and queues the
/// namespace on the sealer; a run with the same count writes none; the clear writes ONE more, action 156. Oracle: the
/// SEAM-18 allocation as literals (code, actions), never the producer's constants.
#[tokio::test]
async fn s432_s6r_c_each_transition_writes_one_audit_record() {
    use nv_stx_telemetry::audit::proto::{actor::Actor as ActorForm, audit_outcome::Outcome};
    let a = MemAudit::new();
    let lost = Store::default()
        .plain(&entry(0x11, ProtectionState::Protected, &[DEAD], None))
        .plain(&entry(0x12, ProtectionState::Protected, &[LIVE], None));
    let mut c = census(LIVE);
    let events = owner_run(&mut c, &lost).await;
    assert!(
        matches!(events.as_slice(), [Event::Raised(..)]),
        "{events:?}"
    );
    assert_eq!(audit_transitions(&a, &Grants, &events).await, 1);
    let recs = a.records();
    assert_eq!(recs.len(), 1, "one record per transition");
    let (partition, class, ev) = &recs[0];
    assert_eq!(*partition, 0);
    assert_eq!(class, "nvstx.audit.required.v1");
    assert_eq!(ev.kind_code, 0x000D_0001);
    assert_eq!(ev.action, 155);
    let stream = ev.stream.as_ref().unwrap();
    assert_eq!(
        stream.stream_kind,
        nv_stx_telemetry::audit::proto::StreamKind::T1 as i32
    );
    assert_eq!(stream.partition, [0, 0]);
    assert_eq!(stream.scope.as_ref(), Some(&ns_telemetry_scope()));
    assert!(matches!(
        ev.actor.as_ref().and_then(|x| x.actor.as_ref()),
        Some(ActorForm::System(s)) if s.service == "storage"
    ));
    let target = ev.target.as_ref().unwrap();
    assert_eq!(target.scope.as_ref(), Some(&ns_telemetry_scope()));
    assert!(target.resource_id.is_empty(), "no bucket");
    assert!(matches!(
        ev.outcome.as_ref().and_then(|o| o.outcome.as_ref()),
        Some(Outcome::Succeeded(_))
    ));
    assert!(ev.details.is_none(), "no details");
    // SEAM-18 INV-TEL-03: the committed event's namespace is queued for sealing (partition 0 among its partitions)
    assert!(a.sealer.queued((T, N)).contains(&0));
    // the same count again: no transition, no record
    let again = owner_run(&mut c, &lost).await;
    assert_eq!(audit_transitions(&a, &Grants, &again).await, 0);
    assert_eq!(a.records().len(), 1);
    // the rows served again: the clear's one record
    let served = Store::default().plain(&entry(0x11, ProtectionState::Protected, &[LIVE], None));
    let cleared = owner_run(&mut c, &served).await;
    assert!(
        matches!(cleared.as_slice(), [Event::Cleared(..)]),
        "{cleared:?}"
    );
    assert_eq!(audit_transitions(&a, &Grants, &cleared).await, 1);
    let actions: Vec<u32> = a.records().iter().map(|(_, _, e)| e.action).collect();
    assert_eq!(actions, [155, 156]);
    assert!(
        a.records()
            .iter()
            .all(|(_, _, e)| e.kind_code == 0x000D_0001)
    );
}

/// DENY: a node that is not the census owner, and a minority node, write no record however long a member stays absent
/// over a store with lost rows (their ticks make no transition). PRESERVE on the same store: the owner's tick does.
#[tokio::test]
async fn s432_s6r_c_a_non_owner_or_minority_node_writes_no_record() {
    let a = MemAudit::new();
    let lost = Store::default().plain(&entry(0x11, ProtectionState::Protected, &[DEAD], None));
    // 0x05 is live and lower than this node: not the owner
    let not_owner = view(
        node(LIVE),
        &set(&[0x05, LIVE, 0x15, DEAD]),
        &set(&[0x05, 0x15]),
        &set(&[DEAD]),
    );
    // five members, two live: a minority
    let minority = view(
        node(LIVE),
        &set(&[LIVE, 0x15, DEAD, 0x30, 0x40]),
        &set(&[0x15]),
        &set(&[DEAD]),
    );
    for v in [&not_owner, &minority] {
        let mut c = census(LIVE);
        for m in 0..30 {
            let mut events = Vec::new();
            let _ = tick(&mut c, v, MINUTE * m, &lost, &mut events).await;
            assert_eq!(audit_transitions(&a, &Grants, &events).await, 0);
        }
        assert!(a.records().is_empty());
    }
    // PRESERVE: the owner on the same store writes the raised record at the crossing
    let mut c = census(LIVE);
    let mut written = 0;
    for m in 0..30 {
        let mut events = Vec::new();
        let _ = tick(&mut c, &owned_with_dead(), MINUTE * m, &lost, &mut events).await;
        written += audit_transitions(&a, &Grants, &events).await;
    }
    assert_eq!(written, 1);
    assert_eq!(a.records().len(), 1);
}

/// DENY: a failed audit commit (the double's membership fence refuses the write) and a refused grant (a namespace the
/// live view does not answer) write nothing and change nothing the census decided: the raised transition stands, its
/// count stays lost and the advisory stays set. PRESERVE: the fence lifted, the same transition's record is written.
#[tokio::test]
async fn s432_s6r_c_a_failed_audit_record_leaves_the_census_unchanged() {
    let a = MemAudit::new();
    a.mem
        .fenced
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let lost = Store::default().plain(&entry(0x11, ProtectionState::Protected, &[DEAD], None));
    let mut c = census(LIVE);
    let events = owner_run(&mut c, &lost).await;
    assert!(
        matches!(events.as_slice(), [Event::Raised(..)]),
        "{events:?}"
    );
    assert_eq!(audit_transitions(&a, &Grants, &events).await, 0);
    assert!(a.records().is_empty());
    assert!(c.flag.load(Ordering::Relaxed), "the advisory stands");
    assert!(c.states.any_lost(), "the lost count stands");
    // the next run with the same count is still no transition: the failed record did not undo the raise
    let again = owner_run(&mut c, &lost).await;
    assert!(again.is_empty(), "{again:?}");
    // a refused grant: the live view answers no other namespace
    let other = NamespaceScope {
        tenant: TenantId::from_bytes(T).unwrap(),
        namespace: NamespaceId::from_bytes([0x82; 16]).unwrap(),
    };
    let unknown = [Event::Raised(other, Count::default())];
    a.mem
        .fenced
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(audit_transitions(&a, &Grants, &unknown).await, 0);
    assert!(a.records().is_empty());
    // PRESERVE: the fence lifted, the raised transition's record is written
    assert_eq!(audit_transitions(&a, &Grants, &events).await, 1);
    assert_eq!(a.records().len(), 1);
    assert!(c.flag.load(Ordering::Relaxed));
}

/// The draft alone: the SEAM-18 codec accepts both transitions' events, and the `ProtectionAudit` gate admits exactly
/// them (an event the gate would refuse is never built here).
#[test]
fn s432_s6r_c_the_draft_is_a_rows_lost_event_of_its_action() {
    let scope = nv_stx_metadata::authority::MetadataScope::for_protection_audit(
        nv_stx_kernel::authority::mint_protection_audit_grant(
            &Live,
            &local(),
            ns(),
            Deadline::after(Instant::now(), Duration::from_secs(5)),
        )
        .unwrap(),
        nv_stx_types::id::CommitId::from_bytes([0x58; 16]).unwrap(),
    );
    for (t, action) in [
        (audit::Transition::Raised, 155),
        (audit::Transition::Cleared, 156),
    ] {
        let d = audit::draft(
            &scope,
            NodeId::from_bytes([LIVE; 16]).unwrap(),
            t,
            1_800_000_000_000_000_000,
        )
        .unwrap();
        assert_eq!(d.partition, 0);
        assert_eq!(d.policy_generation, 5);
        let ev = nv_stx_telemetry::audit::decode(&d.data).unwrap();
        assert_eq!(ev.event().kind_code, 0x000D_0001);
        assert_eq!(ev.event().action, action);
    }
}
