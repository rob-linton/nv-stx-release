//! The LB adapter's single-node skeleton fixture (SEAM-03 §3.16 skeleton item (c), OD-MD-29; D36 D12 part 2b).
//!
//! [`LbAdapterFixture`] stands in for four facts that have no record or API yet:
//! - the endpoint directory (SEAM-12 EndpointRecord);
//! - the service assignments (SEAM-11 ServiceAssignment);
//! - the S3 credential records (SEAM-14 S3Credential), which since SEAM-03 0.21 it hands out only as real encoded
//!   `0x08`/`0x45` rows ([`LbAdapterFixture::credential_rows`], [`LbAdapterFixture::store`]): the adapter reads them
//!   from a store like any other record;
//! - the `s3-credential-seal` ring key (SEAM-13 §3.19);
//! - since SEAM-03 0.17, the `ReadPolicyState` guard generations with no record yet (`GuardStandIns`): the OD-MD-24
//!   principal and tenant mirrors (since 0.21 the `0x08` credential generation is read from the record), and since
//!   0.25 the eight stand-in fields of the namespace-authority view (OD-MD-36), and since 0.32 the principal facts
//!   (kind, home, membership) `LookupCredential` answers.
//!
//! [`MemPolicyStore`] is an in-memory store of real encoded values for the adapter's tests.
//!
//! It also supplies a fixed clock for the credential authority. It exists only under `cfg(test)` or the
//! `test-doubles` feature, which SEAM-01 `[mint.dev-only]` seals to nv-stx-storage's `[dev-dependencies]`.
//! `check-layers` confines its constructor [`LbAdapterFixture::for_test`] to CP-019 and that grantee's test code, and
//! `xtask dist` refuses the feature in any artifact (SEAM-01 INV-WS-15, INV-WS-40).
// SEAM-03 INV-MD-61 OD-MD-29: every stand-in here leaves when its owner's record or API lands

use crate::lb_adapter::{
    EndpointDirectory, FencedFacts, GuardStandIns, HolderDirectory, NamespaceAuthorityStandIn,
    PolicySnapshot, PolicyStateStore, PrincipalFacts, ServiceAssignments,
};
use crate::token_seal::{RingKey, RingKeyState, TokenRootRing};
use nv_stx_types::principal::PrincipalHome;

/// The one door through [`GuardStandIns`]' seal, for CP-019's own out-of-crate test targets only (the `tikv-pd-fit`
/// scenarios, compiled into the example and `tests/tikv_authority.rs`). It exists only where this module does
/// (`cfg(test)` or the sealed `test-doubles` feature), so no product or bed build can name it (SEAM-01 INV-WS-40).
// SEAM-03 INV-MD-61 OD-MD-29: stand-in guard values come only from CP-019 or a test-doubles build
pub use crate::lb_adapter::seal::Sealed as GuardStandInsSeal;
use aws_lc_rs::rand::SystemRandom;
use core::num::NonZeroU64;
use core::sync::atomic::{AtomicUsize, Ordering};
use nv_stx_auth::AuthError;
use nv_stx_auth::s3cred::seal::{RingSecretOpener, seal_secret};
use nv_stx_auth::s3cred::{
    Clock, CredentialKind, CredentialState, S3CredentialRecord, SECRET_LEN, SealedSecret,
    SecretOpener,
};
use nv_stx_metadata::authority::MdError;
use nv_stx_types::generation::{CredentialGeneration, EndpointGeneration};
use nv_stx_types::id::{ClusterId, CredentialId, EndpointId, NodeId, PrincipalId};
use nv_stx_types::topology::InstanceRef;
use nv_stx_types::{NamespaceScope, ServiceInstanceRef};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Marks this fixture in a binary: a release build without the feature must not contain it.
#[used]
static FIXTURE_MARKER: [u8; 24] = *b"nvstx-lb-adapter-fixture";

/// The fixture's ring member id (`s3-credential-seal`, B2 stand-in).
const RING_KEY_ID: u32 = 1;

/// One fixture credential: its secret is sealed by [`LbAdapterFixture::for_test`] under the fixture ring key.
pub struct FixtureCredential {
    pub scope: NamespaceScope,
    pub access_key_id: String,
    pub credential_id: CredentialId,
    pub principal_id: PrincipalId,
    pub generation: CredentialGeneration,
    pub secret: Zeroizing<[u8; SECRET_LEN]>,
}

/// What a fixture holds.
pub struct FixtureParts {
    /// `(endpoint, current generation, namespace)`.
    pub endpoints: Vec<(EndpointId, EndpointGeneration, NamespaceScope)>,
    /// `(LB node, namespace)` assignments.
    pub assignments: Vec<(NodeId, NamespaceScope)>,
    pub credentials: Vec<FixtureCredential>,
    /// The fixed trusted time, Unix milliseconds.
    pub now_ms: u64,
    /// The fixture `s3-credential-seal` ring key.
    pub ring_key: Zeroizing<[u8; 32]>,
    /// `(namespace, principal, generation)`: the principal mirror generations (SEAM-03 0.17, OD-MD-29; 0 refused, and,
    /// since 0.32 §13 L-14, a (namespace, principal) listed twice is refused).
    pub principal_mirrors: Vec<(NamespaceScope, PrincipalId, u64)>,
    /// `(namespace, principal, facts)`: the principal facts `LookupCredential` answers (SEAM-03 0.32, OD-MD-29). Refused:
    /// a (namespace, principal) listed twice; facts with no `principal_mirrors` generation for the same (namespace,
    /// principal), because that generation is the guard that fences them; a tenant home of another tenant than the
    /// namespace's (SEAM-02 INV-DM-30, a configuration check).
    pub principal_facts: Vec<(NamespaceScope, PrincipalId, PrincipalFacts)>,
    /// `(namespace, generation)`: the tenant mirror generations (SEAM-03 0.17, OD-MD-29; 0 refused).
    pub tenant_mirrors: Vec<(NamespaceScope, u64)>,
    /// `(namespace, tenant root principal)`: the `namespace_owner` stand-ins (SEAM-03 0.18, OD-MD-29; a `PrincipalId`
    /// is never zero by construction; a namespace listed twice is refused).
    pub namespace_owners: Vec<(NamespaceScope, PrincipalId)>,
    /// `(namespace, stand-in)`: the `namespace_authority` stand-ins (SEAM-03 0.25, OD-MD-36; a namespace listed twice
    /// is refused). The fixture holds what it is given, a confidential trust class included, so a test can show that
    /// the adapter's answer check refuses it.
    pub namespace_authorities: Vec<(NamespaceScope, NamespaceAuthorityStandIn)>,
    /// `(key_id, state, not_after_ms, key)`: the `cp019-token-root` ring (SEAM-03 0.19 §3.10, OD-MD-29 B2; a key ID
    /// listed twice is refused).
    pub token_root: Vec<(u32, RingKeyState, u64, Zeroizing<[u8; 32]>)>,
    /// The ring member new tokens are sealed under; it must be listed in `token_root`.
    pub token_root_active: Option<u32>,
    /// The cluster's `authority_id` for the tokens CP-019 seals (SEAM-03 0.19, OD-MD-29).
    pub cluster: ClusterId,
    /// `(node, instance)`: the `ResolveRead` holder stand-in (SEAM-03 0.22, OD-MD-29; a node listed twice is refused).
    pub holders: Vec<(NodeId, InstanceRef)>,
}

/// The skeleton's endpoint directory, assignments, credential records, mirror generations, ring key and clock (see the
/// module note).
pub struct LbAdapterFixture {
    endpoints: Vec<(EndpointId, EndpointGeneration, NamespaceScope)>,
    assignments: Vec<(NodeId, NamespaceScope)>,
    records: Vec<S3CredentialRecord>,
    principal_mirrors: Vec<(NamespaceScope, PrincipalId, NonZeroU64)>,
    /// (0.32 §12 D13) each facts row joined at `for_test` with its (namespace, principal)'s mirror generation
    principal_facts: Vec<(NamespaceScope, PrincipalId, PrincipalFacts, NonZeroU64)>,
    tenant_mirrors: Vec<(NamespaceScope, NonZeroU64)>,
    namespace_owners: Vec<(NamespaceScope, PrincipalId)>,
    namespace_authorities: Vec<(NamespaceScope, NamespaceAuthorityStandIn)>,
    token_root: Vec<(u32, RingKeyState, u64, Zeroizing<[u8; 32]>)>,
    token_root_active: Option<u32>,
    cluster: ClusterId,
    holders: Vec<(NodeId, InstanceRef)>,
    opener: RingSecretOpener,
    now_ms: u64,
}

impl LbAdapterFixture {
    /// The fixture, with every credential secret sealed under the fixture ring key.
    ///
    /// # Errors
    /// [`AuthError::DependencyUnavailable`] if the ring key or the random source fails.
    pub fn for_test(parts: FixtureParts) -> Result<Self, AuthError> {
        let rng = SystemRandom::new();
        let records = parts
            .credentials
            .iter()
            .map(|c| {
                Ok(S3CredentialRecord {
                    credential_id: c.credential_id,
                    access_key_id: c.access_key_id.clone(),
                    scope: c.scope,
                    principal_id: c.principal_id,
                    kind: CredentialKind::Permanent,
                    restriction: None,
                    sealed_secret: seal_secret(
                        &parts.ring_key,
                        RING_KEY_ID,
                        c.scope,
                        c.credential_id,
                        &c.secret,
                        &rng,
                    )?,
                    state: CredentialState::Active,
                    credential_generation: c.generation,
                    created_at_ms: 1,
                    expires_at_ms: None,
                })
            })
            .collect::<Result<_, AuthError>>()?;
        // SEAM-02 INV-DM-22: a mirror generation is a generation, never 0
        let nz = |g: u64| NonZeroU64::new(g).ok_or(AuthError::InvalidInput);
        // SEAM-03 INV-MD-16: (0.32 §13 L-14) one mirror generation per (namespace, principal): two would make the
        // facts' fencing generation, joined below, depend on list order
        let mirrors = &parts.principal_mirrors;
        if mirrors
            .iter()
            .enumerate()
            .any(|(i, (s, p, _))| mirrors.iter().take(i).any(|(e, q, _)| e == s && q == p))
        {
            return Err(AuthError::InvalidInput);
        }
        let principal_mirrors: Vec<(NamespaceScope, PrincipalId, NonZeroU64)> = mirrors
            .iter()
            .map(|(s, p, g)| Ok((*s, *p, nz(*g)?)))
            .collect::<Result<_, AuthError>>()?;
        let tenant_mirrors = parts
            .tenant_mirrors
            .iter()
            .map(|(s, g)| Ok((*s, nz(*g)?)))
            .collect::<Result<_, AuthError>>()?;
        // SEAM-03 INV-MD-02 OD-MD-29: (0.32) one facts row per (namespace, principal), each fenced by that pair's mirror
        // generation, and a tenant home only of the namespace's own tenant (SEAM-02 INV-DM-30)
        let facts = &parts.principal_facts;
        if facts.iter().enumerate().any(|(i, (s, p, f))| {
            facts.iter().take(i).any(|(e, q, _)| e == s && q == p)
                || !parts
                    .principal_mirrors
                    .iter()
                    .any(|(ms, mp, _)| ms == s && mp == p)
                || matches!(f.home, PrincipalHome::Tenant(t) if t != s.tenant)
        }) {
            return Err(AuthError::InvalidInput);
        }
        // SEAM-03 INV-MD-16: (0.32 §12 D13) each facts row is joined here, once, with the mirror generation of the same
        // (namespace, principal), into one stored row; `principal_facts` answers that row, never a second lookup
        let principal_facts = facts
            .iter()
            .map(|(s, p, f)| {
                principal_mirrors
                    .iter()
                    .find(|(ms, mp, _)| ms == s && mp == p)
                    .map(|(.., g)| (*s, *p, *f, *g))
                    .ok_or(AuthError::InvalidInput)
            })
            .collect::<Result<_, AuthError>>()?;
        // a namespace has one tenant root principal: two values would make the answer depend on list order
        let owners = &parts.namespace_owners;
        if owners
            .iter()
            .enumerate()
            .any(|(i, (s, _))| owners.iter().take(i).any(|(e, _)| e == s))
        {
            return Err(AuthError::InvalidInput);
        }
        // one authority view per namespace (0.25), for the same reason
        let views = &parts.namespace_authorities;
        if views
            .iter()
            .enumerate()
            .any(|(i, (s, _))| views.iter().take(i).any(|(e, _)| e == s))
        {
            return Err(AuthError::InvalidInput);
        }
        // one instance per node: two would make the candidates depend on list order
        let nodes = &parts.holders;
        if nodes
            .iter()
            .enumerate()
            .any(|(i, (n, _))| nodes.iter().take(i).any(|(e, _)| e == n))
        {
            return Err(AuthError::InvalidInput);
        }
        // one member per key ID, and the active ID names a member: a ring the sealer could misread is refused here
        let ring = &parts.token_root;
        if ring
            .iter()
            .enumerate()
            .any(|(i, (id, ..))| ring.iter().take(i).any(|(e, ..)| e == id))
            || parts
                .token_root_active
                .is_some_and(|a| !ring.iter().any(|(id, ..)| *id == a))
        {
            return Err(AuthError::InvalidInput);
        }
        Ok(Self {
            endpoints: parts.endpoints,
            assignments: parts.assignments,
            records,
            principal_mirrors,
            principal_facts,
            tenant_mirrors,
            namespace_owners: parts.namespace_owners,
            namespace_authorities: parts.namespace_authorities,
            token_root: parts.token_root,
            token_root_active: parts.token_root_active,
            cluster: parts.cluster,
            holders: parts.holders,
            opener: RingSecretOpener::new([(RING_KEY_ID, parts.ring_key)])?,
            now_ms: parts.now_ms,
        })
    }

    /// The cluster's `authority_id` for sealed tokens (OD-MD-29 stand-in).
    pub fn cluster(&self) -> ClusterId {
        self.cluster
    }

    /// The marker's length (keeps the marker referenced by the fixture's own code).
    pub fn marker_len() -> usize {
        FIXTURE_MARKER.len()
    }
}

impl EndpointDirectory for &LbAdapterFixture {
    fn namespace_of(&self, e: &EndpointId, g: EndpointGeneration) -> Option<NamespaceScope> {
        self.endpoints
            .iter()
            .find(|(id, gen_, _)| id == e && *gen_ == g)
            .map(|(_, _, s)| *s)
    }
}

impl ServiceAssignments for &LbAdapterFixture {
    fn is_assigned(&self, peer: &ServiceInstanceRef, scope: &NamespaceScope) -> bool {
        self.assignments
            .iter()
            .any(|(node, s)| *node == peer.node && s == scope)
    }
}

impl LbAdapterFixture {
    /// Every fixture credential as its two stored rows (SEAM-03 0.21: the real `0x08` record and its `0x45` index),
    /// for a [`MemPolicyStore`] or a real store.
    ///
    /// # Errors
    /// The record codecs' refusals.
    pub fn credential_rows(&self) -> Result<Vec<crate::record_value::Row>, MdError> {
        let mut rows = Vec::new();
        for r in &self.records {
            rows.extend(crate::record_value::credential_rows(r)?);
        }
        Ok(rows)
    }

    /// A [`MemPolicyStore`] holding every fixture credential.
    ///
    /// # Errors
    /// The record codecs' refusals.
    pub fn store(&self) -> Result<MemPolicyStore, MdError> {
        let mut m = MemPolicyStore::default();
        for (k, v) in self.credential_rows()? {
            m.insert(k, v);
        }
        Ok(m)
    }
}

/// An in-memory metadata store of real encoded values: every snapshot sees the map as it was when it opened. It counts
/// snapshots (a refusal before any read opens none) and can fail like a lost quorum. Test-only.
#[derive(Default)]
pub struct MemPolicyStore {
    map: BTreeMap<Vec<u8>, Vec<u8>>,
    snapshots: AtomicUsize,
    down: bool,
    /// Snapshots take no TSO of their own ([`PolicySnapshot::read_ts`] answers `None`), as a pinned or leased one.
    no_tso: bool,
    trips: std::sync::Arc<AtomicUsize>,
    /// (S6.28 step 2) Where heads are stored: keys go in and come out logical, as through `PlacedTxn`/`PlacedSnap`.
    place: crate::head_place::Placement,
}

impl MemPolicyStore {
    /// Stores the encoded `value` at `key` as is (a test may plant a misplaced or malformed value); a complete head
    /// key is stored where the store's [`Placement`](crate::head_place::Placement) puts it.
    pub fn insert(&mut self, key: Vec<u8>, value: Vec<u8>) {
        self.map.insert(self.place.store_key(key), value);
    }
    /// Removes `key`.
    pub fn remove(&mut self, key: &[u8]) {
        self.map.remove(&self.place.store_key(key.to_vec()));
    }
    /// (S6.28 step 2) Stores heads under `place` from now on, and moves the heads already stored. Snapshots read through
    /// the same placement code as TiKV's (`walk_placed`, `scan_placed`).
    pub fn set_placement(&mut self, place: crate::head_place::Placement) {
        let old = self.place;
        self.map = std::mem::take(&mut self.map)
            .into_iter()
            .map(|(k, v)| (place.store_key(old.logical_key(k)), v))
            .collect();
        self.place = place;
    }
    /// The stored rows, keys as stored (heads in their group under a grouped placement).
    pub fn stored_keys(&self) -> Vec<Vec<u8>> {
        self.map.keys().cloned().collect()
    }
    /// (S3.5 pre-key item 6) Every stored `(key, value)`, keys as stored: the same rows a real-TiKV test seeds with
    /// [`put_raw_rows`], so it decides over the very records the in-memory tests do.
    pub fn stored_rows(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.map
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
    /// Every later snapshot reads but takes no TSO of its own (`read_ts` is `None`).
    pub fn set_no_tso(&mut self, no_tso: bool) {
        self.no_tso = no_tso;
    }
    /// Every later snapshot fails with `MD_QUORUM_UNAVAILABLE`.
    pub fn set_down(&mut self, down: bool) {
        self.down = down;
    }
    /// Snapshots opened so far.
    pub fn snapshots(&self) -> usize {
        self.snapshots.load(Ordering::SeqCst)
    }
    /// Store round trips so far, as TiKV would make them: one per `get`, one per `get_many` batch (sized by
    /// `authority::batch_lens`, as `TikvPolicySnapshot` sizes them), one per `scan`.
    pub fn trips(&self) -> usize {
        self.trips.load(Ordering::SeqCst)
    }
}

/// One [`MemPolicyStore`] snapshot, with its TSO-shaped stamp ([`mem_tso`]).
pub struct MemSnapshot(
    BTreeMap<Vec<u8>, Vec<u8>>,
    std::sync::Arc<AtomicUsize>,
    Option<u64>,
    crate::head_place::Placement,
);

/// A map read as TiKV's ordered key space, for the placement code.
struct MapScan<'a>(&'a BTreeMap<Vec<u8>, Vec<u8>>);

impl crate::head_place::RawScan for MapScan<'_> {
    async fn raw_scan(
        &mut self,
        range: core::ops::Range<Vec<u8>>,
        limit: u32,
    ) -> tikv_client::Result<Vec<tikv_client::KvPair>> {
        Ok(mem_scan(self.0, range.start, range.end, limit)
            .into_iter()
            .map(|(k, v)| tikv_client::KvPair(k.into(), v))
            .collect())
    }
}

fn kv_pairs(rows: Vec<tikv_client::KvPair>) -> Vec<(Vec<u8>, Vec<u8>)> {
    rows.into_iter()
        .map(|tikv_client::KvPair(k, v)| (Vec::<u8>::from(k), v))
        .collect()
}

/// (S3.5 pre-key item 6) Writes `rows` (encoded keys and values, as [`MemPolicyStore::stored_rows`] holds them) into
/// the real TiKV behind `authority` in one optimistic transaction: a real-TiKV test's seed, for a caller that may not
/// name the TiKV client (nv-stx-storage, SEAM-03 INV-MD-01). Test tooling only; no product or bed build has it.
///
/// # Errors
/// The store's failure class ([`crate::authority::map_client_error`]); nothing is written.
pub async fn put_raw_rows(
    authority: &crate::authority::TikvAuthority,
    rows: Vec<(Vec<u8>, Vec<u8>)>,
) -> Result<(), MdError> {
    use crate::authority::map_client_error;
    let mut t = authority
        .client()
        .begin_with_options(
            tikv_client::TransactionOptions::new_optimistic()
                .drop_check(tikv_client::CheckLevel::Warn),
        )
        .await
        .map_err(|e| map_client_error(&e, None))?;
    for (k, v) in rows {
        if let Err(e) = t.put(k, v).await {
            let _ = t.rollback().await;
            return Err(map_client_error(&e, None));
        }
    }
    t.commit()
        .await
        .map(|_| ())
        .map_err(|e| map_client_error(&e, None))
}

/// (S3.5 key-on (c)) Writes `rows` into the real TiKV behind `authority` as a policy writer commits them: one
/// pessimistic transaction that first reads every key locked (one `batch_get_for_update`), so a key another transaction
/// holds locked refuses it once the client's lock backoff is spent (nothing is written), then puts them and commits.
/// Answers the commit timestamp. Test tooling only.
///
/// # Errors
/// The store's failure class; nothing is written.
pub async fn put_raw_rows_locked(
    authority: &crate::authority::TikvAuthority,
    rows: Vec<(Vec<u8>, Vec<u8>)>,
) -> Result<u64, MdError> {
    use crate::authority::map_client_error;
    use tikv_client::TimestampExt as _;
    let mut t = authority
        .client()
        .begin_with_options(
            tikv_client::TransactionOptions::new_pessimistic()
                .drop_check(tikv_client::CheckLevel::Warn),
        )
        .await
        .map_err(|e| map_client_error(&e, None))?;
    let keys: Vec<Vec<u8>> = rows.iter().map(|(k, _)| k.clone()).collect();
    if let Err(e) = t.batch_get_for_update(keys).await {
        let _ = t.rollback().await;
        return Err(map_client_error(&e, None));
    }
    for (k, v) in rows {
        if let Err(e) = t.put(k, v).await {
            let _ = t.rollback().await;
            return Err(map_client_error(&e, None));
        }
    }
    match t.commit().await {
        Ok(ts) => Ok(ts.map_or(0, |t| t.version())),
        Err(e) => Err(map_client_error(&e, None)),
    }
}

/// (S3.5 pre-key item 6) Every stored `(key, value)` in `[lo, hi)`, at most `limit`, read raw at one fresh timestamp
/// from the real TiKV behind `authority`: a real-TiKV test's oracle of what a writer committed, independent of the
/// writer's own reads. Test tooling only.
///
/// # Errors
/// The store's failure class.
pub async fn scan_raw_rows(
    authority: &crate::authority::TikvAuthority,
    lo: Vec<u8>,
    hi: Vec<u8>,
    limit: u32,
) -> Result<Vec<(Vec<u8>, Vec<u8>)>, MdError> {
    let ts = authority
        .client()
        .current_timestamp()
        .await
        .map_err(|e| crate::authority::map_client_error(&e, None))?;
    scan_raw_rows_at(authority, lo, hi, limit, ts).await
}

/// (S3.5 key-on (c)) [`scan_raw_rows`] at the TSO `version` (a commit timestamp minus one reads what was committed
/// strictly before that commit). Test tooling only.
///
/// # Errors
/// The store's failure class.
pub async fn scan_raw_rows_at_version(
    authority: &crate::authority::TikvAuthority,
    lo: Vec<u8>,
    hi: Vec<u8>,
    limit: u32,
    version: u64,
) -> Result<Vec<(Vec<u8>, Vec<u8>)>, MdError> {
    use tikv_client::TimestampExt as _;
    scan_raw_rows_at(
        authority,
        lo,
        hi,
        limit,
        tikv_client::Timestamp::from_version(version),
    )
    .await
}

async fn scan_raw_rows_at(
    authority: &crate::authority::TikvAuthority,
    lo: Vec<u8>,
    hi: Vec<u8>,
    limit: u32,
    ts: tikv_client::Timestamp,
) -> Result<Vec<(Vec<u8>, Vec<u8>)>, MdError> {
    use crate::authority::map_client_error;
    let client = authority.client();
    let mut snap = client.snapshot(
        ts,
        tikv_client::TransactionOptions::new_optimistic().read_only(),
    );
    Ok(snap
        .scan(lo..hi, limit)
        .await
        .map_err(|e| map_client_error(&e, None))?
        .map(|p| {
            let (k, v): (tikv_client::Key, tikv_client::Value) = p.into();
            (Vec::<u8>::from(k), v)
        })
        .collect())
}

/// A test TSO: PD's shape (physical milliseconds above 18 logical bits), from a fixed physical time (9 November 2026;
/// no host clock is read) and strictly increasing in this process, as PD's is across its clients.
#[must_use]
pub fn mem_tso() -> u64 {
    // PD's 18 logical bits (`gc_safepoint::physical_ms`)
    static LAST: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(1_794_182_400_000 << 18);
    LAST.fetch_add(1, Ordering::AcqRel).saturating_add(1)
}

impl PolicySnapshot for MemSnapshot {
    fn read_ts(&self) -> Option<u64> {
        self.2
    }

    async fn get(&mut self, key: Vec<u8>) -> Result<Option<Vec<u8>>, MdError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        Ok(self.0.get(&self.3.store_key(key)).cloned())
    }

    async fn get_many(
        &mut self,
        keys: Vec<Vec<u8>>,
        max_value_len: usize,
    ) -> Result<Vec<Option<Vec<u8>>>, MdError> {
        let batches = crate::authority::batch_lens(&keys, max_value_len).len();
        self.1.fetch_add(batches, Ordering::SeqCst);
        Ok(keys
            .into_iter()
            .map(|k| self.0.get(&self.3.store_key(k)).cloned())
            .collect())
    }

    async fn scan(
        &mut self,
        start: Vec<u8>,
        end: Vec<u8>,
        limit: u32,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, MdError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        if start >= end {
            return Ok(Vec::new());
        }
        let rows = crate::head_place::scan_placed(&mut MapScan(&self.0), self.3, start..end, limit)
            .await
            .map_err(|e| crate::authority::map_client_error(&e, None))?;
        Ok(kv_pairs(rows))
    }

    async fn scan_heads(
        &mut self,
        start: Vec<u8>,
        end: Vec<u8>,
        limit: u32,
    ) -> Result<crate::lb_adapter::HeadBatch, MdError> {
        // the same bounded walk as `TikvPolicySnapshot::scan_heads` (LIST_WALK_BUDGET stored rows per read)
        self.1.fetch_add(1, Ordering::SeqCst);
        if start >= end {
            return Ok(crate::lb_adapter::HeadBatch::default());
        }
        let w = crate::head_place::walk_placed(
            &mut MapScan(&self.0),
            self.3,
            start..end,
            limit,
            crate::head_place::LIST_WALK_BUDGET,
        )
        .await
        .map_err(|e| crate::authority::map_client_error(&e, None))?;
        Ok(crate::lb_adapter::HeadBatch {
            rows: kv_pairs(w.rows),
            walked: w.walked,
            resume: w.resume,
        })
    }
}

/// `[start, end)` of an in-memory store, at most `limit` pairs, in key order (empty for a reverse range, as TiKV).
pub(crate) fn mem_scan(
    map: &BTreeMap<Vec<u8>, Vec<u8>>,
    start: Vec<u8>,
    end: Vec<u8>,
    limit: u32,
) -> Vec<(Vec<u8>, Vec<u8>)> {
    if start >= end {
        return Vec::new();
    }
    map.range(start..end)
        .take(usize::try_from(limit).unwrap_or(usize::MAX))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

impl PolicyStateStore for MemPolicyStore {
    type Snapshot = MemSnapshot;
    async fn snapshot(&self) -> Result<MemSnapshot, MdError> {
        self.snapshots.fetch_add(1, Ordering::SeqCst);
        if self.down {
            return Err(nv_stx_errors::NvStxError::builder(
                nv_stx_errors::md::MD_QUORUM_UNAVAILABLE,
            )
            .build());
        }
        Ok(MemSnapshot(
            self.map.clone(),
            std::sync::Arc::clone(&self.trips),
            (!self.no_tso).then(mem_tso),
            self.place,
        ))
    }
}

impl SecretOpener for &LbAdapterFixture {
    fn holds_ring(&self, scope: NamespaceScope) -> bool {
        // SEAM-14 INV-AUZ-41 OD-AUZ-29: (0.28) forwarded to the fixture's own ring, never a default
        self.opener.holds_ring(scope)
    }

    fn open(
        &self,
        scope: NamespaceScope,
        credential_id: CredentialId,
        sealed: &SealedSecret,
    ) -> Result<Zeroizing<[u8; SECRET_LEN]>, AuthError> {
        self.opener.open(scope, credential_id, sealed)
    }
}

impl crate::lb_adapter::seal::Sealed for &LbAdapterFixture {}

impl GuardStandIns for &LbAdapterFixture {
    fn principal_mirror(
        &self,
        scope: &NamespaceScope,
        principal: &PrincipalId,
    ) -> Option<NonZeroU64> {
        self.principal_mirrors
            .iter()
            .find(|(s, p, _)| s == scope && p == principal)
            .map(|(_, _, g)| *g)
    }
    fn principal_facts(
        &self,
        scope: &NamespaceScope,
        principal: &PrincipalId,
    ) -> Option<FencedFacts> {
        // SEAM-03 INV-MD-02: (0.32) keyed by the whole (tenant, namespace) scope and the principal, as the row holds it
        // SEAM-03 INV-MD-16: (0.32 §12 D13) the facts and the generation of that one joined row
        self.principal_facts
            .iter()
            .find(|(s, p, ..)| s == scope && p == principal)
            .map(|(_, _, f, g)| FencedFacts {
                facts: *f,
                mirror_generation: *g,
            })
    }
    fn tenant_mirror(&self, scope: &NamespaceScope) -> Option<NonZeroU64> {
        self.tenant_mirrors
            .iter()
            .find(|(s, _)| s == scope)
            .map(|(_, g)| *g)
    }
    fn namespace_owner(&self, scope: &NamespaceScope) -> Option<PrincipalId> {
        // SEAM-03 INV-MD-02: keyed by the whole (tenant, namespace) scope, never by the namespace ID alone
        self.namespace_owners
            .iter()
            .find(|(s, _)| s == scope)
            .map(|(_, p)| *p)
    }
    fn namespace_authority(&self, scope: &NamespaceScope) -> Option<NamespaceAuthorityStandIn> {
        // SEAM-03 INV-MD-02 OD-MD-36: keyed by the whole (tenant, namespace) scope, never by a caller-named ID
        self.namespace_authorities
            .iter()
            .find(|(s, _)| s == scope)
            .map(|(_, v)| v.clone())
    }
    fn endpoints_of(&self, scope: &NamespaceScope) -> Vec<(EndpointId, EndpointGeneration)> {
        // SEAM-03 INV-MD-02: only the asked scope's rows
        self.endpoints
            .iter()
            .filter(|(_, _, s)| s == scope)
            .map(|(e, g, _)| (*e, *g))
            .collect()
    }
}

// SEAM-03 OD-MD-29: the `cp019-token-root` ring of the skeleton (OD-MD-18 custody), sealed to test-doubles (B2)
impl TokenRootRing for &LbAdapterFixture {
    fn key(&self, key_id: u32) -> Option<RingKey<'_>> {
        self.token_root.iter().find(|(id, ..)| *id == key_id).map(
            |(_, state, not_after_ms, secret)| RingKey {
                secret,
                state: *state,
                not_after_ms: *not_after_ms,
            },
        )
    }
    fn active(&self) -> Option<u32> {
        self.token_root_active
    }
}

// SEAM-03 INV-MD-33 OD-MD-29: the ResolveRead holder stand-in of the skeleton (SEAM-11 records replace it)
impl HolderDirectory for &LbAdapterFixture {
    fn instance_of(&self, node: &NodeId) -> Option<InstanceRef> {
        self.holders
            .iter()
            .find(|(n, _)| n == node)
            .map(|(_, i)| *i)
    }
}

impl Clock for &LbAdapterFixture {
    fn now_ms(&self) -> Option<u64> {
        Some(self.now_ms)
    }
}

/// (S4.18 B3a) One development-loopback backup read's records and stand-ins.
#[path = "test_doubles_backup_read.rs"]
pub mod backup_read;

/// (S4.18 T2-1b-3) One accept's proposal, the kernel's readback and a stand-in for the kernel's acceptance.
#[path = "test_doubles_backup_accept.rs"]
pub mod backup_accept;

/// (S4.20 slice 1) The `AppendMeterCheckpoint` acceptance stand-in: the lb members' ServiceAssignments and the SEAM-18
/// `LbRelay` producers recorded for `(node, index)`. A separate fixture from [`LbAdapterFixture`], so an adapter test
/// wires meter ports only where it means to.
#[derive(Clone, Debug, Default)]
pub struct MeterFixture {
    assignments: Vec<(NodeId, NamespaceScope)>,
    producers: Vec<(NodeId, u16, nv_stx_types::id::ProducerId)>,
}

impl MeterFixture {
    /// The fixture of `assignments` (node, scope) and `producers` (node, index, producer; kind LbRelay).
    pub fn for_test(
        assignments: Vec<(NodeId, NamespaceScope)>,
        producers: Vec<(NodeId, u16, nv_stx_types::id::ProducerId)>,
    ) -> Self {
        Self {
            assignments,
            producers,
        }
    }
}

impl crate::lb_adapter::seal::Sealed for MeterFixture {}

// SEAM-25 INV-BIL-30: exact rows (SEAM-03 OD-MD-29), as the catalog's (SEAM-11 and SEAM-18 records replace them)
impl crate::lb_adapter::MeterAcceptance for MeterFixture {
    fn assigned_scope(
        &self,
        peer: &ServiceInstanceRef,
        namespace: &nv_stx_types::id::NamespaceId,
    ) -> Option<NamespaceScope> {
        self.assignments
            .iter()
            .find(|(n, s)| *n == peer.node && s.namespace == *namespace)
            .map(|(_, s)| *s)
    }
    fn producer_of(
        &self,
        node: &NodeId,
        kind: u8,
        index: u16,
    ) -> Option<nv_stx_types::id::ProducerId> {
        if kind != nv_stx_metadata::lb_adapter::PRODUCER_KIND_LB_RELAY {
            return None;
        }
        self.producers
            .iter()
            .find(|(n, i, _)| n == node && *i == index)
            .map(|(.., p)| *p)
    }
}
