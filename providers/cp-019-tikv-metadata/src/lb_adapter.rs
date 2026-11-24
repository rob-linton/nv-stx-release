//! The CP-019 nv-stx-lb metadata adapter server (SEAM-03 §3.16; SEAM-08 C2), D36 D12 part 2a: `LookupCredential`.
//!
//! The adapter answers SEAM-03's closed operation set over the logical messages of `md-lb-adapter.v1.proto`
//! (`nv_stx_metadata::lb_adapter::wire`). SEAM-08's `meta.proto` and its transport carry them, and they hand the
//! adapter the **authenticated** peer (`ServiceInstanceRef`); the adapter never trusts a request field for the
//! caller's identity.
//!
//! It serves `LookupCredential` (D12 part 2a) and, since SEAM-03 0.17 (D12 part 3b), `ReadPolicyState`: one read-only
//! snapshot ([`PolicyStateStore`]) under the endpoint's namespace, with the guard generations that have no record yet
//! taken from [`GuardStandIns`] (skeleton item (d), OD-MD-29, OD-MD-30). `ResolveRead` waits on its prerequisites.
//! Since SEAM-03 0.21 (the XO's Q1 (b) ruling) both read the real S3Credential `0x08` record (§3.6.11 R17), the ports
//! are bound once at construction ([`AdapterPorts`]), and [`LbAdapter::serve_meta`] dispatches one C2 META request.
//! Since SEAM-03 0.25 every `ReadPolicyState` answer carries the endpoint namespace's `NamespaceAuthorityView`: NsPolicy
//! stripe 0 read in the same snapshot, plus [`GuardStandIns::namespace_authority`] (OD-MD-36), which the product path
//! ([`NoStandIns`]) does not hold, so it refuses.
//!
//! The §3.16 acceptance rule needs two facts with no record codec yet: an endpoint's namespace at its current
//! generation (EndpointRecord `0x19`, SEAM-12) and the LB member's ServiceAssignment (`0x0E`, SEAM-11). Here they are
//! the ports [`EndpointDirectory`] and [`ServiceAssignments`]. In the single-node skeleton they are fixtures; the
//! record-backed implementations come with those seams' bodies. The credential itself comes from SEAM-14's
//! [`CredentialAuthority`], which alone opens the sealed secret.

use core::future::Future;
use core::num::NonZeroU64;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::token_seal::{RingKey, TokenRootRing, TokenSealer};
use nv_stx_auth::AuthError;
use nv_stx_auth::action::ActionId;
use nv_stx_auth::s3cred::{
    Clock, CredentialAuthority, CredentialKind, CredentialRestriction, CredentialState,
    RecordCredentialAuthority, RecordLookup, S3CredentialRecord, SECRET_LEN, SealedSecret,
    SecretOpener, is_record_access_key_id,
};
use nv_stx_errors::{Deadline, NvStxError, auz, err, md};
use nv_stx_metadata::authority::{
    BucketNameKey, BucketPolicyDocumentKey, BucketRecordKey, FolderSecurityKey, MdError,
    NamespaceKey, PluginBindingKey, PolicyStripeKey, PrincipalMirrorKey, Record,
    S3CredentialByIdKey, S3CredentialKey, STRIPES, StripeScope, Versioned,
};
use nv_stx_metadata::lb_adapter::wire;
use nv_stx_metadata::lb_adapter::{
    BucketPolicyState, CredentialAnswer, GuardRead, PolicyStateAnswer, SigningKey,
};
use nv_stx_metadata::records::credential::{
    CredentialKind as StoredKind, CredentialState as StoredState, S3CredentialBody,
};
use nv_stx_metadata::records::folder_security::FolderSecurity;
use nv_stx_metadata::records::plugin_binding::BindingSetHead;
use nv_stx_metadata::records::policy_state::{
    AssembledBucket, BucketNameEntry, BucketRecord, PolicyDocument, S3CredentialById, Versioning,
    assemble_bucket,
};
use nv_stx_metadata::records::principal_mirror::PrincipalMirror;
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::generation::EndpointGeneration;
use nv_stx_types::generation::PolicyGeneration;
use nv_stx_types::id::{BucketId, ClusterId, CredentialId, EndpointId, NodeId, PrincipalId};
use nv_stx_types::principal::PrincipalHome;
use nv_stx_types::topology::InstanceRef;
use nv_stx_types::{NamespaceScope, PolicyGuardKey, ServiceInstanceRef, ServiceRole};

#[path = "lb_adapter_buckets.rs"]
mod buckets;
#[path = "lb_adapter_counts.rs"]
mod counts;
#[path = "lb_adapter_folders.rs"]
mod folders;
#[path = "lb_adapter_indexes.rs"]
mod indexes;
#[path = "lb_adapter_limits.rs"]
mod limits;
#[path = "lb_adapter_list.rs"]
mod listing;
#[path = "lb_adapter_mpl.rs"]
mod multipart_listing;
/// q192 (i): `PolicyStateAnswer.namespace_owner` from the stored NamespaceOwnership and TenantRecord rows.
#[path = "lb_adapter_ns_owner.rs"]
pub(crate) mod ns_owner;
#[path = "lb_adapter_resolve.rs"]
mod resolve;
#[path = "lb_adapter_role_bindings.rs"]
mod role_bindings;
#[path = "lb_adapter_search.rs"]
mod search;
pub use resolve::{LAYOUT_V1, PLAN_TTL_MS, TOKEN_LIFETIME_MS};

/// (S4.18 B3a) Storage's `repository.get` reads (D1, D2): the Destination, the naming policy, the owner and the
/// owner's GetObject decision in one snapshot; a read beside the adapter, not an adapter operation.
#[path = "lb_adapter_backup_read.rs"]
pub mod backup_read;
/// Storage's exec reads (SEAM-03 0.30 §3.16 item (g); D9 E3): a read beside the adapter, in every build, sharing its
/// value path; not an adapter operation.
#[path = "exec_reads.rs"]
pub mod exec_reads;
/// (S3.9 slice 5) Storage's job request reads: the exact source version and the caller's `s3:GetObjectVersion`
/// decision on it in one snapshot; a read beside the adapter, not an adapter operation.
#[path = "lb_adapter_job_source.rs"]
pub mod job_source;
/// (S4.20 slice 1) C2 `AppendMeterCheckpoint`, the adapter's one write, and its meter ports.
#[path = "lb_adapter_meter.rs"]
pub mod meter;
pub use crate::own_producer::{ProducerIssuer, ProducerRegistry, RecordProducers};
/// (S3.5 key-on item 7) The publication commit's `Guard::PolicyGuards` check, over the same guard reads as the re-checks.
#[path = "policy_guards.rs"]
pub(crate) mod policy_guards;
pub use meter::{MeterAcceptance, MeterAppend, MeterFuture, MeterLog, MeterPorts};
use zeroize::Zeroizing;

/// An endpoint's namespace at its current generation (SEAM-12 §3.8 EndpointRecord; SEAM-03 §3.16 acceptance rule).
// SEAM-03 INV-MD-61 OD-MD-29: a skeleton port; its only implementations are sealed test-doubles fixtures until the
// EndpointRecord body (owner SEAM-12) replaces them
pub trait EndpointDirectory: Send + Sync {
    /// The `(tenant, namespace)` of `endpoint` if `generation` is its current generation; `None` for an unknown
    /// endpoint or any other generation. Never a guess and never a fallback.
    fn namespace_of(
        &self,
        endpoint: &EndpointId,
        generation: EndpointGeneration,
    ) -> Option<NamespaceScope>;
}

/// Whether an LB member is assigned to a namespace (SEAM-11 ServiceAssignment; SEAM-03 §3.16 acceptance rule).
// SEAM-03 INV-MD-61 OD-MD-29: (S4.21 5a) `assign_cache::RecordAcceptance` answers it from the ServiceAssignment 0x0E
// records; the adapters still built over the stand-ins (the catalog, the bed source, the fixtures) answer from those
pub trait ServiceAssignments: Send + Sync {
    /// True only when `peer` holds a current assignment for `scope`.
    fn is_assigned(&self, peer: &ServiceInstanceRef, scope: &NamespaceScope) -> bool;
}

/// One read-only snapshot of the metadata store: every read sees one timestamp (SEAM-03 §3.16 skeleton item (d)).
pub trait PolicySnapshot: Send {
    /// S6.22 slice A: the fresh TSO this snapshot reads at, when it took one of its own (a write's order stamp is taken
    /// from it); `None` for a pinned, leased or in-memory snapshot, which never orders a write.
    fn read_ts(&self) -> Option<u64> {
        None
    }

    /// The stored value of `key`, or `None` when it has no record.
    ///
    /// # Errors
    /// The store's failure class (`MD_QUORUM_UNAVAILABLE`, …), never an empty answer in place of a failure.
    fn get(
        &mut self,
        key: Vec<u8>,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, MdError>> + Send;

    /// The stored values of `keys` in the same order (`None` for a key with no record), at the snapshot's timestamp.
    /// The default reads them one by one; a store with a batch read overrides it with one round trip per batch, sized by
    /// `authority::batch_lens` from `max_value_len`, the largest stored value any of these keys can hold (D37: a 448-part
    /// object's read plan was 1,344 serial reads).
    ///
    /// # Errors
    /// The store's failure class, never a short answer in place of a failure (INV-MD-19).
    fn get_many(
        &mut self,
        keys: Vec<Vec<u8>>,
        max_value_len: usize,
    ) -> impl Future<Output = Result<Vec<Option<Vec<u8>>>, MdError>> + Send {
        let _ = max_value_len;
        async move {
            let mut out = Vec::with_capacity(keys.len());
            for k in keys {
                out.push(self.get(k).await?);
            }
            Ok(out)
        }
    }

    /// `key`'s stored value decoded as an `R` with every §3.5 check (`authority::decode_record`), or `None` when it
    /// has no record. The default reads the bytes and decodes them; a leased entry (S6 B1) decodes each of its own
    /// values once and answers later GETs from that (R2b), so a decode is never served past the entry's lease.
    ///
    /// # Errors
    /// The store's failure class, or the decode's refusal.
    fn get_decoded<R: Record + Clone + 'static>(
        &mut self,
        key: Vec<u8>,
    ) -> impl Future<Output = Result<Option<Versioned<R>>, MdError>> + Send {
        async move {
            match self.get(key.clone()).await? {
                None => Ok(None),
                Some(bytes) => crate::authority::decode_record::<R>(&key, &bytes).map(Some),
            }
        }
    }

    /// At most `limit` stored `(key, value)` pairs in `[start, end)`, in key order, at the snapshot's timestamp. The
    /// caller builds both bounds with `nv_stx_metadata`'s typed key builder (`list::HeadScan`), inside one family
    /// header (SEAM-03 INV-MD-07).
    ///
    /// # Errors
    /// The store's failure class, never a short or empty answer in place of a failure (INV-MD-19).
    fn scan(
        &mut self,
        start: Vec<u8>,
        end: Vec<u8>,
        limit: u32,
    ) -> impl Future<Output = Result<ScanPairs, MdError>> + Send;

    /// (S6.28 step 2) A LIST's read of the ObjectHead range `[start, end)`: at most `limit` heads, and how many stored
    /// rows it walked. Under a head-in-group layout it walks each object's other grouped rows too, so it stops after a
    /// bounded number of them and names where to resume ([`HeadBatch::resume`]); the page charges the walked rows to
    /// its scan budget (`list::PageBuilder::charge`). The default is [`PolicySnapshot::scan`]: every walked row a head.
    ///
    /// # Errors
    /// As [`PolicySnapshot::scan`].
    fn scan_heads(
        &mut self,
        start: Vec<u8>,
        end: Vec<u8>,
        limit: u32,
    ) -> impl Future<Output = Result<HeadBatch, MdError>> + Send {
        async move {
            let rows = self.scan(start, end, limit).await?;
            let walked = u32::try_from(rows.len()).unwrap_or(u32::MAX);
            Ok(HeadBatch {
                rows,
                walked,
                resume: None,
            })
        }
    }
}

/// (S6.28 step 2) One [`PolicySnapshot::scan_heads`] read.
#[derive(Debug, Default)]
pub struct HeadBatch {
    /// The heads read, `(logical key, value)` in key order.
    pub rows: ScanPairs,
    /// The stored rows the read walked, heads included.
    pub walked: u32,
    /// `Some(head key)`: the read stopped on its row budget before `limit` heads or the range's end. Every head up to
    /// and including that object's was read; the next read starts strictly after that object. `None`: `rows` is the
    /// whole answer (`limit` heads, or the range's end).
    pub resume: Option<Vec<u8>>,
}

/// A borrowed snapshot reads as the snapshot itself (so a [`Prefetch`] can wrap either `&mut P` or an owned one).
impl<P: PolicySnapshot> PolicySnapshot for &mut P {
    fn read_ts(&self) -> Option<u64> {
        (**self).read_ts()
    }

    fn get(
        &mut self,
        key: Vec<u8>,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, MdError>> + Send {
        (**self).get(key)
    }

    fn get_many(
        &mut self,
        keys: Vec<Vec<u8>>,
        max_value_len: usize,
    ) -> impl Future<Output = Result<Vec<Option<Vec<u8>>>, MdError>> + Send {
        (**self).get_many(keys, max_value_len)
    }

    fn get_decoded<R: Record + Clone + 'static>(
        &mut self,
        key: Vec<u8>,
    ) -> impl Future<Output = Result<Option<Versioned<R>>, MdError>> + Send {
        (**self).get_decoded::<R>(key)
    }

    fn scan(
        &mut self,
        start: Vec<u8>,
        end: Vec<u8>,
        limit: u32,
    ) -> impl Future<Output = Result<ScanPairs, MdError>> + Send {
        (**self).scan(start, end, limit)
    }

    fn scan_heads(
        &mut self,
        start: Vec<u8>,
        end: Vec<u8>,
        limit: u32,
    ) -> impl Future<Output = Result<HeadBatch, MdError>> + Send {
        (**self).scan_heads(start, end, limit)
    }
}

/// Stored `(key, value)` pairs of one [`PolicySnapshot::scan`], in key order.
pub type ScanPairs = Vec<(Vec<u8>, Vec<u8>)>;

/// Opens [`PolicySnapshot`]s: `TikvAuthority` in production, an in-memory store in unit tests. No write, lock or commit
/// is reachable through it.
// SEAM-03 INV-MD-34 OD-MD-30: the adapter's read path is a read-only snapshot, never a transaction
pub trait PolicyStateStore: Send + Sync {
    type Snapshot: PolicySnapshot;
    /// A snapshot at the store's current timestamp.
    ///
    /// # Errors
    /// The store's failure class.
    fn snapshot(&self) -> impl Future<Output = Result<Self::Snapshot, MdError>> + Send;

    /// (S4.2 C1) The whole-bucket version counts of namespace `ns`'s `bucket` at one fresh timestamp, under a
    /// namespace snapshot lease the store registers and releases (`count_versions.rs`). Called only by the broker's
    /// `CountVersions`, after its own admission. A store with no GC coordination (every store but `TikvAuthority`)
    /// cannot protect the read, so the default refuses.
    ///
    /// # Errors
    /// `MD_AUTHORITY_UNAVAILABLE` by default; `TikvAuthority`'s as its `count_bucket_versions_now`.
    fn count_versions_now(
        &self,
        ns: &NamespaceScope,
        bucket: BucketId,
        deadline: Deadline,
    ) -> impl Future<Output = Result<crate::count_versions::BucketVersionCount, MdError>> + Send
    {
        let _ = (ns, bucket, deadline);
        core::future::ready(Err(
            NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build()
        ))
    }
}

/// The seal of [`GuardStandIns`] (lane nv-stx's #618 owner follow-up 1). The module is not `pub`, so no crate outside
/// CP-019 can name `Sealed`, and so none can implement `GuardStandIns`. The one door is
/// `test_doubles::GuardStandInsSeal`, which exists only in `cfg(test)` and `test-doubles` builds, for CP-019's own
/// out-of-crate test targets (the `tikv-pd-fit` scenarios); `test-doubles` is sealed by SEAM-01 `[mint.dev-only]` and
/// refused by `xtask dist`.
// SEAM-03 INV-MD-61 OD-MD-29: only CP-019 (and test-doubles builds) may serve stand-in guard values
pub(crate) mod seal {
    /// Implemented only inside CP-019, beside each `GuardStandIns` implementation.
    pub trait Sealed {}
}

/// Guard generations that have no MD record or body yet (SEAM-03 §3.16 skeleton item (d)). Since 0.21 the `0x08`
/// credential generation is read from the record itself and is no longer a stand-in.
///
/// **Sealed.** Only CP-019 implements it: [`NoStandIns`] (every product build), `bed_source::BedConfigSource` and its
/// shared form `bed_source::SharedBedSource` (`bed-config-source`) and the `test_doubles` fixture. A crate outside CP-019 cannot, because the supertrait's module
/// is private. In a `test-doubles` build, CP-019's own test targets go through `test_doubles::GuardStandInsSeal`. This
/// door, compiled only with that feature:
#[cfg_attr(not(feature = "test-doubles"), doc = "```compile_fail")]
#[cfg_attr(feature = "test-doubles", doc = "```")]
/// use core::num::NonZeroU64;
/// use nv_stx_cp_019_tikv_metadata::lb_adapter::{GuardStandIns, NamespaceAuthorityStandIn};
/// use nv_stx_cp_019_tikv_metadata::test_doubles::GuardStandInsSeal;
/// use nv_stx_types::NamespaceScope;
/// use nv_stx_types::id::PrincipalId;
/// struct Outside;
/// impl GuardStandInsSeal for Outside {}
/// impl GuardStandIns for Outside {
///     fn principal_mirror(&self, _: &NamespaceScope, _: &PrincipalId) -> Option<NonZeroU64> { None }
///     fn tenant_mirror(&self, _: &NamespaceScope) -> Option<NonZeroU64> { None }
///     fn namespace_owner(&self, _: &NamespaceScope) -> Option<PrincipalId> { None }
///     fn namespace_authority(&self, _: &NamespaceScope) -> Option<NamespaceAuthorityStandIn> { None }
/// }
/// ```
///
/// In every build, an outside type without the seal is refused:
///
/// ```compile_fail
/// use core::num::NonZeroU64;
/// use nv_stx_cp_019_tikv_metadata::lb_adapter::{GuardStandIns, NamespaceAuthorityStandIn};
/// use nv_stx_types::NamespaceScope;
/// use nv_stx_types::id::PrincipalId;
/// struct Outside;
/// impl GuardStandIns for Outside {
///     fn principal_mirror(&self, _: &NamespaceScope, _: &PrincipalId) -> Option<NonZeroU64> { None }
///     fn tenant_mirror(&self, _: &NamespaceScope) -> Option<NonZeroU64> { None }
///     fn namespace_owner(&self, _: &NamespaceScope) -> Option<PrincipalId> { None }
///     fn namespace_authority(&self, _: &NamespaceScope) -> Option<NamespaceAuthorityStandIn> { None }
/// }
/// ```
///
/// and so is naming the seal's private path:
///
/// ```compile_fail
/// struct Outside;
/// impl nv_stx_cp_019_tikv_metadata::lb_adapter::seal::Sealed for Outside {}
/// ```
// SEAM-03 INV-MD-61 OD-MD-29: a skeleton port; implemented by the sealed test-doubles fixture and the bed-only source
// until the owners' records land (the OD-MD-24 principal and tenant mirrors, SEAM-14 TenantRecord.root_principal)
pub trait GuardStandIns: seal::Sealed + Send + Sync {
    /// The namespace mirror of a principal's state generation.
    fn principal_mirror(
        &self,
        scope: &NamespaceScope,
        principal: &PrincipalId,
    ) -> Option<NonZeroU64>;
    /// (SEAM-03 0.32) The principal's kind, home and membership state as `scope`'s namespace mirror holds them,
    /// together with the `PrincipalMirror(p)` generation of the **same** (namespace, principal) row, which fences them
    /// (§12 D13: one call, one row; never a second [`principal_mirror`](Self::principal_mirror) lookup). `None` when no
    /// facts are held, which `LookupCredential` answers exactly as an unknown access key (never a default). The default
    /// body holds none, so an implementor that serves no facts need not name it.
    fn principal_facts(
        &self,
        _scope: &NamespaceScope,
        _principal: &PrincipalId,
    ) -> Option<FencedFacts> {
        None
    }
    /// The namespace mirror of the tenant policy generation.
    fn tenant_mirror(&self, scope: &NamespaceScope) -> Option<NonZeroU64>;
    /// The tenant root principal of `scope`'s namespace (SEAM-03 0.18; SEAM-14 §3.3 `TenantRecord.root_principal`,
    /// fenced by `TenantMirror(ns)`); `None` when no value is held.
    fn namespace_owner(&self, scope: &NamespaceScope) -> Option<PrincipalId>;
    /// The eight namespace-authority facts with no record body yet (SEAM-03 0.25 §3.16, OD-MD-36), looked up by the
    /// endpoint's own `scope`; `None` when no value is held, which `ReadPolicyState` refuses (never a default).
    fn namespace_authority(&self, scope: &NamespaceScope) -> Option<NamespaceAuthorityStandIn>;
    /// The endpoints of `scope`'s namespace at their current generation (SEAM-03 0.30 §3.16 item (g), OD-MD-29 item
    /// (1)), for storage's exec reads. None by default: a source that holds no endpoint rows answers no endpoint.
    fn endpoints_of(&self, _scope: &NamespaceScope) -> Vec<(EndpointId, EndpointGeneration)> {
        Vec::new()
    }
}

// (S1.23 P11) `PrincipalFacts`, `FencedFacts` and `NamespaceAuthorityStandIn` live in nv-stx-metadata, beside the one
// catalog parser that builds them; these paths keep resolving, with the two field types they carry
pub use nv_stx_metadata::lb_adapter::{
    FencedFacts, MembershipFact, NamespaceAuthorityStandIn, PrincipalFacts, ReadAudit,
};

/// The product path's stand-ins: none (SEAM-03 0.25 §3.16 skeleton item (d); lane nv-stx8's condition C1). A build with
/// neither `test-doubles` nor `bed-config-source` has no other `GuardStandIns`, so its `ReadPolicyState` refuses with
/// `MD_VALUE_MALFORMED` before any read and never answers a stand-in value; the principal and tenant mirrors are likewise
/// absent, which the answer check refuses.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoStandIns;

impl seal::Sealed for NoStandIns {}

// SEAM-03 INV-MD-61 OD-MD-36: a release build never serves a stand-in; every value here is "not held"
impl GuardStandIns for NoStandIns {
    fn principal_mirror(&self, _: &NamespaceScope, _: &PrincipalId) -> Option<NonZeroU64> {
        None
    }
    // SEAM-03 INV-MD-61 OD-MD-29: (0.32) the product path holds no principal facts, so every key answers as unknown
    // until the OD-MD-24 mirror records and SEAM-14's 0x42 body exist (uniform across keys: no existence oracle)
    fn principal_facts(&self, _: &NamespaceScope, _: &PrincipalId) -> Option<FencedFacts> {
        None
    }
    fn tenant_mirror(&self, _: &NamespaceScope) -> Option<NonZeroU64> {
        None
    }
    fn namespace_owner(&self, _: &NamespaceScope) -> Option<PrincipalId> {
        None
    }
    fn namespace_authority(&self, _: &NamespaceScope) -> Option<NamespaceAuthorityStandIn> {
        None
    }
}

/// The adapter's ports, bound once at construction (SEAM-03 0.21 §3.16): the endpoint directory, the service
/// assignments, the metadata store, the guard stand-ins, the `s3-credential-seal` opener and the trusted clock. Storage
/// builds them from `TikvAuthority` plus the bed source in a bed build, or from the sealed fixture in tests; an
/// operation that needs no port of a kind takes `()` there.
pub struct AdapterPorts<E, S, P, G, O, K, R, H> {
    pub endpoints: E,
    pub assignments: S,
    pub store: P,
    pub guards: G,
    pub opener: O,
    pub clock: K,
    /// (0.22) The `cp019-token-root` ring that seals `ResolveRead`'s kind-8 tokens.
    pub ring: R,
    /// (0.22) Node → the storage instance serving it, for `ResolveRead`'s candidates.
    pub holders: H,
    /// (0.22) The cluster's `authority_id` for sealed tokens (OD-MD-29 stand-in until the cluster identity record).
    pub cluster: ClusterId,
}

/// The adapter server over its ports. It holds one long-lived [`TokenSealer`], so the per-key seal counters
/// (SEAM-03 §3.10) count every token this server seals, and (SEAM-14 0.28) one [`IntegrityAlarm`] and the ring-outage
/// transition flag.
pub struct LbAdapter<E, S, P, G, O, K, R, H> {
    ports: AdapterPorts<E, S, P, G, O, K, R, H>,
    sealer: TokenSealer,
    alarm: IntegrityAlarm,
    /// True while the last `LookupCredential` found no `s3-credential-seal` ring held: the outage warning is written
    /// once per transition into that state, never once per request.
    ring_missing: AtomicBool,
    /// The authorization providers admitted on this host, for the broker's search (SEAM-14 INV-AUZ-62). `None`, the
    /// default, admits none: a namespace that selects a provider is then refused, never decided owner-only.
    authz_providers: Option<AuthzProviders>,
    /// The heads one search page may examine (SEAM-03 §3.11: [`nv_stx_metadata::list::SEARCH_SCAN_BUDGET`]).
    search_scan_budget: u32,
    /// (S4.20 slice 1) The meter ports `AppendMeterCheckpoint` is served with; `None`, the default and every product
    /// build, answers it `ERR_FEATURE_DISABLED`.
    meter: Option<MeterPorts>,
    /// (OQ-D0-17 (B) slice 1) The broker's meta-health read; `None`, the default, answers it `ERR_FEATURE_DISABLED`.
    meta_health: Option<std::sync::Arc<dyn crate::meta_health::MetaHealthSource>>,
}

/// The host's admitted, healthy instance of an authorization provider, if any (`resolve_evaluator`'s `admitted`).
pub type AuthzProviders = std::sync::Arc<
    dyn Fn(
            &nv_stx_types::ProviderRef,
        ) -> Option<std::sync::Arc<dyn nv_stx_auth::decision::AuthorizationEvaluator>>
        + Send
        + Sync,
>;

/// Most credential records the integrity alarm remembers (nv-stx3's interim ruling as SEAM-18 owner, 5 November 2026).
pub const INTEGRITY_ALARM_KEYS: usize = 1_024;

/// Why one credential record was refused as an integrity fault (SEAM-14 0.28 §3.8, the placement rule's second class).
/// A typed internal reason: it reaches the log only, and every caller sees the unknown-key answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntegrityReason {
    /// `derive` step 7: the held ring's member did not open the sealed secret (`AuthError::SealIntegrity`).
    Aead,
    /// The stored `0x08` value does not decode (`MD_VALUE_MALFORMED`).
    Malformed,
    /// The stored `0x08` value's owner stamp is another namespace's (`MD_OWNERSHIP_MISMATCH`, INV-MD-05).
    ForeignOwner,
}

impl IntegrityReason {
    /// How many reasons there are: the length of the per-reason counter array (SEAM-14 0.29). The reason set is open
    /// (nv-stx3's ruling as SEAM-18 owner for 0.16, pending: registered in the row, append-only), so
    /// [`IntegrityAlarm`]'s exhaustive counter match makes a new reason fail to compile until this grows.
    pub const COUNT: usize = 3;

    /// The `reason` field value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aead => "aead",
            Self::Malformed => "malformed",
            Self::ForeignOwner => "foreign_owner",
        }
    }
}

/// What one alarm is deduplicated by (SEAM-14 0.29: the record and the reason). A record that decoded names its
/// credential and generation; one that did not decode has neither, so it is deduplicated by the read scope and the
/// access key ID it was read under (kept in memory, never written to the event). A record faulting for a second reason
/// is a second key, so its event is never suppressed by the first.
#[derive(Clone, PartialEq, Eq)]
enum AlarmKey {
    Credential(CredentialId, CredentialGeneration, IntegrityReason),
    StoredKey(NamespaceScope, Vec<u8>, IntegrityReason),
}

impl AlarmKey {
    /// The reason, read from the key so the event's reason and the deduplication key can never disagree.
    fn reason(&self) -> IntegrityReason {
        match self {
            Self::Credential(_, _, r) | Self::StoredKey(_, _, r) => *r,
        }
    }
}

/// SEAM-18 0.16's `record_fingerprint` (pending, nv-stx3): the first 8 bytes of SHA-256 over the stored `0x08` record's
/// metadata key bytes, as 16 lowercase hex characters. An operator-only locator: it names one stored key without the
/// access key ID. CPU-only (one SHA-256 over a key of about 60 bytes; no I/O, no wait).
fn record_fingerprint(stored_key: &[u8]) -> String {
    use core::fmt::Write as _;
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, stored_key);
    digest
        .as_ref()
        .iter()
        .take(8)
        .fold(String::with_capacity(16), |mut s, b| {
            // writing to a String cannot fail
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// The per-record integrity alarm (SEAM-14 0.28, 0.29; nv-stx3's interim ruling as SEAM-18 owner, 5 November 2026): one
/// `tracing::error!` per record and reason per process, plus an occurrence count of every fault per reason. It never
/// changes an answer.
pub struct IntegrityAlarm {
    /// The keys already alarmed, least recently seen first, at most [`INTEGRITY_ALARM_KEYS`].
    seen: Mutex<VecDeque<AlarmKey>>,
    /// Every fault, deduplicated or not, one counter per [`IntegrityReason`] (the SEAM-18 counter's `reason` label);
    /// the SEAM-18 counter is wired to them once its row exists.
    faults: [AtomicU64; IntegrityReason::COUNT],
}

impl Default for IntegrityAlarm {
    fn default() -> Self {
        Self {
            seen: Mutex::new(VecDeque::with_capacity(INTEGRITY_ALARM_KEYS)),
            faults: core::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}

impl IntegrityAlarm {
    /// Every fault counted so far, all reasons together (the in-process occurrence counters; read by tests until
    /// SEAM-18's row exists).
    pub fn faults(&self) -> u64 {
        self.faults
            .iter()
            .map(|c| c.load(Ordering::Relaxed))
            .fold(0, u64::saturating_add)
    }

    /// The faults counted so far for one `reason` (SEAM-14 0.29).
    pub fn faults_for(&self, reason: IntegrityReason) -> u64 {
        self.counter(reason).load(Ordering::Relaxed)
    }

    /// The counter of `reason`. Exhaustive with literal indices: a new reason fails to compile until it has an arm, and
    /// an arm past [`IntegrityReason::COUNT`] is a constant out-of-bounds index, which rustc refuses.
    fn counter(&self, reason: IntegrityReason) -> &AtomicU64 {
        match reason {
            IntegrityReason::Aead => &self.faults[0],
            IntegrityReason::Malformed => &self.faults[1],
            IntegrityReason::ForeignOwner => &self.faults[2],
        }
    }

    /// True when `key` has not been alarmed (or was evicted): it is remembered as the most recent. A key already held
    /// moves to the most recent place and is suppressed. A new key is never suppressed, so a full set evicts the least
    /// recently seen key rather than silence the alarm.
    ///
    /// Never waits (SEAM-18 0.16 plan check: the answer must not wait on anything the unknown-key path does not also
    /// do): when another fault holds the set, this answers true without remembering the key, so the event may repeat
    /// but is never lost and the caller never blocks.
    fn first_sight(&self, key: &AlarmKey) -> bool {
        let mut seen = match self.seen.try_lock() {
            Ok(seen) => seen,
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return true,
        };
        if let Some(at) = seen.iter().position(|k| k == key) {
            if let Some(k) = seen.remove(at) {
                seen.push_back(k);
            }
            return false;
        }
        if seen.len() >= INTEGRITY_ALARM_KEYS {
            seen.pop_front();
        }
        seen.push_back(key.clone());
        true
    }

    /// Counts one fault under `key`'s reason and, on the key's first sight, writes the event. `scope` is the read
    /// scope; the credential IDs and the reason come from `key` alone.
    fn raise(&self, key: AlarmKey, scope: &NamespaceScope) {
        let reason = key.reason();
        // SEAM-14 INV-AUZ-41 OD-AUZ-29: (0.29) one counter per reason; the event logs its own reason's count
        let faults = self
            .counter(reason)
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if !self.first_sight(&key) {
            return;
        }
        // SEAM-14 OD-AUZ-29: interim for SEAM-18 kind auz.credential.seal_integrity_failed (owed, nv-stx3 ruling 5 Nov 2026)
        // SEAM-14 INV-AUZ-41: IDs only, never the access key ID, the secret, the sealed bytes or the ring version. No
        // fsync, no I/O of its own and no wait before the answer: the event goes to the installed subscriber (none in
        // nv-stx-storage today; SEAM-18's must not block on this callsite), the counter is one atomic add
        match &key {
            AlarmKey::Credential(credential_id, credential_generation, _) => tracing::error!(
                ?credential_id,
                ?credential_generation,
                tenant_id = ?scope.tenant,
                namespace_id = ?scope.namespace,
                reason = reason.as_str(),
                faults,
                "auz.credential: integrity fault on one credential record; answered as an unknown key"
            ),
            // a record that did not decode has no credential ID or generation: both fields are absent
            AlarmKey::StoredKey(read_scope, akid, _) => {
                // SEAM-14 INV-AUZ-41 OD-AUZ-29: (0.29) SEAM-18 0.16's operator-only locator, computed only on first
                // sight (a repeat costs nothing) from the key this alarm deduplicates on, so the two cannot disagree.
                // It is the stored key's hash prefix, never the access key ID. The key re-encodes exactly as
                // read_credential encoded it; if it ever did not, the field is absent and the answer is unchanged
                let fingerprint = S3CredentialKey {
                    access_key_id: akid.clone(),
                }
                .encode_in(read_scope)
                .ok()
                .map(|k| record_fingerprint(&k));
                tracing::error!(
                    tenant_id = ?scope.tenant,
                    namespace_id = ?scope.namespace,
                    reason = reason.as_str(),
                    record_fingerprint = fingerprint.as_deref(),
                    faults,
                    "auz.credential: integrity fault on one credential record; answered as an unknown key"
                )
            }
        }
    }
}

/// The storage instance a node's records are served by (SEAM-11 ServiceAssignment / instance records; SEAM-03 0.22
/// §3.16 skeleton item (f)). `None` when the node has no current instance: that placement is skipped, never guessed.
// SEAM-03 INV-MD-33 OD-MD-29: a skeleton port; implemented by the sealed fixture and the bed-only source until SEAM-11's
// records replace it. A hint, never authority: no candidate is never an error (the LB falls back)
pub trait HolderDirectory: Send + Sync {
    /// The current instance serving `node`.
    fn instance_of(&self, node: &NodeId) -> Option<InstanceRef>;
}

/// No holders: every answer has zero candidates and the LB falls back (D-open-2). For adapters whose tests do not
/// exercise `ResolveRead`.
impl HolderDirectory for () {
    fn instance_of(&self, _: &NodeId) -> Option<InstanceRef> {
        None
    }
}

/// No ring: nothing can be sealed, so a `ResolveRead` that reaches the seal step answers `ERR_INTERNAL`. For adapters
/// whose tests do not exercise `ResolveRead`.
impl TokenRootRing for () {
    fn key(&self, _: u32) -> Option<RingKey<'_>> {
        None
    }
    fn active(&self) -> Option<u32> {
        None
    }
}

/// SEAM-08 §3.20 C2 method IDs (SEAM-08 table "Method | ID"; this crate never imports SEAM-08's protos). ID 5 is
/// reserved and never reused.
pub mod method {
    pub const RESOLVE_READ: u16 = 1;
    pub const PAGE_WINDOW: u16 = 2;
    pub const SUBSCRIBE_INVALIDATIONS: u16 = 3;
    pub const LOOKUP_CREDENTIAL: u16 = 4;
    pub const LOOKUP_LIMITS: u16 = 6;
    pub const APPEND_METER_CHECKPOINT: u16 = 7;
    pub const READ_POLICY_STATE: u16 = 8;
    pub const READ_TIME_STATE: u16 = 9;
    /// ListObjectsV2 pages (XO ruling R1, 6 November 2026: the next free ID, SEAM-08 §3.20).
    pub const LIST_OBJECTS: u16 = 10;
    /// The namespace's buckets for ListBuckets (bucket ops PR2a, 6 November 2026: the next free ID, SEAM-08 §3.20).
    pub const LIST_BUCKETS: u16 = 11;
    /// Pilot multipart listing: a bucket's in-progress uploads (the next free ID after main's 11
    /// `ListBuckets`, #777).
    pub const LIST_UPLOADS: u16 = 12;
    /// Pilot multipart listing: one upload's parts.
    pub const LIST_PARTS: u16 = 13;
    /// (S4.21 5b-2) The calling lb's own SEAM-18 `LbRelay` producer, minted and recorded on its first ask (the next
    /// free ID after main's 14, S6.23 M5a's bed-only `ReadClusterMembership`, which storage's bed relay serves and this
    /// adapter does not; SEAM-08 owner nv-stx, 17 November 2026; SEAM-08 feature bit 14, like method 7).
    pub const OWN_METER_PRODUCER: u16 = 15;
}

/// Why `serve_meta` gave no answer.
#[derive(Debug)]
pub enum ServeMetaError {
    /// The method ID is not a C2 method (ID 5, reserved, included): SEAM-08's `METHOD_UNSUPPORTED` (`RpcStatus` 8),
    /// which the transport renders; it carries no SEAM-20 code (SEAM-08 L270, L1343, L1600).
    MethodUnsupported,
    /// The method ran and refused, with its documented code.
    Failed(NvStxError),
}

fn error(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).build()
}

fn not_assigned() -> NvStxError {
    error(auz::AUZ_SERVICE_NOT_ASSIGNED)
}

/// SEAM-14 `AuthError` to its registered code. `InvalidInput` (a date or region outside SEAM-07's bounds) is a
/// malformed request.
fn auth_error(e: AuthError) -> NvStxError {
    error(match e {
        AuthError::CredentialUnknown => auz::AUZ_CREDENTIAL_UNKNOWN,
        AuthError::CredentialRevoked => auz::AUZ_CREDENTIAL_REVOKED,
        AuthError::ServiceNotAssigned => auz::AUZ_SERVICE_NOT_ASSIGNED,
        AuthError::TimeUntrusted => auz::AUZ_TIME_UNTRUSTED,
        AuthError::DependencyUnavailable => auz::AUZ_DEPENDENCY_UNAVAILABLE,
        // SEAM-14 INV-AUZ-41 OD-AUZ-29: (0.28) a held ring that does not open one record answers exactly like an
        // unknown key; without this arm it would be a third, key-dependent answer (ERR_INTERNAL)
        AuthError::SealIntegrity => auz::AUZ_CREDENTIAL_UNKNOWN,
        AuthError::LoginFailed => auz::AUZ_LOGIN_FAILED,
        AuthError::InvalidInput => err::ERR_MALFORMED_MESSAGE,
        // SEAM-20 INV-ERR-01: an AuthError this adapter does not know yet fails closed as an internal error, never as
        // an answer
        _ => err::ERR_INTERNAL,
    })
}

impl<E, S, P, G, O, K, R, H> LbAdapter<E, S, P, G, O, K, R, H> {
    /// Composes the adapter over its ports.
    pub fn new(ports: AdapterPorts<E, S, P, G, O, K, R, H>) -> Self {
        Self {
            ports,
            sealer: TokenSealer::new(),
            alarm: IntegrityAlarm::default(),
            ring_missing: AtomicBool::new(false),
            authz_providers: None,
            search_scan_budget: nv_stx_metadata::list::SEARCH_SCAN_BUDGET,
            meter: None,
            meta_health: None,
        }
    }

    /// The same adapter answering the broker's meta-health read through `source` (OQ-D0-17 (B) slice 1; storage passes
    /// [`crate::authority::TikvAuthority::meta_health_reader`], CP-019's own PD link).
    #[must_use]
    pub fn with_meta_health(
        mut self,
        source: std::sync::Arc<dyn crate::meta_health::MetaHealthSource>,
    ) -> Self {
        self.meta_health = Some(source);
        self
    }

    /// The same adapter with the host's admitted authorization providers, which the broker's search resolves a
    /// namespace's selected provider through (SEAM-14 INV-AUZ-62).
    #[must_use]
    pub fn with_authz_providers(mut self, providers: AuthzProviders) -> Self {
        self.authz_providers = Some(providers);
        self
    }

    /// The same adapter with a smaller search scan budget: a test of the budget-ended page.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_search_scan_budget(mut self, heads: u32) -> Self {
        self.search_scan_budget = heads.max(1);
        self
    }

    /// The ports the adapter was built with.
    pub fn ports(&self) -> &AdapterPorts<E, S, P, G, O, K, R, H> {
        &self.ports
    }

    /// The credential integrity alarm (its occurrence counter).
    pub fn integrity_alarm(&self) -> &IntegrityAlarm {
        &self.alarm
    }

    /// The adapter's token sealer (its seal counters).
    pub fn sealer(&self) -> &TokenSealer {
        &self.sealer
    }
}

/// The one `0x08` record read for a request, handed to SEAM-14's `RecordCredentialAuthority`: it answers only the scope
/// and access key it was read for (SEAM-14 INV-AUZ-18).
struct Prefetched {
    scope: NamespaceScope,
    record: Option<S3CredentialRecord>,
}

impl RecordLookup for Prefetched {
    fn lookup(&self, scope: NamespaceScope, access_key_id: &str) -> Option<S3CredentialRecord> {
        self.record
            .as_ref()
            .filter(|r| scope == self.scope && r.scope == scope && r.access_key_id == access_key_id)
            .cloned()
    }
}

/// A port borrowed for one derive.
struct ByRef<'a, T>(&'a T);

impl<T: SecretOpener> SecretOpener for ByRef<'_, T> {
    fn holds_ring(&self, scope: NamespaceScope) -> bool {
        // SEAM-14 INV-AUZ-41 OD-AUZ-29: (0.28) forwarded, never a default, so a wrapper cannot fail open
        self.0.holds_ring(scope)
    }

    fn open(
        &self,
        scope: NamespaceScope,
        credential_id: CredentialId,
        sealed: &SealedSecret,
    ) -> Result<Zeroizing<[u8; SECRET_LEN]>, AuthError> {
        self.0.open(scope, credential_id, sealed)
    }
}

impl<T: Clock> Clock for ByRef<'_, T> {
    fn now_ms(&self) -> Option<u64> {
        self.0.now_ms()
    }
}

impl<E, S, P, G, O, K, R, H> LbAdapter<E, S, P, G, O, K, R, H>
where
    E: EndpointDirectory,
    S: ServiceAssignments,
    P: PolicyStateStore,
    G: GuardStandIns,
    O: SecretOpener,
    K: Clock,
{
    /// C2 `LookupCredential` (SEAM-08 method 4): the encoded `CredentialAnswer` for one encoded
    /// `LookupCredentialRequest` from the authenticated `peer`. The bytes hold the signing key and are wiped on drop.
    ///
    /// Since SEAM-03 0.21 the credential is the real S3Credential `0x08` record (§3.6.11 R17), read in one snapshot of
    /// the store under the endpoint's namespace, and SEAM-14's `RecordCredentialAuthority` derives the key from it.
    ///
    /// # Errors
    /// - `ERR_MALFORMED_MESSAGE`: the request is outside its fixed §3.16 shape (refused before any lookup), or its date
    ///   or region is outside SEAM-07's bounds.
    /// - `AUZ_SERVICE_NOT_ASSIGNED`: the peer is not nv-stx-lb, the endpoint is unknown or not at that generation, or
    ///   the peer is not assigned to the endpoint's namespace. All three give the same answer, before any read.
    /// - `AUZ_DEPENDENCY_UNAVAILABLE` (SEAM-14 0.28): no `s3-credential-seal` ring is held for the endpoint's scope.
    ///   One answer for every key, after the role, endpoint and assignment checks and before any read.
    /// - `AUZ_CREDENTIAL_UNKNOWN`: the access key is unknown in that namespace, whether it exists elsewhere or nowhere.
    ///   (0.28) Also, with the same bytes, a fault confined to one record: a stored `0x08` value that is malformed or
    ///   foreign-owned, or a sealed secret the held ring does not open. Those raise the integrity alarm (one
    ///   `tracing::error!` per record and reason per process, [`IntegrityAlarm`]), never cache anything, and never
    ///   answer 503. Also, with the same bytes, a key whose principal has no facts in the endpoint's namespace mirror
    ///   (checked after `derive` and its per-record fault handling, so a revoked key keeps `AUZ_CREDENTIAL_REVOKED`
    ///   and a faulted record never reaches the facts read). An `Inactive` membership is a normal answer carrying
    ///   `Inactive`, never a refusal here.
    /// - `AUZ_CREDENTIAL_REVOKED`, `AUZ_TIME_UNTRUSTED`: from the credential authority.
    /// - the store's failure class (`MD_QUORUM_UNAVAILABLE`, …), never an answer and never "unknown".
    /// - `AUZ_DEPENDENCY_UNAVAILABLE`: a held ring that lacks the member the record's `key_id` names (the
    ///   generation-skew residual, SEAM-14 §3.8).
    pub async fn lookup_credential(
        &self,
        peer: &ServiceInstanceRef,
        request: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, NvStxError> {
        // SEAM-03 INV-MD-34: the fixed shape is checked before any lookup
        let req = wire::decode_lookup_credential(request)
            .map_err(|_| error(err::ERR_MALFORMED_MESSAGE))?;
        // SEAM-14 INV-AUZ-19: only nv-stx-lb receives date-scoped signing keys; checked before any lookup
        if peer.role != ServiceRole::Lb {
            return Err(not_assigned());
        }
        // SEAM-14 INV-AUZ-18: the credential is looked up only under the namespace of the named endpoint at its
        // current generation; an unknown endpoint and a stale generation answer like an unassigned one
        let scope = self
            .ports
            .endpoints
            .namespace_of(&req.endpoint, req.endpoint_generation)
            .ok_or_else(not_assigned)?;
        // SEAM-03 INV-MD-61 OD-MD-29: a namespace-scoped request needs the LB member's ServiceAssignment for that
        // namespace
        if !self.ports.assignments.is_assigned(peer, &scope) {
            return Err(not_assigned());
        }
        // SEAM-14 INV-AUZ-41 OD-AUZ-29: (0.28, the host gate of derive's step 3a, option (r2)) no s3-credential-seal ring
        // held for the endpoint's scope answers every key 503 alike, before any read: no per-key TiKV read, decode or
        // timing difference, and no read load from a probe storm during an outage. derive's own step 3a stays as
        // defence in depth. Both this answer and derive's trusted-time check are key-independent
        if !self.ports.opener.holds_ring(scope) {
            if !self.ring_missing.swap(true, Ordering::Relaxed) {
                // once per transition into the no-ring state, never once per request
                tracing::warn!(
                    endpoint = ?req.endpoint,
                    reason = "ring_not_held",
                    "auz.credential: no s3-credential-seal ring held; every key answers 503 until re-delivery"
                );
            }
            return Err(error(auz::AUZ_DEPENDENCY_UNAVAILABLE));
        }
        // SEAM-14 INV-AUZ-41 OD-AUZ-29: (0.29) the healthy path only reads the flag and writes it on the transition out
        // of the no-ring state, so a held ring costs no shared write per request. The flag is adapter-wide: once
        // namespace rings exist, the transition must be keyed by scope (owed with them, §3.8 host gate)
        if self.ring_missing.load(Ordering::Relaxed) {
            self.ring_missing.store(false, Ordering::Relaxed);
        }
        // a key ID outside the record form names no record: no read, and the authority answers it as unknown
        let akid = core::str::from_utf8(&req.access_key_id)
            .ok()
            .filter(|a| is_record_access_key_id(a));
        // (S1.14 task 3) one snapshot for the credential and, after derive, its principal's mirror row
        let (record, mut snap) = match akid {
            Some(a) => {
                let mut snap = self.ports.store.snapshot().await?;
                (
                    self.read_credential(&mut snap, &scope, a).await?,
                    Some(snap),
                )
            }
            None => (None, None),
        };
        let held = record
            .as_ref()
            .map(|r| (r.credential_id, r.credential_generation));
        let authority = RecordCredentialAuthority::new(
            Prefetched { scope, record },
            ByRef(&self.ports.opener),
            ByRef(&self.ports.clock),
        );
        let derived = authority
            .derive(scope, &req.access_key_id, req.date, &req.region, peer)
            .map_err(|e| {
                if e == AuthError::SealIntegrity {
                    // SEAM-14 INV-AUZ-41 OD-AUZ-29: (0.28, nv-stx's option (i)) the operator's alarm; the caller still
                    // gets exactly the unknown-key answer, and nothing is cached, so a repaired record works next time
                    // (0.29) the key is (record, reason); derive returns SealIntegrity only for a record it read, so
                    // the StoredKey arm is defence in depth
                    let reason = IntegrityReason::Aead;
                    let key = match held {
                        Some((id, generation)) => AlarmKey::Credential(id, generation, reason),
                        None => AlarmKey::StoredKey(scope, req.access_key_id.clone(), reason),
                    };
                    self.alarm.raise(key, &scope);
                }
                auth_error(e)
            })?;
        // SEAM-03 INV-MD-02 OD-MD-29: (0.32) the step after derive and after its per-record fault handling (0.28): the
        // principal's facts, from the endpoint's own scope
        let FencedFacts {
            facts,
            mirror_generation,
        } = self
            .facts_of(snap.as_mut(), &scope, &derived.principal, &req.endpoint)
            .await?;
        let answer = CredentialAnswer {
            // borrowed from the authority's Zeroizing key; no by-value temporary of the key (nv-stx review on #493)
            k_signing: SigningKey::from_bytes(&derived.k_signing),
            credential: derived.credential,
            principal: derived.principal,
            namespace_id: derived.namespace_id,
            restriction: derived.restriction.map(|r| {
                (
                    r.buckets().to_vec(),
                    r.actions().iter().map(|a| a.as_str().to_string()).collect(),
                )
            }),
            not_after_ms: derived.not_after_ms,
            principal_kind: facts.kind,
            principal_home: facts.home,
            membership: facts.membership,
            // SEAM-03 INV-MD-16: (0.32 §12 D13) the generation of the facts' own row, never a later or separate read,
            // so a deactivation committed after this read fails the storage kernel's guard re-read
            principal_mirror_generation: mirror_generation,
        };
        // SEAM-03 INV-MD-34: an answer never crosses into another namespace's endpoint
        if answer.check_namespace(&scope.namespace).is_err() {
            // the authority answered for a namespace other than the one it was asked for: an invariant broke. The
            // record names the endpoint and both namespaces, never the key
            tracing::error!(
                endpoint = ?req.endpoint,
                endpoint_namespace = ?scope.namespace,
                answer_namespace = ?answer.namespace_id,
                "md.lb_adapter: credential answer for another namespace refused"
            );
            return Err(not_assigned());
        }
        encode_answer(&answer)
    }

    /// (SEAM-03 0.32) The derived credential's principal's facts in the endpoint's namespace: the
    /// [`GuardStandIns::principal_facts`] row of `scope` (never a caller-named scope), copied whatever its membership.
    /// No row is exactly the unknown-key refusal (the one `derive` gives a key with no record), and so is a row whose
    /// home is another tenant than the endpoint's (corruption, refused in depth; post-gate delta of 6 November 2026).
    /// The row's fencing generation comes back with the facts (§12 D13).
    ///
    /// (S1.14 task 3) The stored OD-MD-24 (a) mirror row ([`PrincipalMirror`]) of `scope` is read first; only a
    /// principal with no stored row falls back to the stand-in. A stored row that fails decode or the owner check is
    /// answered as an unknown key, with a warning, and never falls back. `snap` is the credential's own snapshot; with
    /// none (no record was read, so `derive` cannot have answered) one is opened.
    async fn facts_of(
        &self,
        snap: Option<&mut P::Snapshot>,
        scope: &NamespaceScope,
        principal: &PrincipalId,
        endpoint: &EndpointId,
    ) -> Result<FencedFacts, NvStxError> {
        let read = match snap {
            Some(s) => stored_facts(s, scope, principal).await,
            None => {
                let mut s = self.ports.store.snapshot().await?;
                stored_facts(&mut s, scope, principal).await
            }
        };
        let stored = match read {
            Ok(f) => f,
            Err(e)
                if e.code() == md::MD_VALUE_MALFORMED || e.code() == md::MD_OWNERSHIP_MISMATCH =>
            {
                // SEAM-03 INV-MD-05: a malformed or foreign-owned mirror row fails closed, never a stand-in; the
                // endpoint and the code only, never the key or the principal
                tracing::warn!(
                    endpoint = ?endpoint,
                    code = ?e.code(),
                    "md.lb_adapter: principal mirror row refused; answered as an unknown key"
                );
                // SEAM-14 INV-AUZ-18: refused exactly as an access key with no 0x08 record (no oracle)
                return Err(auth_error(AuthError::CredentialUnknown));
            }
            // the store's failure class, never an answer and never "unknown"
            Err(e) => return Err(e),
        };
        let found = match stored {
            Some(f) => Some(f),
            // SEAM-03 OD-MD-29: a principal with no stored row yet (the bed's seeded set) keeps its stand-in
            None => self.ports.guards.principal_facts(scope, principal),
        };
        let Some(fenced) = found else {
            // a state, not corruption: the principal is not (or no longer) mirrored in this namespace. No alarm;
            // the endpoint only, never the key
            tracing::debug!(
                endpoint = ?endpoint,
                "md.lb_adapter: no principal facts in the endpoint's namespace; answered as an unknown key"
            );
            // SEAM-14 INV-AUZ-18: the same code path and bytes as an access key with no 0x08 record (no oracle)
            return Err(auth_error(AuthError::CredentialUnknown));
        };
        if let PrincipalHome::Tenant(home) = fenced.facts.home
            && home != scope.tenant
        {
            // SEAM-02 INV-DM-30: a namespace's mirror never homes a principal in another tenant; such a row is
            // corruption (the fixture and the bed source refuse to hold one), so it alarms. The endpoint only, never
            // the key, the principal or either tenant
            tracing::warn!(
                endpoint = ?endpoint,
                "md.lb_adapter: principal facts homed in another tenant; answered as an unknown key"
            );
            // SEAM-14 INV-AUZ-18: refused exactly as an access key with no 0x08 record (no oracle)
            return Err(auth_error(AuthError::CredentialUnknown));
        }
        Ok(fenced)
    }

    /// The `0x08` record of `akid` under `scope`, read in one snapshot, as SEAM-14's record (§3.6.11 R17). A stored
    /// value that is malformed or foreign-owned raises the integrity alarm and is answered as no record (0.28).
    async fn read_credential(
        &self,
        snap: &mut P::Snapshot,
        scope: &NamespaceScope,
        akid: &str,
    ) -> Result<Option<S3CredentialRecord>, NvStxError> {
        let key = S3CredentialKey {
            access_key_id: akid.as_bytes().to_vec(),
        }
        .encode_in(scope)?;
        let found = read_record::<S3CredentialBody, _>(snap, key)
            .await
            .and_then(|b| b.map(|b| credential_record(*scope, &b)).transpose());
        match found {
            Ok(r) => Ok(r),
            Err(e)
                if e.code() == md::MD_VALUE_MALFORMED || e.code() == md::MD_OWNERSHIP_MISMATCH =>
            {
                // SEAM-03 INV-MD-05: malformed or foreign-owned credential state fails closed: never used as a record
                let reason = if e.code() == md::MD_OWNERSHIP_MISMATCH {
                    IntegrityReason::ForeignOwner
                } else {
                    IntegrityReason::Malformed
                };
                // SEAM-14 INV-AUZ-41 OD-AUZ-29: (0.28, T8 site 2) a fault confined to one record answers exactly like
                // an unknown key: the alarm is raised (IDs and the reason only, never the key ID or a secret byte),
                // and the record is answered as absent, so derive gives the unknown key's answer for every input.
                // (0.29) Deduplicated per (read scope, stored key, reason); the event carries record_fingerprint
                self.alarm.raise(
                    AlarmKey::StoredKey(*scope, akid.as_bytes().to_vec(), reason),
                    scope,
                );
                Ok(None)
            }
            // the store's failure class, never an answer and never "unknown"
            Err(e) => Err(e),
        }
    }
}

/// SEAM-14's in-memory record from the stored `0x08` body under `scope`, the scope of the key it was read under
/// (INV-MD-05: never from the body). Every field rule has already held at decode (R17); a value SEAM-14's types still
/// refuse is malformed state.
fn credential_record(
    scope: NamespaceScope,
    b: &S3CredentialBody,
) -> Result<S3CredentialRecord, MdError> {
    let id16 = |v: &[u8]| -> Result<[u8; 16], MdError> { v.try_into().map_err(|_| malformed()) };
    let sealed = b.sealed_secret.as_ref().ok_or_else(malformed)?;
    let restriction = match &b.restriction {
        None => None,
        Some(r) => Some(
            CredentialRestriction::new(
                r.buckets
                    .iter()
                    .map(|x| BucketId::from_bytes(id16(x)?).map_err(|_| malformed()))
                    .collect::<Result<_, _>>()?,
                r.actions
                    .iter()
                    .map(|a| a.parse::<ActionId>().map_err(|_| malformed()))
                    .collect::<Result<_, _>>()?,
            )
            .map_err(|_| malformed())?,
        ),
    };
    Ok(S3CredentialRecord {
        credential_id: CredentialId::from_bytes(id16(&b.credential_id)?)
            .map_err(|_| malformed())?,
        access_key_id: String::from_utf8(b.access_key_id.clone()).map_err(|_| malformed())?,
        scope,
        principal_id: PrincipalId::from_bytes(id16(&b.principal_id)?).map_err(|_| malformed())?,
        kind: match StoredKind::try_from(b.kind) {
            Ok(StoredKind::Permanent) => CredentialKind::Permanent,
            // R17: Temporary (FF-001) is refused at decode; never read as another kind
            _ => return Err(malformed()),
        },
        restriction,
        sealed_secret: SealedSecret {
            key_id: sealed.key_id,
            nonce: sealed
                .nonce
                .as_slice()
                .try_into()
                .map_err(|_| malformed())?,
            ct: sealed
                .ciphertext
                .as_slice()
                .try_into()
                .map_err(|_| malformed())?,
            tag: sealed.tag.as_slice().try_into().map_err(|_| malformed())?,
        },
        state: match StoredState::try_from(b.state) {
            Ok(StoredState::Active) => CredentialState::Active,
            Ok(StoredState::Disabled) => CredentialState::Disabled,
            Ok(StoredState::Revoked) => CredentialState::Revoked,
            Ok(StoredState::Expired) => CredentialState::Expired,
            _ => return Err(malformed()),
        },
        credential_generation: CredentialGeneration::new(b.credential_generation)
            .ok_or_else(malformed)?,
        created_at_ms: b.created_at_ms,
        expires_at_ms: b.expires_at_ms,
    })
}

impl<E, S, P, G, O, K, R, H> LbAdapter<E, S, P, G, O, K, R, H>
where
    E: EndpointDirectory,
    S: ServiceAssignments,
    P: PolicyStateStore,
    G: GuardStandIns,
    O: SecretOpener,
    K: Clock,
    R: TokenRootRing,
    H: HolderDirectory,
{
    /// D37 item 3, a compile-time assertion (never called): for ports that are `Sync`, [`LbAdapter::serve_meta`]'s
    /// future is `Send`, so nv-stx-storage runs each META call as a task on its runtime instead of a blocking-pool
    /// thread parked in `block_on`. A change that holds a borrowing iterator or closure across a read fails the build
    /// here, not in storage.
    #[allow(
        dead_code,
        reason = "a compile-time assertion; checked at definition, never called"
    )]
    fn serve_meta_is_send<'a>(&'a self, peer: &'a ServiceInstanceRef, body: &'a [u8])
    where
        Self: Sync,
    {
        fn is_send<T: Send>(_: &T) {}
        is_send(&self.serve_meta(peer, method::READ_POLICY_STATE, body));
    }

    /// One C2 META request (SEAM-08 §3.20): `method` and its encoded body from the authenticated `peer`, dispatched to
    /// the operation that serves it. Storage wires its C2 side to this.
    ///
    /// # Errors
    /// - [`ServeMetaError::MethodUnsupported`]: not a C2 method ID (ID 5, reserved, included).
    /// - [`ServeMetaError::Failed`] with `ERR_FEATURE_DISABLED`: a C2 method outside the single-node skeleton subset
    ///   (OD-MD-29 (a): `PageWindow`, `SubscribeInvalidations`, `ReadTimeState`), (S4.20) `AppendMeterCheckpoint`
    ///   on an adapter without meter ports, and (S4.21 5b-2) `OwnMeterProducer` without meter ports or without their
    ///   producer registry; refused before any read.
    /// - [`ServeMetaError::Failed`] with the operation's own documented codes otherwise (0.22: `ResolveRead` is served;
    ///   SEAM-21 slice 1: `LookupLimits` is served for a bucket scope).
    pub async fn serve_meta(
        &self,
        peer: &ServiceInstanceRef,
        method: u16,
        body: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ServeMetaError> {
        match method {
            method::LOOKUP_CREDENTIAL => self
                .lookup_credential(peer, body)
                .await
                .map_err(ServeMetaError::Failed),
            method::READ_POLICY_STATE => self
                .read_policy_state(peer, body)
                .await
                .map(Zeroizing::new)
                .map_err(ServeMetaError::Failed),
            method::RESOLVE_READ => self
                .resolve_read(peer, body)
                .await
                .map(Zeroizing::new)
                .map_err(ServeMetaError::Failed),
            method::LIST_OBJECTS => self
                .list_objects(peer, body)
                .await
                .map(Zeroizing::new)
                .map_err(ServeMetaError::Failed),
            method::LIST_BUCKETS => self
                .list_buckets(peer, body)
                .await
                .map(Zeroizing::new)
                .map_err(ServeMetaError::Failed),
            method::LIST_UPLOADS => self
                .list_uploads(peer, body)
                .await
                .map(Zeroizing::new)
                .map_err(ServeMetaError::Failed),
            method::LIST_PARTS => self
                .list_parts(peer, body)
                .await
                .map(Zeroizing::new)
                .map_err(ServeMetaError::Failed),
            method::LOOKUP_LIMITS => self
                .lookup_limits(peer, body)
                .await
                .map(Zeroizing::new)
                .map_err(ServeMetaError::Failed),
            // (S4.20 slice 1) served only with meter ports; ERR_FEATURE_DISABLED without them
            method::APPEND_METER_CHECKPOINT => self
                .append_meter_checkpoint(peer, body)
                .await
                .map(Zeroizing::new)
                .map_err(ServeMetaError::Failed),
            // (S4.21 5b-2) served only with meter ports that carry the producer registry; ERR_FEATURE_DISABLED without
            method::OWN_METER_PRODUCER => self
                .own_meter_producer(peer, body)
                .await
                .map(Zeroizing::new)
                .map_err(ServeMetaError::Failed),
            // SEAM-03 INV-MD-34 OD-MD-29: the closed C2 set outside the skeleton subset is refused, never answered
            method::PAGE_WINDOW | method::SUBSCRIBE_INVALIDATIONS | method::READ_TIME_STATE => {
                Err(ServeMetaError::Failed(error(err::ERR_FEATURE_DISABLED)))
            }
            _ => Err(ServeMetaError::MethodUnsupported),
        }
    }
}

impl<E, S, P, G, O, K, R, H> LbAdapter<E, S, P, G, O, K, R, H>
where
    E: EndpointDirectory,
    S: ServiceAssignments,
    P: PolicyStateStore,
    G: GuardStandIns,
{
    /// C2 `ReadPolicyState` (SEAM-08 method 8; SEAM-03 §3.16 skeleton item (d)): the encoded `PolicyStateAnswer` for
    /// one encoded `ReadPolicyStateRequest` from the authenticated `peer`, read in one snapshot of `store`.
    ///
    /// # Errors
    /// - `ERR_MALFORMED_MESSAGE`: the request is outside its fixed §3.16 shape, or names an `NsPolicy` stripe ≥ 16 or
    ///   an unusable bucket name (refused before any read).
    /// - `AUZ_SERVICE_NOT_ASSIGNED`: not nv-stx-lb, an unknown or stale endpoint, or an unassigned member (uniform).
    /// - `ERR_FEATURE_DISABLED`: a `Folder` key (OD-MD-29; refused before any read).
    /// - the store's failure class (`MD_QUORUM_UNAVAILABLE`, …), never an answer.
    /// - `MD_VALUE_MALFORMED` / `MD_OWNERSHIP_MISMATCH`: malformed or foreign-owned stored state (fail closed),
    ///   including (0.25) an absent NsPolicy stripe 0 or a view the answer check refuses.
    /// - `MD_VALUE_MALFORMED` (0.25): no namespace-authority stand-in is held for the endpoint's namespace (the product
    ///   path, [`NoStandIns`], always), refused before any read.
    /// - `ERR_INTERNAL`: an answer that cannot be encoded.
    pub async fn read_policy_state(
        &self,
        peer: &ServiceInstanceRef,
        request: &[u8],
    ) -> Result<Vec<u8>, NvStxError> {
        let (store, stand_ins) = (&self.ports.store, &self.ports.guards);
        // SEAM-03 INV-MD-34: the fixed shape is checked before any read; (S4.7 folder ACL slice C, the SEAM-03 owner's
        // ruling) a container ask outside its own rules is MD_KEY_MALFORMED, also before any read
        let req = wire::decode_read_policy_state(request).map_err(|e| {
            if e.is_key_malformed() {
                tracing::debug!(
                    code = ?md::MD_KEY_MALFORMED,
                    "md.lb_adapter: a container ask outside its rules; nothing read"
                );
                error(md::MD_KEY_MALFORMED)
            } else {
                error(err::ERR_MALFORMED_MESSAGE)
            }
        })?;
        // SEAM-03 INV-MD-61: the acceptance rule of skeleton item (c), with its one uniform answer
        if peer.role != ServiceRole::Lb {
            return Err(not_assigned());
        }
        let scope = self
            .ports
            .endpoints
            .namespace_of(&req.endpoint, req.endpoint_generation)
            .ok_or_else(not_assigned)?;
        if !self.ports.assignments.is_assigned(peer, &scope) {
            return Err(not_assigned());
        }
        // each distinct key is answered once, in first-seen order (check_against wants every distinct key once)
        // owned, not borrowed from the request: a borrowed key list held across the reads below makes the future
        // non-`Send` (rustc's higher-ranked lifetime limit); at most 32 keys (§3.16), so the copy is bounded
        let mut keys: Vec<PolicyGuardKey> = Vec::new();
        for k in &req.guard_keys {
            if !keys.contains(k) {
                keys.push(k.clone());
            }
        }
        // S4.7: one key's candidate ancestors (`key[..len]` per length), owned for the same reason; at most 128 (the
        // decode held the chain's rules, so every one is a FolderPrefix; one that is not is malformed, never skipped)
        let prefixes: Vec<nv_stx_types::FolderPrefix> = req.folder_chain.prefixes();
        if prefixes.len() != req.folder_chain.len() {
            return Err(error(err::ERR_MALFORMED_MESSAGE));
        }
        let credential = req.credential.id;
        for k in &keys {
            match k {
                // SEAM-03 INV-MD-61: (S4.7) folders are asked for by prefix (field 6) and answered in `folders`, never
                // as a guard key, so a Folder guard key stays refused here, before any read
                PolicyGuardKey::Folder { .. } => return Err(error(err::ERR_FEATURE_DISABLED)),
                PolicyGuardKey::NsPolicy { stripe } if *stripe >= STRIPES => {
                    return Err(error(err::ERR_MALFORMED_MESSAGE));
                }
                _ => {}
            }
        }
        let name_key = match &req.bucket {
            Some(name) => Some(
                BucketNameKey { name: name.clone() }
                    .encode_in(&scope)
                    .map_err(|_| error(err::ERR_MALFORMED_MESSAGE))?,
            ),
            None => None,
        };
        // SEAM-03 INV-MD-02 OD-MD-36: (0.25) the view's stand-in fields, looked up by the endpoint's own scope after the
        // acceptance rule. None held (the product path, or a namespace the source does not list) refuses before any
        // read, never with a default
        let Some(authority) = stand_ins.namespace_authority(&scope) else {
            tracing::error!(
                endpoint = ?req.endpoint,
                code = ?md::MD_VALUE_MALFORMED,
                "md.lb_adapter: no namespace authority view is held for the endpoint's namespace"
            );
            return Err(malformed());
        };
        let mut raw = store.snapshot().await?;
        // D37: this request's read-through cache over its one snapshot (two batch rounds instead of ~16 serial reads)
        let mut snap = Prefetch::new(&mut raw);
        let read = async {
            // round 1, every key known before a read: stripe 0, each guard's first record, the bucket's catalog entry
            let mut first = vec![
                PolicyStripeKey {
                    scope: StripeScope::Namespace,
                    stripe: 0,
                }
                .encode_in(&scope)?,
            ];
            first.extend(guard_first_keys(&scope, &keys));
            first.extend(name_key.clone());
            // q192 (i): the namespace owner's two rows, keyed by the scope alone, in the same round
            first.extend(ns_owner::owner_keys(&scope));
            snap.prime(first, MIXED_VALUE_MAX).await?;
            // round 2, the records round 1 names: credential bodies, the bucket's record, stripe and document
            let mut second = guard_second_keys(&mut snap, &scope, &keys).await;
            if let Some(k) = &name_key {
                second.extend(bucket_second_keys(&mut snap, &scope, k.clone()).await);
            }
            snap.prime(second, MIXED_VALUE_MAX).await?;
            // SEAM-03 INV-MD-16 OD-MD-36: (0.25) NsPolicy stripe 0 on every call, in this snapshot and read once; it
            // fills the view's policy_generation and answers a requested NsPolicy{0}. A structural key: absent is
            // malformed state
            let stripe0 = stripe_generation(
                &mut snap,
                &scope,
                PolicyStripeKey {
                    scope: StripeScope::Namespace,
                    stripe: 0,
                },
            )
            .await?
            .ok_or_else(malformed)?;
            let mut guards = Vec::with_capacity(keys.len());
            for k in keys {
                let read = read_guard(&mut snap, &scope, &k, stand_ins, stripe0).await?;
                guards.push((k, read));
            }
            let (bucket, bucket_policy, bucket_owner, bucket_versioning, flags) =
                match (&req.bucket, name_key) {
                    (Some(name), Some(key)) => {
                        match read_bucket(&mut snap, &scope, name, key).await? {
                            Some((a, p, v, f)) => {
                                (Some(a.context), Some(p), Some(a.owner), Some(v), f)
                            }
                            None => (None, None, None, None, BucketFlags::default()),
                        }
                    }
                    _ => (None, None, None, None, BucketFlags::default()),
                };
            let folders_ever = flags.folders_ever;
            // SEAM-03 INV-MD-34: (S4.7) the gate: folders and identity rows are read only for an answered bucket whose
            // record says it has had a folder, and only when the request names prefixes; otherwise the read set is
            // exactly the one before S4.7
            // (S4.7 task 3) and whether the caller owns the version the request names, beside a Present folder
            // (S4.7 task 3, the M1 pin) and what the head selected for that comparison, when it selected
            let folders::FolderReads {
                folders,
                caller_mapping,
                caller_is_owner,
                evaluated_selection,
                evaluated_delete_marker,
            } = match (&bucket, folders_ever) {
                (Some(ctx), true) if !prefixes.is_empty() => {
                    // SEAM-03 INV-MD-34: (S4.7 folder ACL slice C, the SEAM-03 owner's ruling) a listing's container
                    // ask reads no owner and no version
                    let object = (!req.folder_chain.is_container()).then(|| folders::OwnerAsk {
                        key: req.folder_chain.key(),
                        version: req.version_id,
                        versioning: bucket_versioning,
                    });
                    folders::read_folders(
                        &mut snap,
                        &scope,
                        ctx.bucket,
                        &prefixes,
                        folders::FolderCaller::Credential(credential),
                        object,
                    )
                    .await?
                }
                _ => folders::FolderReads::default(),
            };
            let bucket_has_folders = bucket.is_some() && folders_ever;
            // SEAM-14 INV-AUZ-16: (S4.7 slice 3, §3.9) a non-owner caller's own namespace role bindings, in this snapshot
            let role_bindings =
                role_bindings::read_caller_bindings(&mut snap, &scope, credential, bucket_owner)
                    .await?;
            // SEAM-03 INV-MD-38: (q143 PR 3, answer field 17) from the record `read_bucket` read in this snapshot, only
            // for an answered bucket; written on the wire only when true
            let bucket_requires_whole_sha256 = bucket.is_some() && flags.require_whole_sha256;
            // SEAM-03 INV-MD-38: (S3.3 task 6, field 16) the answered bucket's binding-set head row in this snapshot,
            // keyed by the bucket the read itself resolved (never a caller-named ID); no head row is 0 (R23)
            let binding_set_generation = match &bucket {
                Some(ctx) => read_record::<BindingSetHead, _>(
                    &mut snap,
                    PluginBindingKey::head(ctx.bucket).encode_in(&scope)?,
                )
                .await?
                .map_or(0, |h| h.binding_set_generation),
                None => 0,
            };
            // SEAM-03 INV-MD-02 OD-MD-29: (0.18; q192 (i)) looked up by the endpoint's own scope, never a caller-named
            // ID: the stored NamespaceOwnership and TenantRecord rows in this snapshot, the stand-in only for a pair
            // with no ownership row; no value is an absent field, and nv-stx-lb then denies every namespace-scope action
            let namespace_owner = ns_owner::namespace_owner(&mut snap, &scope, stand_ins).await?;
            let answer = PolicyStateAnswer {
                guards,
                bucket,
                bucket_policy,
                bucket_owner,
                namespace_owner,
                // the one view field read at the snapshot; the other eight are the stand-in's (OD-MD-36)
                namespace_authority: authority
                    .view(PolicyGeneration::new(stripe0.get()).ok_or_else(malformed)?),
                bucket_versioning,
                bucket_has_folders,
                folders,
                caller_mapping,
                role_bindings,
                caller_is_owner,
                evaluated_selection,
                evaluated_delete_marker,
                bucket_requires_whole_sha256,
                binding_set_generation,
            };
            // SEAM-03 INV-MD-34: the adapter checks its own answer; a refusal here is malformed stored state, for
            // example a guard record of a kind that exists by construction found absent
            answer.check_against(&req).map_err(|_| malformed())?;
            Ok::<_, MdError>(answer)
        }
        .await;
        let answer = match read {
            Ok(a) => a,
            Err(e) => {
                if e.code() == md::MD_GUARD_KEY_UNKNOWN {
                    // (i): an ordinary race or a caller's stale view, never an alarm
                    tracing::debug!(endpoint = ?req.endpoint, "md.lb_adapter: requested guard has no record");
                } else if e.code() == md::MD_VALUE_MALFORMED
                    || e.code() == md::MD_OWNERSHIP_MISMATCH
                {
                    // an integrity failure names the endpoint and the code only: never a name, key or document
                    tracing::error!(
                        endpoint = ?req.endpoint,
                        code = ?e.code(),
                        "md.lb_adapter: policy state refused on malformed stored state"
                    );
                }
                return Err(e);
            }
        };
        wire::encode_policy_state_answer(&answer, &req).map_err(|_| error(err::ERR_INTERNAL))
    }
}

fn malformed() -> NvStxError {
    error(md::MD_VALUE_MALFORMED)
}

/// Reads `key` in `snap` and decodes it as an `R`, with every §3.5 check (the owner stamp included, INV-MD-05).
async fn read_record<R: Record + Clone + 'static, P: PolicySnapshot>(
    snap: &mut P,
    key: Vec<u8>,
) -> Result<Option<R>, MdError> {
    Ok(snap.get_decoded::<R>(key).await?.map(|v| v.record))
}

/// [`read_record`] for many keys at one timestamp through [`PolicySnapshot::get_many`]: the answers in `keys` order,
/// each with every §3.5 check (INV-MD-05). `max_value_len`: the largest stored value an `R` can be
/// (`authority::PAGE_VALUE_MAX`, `authority::DIRECTORY_VALUE_MAX`), which sizes the batches.
async fn read_records<R: Record, P: PolicySnapshot>(
    snap: &mut P,
    keys: Vec<Vec<u8>>,
    max_value_len: usize,
) -> Result<Vec<Option<R>>, MdError> {
    let values = snap.get_many(keys.clone(), max_value_len).await?;
    // SEAM-03 INV-MD-19: one answer per key, never a short list read as absences
    if values.len() != keys.len() {
        return Err(error(err::ERR_INTERNAL));
    }
    keys.iter()
        .zip(values)
        .map(|(key, v)| {
            v.map(|bytes| Ok(crate::authority::decode_record::<R>(key, &bytes)?.record))
                .transpose()
        })
        .collect()
}

/// D37: one request's read-through cache over its one snapshot, so the reads an answer will make are fetched in a few
/// batch round trips (`prime`) instead of one serial read each. It wraps (borrows, or for storage's held GET snapshot
/// owns) the snapshot, so it lives for that one request and never outlives the snapshot; nothing is shared across
/// requests, so a policy or credential change is never served stale. A primed key with no record is that snapshot's
/// absence (exactly what `get` would answer at the same timestamp); a key never primed is read from the snapshot, never
/// taken as absent. Every record still passes `read_record`'s §3.5 checks (or `ScopedSnapshot::get`'s) when the answer
/// reads it, so prefetching changes which round trip carries a value, never what is checked or answered. Only CP-019
/// builds one.
pub struct Prefetch<S> {
    snap: S,
    cache: HashMap<Vec<u8>, Option<Vec<u8>>>,
    /// S6.11 A: the keys the reader asked for after [`Prefetch::record_reads`], handed to its sink when the request
    /// ends (storage's held GET only; `None` everywhere else).
    reads: Option<ReadLog>,
}

/// One read a [`Prefetch`] answered: the key and the value it answered with (`None`: no record).
pub(crate) type LoggedRead = (Vec<u8>, Option<Vec<u8>>);

/// Where a [`Prefetch`]'s read log goes when it is dropped: `Some(reads)` in first-read order, or `None` when the reader
/// asked for more than the log's bound or a read failed (the caller then forgets what it knew).
pub(crate) type ReadSink = Box<dyn FnOnce(Option<Vec<LoggedRead>>) + Send>;

struct ReadLog {
    reads: Vec<LoggedRead>,
    max: usize,
    past_bound: bool,
    sink: Option<ReadSink>,
}

impl ReadLog {
    fn note(&mut self, key: &[u8], value: Option<&[u8]>) {
        if self.past_bound || self.reads.iter().any(|(k, _)| k.as_slice() == key) {
            return;
        }
        if self.reads.len() >= self.max {
            self.fail();
            return;
        }
        self.reads.push((key.to_vec(), value.map(<[u8]>::to_vec)));
    }

    fn fail(&mut self) {
        self.past_bound = true;
        self.reads.clear();
    }
}

impl<S> Drop for Prefetch<S> {
    fn drop(&mut self) {
        if let Some(mut log) = self.reads.take()
            && let Some(sink) = log.sink.take()
        {
            sink((!log.past_bound).then_some(log.reads));
        }
    }
}

impl<S: PolicySnapshot> Prefetch<S> {
    pub(crate) fn new(snap: S) -> Self {
        Self {
            snap,
            cache: HashMap::new(),
            reads: None,
        }
    }

    /// S6.11 A: from now on, note every key the reader asks for (at most `max` distinct ones) with the value it was
    /// answered, and hand the list to `sink` when this prefetch is dropped. S6 B1: the values let a read-lease populate
    /// cache only what this very read saw.
    pub(crate) fn record_reads(&mut self, max: usize, sink: ReadSink) {
        self.reads = Some(ReadLog {
            reads: Vec::new(),
            max,
            past_bound: false,
            sink: Some(sink),
        });
    }

    /// Fetches the not yet cached `keys` (each at most once) in batch reads sized by `max_value_len`.
    ///
    /// # Errors
    /// The store's failure class; a short answer is `ERR_INTERNAL` (INV-MD-19).
    pub(crate) async fn prime(
        &mut self,
        keys: Vec<Vec<u8>>,
        max_value_len: usize,
    ) -> Result<(), MdError> {
        // linear, never a quadratic scan: a hashed set of the keys already taken (#979 review M1)
        let mut seen: HashSet<Vec<u8>> = HashSet::with_capacity(keys.len());
        let want: Vec<Vec<u8>> = keys
            .into_iter()
            .filter(|k| !self.cache.contains_key(k) && seen.insert(k.clone()))
            .collect();
        if want.is_empty() {
            return Ok(());
        }
        let values = self.snap.get_many(want.clone(), max_value_len).await?;
        // SEAM-03 INV-MD-19: one answer per key, never a short list read as absences
        if values.len() != want.len() {
            return Err(error(err::ERR_INTERNAL));
        }
        self.cache.extend(want.into_iter().zip(values));
        Ok(())
    }
}

impl<S: PolicySnapshot> PolicySnapshot for Prefetch<S> {
    fn read_ts(&self) -> Option<u64> {
        self.snap.read_ts()
    }

    async fn get(&mut self, key: Vec<u8>) -> Result<Option<Vec<u8>>, MdError> {
        if let Some(v) = self.cache.get(&key) {
            let v = v.clone();
            if let Some(log) = &mut self.reads {
                log.note(&key, v.as_deref());
            }
            return Ok(v);
        }
        let logged = self.reads.is_some().then(|| key.clone());
        let got = self.snap.get(key).await;
        if let (Some(log), Some(k)) = (&mut self.reads, logged) {
            match &got {
                Ok(v) => log.note(&k, v.as_deref()),
                Err(_) => log.fail(),
            }
        }
        got
    }

    async fn get_decoded<R: Record + Clone + 'static>(
        &mut self,
        key: Vec<u8>,
    ) -> Result<Option<Versioned<R>>, MdError> {
        // R2b: only a read the cache does not answer and no log records goes to the snapshot's own typed read (a
        // leased entry's decode-once); a primed or logged read decodes the bytes `get` answers, as before
        if self.reads.is_some() || self.cache.contains_key(&key) {
            return match self.get(key.clone()).await? {
                None => Ok(None),
                Some(bytes) => crate::authority::decode_record::<R>(&key, &bytes).map(Some),
            };
        }
        self.snap.get_decoded::<R>(key).await
    }

    async fn get_many(
        &mut self,
        keys: Vec<Vec<u8>>,
        max_value_len: usize,
    ) -> Result<Vec<Option<Vec<u8>>>, MdError> {
        let got = self.get_many_uncached(&keys, max_value_len).await;
        if let Some(log) = &mut self.reads {
            match &got {
                Ok(vs) => {
                    for (k, v) in keys.iter().zip(vs) {
                        log.note(k, v.as_deref());
                    }
                }
                Err(_) => log.fail(),
            }
        }
        got
    }

    async fn scan(
        &mut self,
        start: Vec<u8>,
        end: Vec<u8>,
        limit: u32,
    ) -> Result<ScanPairs, MdError> {
        self.scan_through(start, end, limit).await
    }
}

impl<S: PolicySnapshot> Prefetch<S> {
    async fn get_many_uncached(
        &mut self,
        keys: &[Vec<u8>],
        max_value_len: usize,
    ) -> Result<Vec<Option<Vec<u8>>>, MdError> {
        // a primed key answers from the cache; the rest (a manifest's part pages and directory rows, never primed) go
        // to the snapshot in one get_many and are NOT cached: one copy of each value, linear work (#979 review M1)
        let mut out: Vec<Option<Option<Vec<u8>>>> =
            keys.iter().map(|k| self.cache.get(k).cloned()).collect();
        let missing: Vec<Vec<u8>> = keys
            .iter()
            .zip(&out)
            .filter(|(_, v)| v.is_none())
            .map(|(k, _)| k.clone())
            .collect();
        if !missing.is_empty() {
            let got = self.snap.get_many(missing, max_value_len).await?;
            let mut got = got.into_iter();
            for slot in out.iter_mut().filter(|v| v.is_none()) {
                // SEAM-03 INV-MD-19: one answer per key, never a short list read as absences
                *slot = Some(got.next().ok_or_else(|| error(err::ERR_INTERNAL))?);
            }
            if got.next().is_some() {
                return Err(error(err::ERR_INTERNAL));
            }
        }
        Ok(out.into_iter().map(Option::flatten).collect())
    }

    async fn scan_through(
        &mut self,
        start: Vec<u8>,
        end: Vec<u8>,
        limit: u32,
    ) -> Result<ScanPairs, MdError> {
        // S6 B1: a scan is not a point read the log can replay; a logged request that scans is never cached
        if let Some(log) = &mut self.reads {
            log.fail();
        }
        self.snap.scan(start, end, limit).await
    }
}

/// The largest stored value a prefetch of mixed records may draw: the store's own bound (the batches stay small).
pub(crate) const MIXED_VALUE_MAX: usize = nv_stx_metadata::value::MAX_STORED_VALUE_LEN;

/// D37: the keys `read_guard` reads first for each of `keys` (its NsPolicy and bucket stripes, a credential's
/// `0x45` index), known before any read. NsPolicy stripe 0 is answered from the stripe the caller read.
pub(crate) fn guard_first_keys(scope: &NamespaceScope, keys: &[PolicyGuardKey]) -> Vec<Vec<u8>> {
    let stripe = |scope_kind, stripe| PolicyStripeKey {
        scope: scope_kind,
        stripe,
    };
    keys.iter()
        .filter_map(|k| match k {
            PolicyGuardKey::NsPolicy { stripe: s } if *s != 0 => {
                stripe(StripeScope::Namespace, *s).encode_in(scope).ok()
            }
            PolicyGuardKey::BucketPolicy { bucket } => stripe(StripeScope::Bucket(*bucket), 0)
                .encode_in(scope)
                .ok(),
            PolicyGuardKey::Credential { credential } => S3CredentialByIdKey {
                credential: *credential,
            }
            .encode_in(scope)
            .ok(),
            // (S1.14 task 3) the stored OD-MD-24 (a) mirror row read_guard reads before the stand-in
            PolicyGuardKey::PrincipalMirror { principal } => PrincipalMirrorKey {
                principal: *principal,
            }
            .encode_in(scope)
            .ok(),
            // S4.7: a bound folder's 0x40 row, re-read at a GET's or HEAD's step 6 and ResolveRead
            PolicyGuardKey::Folder { bucket, prefix } => FolderSecurityKey {
                bucket: *bucket,
                prefix: prefix.as_bytes().to_vec(),
            }
            .encode_in(scope)
            .ok(),
            _ => None,
        })
        .collect()
}

/// D37: the keys `read_guard` reads second (a credential's `0x08` body, named by its primed `0x45` index), from the
/// cache. A key that cannot be derived is left out: the guard read then reads and refuses exactly as it would.
pub(crate) async fn guard_second_keys<P: PolicySnapshot>(
    snap: &mut Prefetch<P>,
    scope: &NamespaceScope,
    keys: &[PolicyGuardKey],
) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for k in keys {
        if let PolicyGuardKey::Credential { credential } = k {
            let Ok(index) = (S3CredentialByIdKey {
                credential: *credential,
            })
            .encode_in(scope) else {
                continue;
            };
            if let Ok(Some(i)) = read_record::<S3CredentialById, _>(snap, index).await
                && let Ok(key) = (S3CredentialKey {
                    access_key_id: i.access_key_id,
                })
                .encode_in(scope)
            {
                out.push(key);
            }
        }
    }
    out
}

/// D37: the keys `read_bucket` reads after the catalog entry at `name_key` (the bucket's record, policy stripe 0 and
/// policy document), from the cache. Nothing when the entry is absent or does not name a bucket: `read_bucket` then
/// answers or refuses exactly as it would.
async fn bucket_second_keys<P: PolicySnapshot>(
    snap: &mut Prefetch<P>,
    scope: &NamespaceScope,
    name_key: Vec<u8>,
) -> Vec<Vec<u8>> {
    let Ok(Some(catalog)) = read_record::<BucketNameEntry, _>(snap, name_key).await else {
        return Vec::new();
    };
    let Some(bucket) = <[u8; 16]>::try_from(catalog.bucket_id.as_slice())
        .ok()
        .and_then(|id| BucketId::from_bytes(id).ok())
    else {
        return Vec::new();
    };
    [
        BucketRecordKey { bucket }.encode_in(scope),
        PolicyStripeKey {
            scope: StripeScope::Bucket(bucket),
            stripe: 0,
        }
        .encode_in(scope),
        BucketPolicyDocumentKey { bucket }.encode_in(scope),
        // S3.3 task 6: the bucket's binding-set head row (answer field 16), in the same round trip
        PluginBindingKey::head(bucket).encode_in(scope),
    ]
    .into_iter()
    .filter_map(Result::ok)
    .collect()
}

/// The stored OD-MD-24 (a) mirror row of `principal` in `scope` (PolicyStripe `0x05` kind `0x03`, S1.14 task 3) as
/// fenced facts, or `None` when the namespace stores none. Every §3.5 check holds at decode, and the body names the
/// key's own principal (R9's rule).
///
/// # Errors
/// `MD_VALUE_MALFORMED` or `MD_OWNERSHIP_MISMATCH` for a row that fails them, or the store's failure class.
async fn stored_facts<P: PolicySnapshot>(
    snap: &mut P,
    scope: &NamespaceScope,
    principal: &PrincipalId,
) -> Result<Option<FencedFacts>, MdError> {
    let key = PrincipalMirrorKey {
        principal: *principal,
    }
    .encode_in(scope)?;
    let Some(m) = read_record::<PrincipalMirror, _>(snap, key).await? else {
        return Ok(None);
    };
    Ok(Some(FencedFacts {
        facts: PrincipalFacts {
            kind: m.principal_kind()?,
            home: m.principal_home()?,
            membership: if m.membership_active()? {
                MembershipFact::Active
            } else {
                MembershipFact::Inactive
            },
        },
        mirror_generation: NonZeroU64::new(m.generation).ok_or_else(malformed)?,
    }))
}

fn present(found: Option<NonZeroU64>) -> GuardRead {
    found.map_or(GuardRead::Absent, GuardRead::Present)
}

/// One guard's value as read (§3.16 skeleton item (d)). `stripe0` is NsPolicy stripe 0 as this snapshot already read it
/// (0.25), which answers `NsPolicy{0}` without a second read.
async fn read_guard<P: PolicySnapshot, G: GuardStandIns>(
    snap: &mut P,
    scope: &NamespaceScope,
    key: &PolicyGuardKey,
    stand_ins: &G,
    stripe0: NonZeroU64,
) -> Result<GuardRead, MdError> {
    let stripe = |scope_kind, stripe| PolicyStripeKey {
        scope: scope_kind,
        stripe,
    };
    // SEAM-03 INV-MD-34: (0.17, nv-stx owner ruling of 3 November 2026) a key that names a caller-chosen ID and has no
    // record in this namespace is a uniform concealed refusal (the same for a foreign, deleted or invented ID), never
    // corruption and never an answer; a structural key with no record stays malformed state (check_against)
    let named =
        |found: Option<NonZeroU64>| found.map(GuardRead::Present).ok_or_else(guard_key_unknown);
    Ok(match key {
        PolicyGuardKey::NsPolicy { stripe: 0 } => GuardRead::Present(stripe0),
        PolicyGuardKey::NsPolicy { stripe: s } => {
            stripe_read(snap, scope, stripe(StripeScope::Namespace, *s)).await?
        }
        // SEAM-03 OD-MD-30: a bucket's one logical generation, read at stripe 0 (all S stripes carry it, §3.8)
        PolicyGuardKey::BucketPolicy { bucket } => {
            named(stripe_generation(snap, scope, stripe(StripeScope::Bucket(*bucket), 0)).await?)?
        }
        PolicyGuardKey::Credential { credential } => {
            let index = S3CredentialByIdKey {
                credential: *credential,
            }
            .encode_in(scope)?;
            let generation = match read_record::<S3CredentialById, _>(snap, index).await? {
                // SEAM-03 INV-MD-38: (0.21) the 0x08 record itself, at the same read timestamp. R18 writes 0x45 and
                // 0x08 together, so an index row whose record is absent, or names another credential, is malformed
                // state; never another credential's generation and never a concealed answer
                Some(i) => {
                    let key = S3CredentialKey {
                        access_key_id: i.access_key_id,
                    }
                    .encode_in(scope)
                    .map_err(|_| malformed())?;
                    let body = read_record::<S3CredentialBody, _>(snap, key)
                        .await?
                        .ok_or_else(malformed)?;
                    if body.credential_id.as_slice() != credential.as_bytes().as_slice() {
                        return Err(malformed());
                    }
                    Some(NonZeroU64::new(body.credential_generation).ok_or_else(malformed)?)
                }
                None => None,
            };
            named(generation)?
        }
        // SEAM-03 OD-MD-29: (S1.14 task 3) the stored OD-MD-24 (a) row first, the generation LookupCredential answered
        // from the same row; a principal with no stored row keeps its stand-in (XO ruling, 3 November 2026)
        PolicyGuardKey::PrincipalMirror { principal } => {
            match stored_facts(snap, scope, principal).await? {
                Some(f) => GuardRead::Present(f.mirror_generation),
                None => named(stand_ins.principal_mirror(scope, principal))?,
            }
        }
        PolicyGuardKey::TenantMirror => present(stand_ins.tenant_mirror(scope)),
        // (SEAM-14 §3.12, S4.7) a folder's own guard, the FolderSecurity 0x40 row's guard_generation; no record is
        // `Absent` (the folder was deleted, or never existed), which a re-read of a bound pair takes as moved, never as
        // a generation
        PolicyGuardKey::Folder { bucket, prefix } => {
            let key = FolderSecurityKey {
                bucket: *bucket,
                prefix: prefix.as_bytes().to_vec(),
            }
            .encode_in(scope)?;
            let found = read_record::<FolderSecurity, _>(snap, key).await?;
            present(match found {
                Some(f) => Some(NonZeroU64::new(f.guard_generation).ok_or_else(malformed)?),
                None => None,
            })
        }
        // refused by the shape check before any read; never answered
        _ => return Err(error(err::ERR_MALFORMED_MESSAGE)),
    })
}

/// How a bound guard set reads in one snapshot ([`compare_guards`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GuardsRead {
    /// Every pair is at its bound generation.
    Current,
    /// A pair's generation moved, or a bound folder's record is gone.
    Moved,
    /// A caller-named key (a bucket, credential or principal) has no record in this namespace (foreign, deleted or
    /// invented alike, INV-MD-34).
    Unknown,
}

/// The one comparison of a bound guard set's `pairs` against `snap` (S3.5 key-on item 7: extracted, so every re-check
/// reads and compares alike): `ResolveRead`'s and `ListObjects`' context check, storage's exec re-read and CP-019's
/// publication `Guard::PolicyGuards`. Each caller names its own code for `Moved` and `Unknown`. `as_read`, when given,
/// receives each pair as read (complete only when the answer is `Current`). `stripe0` is NsPolicy stripe 0 as `snap`
/// read it.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a stored NsPolicy stripe that disagrees with stripe 0 or a structural key with no record;
/// `read_guard`'s refusals; the store's failure class.
pub(crate) async fn compare_guards<P: PolicySnapshot, G: GuardStandIns>(
    snap: &mut P,
    scope: &NamespaceScope,
    pairs: &[(PolicyGuardKey, NonZeroU64)],
    stand_ins: &G,
    stripe0: NonZeroU64,
    mut as_read: Option<&mut Vec<(PolicyGuardKey, NonZeroU64)>>,
) -> Result<GuardsRead, MdError> {
    for (k, g) in pairs {
        match read_guard(snap, scope, k, stand_ins, stripe0).await {
            // SEAM-03 INV-MD-16 OD-MD-36: a stored NsPolicy stripe that disagrees with stripe 0 is malformed state,
            // never a policy change; ReadPolicyState refuses the same store (0.25)
            Ok(GuardRead::Present(now))
                if matches!(k, PolicyGuardKey::NsPolicy { .. }) && now != stripe0 =>
            {
                return Err(malformed());
            }
            Ok(GuardRead::Present(now)) if now == *g => {
                if let Some(v) = as_read.as_mut() {
                    v.push((k.clone(), now));
                }
            }
            Ok(GuardRead::Present(_)) => return Ok(GuardsRead::Moved),
            // SEAM-14 OD-AUZ-28: (S4.7) a bound folder whose record is gone was deleted under the decision
            Ok(GuardRead::Absent) if matches!(k, PolicyGuardKey::Folder { .. }) => {
                return Ok(GuardsRead::Moved);
            }
            // a structural key with no record (TenantMirror, an NsPolicy stripe) is malformed state, as
            // ReadPolicyState answers it (M9)
            Ok(GuardRead::Absent) => return Err(malformed()),
            // SEAM-03 INV-MD-34 OD-MD-32: a caller-named guard with no record changed under the decision
            Err(e) if e.code() == md::MD_GUARD_KEY_UNKNOWN => return Ok(GuardsRead::Unknown),
            Err(e) => return Err(e),
        }
    }
    Ok(GuardsRead::Current)
}

async fn stripe_generation<P: PolicySnapshot>(
    snap: &mut P,
    scope: &NamespaceScope,
    key: PolicyStripeKey,
) -> Result<Option<NonZeroU64>, MdError> {
    let k = key.encode_in(scope)?;
    Ok(read_record::<PolicyStripe, _>(snap, k)
        .await?
        .and_then(|s| NonZeroU64::new(s.policy_generation)))
}

async fn stripe_read<P: PolicySnapshot>(
    snap: &mut P,
    scope: &NamespaceScope,
    key: PolicyStripeKey,
) -> Result<GuardRead, MdError> {
    Ok(present(stripe_generation(snap, scope, key).await?))
}

/// (i) of the owner ruling: the one concealed refusal for a caller-named ID with no record (a refresh-class kind; the
/// lb refreshes and retries once).
fn guard_key_unknown() -> NvStxError {
    error(md::MD_GUARD_KEY_UNKNOWN)
}

/// The two BucketRecord flags `ReadPolicyState` answers, from the one record read (no extra read): S4.7's
/// `folders_ever` (the folder gate) and q143 PR 3's `require_whole_sha256` (answer field 17).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct BucketFlags {
    pub(crate) folders_ever: bool,
    pub(crate) require_whole_sha256: bool,
}

/// The named bucket's context and owner (0.18) with its policy state, or the concealed `None` when the name is not a
/// bucket of the endpoint's namespace (SEAM-03 §3.16, owner ruling C5).
async fn read_bucket<P: PolicySnapshot>(
    snap: &mut P,
    scope: &NamespaceScope,
    name: &[u8],
    name_key: Vec<u8>,
) -> Result<Option<(AssembledBucket, BucketPolicyState, Versioning, BucketFlags)>, MdError> {
    // SEAM-03 INV-MD-05: a name of another namespace is simply not under this namespace's key; the same answer as none
    let Some(catalog) = read_record::<BucketNameEntry, _>(snap, name_key).await? else {
        return Ok(None);
    };
    let id: [u8; 16] = catalog
        .bucket_id
        .as_slice()
        .try_into()
        .map_err(|_| malformed())?;
    let bucket = BucketId::from_bytes(id).map_err(|_| malformed())?;
    // SEAM-03 INV-MD-38: a catalog entry exists only with its record; one without is malformed state
    let record = read_record::<BucketRecord, _>(snap, BucketRecordKey { bucket }.encode_in(scope)?)
        .await?
        .ok_or_else(malformed)?;
    let assembled = assemble_bucket(name, &catalog, &record)?;
    // SEAM-03 INV-MD-38: (S4.6 slice 2, field 7) the record's stored versioning, from this same read; 0 or an unknown
    // value is malformed state, never a default
    let versioning = match Versioning::try_from(record.versioning) {
        Ok(v @ (Versioning::Unversioned | Versioning::Enabled | Versioning::Suspended)) => v,
        _ => return Err(malformed()),
    };
    let stripe = read_record::<PolicyStripe, _>(
        snap,
        PolicyStripeKey {
            scope: StripeScope::Bucket(bucket),
            stripe: 0,
        }
        .encode_in(scope)?,
    )
    .await?
    .ok_or_else(malformed)?;
    // SEAM-03 INV-MD-38 OD-MD-30: the record's bucket_policy_generation is written to every bucket stripe
    if stripe.policy_generation != record.bucket_policy_generation {
        return Err(malformed());
    }
    let generation = NonZeroU64::new(stripe.policy_generation).ok_or_else(malformed)?;
    let document = read_record::<PolicyDocument, _>(
        snap,
        BucketPolicyDocumentKey { bucket }.encode_in(scope)?,
    )
    .await?
    .map(|d| d.document);
    Ok(Some((
        assembled,
        BucketPolicyState {
            generation,
            document,
        },
        versioning,
        // S4.7: the folder gate, and (q143 PR 3) the integrity flag, from this same record read (no extra read)
        BucketFlags {
            folders_ever: record.folders_ever,
            require_whole_sha256: record.require_whole_sha256,
        },
    )))
}

/// The bucket of ID `id` (an ADMIN `B/` route's), read as [`read_bucket`] reads a name: its record `0x03` under the
/// namespace's key gives the name, and the catalog read by that name must name this very ID. No record, no catalog
/// entry (a bucket no longer `Active`) or a name that now names another bucket is `None`, the same concealed answer as
/// an absent name (SEAM-14 INV-AUZ-18).
async fn read_bucket_by_id<P: PolicySnapshot>(
    snap: &mut P,
    scope: &NamespaceScope,
    id: BucketId,
) -> Result<Option<(AssembledBucket, BucketPolicyState, bool)>, MdError> {
    // SEAM-03 INV-MD-05: an ID of another namespace is simply not under this namespace's key; the same answer as none
    let Some(record) =
        read_record::<BucketRecord, _>(snap, BucketRecordKey { bucket: id }.encode_in(scope)?)
            .await?
    else {
        return Ok(None);
    };
    let name_key = BucketNameKey {
        name: record.name.clone(),
    }
    .encode_in(scope)?;
    let found = read_bucket(snap, scope, &record.name, name_key).await?;
    Ok(found
        .filter(|(b, _, _, _)| b.context.bucket == id)
        .map(|(b, p, _versioning, flags)| (b, p, flags.folders_ever)))
}

/// The encoded answer. A failure here is an answer the authority should never have produced (its restriction lists
/// are bounded at the source), so it is an internal error, not a malformed request (nv-stx review on #493).
fn encode_answer(answer: &CredentialAnswer) -> Result<Zeroizing<Vec<u8>>, NvStxError> {
    wire::encode_credential_answer(answer).map_err(|_| error(err::ERR_INTERNAL))
}

#[cfg(test)]
#[path = "lb_adapter_tests.rs"]
mod tests;
