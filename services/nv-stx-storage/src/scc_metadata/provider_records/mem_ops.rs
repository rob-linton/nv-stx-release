//! S4.20 P1b-3c2 (test-only, never integration evidence): storage's provider operations for CP-023 over the storage
//! tests' in-memory metadata store ([`Mem`], which enforces each purpose's real gate), exactly as the product handler
//! answers them (`ProductHandler::handle`): the dispatch admission ([`crate::scc_metadata::allowed`]), then
//! `outbox.consumer_namespaces`, `outbox.consumer_read`, `outbox.consumer_ack`, `records.read` and `records.commit`,
//! each behind the kernel's real mint. The served set is the one the product start's purpose-49 registration
//! (`consumer_register::register_at_product_start`) answers. Used by the trim-after-ack test (`exec::reclaim`) and the
//! intake end-to-end test (`exec::bench_replay_tests::intake_e2e`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

use nv_stx_errors::{ErrorCode, err};
use nv_stx_kernel::authority::{LiveAuthority, LiveNamespace, LocalService};
use nv_stx_metadata::authority::{OutboxPartitionHeadKey, RecordKey};
use nv_stx_metadata::records::outbox::OutboxPartitionHead;
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind, ScopeRef};
use nv_stx_mgmt_api::scc::{HOST_METHOD_METADATA_DISPATCH, Origin};
use nv_stx_types::NamespaceScope;
use nv_stx_types::context::{AdmissionRef, StorageFormatVersion};
use nv_stx_types::generation::{
    AdmissionGeneration, NamespaceEpoch, PolicyGeneration, ProfileVersion,
};
use nv_stx_types::id::{AdmissionId, CommitId, NamespaceProfileId, NodeId};
use nv_stx_types::profile::{NamespaceProfileRef, TrustClass};
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

use super::{
    OP_CONSUMER_ACK, OP_CONSUMER_NAMESPACES, OP_CONSUMER_READ, OP_RECORDS_COMMIT, OP_RECORDS_READ,
    ProviderOpsDeps, ServedNamespaces, answer_commit, answer_namespaces, answer_read,
    answer_records_read,
};
use crate::exec::audit_sealer::run_tests::Mem;
use crate::scc_metadata::consumer_register::{RegisterDeps, register_at_product_start};

/// The synchronised kernel clock the operations read (Unix ms).
pub(crate) const NOW_MS: u64 = 1_800_000_000_000;

/// A nested call's deadline: 3 s after [`NOW_MS`].
pub(crate) const DEADLINE_MS: u64 = NOW_MS + 3_000;

/// The live view of an admitted storage instance and one Active namespace.
#[derive(Clone, Copy)]
pub(crate) struct OneNamespace {
    local: LocalService,
    scope: NamespaceScope,
    namespace: LiveNamespace,
}

impl OneNamespace {
    /// An admitted instance serving `scope`, Active.
    pub(crate) fn active(scope: NamespaceScope) -> Self {
        let issuer = ServiceInstanceRef {
            node: NodeId::from_bytes([0x1E; 16]).unwrap(),
            role: ServiceRole::Storage,
        };
        Self {
            local: LocalService {
                issuer,
                admission: AdmissionRef {
                    admission: AdmissionId::from_bytes([0x1F; 16]).unwrap(),
                    generation: AdmissionGeneration::new(2).unwrap(),
                    service: issuer,
                },
            },
            scope,
            namespace: LiveNamespace {
                profile: NamespaceProfileRef {
                    profile_id: NamespaceProfileId::from_bytes([0x09; 16]).unwrap(),
                    profile_version: ProfileVersion::new(3).unwrap(),
                    trust_class: TrustClass::TrustedInfrastructure,
                },
                policy_generation: PolicyGeneration::new(5).unwrap(),
                storage_format: StorageFormatVersion(1),
                namespace_epoch: NamespaceEpoch::new(4).unwrap(),
            },
        }
    }
}

impl LiveAuthority for OneNamespace {
    fn admission(&self, service: &ServiceInstanceRef) -> Option<AdmissionRef> {
        (*service == self.local.issuer).then_some(self.local.admission)
    }
    fn namespace(&self, scope: &NamespaceScope) -> Option<LiveNamespace> {
        (*scope == self.scope).then_some(self.namespace)
    }
    fn endpoint(
        &self,
        _: &NamespaceScope,
        _: nv_stx_types::id::EndpointId,
    ) -> Option<nv_stx_types::generation::EndpointGeneration> {
        None
    }
    fn bucket(
        &self,
        _: &NamespaceScope,
        _: nv_stx_types::id::BucketId,
    ) -> Option<nv_stx_types::context::BucketContext> {
        None
    }
}

/// The operations over `mem` (module docs).
pub(crate) struct MemOps<'a> {
    mem: &'a Mem,
    live: OneNamespace,
    rt: tokio::runtime::Runtime,
    served: ServedNamespaces,
    commits: AtomicU8,
}

impl<'a> MemOps<'a> {
    /// Nothing registered yet: no namespace is served.
    pub(crate) fn new(mem: &'a Mem, live: OneNamespace) -> Self {
        Self {
            mem,
            live,
            rt: tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap(),
            served: ServedNamespaces::of(crate::exec::metering_consumer::CONSUMER, &[]),
            commits: AtomicU8::new(0),
        }
    }

    /// The product start's registration of `cp023.metering` (purpose 49) in the live namespace, the one the signed
    /// catalog assigns this node; the served set it answers becomes these operations'.
    pub(crate) fn register(&mut self) {
        let assigned = [self.live.scope];
        let end = Instant::now() + Duration::from_secs(20);
        let served = self
            .rt
            .block_on(register_at_product_start(&*self, &assigned, end, 1))
            .unwrap();
        assert!(served.serves(crate::exec::metering_consumer::CONSUMER, &self.live.scope));
        self.served = served;
    }

    /// Sets `partition`'s outbox head to `next_order` in the live namespace: CP-019 keeps the head in each emitting
    /// transaction, the double does not (`Mem::emit_all`), and the ack checks its order against it.
    pub(crate) fn set_head(&self, partition: u16, next_order: u64) {
        let scope = self.scope_for_rows();
        let key = OutboxPartitionHeadKey { partition }.encode(&scope).unwrap();
        let mut body = Vec::new();
        nv_stx_metadata::authority::Record::encode_body(
            &OutboxPartitionHead {
                next_order,
                last_event_id: vec![0x5E; 16],
                bytes_emitted: None,
            },
            &mut body,
        )
        .unwrap();
        self.mem.rows.lock().unwrap().insert(key, (1, body));
    }

    /// A namespace scope of the live namespace to encode row keys with (key bytes depend on the namespace only).
    fn scope_for_rows(&self) -> nv_stx_metadata::authority::MetadataScope {
        let g = nv_stx_kernel::authority::mint_outbox_consumer_register_grant(
            &self.live,
            &self.live.local,
            &[self.live.scope],
            crate::exec::metering_consumer::CONSUMER,
            self.live.scope,
            nv_stx_errors::Deadline::after(Instant::now(), Duration::from_secs(5)),
        )
        .unwrap();
        nv_stx_metadata::authority::MetadataScope::for_outbox_consumer_register(
            g,
            CommitId::from_bytes([0x49; 16]).unwrap(),
        )
        .unwrap()
    }

    /// One nested `metadata.dispatch` from CP-023 (origin cp-023 under host method 0x0101), answered as the product
    /// handler answers it; an operation the session would not admit is a test failure.
    pub(crate) fn dispatch(&self, request: &DispatchRequest) -> DispatchResponse {
        let origin = cp023();
        let op = request.operation.as_str();
        assert!(
            crate::scc_metadata::allowed(&origin, op),
            "the session does not admit {op} for cp-023"
        );
        let id = <[u8; 16]>::try_from(request.request_id.as_slice()).unwrap();
        match op {
            OP_CONSUMER_READ => answer_read(self, &origin, &id, request, clock()),
            OP_CONSUMER_ACK | OP_RECORDS_COMMIT => {
                answer_commit(self, &origin, None, &id, request, clock())
            }
            OP_CONSUMER_NAMESPACES => answer_namespaces(&self.served, &origin, &id, request),
            OP_RECORDS_READ => answer_records_read(self, &origin, &id, request, clock()),
            other => panic!("not a provider operation: {other}"),
        }
    }
}

impl ProviderOpsDeps for MemOps<'_> {
    type Authority = Mem;
    type Live = OneNamespace;
    fn authority(&self) -> &Mem {
        self.mem
    }
    fn local(&self) -> &LocalService {
        &self.live.local
    }
    fn live(&self, _scope: NamespaceScope) -> Result<OneNamespace, ErrorCode> {
        Ok(self.live)
    }
    fn commit_id(&self) -> Result<CommitId, ErrorCode> {
        let n = self.commits.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        let mut id = [0x47; 16];
        id[15] = n;
        CommitId::from_bytes(id).map_err(|_| err::ERR_INTERNAL)
    }
    fn block_on<F: core::future::Future>(&self, f: F) -> F::Output {
        self.rt.block_on(f)
    }
    fn served(&self) -> &ServedNamespaces {
        &self.served
    }
    fn trusted_now(
        &self,
    ) -> Result<
        (
            nv_stx_locks::time::QualifiedNow,
            nv_stx_locks::time::TimeQuality,
        ),
        nv_stx_locks::time::TimeUnavailable,
    > {
        // (S4.20 P2-2) these operations' node has no qualified time: every read answers no read_time
        Err(nv_stx_locks::time::TimeUnavailable {
            state: nv_stx_locks::time::TimeState::Unqualified,
        })
    }
    fn development(&self) -> bool {
        false
    }
    fn boot_epoch(&self) -> Option<u32> {
        Some(1)
    }
}

impl RegisterDeps for MemOps<'_> {
    type Authority = Mem;
    type Live = OneNamespace;
    fn authority(&self) -> &Mem {
        self.mem
    }
    fn local(&self) -> &LocalService {
        &self.live.local
    }
    fn live(
        &self,
        _scope: NamespaceScope,
    ) -> impl core::future::Future<Output = Result<OneNamespace, ErrorCode>> + Send {
        let live = self.live;
        async move { Ok(live) }
    }
    fn commit_id(&self) -> Result<CommitId, ErrorCode> {
        ProviderOpsDeps::commit_id(self)
    }
}

/// CP-023's origin as the agent relays its nested calls.
pub(crate) fn cp023() -> Origin {
    Origin::Provider {
        code: HOST_METHOD_METADATA_DISPATCH,
        provider: "cp-023".into(),
        release_digest: [0xc2; 32],
    }
}

/// The synchronised kernel clock at [`NOW_MS`].
fn clock() -> std::io::Result<nv_stx_kernel_clock::KernelClockReading> {
    Ok(nv_stx_kernel_clock::KernelClockReading {
        realtime_ns: i128::from(NOW_MS) * 1_000_000,
        state: 0,
        status: 0,
        max_error_us: 0,
        est_error_us: 0,
    })
}

/// The tick's caller as the agent relays it: this instance's `ServiceIdentity`, no tenant home, no generation.
pub(crate) fn tick_principal() -> dispatch::PrincipalContext {
    dispatch::PrincipalContext {
        principal_id: vec![0x71; 16],
        kind: dispatch::PrincipalKind::ServiceIdentity as i32,
        home_tenant_id: Vec::new(),
        credential_id: vec![0x72; 16],
        credential_generation: 1,
        authority: None,
    }
}

/// The chain `[tenant, namespace]` of `scope`.
pub(crate) fn chain(scope: NamespaceScope) -> Vec<ScopeRef> {
    vec![
        ScopeRef {
            kind: ScopeKind::Tenant as i32,
            id: scope.tenant.as_bytes().to_vec(),
        },
        ScopeRef {
            kind: ScopeKind::Namespace as i32,
            id: scope.namespace.as_bytes().to_vec(),
        },
    ]
}

/// A tick's nested request of `op` in `scope` with `body`, as CP-023 sends it inside a tick.
pub(crate) fn tick_request(
    op: &str,
    scope: NamespaceScope,
    body: &serde_json::Value,
) -> DispatchRequest {
    DispatchRequest {
        request_id: vec![0x52; 16],
        operation: op.into(),
        principal: Some(tick_principal()),
        target_chain: chain(scope),
        body: serde_json::to_vec(body).unwrap(),
        deadline_unix_ms: DEADLINE_MS,
        ..Default::default()
    }
}
