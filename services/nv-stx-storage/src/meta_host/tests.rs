//! Q8, both halves of the META host: CP-019's real `LbAdapter` over the sealed skeleton fixture (SEAM-01 INV-WS-40:
//! `LbAdapterFixture::for_test` in this crate's `cfg(test)` code only) and an in-memory store of real encoded records,
//! driven through [`MetaHost`] and [`crate::acceptor::meta_response`]; then the C2 trust-domain gate with real chains;
//! then whole nvrpc/1 sessions against the real acceptor with the binary tests' in-process lb.
//!
//! The independent oracle for method 4 is SEAM-14's SigV4 derivation of the fixture secret; for method 8 it is the
//! adapter's own `read_policy_state` called directly; status classes come from `meta_status_for`'s table in SEAM-08.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::print_stderr
)]

use super::*;
use crate::acceptor::MetaServe;
use nv_stx_types::ServiceInstanceRef;

use core::num::{NonZeroU16, NonZeroU64};
use std::time::Duration;

use nv_stx_auth::s3cred::{SECRET_LEN, date_start_ms, sigv4_signing_key};
use nv_stx_cp_019_tikv_metadata::lb_adapter::{NamespaceAuthorityStandIn, PrincipalFacts};
use nv_stx_cp_019_tikv_metadata::record_value::encode_owned;
use nv_stx_cp_019_tikv_metadata::test_doubles::{
    FixtureCredential, FixtureParts, LbAdapterFixture, MemPolicyStore,
};
use nv_stx_cp_019_tikv_metadata::token_seal::RingKeyState;
use nv_stx_errors::{auz, md};
use nv_stx_identity::cert::bed_pki::{BedCa, LeafUsage as BedUsage};
use nv_stx_metadata::authority::{NamespaceKey, PolicyStripeKey, STRIPES, StripeScope};
use nv_stx_metadata::lb_adapter::{
    LbVerifiedContext, LookupCredential, MembershipFact, ReadAudit, ReadPolicyState, ResolveRead,
    wire,
};
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_rpc::meta;
use nv_stx_rpc::proto;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::generation::{
    CredentialGeneration, EndpointGeneration, NamespaceEpoch, PolicyGeneration, ProfileVersion,
    ProviderProfileGeneration,
};
use nv_stx_types::id::{
    BucketId, ClusterId, CredentialId, EndpointId, NamespaceId, NamespaceProfileId, NodeId,
    PrincipalId, TenantId,
};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};
use nv_stx_types::profile::TrustClass;
use nv_stx_types::version::PublicVersionSelector;
use nv_stx_types::{
    CredentialRef, NamespaceScope, PolicyGuardKey, PolicyGuardSet, Selection, ServiceRole,
};
use prost::Message;

// S4.20 slice 1: the storage half of AppendMeterCheckpoint end to end (the pinned method-7 golden replayed)
#[cfg(test)]
#[path = "tests_meter.rs"]
mod meter;

// the binary tests' bed fixtures and in-process lb, unchanged; declared here (a test-only file) so check-layers reads
// the included `BedCa::new` as test code (SEAM-01 INV-WS-40)
#[path = "../../tests/support/mod.rs"]
mod test_support;

use test_support::bed::{Bed, ROLE_LB, StorageFiles, TRUST_DOMAIN, now, unmapped};
use test_support::lb::{Initiator, Lb};

const DATE: [u8; 8] = *b"20261103";
const REGION: &str = "us-east-1";
const AKID: &str = "NXAAAAAAAAAAAAAAAAAA";
const RING_KEY: [u8; 32] = [0x6b; 32];
const ASSIGNED: [u8; 16] = [0x4C; 16];

fn scope() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
    }
}

fn endpoint() -> EndpointId {
    EndpointId::from_bytes([0x45; 16]).unwrap()
}

fn secret() -> [u8; SECRET_LEN] {
    [0x5a; SECRET_LEN]
}

fn credential() -> CredentialRef {
    CredentialRef {
        id: CredentialId::from_bytes([0x43; 16]).unwrap(),
        generation: CredentialGeneration::new(3).unwrap(),
    }
}

/// CP-019's own skeleton fixture (lb_adapter_tests' `fixture()`), with the lb node `assigned` to namespace A.
fn fixture(assigned: [u8; 16]) -> &'static LbAdapterFixture {
    Box::leak(Box::new(
        LbAdapterFixture::for_test(FixtureParts {
            endpoints: vec![(endpoint(), EndpointGeneration::new(7).unwrap(), scope())],
            assignments: vec![(NodeId::from_bytes(assigned).unwrap(), scope())],
            credentials: vec![FixtureCredential {
                scope: scope(),
                access_key_id: AKID.to_string(),
                credential_id: credential().id,
                principal_id: PrincipalId::from_bytes([0x50; 16]).unwrap(),
                generation: credential().generation,
                secret: zeroize::Zeroizing::new(secret()),
            }],
            now_ms: date_start_ms(DATE).unwrap() + 3_600_000,
            ring_key: zeroize::Zeroizing::new(RING_KEY),
            principal_mirrors: vec![
                (scope(), PrincipalId::from_bytes([0x0F; 16]).unwrap(), 9),
                // (SEAM-03 0.32) the credential's principal, whose mirror generation fences its facts
                (scope(), PrincipalId::from_bytes([0x50; 16]).unwrap(), 4),
            ],
            principal_facts: vec![(
                scope(),
                PrincipalId::from_bytes([0x50; 16]).unwrap(),
                PrincipalFacts {
                    kind: PrincipalKind::LocalUser,
                    home: PrincipalHome::Tenant(scope().tenant),
                    membership: MembershipFact::Active,
                },
            )],
            tenant_mirrors: vec![(scope(), 2)],
            namespace_owners: vec![(scope(), PrincipalId::from_bytes([0x5B; 16]).unwrap())],
            namespace_authorities: vec![(
                scope(),
                NamespaceAuthorityStandIn {
                    profile_id: NamespaceProfileId::from_bytes([0x60; 16]).unwrap(),
                    profile_version: ProfileVersion::new(2).unwrap(),
                    trust_class: TrustClass::TrustedInfrastructure,
                    namespace_epoch: NamespaceEpoch::new(3).unwrap(),
                    storage_format_version: NonZeroU16::new(1).unwrap(),
                    authz_selection: Selection::None,
                    read_audit: ReadAudit::NotRequired,
                    storage_provider_profile_generation: ProviderProfileGeneration::new(5).unwrap(),
                },
            )],
            token_root: vec![(
                1,
                RingKeyState::Active,
                u64::MAX,
                zeroize::Zeroizing::new([0x7C; 32]),
            )],
            token_root_active: Some(1),
            cluster: ClusterId::from_bytes([0xC1; 16]).unwrap(),
            holders: vec![],
        })
        .unwrap(),
    ))
}

/// The fixture's credential rows plus namespace A's 16 policy stripes at generation 4.
fn store(fx: &LbAdapterFixture) -> MemPolicyStore {
    let mut m = fx.store().unwrap();
    for stripe in 0..STRIPES {
        let key = PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe,
        }
        .encode_in(&scope())
        .unwrap();
        let value = encode_owned(
            &scope(),
            &key,
            &PolicyStripe {
                policy_generation: 4,
            },
        )
        .unwrap();
        m.insert(key, value);
    }
    m
}

type FxHost = MetaHost<
    &'static LbAdapterFixture,
    &'static LbAdapterFixture,
    MemPolicyStore,
    &'static LbAdapterFixture,
    &'static LbAdapterFixture,
    &'static LbAdapterFixture,
    &'static LbAdapterFixture,
    &'static LbAdapterFixture,
>;

fn host(fx: &'static LbAdapterFixture, m: MemPolicyStore, rt: &tokio::runtime::Runtime) -> FxHost {
    MetaHost::new(
        AdapterPorts {
            endpoints: fx,
            assignments: fx,
            store: m,
            guards: fx,
            opener: fx,
            clock: fx,
            ring: fx,
            holders: fx,
            cluster: fx.cluster(),
        },
        rt.handle().clone(),
    )
}

fn runtime() -> tokio::runtime::Runtime {
    nv_stx_runtime::service::build_runtime(&nv_stx_runtime::service::RuntimeSpec::new(
        "storage-meta-test",
    ))
    .expect("harness: runtime")
}

fn lookup(generation: u64) -> Vec<u8> {
    wire::encode_lookup_credential(&LookupCredential {
        endpoint: endpoint(),
        endpoint_generation: EndpointGeneration::new(generation).unwrap(),
        access_key_id: AKID.as_bytes().to_vec(),
        date: DATE,
        region: REGION.to_string(),
    })
    .unwrap()
}

fn policy_state(guard_keys: Vec<PolicyGuardKey>) -> Vec<u8> {
    wire::encode_read_policy_state(&ReadPolicyState {
        endpoint: endpoint(),
        endpoint_generation: EndpointGeneration::new(7).unwrap(),
        credential: credential(),
        guard_keys,
        bucket: None,
        folder_chain: nv_stx_metadata::lb_adapter::FolderChain::default(),
        version_id: None,
    })
    .unwrap()
}

fn verified_ctx() -> LbVerifiedContext {
    LbVerifiedContext {
        endpoint: endpoint(),
        endpoint_generation: EndpointGeneration::new(7).unwrap(),
        scope: scope(),
        principal: PrincipalId::from_bytes([0x0F; 16]).unwrap(),
        credential: credential(),
        policy_generation: PolicyGeneration::new(4).unwrap(),
        guards: PolicyGuardSet::new(vec![(
            PolicyGuardKey::NsPolicy { stripe: 3 },
            NonZeroU64::new(4).unwrap(),
        )])
        .unwrap(),
    }
}

fn resolve_absent() -> Vec<u8> {
    wire::encode_resolve_read(&ResolveRead {
        ctx: verified_ctx(),
        bucket: BucketId::from_bytes([0x42; 16]).unwrap(),
        key: b"no/such/key".to_vec(),
        version: PublicVersionSelector::Current,
        range: None,
        window_pages: 1,
        lineage_aware: true,
        expected_selection: None,
    })
    .unwrap()
}

/// A valid META envelope (nv-stx-rpc's meta tests' shape) for `method` carrying `body`.
fn envelope(method: u32, body: Vec<u8>) -> proto::Envelope {
    use proto::envelope::Body;
    let core = FeatureSet::EMPTY.with(Feature::CORE_V1);
    proto::Envelope {
        service: nv_stx_rpc::exec::service::META,
        method,
        required: Some(match method {
            meta::method::READ_POLICY_STATE => core.with(Feature::META_POLICY_STATE).into(),
            // S4.20 slice 1: method 7 requires bit 14
            meta::method::APPEND_METER_CHECKPOINT => {
                core.with(Feature::META_METER_CHECKPOINT).into()
            }
            _ => core.into(),
        }),
        ids: Some(proto::RequestIds {
            request_id: vec![0x44; 16],
            route_attempt: 1,
            delegation_depth: 1,
            commit_id: vec![],
        }),
        scope: Some(proto::EnvelopeScope {
            tenant: vec![0x11; 16],
            namespace: vec![0x22; 16],
            profile_id: vec![0x33; 16],
            profile_version: 1,
            policy_generation: 4,
            namespace_epoch: 2,
            storage_format_version: 1,
        }),
        budget_ms: 2_000,
        trace: vec![0x77; 32],
        config_generation: 7,
        ext: vec![],
        body: Some(match method {
            meta::method::RESOLVE_READ => Body::ResolveRead(body),
            meta::method::LOOKUP_CREDENTIAL => Body::LookupCredential(body),
            meta::method::APPEND_METER_CHECKPOINT => Body::AppendMeterCheckpoint(body),
            _ => Body::ReadPolicyState(body),
        }),
    }
}

fn negotiated() -> FeatureSet {
    FeatureSet::EMPTY
        .with(Feature::CORE_V1)
        .with(Feature::TRANSPORT_LOCAL_OWNED)
        .with(Feature::PERMIT_SHA256)
        .with(Feature::META_POLICY_STATE)
}

/// One META call through the acceptor's pure helper: the decoded response.
fn call(
    h: &dyn MetaServe,
    env: proto::Envelope,
    neg: FeatureSet,
    lb: [u8; 16],
) -> proto::ResponseEnvelope {
    let bytes = crate::acceptor::meta_response(h, Ok(env), neg, NodeId::from_bytes(lb).unwrap());
    proto::ResponseEnvelope::decode(bytes.as_slice()).unwrap()
}

fn code(r: &proto::ResponseEnvelope) -> Option<u32> {
    r.error.as_ref().map(|e| e.code)
}

#[test]
fn preserve_the_real_adapter_answers_methods_4_and_8_through_the_host() {
    let rt = runtime();
    let fx = fixture(ASSIGNED);
    let h = host(fx, store(fx), &rt);
    // method 4: the scoped signing key equals SEAM-14's SigV4 derivation of the fixture secret
    let mut r = call(&h, envelope(4, lookup(7)), negotiated(), ASSIGNED);
    assert_eq!(r.status, RpcStatus::Ok.to_wire(), "{:?}", r.error);
    let bytes = meta::take_response_body(&mut r, 4).unwrap();
    let ans = wire::decode_credential_answer(&bytes, &scope().namespace).unwrap();
    assert_eq!(
        ans.k_signing.expose(),
        &*sigv4_signing_key(&secret(), DATE, REGION)
    );
    // method 8: byte-equal to the adapter's own read_policy_state for the same peer and body
    let rps = policy_state(vec![PolicyGuardKey::TenantMirror]);
    let lb = ServiceInstanceRef {
        node: NodeId::from_bytes(ASSIGNED).unwrap(),
        role: ServiceRole::Lb,
    };
    let direct = rt
        .block_on(h.adapter().read_policy_state(&lb, &rps))
        .unwrap();
    let mut r = call(&h, envelope(8, rps), negotiated(), ASSIGNED);
    assert_eq!(r.status, RpcStatus::Ok.to_wire(), "{:?}", r.error);
    let via = meta::take_response_body(&mut r, 8).unwrap();
    assert_eq!(via.as_slice(), direct.as_slice());
}

#[test]
fn deny_each_refusal_class_reaches_the_lb_with_its_own_code_and_no_body() {
    let rt = runtime();
    let fx = fixture(ASSIGNED);
    let h = host(fx, store(fx), &rt);
    let check = |r: proto::ResponseEnvelope, status: RpcStatus, want: nv_stx_errors::ErrorCode| {
        assert_eq!(r.status, status.to_wire(), "{r:?}");
        assert_eq!(code(&r), Some(want.get()), "{r:?}");
        assert!(r.body.is_none(), "a non-OK response carries no body");
    };
    // an unassigned lb node and a stale endpoint generation: 23 with AUZ_SERVICE_NOT_ASSIGNED (the lb sees AUZ_*)
    check(
        call(&h, envelope(4, lookup(7)), negotiated(), [0x4D; 16]),
        RpcStatus::Failed,
        auz::AUZ_SERVICE_NOT_ASSIGNED,
    );
    check(
        call(&h, envelope(4, lookup(6)), negotiated(), ASSIGNED),
        RpcStatus::Failed,
        auz::AUZ_SERVICE_NOT_ASSIGNED,
    );
    // a guard key with no record: MD_GUARD_KEY_UNKNOWN, stale_generation, so 3 (the lb refreshes once)
    check(
        call(
            &h,
            envelope(
                8,
                policy_state(vec![PolicyGuardKey::BucketPolicy {
                    bucket: BucketId::from_bytes([0x42; 16]).unwrap(),
                }]),
            ),
            negotiated(),
            ASSIGNED,
        ),
        RpcStatus::StaleGeneration,
        md::MD_GUARD_KEY_UNKNOWN,
    );
    // an absent key on ResolveRead: authoritative absence, 13
    check(
        call(&h, envelope(1, resolve_absent()), negotiated(), ASSIGNED),
        RpcStatus::NotFound,
        nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND,
    );
    // method 8 without bit 15 negotiated: 7, and the store was never read
    let before = h.adapter().ports().store.snapshots();
    let r = call(
        &h,
        envelope(8, policy_state(vec![PolicyGuardKey::TenantMirror])),
        FeatureSet::EMPTY.with(Feature::CORE_V1),
        ASSIGNED,
    );
    assert_eq!(r.status, RpcStatus::RequiredFeatureUnknown.to_wire());
    assert_eq!(
        h.adapter().ports().store.snapshots(),
        before,
        "no read before the feature check"
    );
    // a lost quorum: 12 with MD_QUORUM_UNAVAILABLE (fail closed, never a fallback)
    let mut down = store(fx);
    down.set_down(true);
    let h = host(fx, down, &rt);
    check(
        call(&h, envelope(4, lookup(7)), negotiated(), ASSIGNED),
        RpcStatus::AuthorityUnavailable,
        md::MD_QUORUM_UNAVAILABLE,
    );
}

/// `(svc chain, meta chain)` of node `node` under the bed's CA, the meta leaf in `meta_domain`.
fn chains(
    bed: &Bed,
    svc_ca: &BedCa,
    meta_ca: &BedCa,
    meta_domain: &str,
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let node = [0x42; 16];
    let svc = bed.leaf_with_uri(
        svc_ca,
        "storage",
        BedUsage::Server,
        &bed.identity_uri(TRUST_DOMAIN, node, "storage"),
    );
    let meta = bed.leaf_with_uri(
        meta_ca,
        "storage-meta",
        BedUsage::Client,
        &bed.identity_uri(meta_domain, node, "storage"),
    );
    (vec![svc.cert_der], vec![meta.cert_der])
}

#[test]
fn c2_only_one_dev_domain_across_both_verified_leaves_starts_the_source() {
    let bed = Bed::new();
    let (s, _) = now();
    let other = BedCa::new("meta-ca", s - 3600, s + 86_400).unwrap();
    let svc_anchors = ServiceAnchors(vec![bed.ca.cert_der().to_vec()]);
    let meta_anchors = MetaAnchors(vec![other.cert_der().to_vec()]);
    let at = UnixTime::since_unix_epoch(Duration::from_secs(s));
    let gate = |svc: &[Vec<u8>], meta: &[Vec<u8>]| {
        verified_domain(svc, &svc_anchors, meta, &meta_anchors, at)
    };
    // PRESERVE: a dev service leaf and a dev meta-plane leaf of the same domain, each to its own plane's CA
    let (svc, meta) = chains(&bed, &bed.ca, &other, TRUST_DOMAIN);
    assert_eq!(gate(&svc, &meta).unwrap().as_str(), TRUST_DOMAIN);
    // DENY: a prod meta-plane leaf, and a meta-plane leaf of another dev domain (both would pass with no meta leaf)
    for domain in ["prod", "dev-other"] {
        let (svc, meta) = chains(&bed, &bed.ca, &other, domain);
        assert!(
            matches!(gate(&svc, &meta), Err(HostRefused::Config(_))),
            "{domain}"
        );
    }
    // DENY: the bundles never cross: a meta leaf from the service CA, and a service leaf from the meta CA
    let (svc, meta) = chains(&bed, &bed.ca, &bed.ca, TRUST_DOMAIN);
    assert!(
        matches!(gate(&svc, &meta), Err(HostRefused::Config(e)) if e.contains("metadata_cert_chain"))
    );
    let (svc, meta) = chains(&bed, &other, &other, TRUST_DOMAIN);
    assert!(
        matches!(gate(&svc, &meta), Err(HostRefused::Config(e)) if e.contains("service_cert_chain"))
    );
}

/// A META-hosting acceptor on a scratch socket, from the bed storage identity, with the fixture host for an lb whose
/// node `assigned` is in namespace A. `None` when this process's uid view refuses the private bed files (an unmapped
/// user namespace), which the caller reports.
struct Session {
    dir: std::path::PathBuf,
    rpc: std::path::PathBuf,
    bed: Bed,
    acceptor: Option<crate::acceptor::Acceptor>,
    _rt: tokio::runtime::Runtime,
}

impl Drop for Session {
    fn drop(&mut self) {
        drop(self.acceptor.take());
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn session(tag: &str, assigned: [u8; 16]) -> Option<Session> {
    session_with(tag, assigned, None)
}

/// [`session`], with `exec` as the process's exec server when given.
fn session_with(
    tag: &str,
    assigned: [u8; 16],
    exec: Option<Arc<dyn crate::acceptor::ExecServe>>,
) -> Option<Session> {
    let dir = std::path::PathBuf::from(format!("/tmp/nvs-mh-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let bed = Bed::new();
    let (identity, topology) = StorageFiles::valid(&bed).write(&dir);
    let files: crate::config::IdentityFiles =
        serde_json::from_value(identity["files"].clone()).unwrap();
    let topology: crate::config::TopologyValues = serde_json::from_value(topology).unwrap();
    let ident = match crate::acceptor::Identity::load(&files) {
        Ok(i) => i,
        Err(e) => {
            assert!(
                unmapped(),
                "the bed identity refuses in a mapped namespace: {e}"
            );
            eprintln!(
                "{tag}: NO DATA: unmapped user namespace, the bed identity is refused by design"
            );
            let _ = std::fs::remove_dir_all(&dir);
            return None;
        }
    };
    let rt = runtime();
    let fx = fixture(assigned);
    let meta: Arc<dyn MetaServe> = Arc::new(host(fx, store(fx), &rt));
    let rpc = dir.join("rpc.sock");
    let mut ctx = crate::acceptor::ProcessCtx::new(
        ident,
        &rpc,
        topology,
        Some(meta),
        crate::acceptor::PeerRule::SameUid,
    )
    .unwrap();
    if let Some(e) = exec {
        ctx = ctx.with_exec(e);
    }
    let listener =
        nv_stx_transport::local_ipc::seqpacket::SeqpacketListener::bind(&rpc, 0o660).unwrap();
    let acceptor = crate::acceptor::Acceptor::spawn(Arc::new(listener), Arc::new(ctx)).unwrap();
    Some(Session {
        dir,
        rpc,
        bed,
        acceptor: Some(acceptor),
        _rt: rt,
    })
}

/// The RESPONSE to one META REQUEST on stream 1 over a Ready session.
fn ask(i: &Initiator, env: &proto::Envelope) -> proto::ResponseEnvelope {
    i.request_with(1, env);
    let f = i.conn.frame(Duration::from_secs(10));
    assert_eq!(
        f.header.frame_type(),
        nv_stx_rpc::frame::FrameType::Response
    );
    proto::ResponseEnvelope::decode(f.body.as_slice()).unwrap()
}

#[test]
fn a_meta_hosting_session_offers_bit_15_and_serves_the_decisions_lb_node() {
    let lb_node = [0x4E; 16];
    let Some(s) = session("serve", lb_node) else {
        return;
    };
    // the lb's decision names node 0x4E; its HELLO instance id is another value, which storage must not use
    let mut lb = Lb::with_leaf(&s.bed, s.bed.leaf("lb", BedUsage::Client), ROLE_LB);
    let (decision, payload) = s
        .bed
        .decision(&lb.leaf.cert_der, ROLE_LB, |d| d.common.node_id = lb_node);
    lb = Lb::from_parts(lb.leaf, decision, payload);
    lb.storage_offers_bit15 = true;
    lb.hello_instance = Some([0x77; 16]);
    let i = Initiator::ready(&s.rpc, &lb, &s.bed);
    // PRESERVE: method 4 answers the fixture key for the decision's node
    let mut r = ask(&i, &envelope(4, lookup(7)));
    assert_eq!(r.status, RpcStatus::Ok.to_wire(), "{:?}", r.error);
    let bytes = meta::take_response_body(&mut r, 4).unwrap();
    let ans = wire::decode_credential_answer(&bytes, &scope().namespace).unwrap();
    assert_eq!(
        ans.k_signing.expose(),
        &*sigv4_signing_key(&secret(), DATE, REGION)
    );
    // PRESERVE: method 8, which needs bit 15 negotiated, is served on the same session
    i.request_with(
        3,
        &envelope(8, policy_state(vec![PolicyGuardKey::TenantMirror])),
    );
    let f = i.conn.frame(Duration::from_secs(10));
    let r = proto::ResponseEnvelope::decode(f.body.as_slice()).unwrap();
    assert_eq!(r.status, RpcStatus::Ok.to_wire(), "{:?}", r.error);
    // DENY: every other service is still METHOD_UNSUPPORTED
    i.request(5);
    let f = i.conn.frame(Duration::from_secs(10));
    let r = proto::ResponseEnvelope::decode(f.body.as_slice()).unwrap();
    assert_eq!(r.status, RpcStatus::MethodUnsupported.to_wire());
}

/// An exec server whose every `Dispatch` stays open until the lb sends one EVENT on its stream (a PUT waiting for its
/// next window); `entered` records that a Dispatch reached it.
struct HoldOpen(Arc<std::sync::atomic::AtomicBool>);

struct HeldConn(Arc<std::sync::atomic::AtomicBool>);

impl crate::acceptor::ExecServe for HoldOpen {
    fn open(
        self: Arc<Self>,
        _lb: crate::acceptor::LbExecPeer,
        _cap_key: nv_stx_auth::capability::SessionCapKey,
        _permit_key: nv_stx_rpc::permit::PermitKey,
        _instance: ([u8; 16], u64),
        _own: Option<(nv_stx_kernel::authority::LocalService, [u8; 16])>,
    ) -> Option<Box<dyn crate::acceptor::ExecConn>> {
        Some(Box::new(HeldConn(Arc::clone(&self.0))))
    }
}

impl crate::acceptor::ExecConn for HeldConn {
    fn reserve(
        &mut self,
        _env: &proto::Envelope,
        _r: &nv_stx_rpc::proto::exec::ReserveCredits,
    ) -> proto::ResponseEnvelope {
        proto::ResponseEnvelope {
            status: RpcStatus::MethodUnsupported.to_wire(),
            error: None,
            required: None,
            body: None,
        }
    }

    fn dispatch(
        &mut self,
        _env: &proto::Envelope,
        _d: &nv_stx_rpc::proto::exec::Dispatch,
        _kind: nv_stx_rpc::exec::TargetKind,
        io: &mut dyn crate::exec::route_put::StreamIo,
    ) -> proto::ResponseEnvelope {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        let status = if io.recv_event().is_ok() {
            RpcStatus::Ok
        } else {
            RpcStatus::Failed
        };
        proto::ResponseEnvelope {
            status: status.to_wire(),
            error: None,
            required: None,
            body: None,
        }
    }
}

/// D9-4b (XO, T1-37 concurrency; warp put at c2 on b1 got authn 503 and authz 500 `ERR_RESERVE_EXHAUSTED`): a C2 META
/// REQUEST that arrives while a Dispatch stream is open is answered by the META host at once (PRESERVE), while a
/// second EXEC REQUEST meanwhile is still `DECLINED_OVERLOAD` (DENY: one exec request at a time per session).
#[test]
fn a_c2_request_during_an_open_dispatch_stream_is_served() {
    let lb_node = [0x4E; 16];
    let entered = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let Some(s) = session_with(
        "c2-during-exec",
        lb_node,
        Some(Arc::new(HoldOpen(Arc::clone(&entered)))),
    ) else {
        return;
    };
    let mut lb = Lb::with_leaf(&s.bed, s.bed.leaf("lb", BedUsage::Client), ROLE_LB);
    let (decision, payload) = s
        .bed
        .decision(&lb.leaf.cert_der, ROLE_LB, |d| d.common.node_id = lb_node);
    lb = Lb::from_parts(lb.leaf, decision, payload);
    lb.storage_offers_bit15 = true;
    let i = Initiator::ready(&s.rpc, &lb, &s.bed);
    let dispatch = crate::exec::tests::get(0x02, "token-get-a", 7);
    // stream 1: a Dispatch the exec server holds open
    i.request_with(1, &dispatch);
    // PRESERVE: method 4 on stream 3 is answered while stream 1 is open, by the host, for the decision's node
    i.request_with(3, &envelope(4, lookup(7)));
    let f = i.conn.frame(Duration::from_secs(10));
    assert_eq!(f.header.stream_id(), 3, "the first answer is the C2 one");
    let mut r = proto::ResponseEnvelope::decode(f.body.as_slice()).unwrap();
    assert_eq!(r.status, RpcStatus::Ok.to_wire(), "{:?}", r.error);
    let bytes = meta::take_response_body(&mut r, 4).unwrap();
    let ans = wire::decode_credential_answer(&bytes, &scope().namespace).unwrap();
    assert_eq!(
        ans.k_signing.expose(),
        &*sigv4_signing_key(&secret(), DATE, REGION)
    );
    assert!(
        entered.load(std::sync::atomic::Ordering::SeqCst),
        "the Dispatch was open"
    );
    // DENY: a second EXEC request while stream 1 is open is still refused
    i.request_with(5, &dispatch);
    let f = i.conn.frame(Duration::from_secs(10));
    assert_eq!(f.header.stream_id(), 5);
    let r = proto::ResponseEnvelope::decode(f.body.as_slice()).unwrap();
    assert_eq!(r.status, RpcStatus::DeclinedOverload.to_wire());
    // PRESERVE: and a third C2 request on the same open stream is served too (method 8)
    i.request_with(
        7,
        &envelope(8, policy_state(vec![PolicyGuardKey::TenantMirror])),
    );
    let f = i.conn.frame(Duration::from_secs(10));
    assert_eq!(f.header.stream_id(), 7);
    let r = proto::ResponseEnvelope::decode(f.body.as_slice()).unwrap();
    assert_eq!(r.status, RpcStatus::Ok.to_wire(), "{:?}", r.error);
    // stream 1 stays open until the session ends with the test
}

/// Q8 (plan "The spawned binary", bed half, in process: a spawned bed-config-source binary cannot build its host
/// without a PD): an lb that REQUIRES bit 15 reaches Ready with a META-hosting storage and is served method 8. The
/// DENY pair is `tests/storage_acceptor.rs` `a_required_feature_storage_lacks_is_status_7` (no host: status 7).
#[test]
fn preserve_an_lb_requiring_bit_15_reaches_ready_with_a_meta_host() {
    let lb_node = [0x4E; 16];
    let Some(s) = session("require15", lb_node) else {
        return;
    };
    let mut lb = Lb::with_leaf(&s.bed, s.bed.leaf("lb", BedUsage::Client), ROLE_LB);
    let (decision, payload) = s
        .bed
        .decision(&lb.leaf.cert_der, ROLE_LB, |d| d.common.node_id = lb_node);
    lb = Lb::from_parts(lb.leaf, decision, payload);
    lb.storage_offers_bit15 = true;
    lb.features_required = FeatureSet::EMPTY
        .with(Feature::CORE_V1)
        .with(Feature::META_POLICY_STATE);
    let i = Initiator::ready(&s.rpc, &lb, &s.bed);
    let r = ask(
        &i,
        &envelope(8, policy_state(vec![PolicyGuardKey::TenantMirror])),
    );
    assert_eq!(r.status, RpcStatus::Ok.to_wire(), "{:?}", r.error);
    assert!(r.body.is_some());
}

#[test]
fn deny_a_hello_instance_naming_the_assigned_node_never_stands_in_for_the_decision() {
    let assigned = [0x4E; 16];
    let Some(s) = session("hello-node", assigned) else {
        return;
    };
    // the decision names an unassigned node; the HELLO instance id carries the assigned node's bytes
    let mut lb = Lb::with_leaf(&s.bed, s.bed.leaf("lb", BedUsage::Client), ROLE_LB);
    let (decision, payload) = s.bed.decision(&lb.leaf.cert_der, ROLE_LB, |d| {
        d.common.node_id = [0x4F; 16]
    });
    lb = Lb::from_parts(lb.leaf, decision, payload);
    lb.storage_offers_bit15 = true;
    lb.hello_instance = Some(assigned);
    let i = Initiator::ready(&s.rpc, &lb, &s.bed);
    let r = ask(&i, &envelope(4, lookup(7)));
    assert_eq!(r.status, RpcStatus::Failed.to_wire());
    assert_eq!(code(&r), Some(auz::AUZ_SERVICE_NOT_ASSIGNED.get()));
    assert!(r.body.is_none());
}

/// BENCH CEILING ONLY: the META host's read barrier, through `MetaServe::serve_meta` over the real adapter.
#[cfg(feature = "bed-config-source")]
mod bench {
    use super::*;

    use std::sync::Arc;

    use crate::acceptor::MetaFailure;
    use crate::exec::bench_ack::{BenchAck, meta_bucket};
    use nv_stx_cp_019_tikv_metadata::lb_adapter::method;

    fn lb() -> ServiceInstanceRef {
        ServiceInstanceRef {
            node: NodeId::from_bytes(ASSIGNED).unwrap(),
            role: ServiceRole::Lb,
        }
    }

    /// A ListObjects body of bucket `0x42` for `logs/` after `logs/z`, with or without a continuation token.
    fn list_logs(continuation: Option<Vec<u8>>) -> Vec<u8> {
        wire::encode_list_objects(&nv_stx_metadata::lb_adapter::ListObjects {
            ctx: verified_ctx(),
            bucket: BucketId::from_bytes([0x42; 16]).unwrap(),
            prefix: b"logs/".to_vec(),
            delimiter: Vec::new(),
            start_after: b"logs/z".to_vec(),
            continuation,
            max_keys: 1000,
            encoding_url: false,
            versions: None,
        })
        .unwrap()
    }

    /// S6.25 review HIGH-1: a continuation token wins over start-after (SEAM-07 §3.13), and the client chooses both.
    /// DENY: a ListObjects with a token and a start-after past an acked, pending key (`logs/p` < `logs/z`) still waits
    /// for it, through the decoded wire body the META host reads. PRESERVE: without a token, start-after narrows the
    /// wait (the pending key cannot be on the page); a key outside the prefix never holds it.
    #[test]
    fn a_listing_with_a_continuation_token_waits_whatever_start_after_says() {
        use crate::exec::bench_ack::meta_read;
        let b = BucketId::from_bytes([0x42; 16]).unwrap();
        let pending = (b, b"logs/p".to_vec());
        let with = meta_read(method::LIST_OBJECTS, &list_logs(Some(vec![0xA5; 48])))
            .expect("a ListObjects names what it reads");
        assert!(with.covers(&pending), "{with:?}");
        assert!(!with.covers(&(b, b"data/p".to_vec())), "{with:?}");
        let without = meta_read(method::LIST_OBJECTS, &list_logs(None)).unwrap();
        assert!(!without.covers(&pending), "{without:?}");
        assert!(without.covers(&(b, b"logs/zz".to_vec())), "{without:?}");
        // and the barrier itself holds the tokened listing behind the pending publication
        let rt = runtime();
        let ack = BenchAck::default();
        let t = ack.admit(b, b"logs/p").unwrap();
        assert!(!rt.block_on(ack.meta_barrier(
            method::LIST_OBJECTS,
            &list_logs(Some(vec![0xA5; 48])),
            Duration::from_millis(20)
        )));
        assert!(rt.block_on(ack.meta_barrier(
            method::LIST_OBJECTS,
            &list_logs(None),
            Duration::ZERO
        )));
        ack.finish(&t);
    }

    /// S6.29-P4d DENY: a multi-holder product node that requires its window (`BenchAck::require_window`, behind
    /// `bench_ack::product_read_gate`) and has none refuses a META listing (retryable), never passes it. ALLOW: without
    /// the gate (a bed's barrier, a lone product node, every product start today) the same listing passes as before.
    #[test]
    fn p4d_a_windowless_multi_holder_node_refuses_a_meta_read() {
        let rt = runtime();
        let gated = BenchAck::default();
        gated.require_window();
        assert!(!rt.block_on(gated.meta_barrier(
            method::LIST_OBJECTS,
            &list_logs(None),
            Duration::ZERO
        )));
        // a method that reads no object of a bucket does not wait, gated or not
        assert!(rt.block_on(gated.meta_barrier(method::LIST_BUCKETS, b"", Duration::ZERO)));
        let plain = BenchAck::default();
        assert!(rt.block_on(plain.meta_barrier(
            method::LIST_OBJECTS,
            &list_logs(None),
            Duration::ZERO
        )));
    }

    /// DENY: a ResolveRead (a GET or HEAD) of a key with a background publication is not served until it finishes,
    /// and a budget that runs out first is refused with the retryable `MD_AUTHORITY_UNAVAILABLE`. PRESERVE: a method
    /// that reads no object of the bucket (LookupCredential) is served at once meanwhile; S6.25 (q77): so is the
    /// ResolveRead while only another key of the bucket has one (per key, never bucket-wide); and the ResolveRead is
    /// served (by the adapter, whatever it answers) once its key's publication finished.
    #[test]
    fn a_resolve_read_waits_for_its_keys_background_publication_only() {
        let rt = runtime();
        let fx = fixture(ASSIGNED);
        let h = host(fx, store(fx), &rt);
        let ack = Arc::new(BenchAck::default());
        h.set_bench(Arc::clone(&ack));
        let body = resolve_absent();
        let b = meta_bucket(method::RESOLVE_READ, &body).expect("a ResolveRead names its bucket");
        assert_eq!(b, BucketId::from_bytes([0x42; 16]).unwrap());
        // PRESERVE: another key's pending publication does not hold the GET of this one: the adapter answers at once
        // (a bucket-wide barrier would hold it the whole budget, then refuse it MD_AUTHORITY_UNAVAILABLE)
        let elsewhere = ack.admit(b, b"another/key").unwrap();
        match h.serve_meta(&lb(), method::RESOLVE_READ, &body, Duration::from_secs(5)) {
            Err(MetaFailure::Failed(e)) => {
                assert_eq!(e.code(), nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND);
            }
            other => panic!("not the adapter's answer (ok: {})", other.is_ok()),
        }
        ack.finish(&elsewhere);
        let t = ack.admit(b, b"no/such/key").unwrap();
        // DENY: the budget runs out behind the barrier
        match h.serve_meta(
            &lb(),
            method::RESOLVE_READ,
            &body,
            Duration::from_millis(50),
        ) {
            Err(MetaFailure::Failed(e)) => assert_eq!(e.code(), md::MD_AUTHORITY_UNAVAILABLE),
            other => panic!("served behind the barrier (ok: {})", other.is_ok()),
        }
        // PRESERVE: another method is not held
        assert!(
            h.serve_meta(
                &lb(),
                method::LOOKUP_CREDENTIAL,
                &lookup(7),
                Duration::from_secs(5)
            )
            .is_ok()
        );
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            let call = s.spawn(|| {
                let r = h.serve_meta(&lb(), method::RESOLVE_READ, &body, Duration::from_secs(5));
                done.store(true, std::sync::atomic::Ordering::SeqCst);
                r
            });
            std::thread::sleep(Duration::from_millis(200));
            assert!(
                !done.load(std::sync::atomic::Ordering::SeqCst),
                "the ResolveRead went ahead of the publication"
            );
            ack.finish(&t);
            // served by the adapter now: an absent key is its authoritative absence (as in the refusal-class test)
            match call.join().unwrap() {
                Err(MetaFailure::Failed(e)) => {
                    assert_eq!(e.code(), nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND);
                }
                other => panic!("not the adapter's answer (ok: {})", other.is_ok()),
            }
        });
    }

    /// T6, the read gate (small-put-parity-replay.md R4). DENY: with the arm (A) on, a ResolveRead (GET, HEAD) is
    /// refused with the retryable `MD_AUTHORITY_UNAVAILABLE` until the crash replay finished, though no publication is
    /// pending (after a restart there never is one), and a method that reads no object (LookupCredential) is served.
    /// PRESERVE: once the replay is marked finished, the same ResolveRead reaches the adapter.
    #[cfg(feature = "bed-config-source")]
    #[test]
    fn t6_no_meta_read_is_served_before_the_crash_replay_finished() {
        let rt = runtime();
        let fx = fixture(ASSIGNED);
        let h = host(fx, store(fx), &rt);
        let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
        h.set_bench(Arc::clone(&ack));
        let body = resolve_absent();
        assert!(ack.replay_pending());
        match h.serve_meta(&lb(), method::RESOLVE_READ, &body, Duration::from_secs(5)) {
            Err(MetaFailure::Failed(e)) => assert_eq!(e.code(), md::MD_AUTHORITY_UNAVAILABLE),
            other => panic!("served before the replay (ok: {})", other.is_ok()),
        }
        assert!(
            h.serve_meta(
                &lb(),
                method::LOOKUP_CREDENTIAL,
                &lookup(7),
                Duration::from_secs(5)
            )
            .is_ok()
        );
        ack.mark_replayed();
        assert!(!ack.replay_pending());
        match h.serve_meta(&lb(), method::RESOLVE_READ, &body, Duration::from_secs(5)) {
            Err(MetaFailure::Failed(e)) => {
                assert_eq!(e.code(), nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND);
            }
            other => panic!("not the adapter's answer (ok: {})", other.is_ok()),
        }
    }

    /// S6.23 MAJOR-B (a)/(b), the META path through the real CP-019 adapter: once the start opened the read gate, a
    /// ResolveRead of a key this node holds unpublished answers the retryable `MD_AUTHORITY_UNAVAILABLE` (S3 503), never
    /// the adapter's concealed not-found, and is counted. PRESERVE: once its carrier resolves, the same ResolveRead
    /// reaches the adapter's not-found again; a held key of another bucket never changes the answer.
    #[cfg(feature = "bed-config-source")]
    #[test]
    fn s623_majb_a_held_key_resolve_read_answers_503_not_the_adapters_404() {
        let rt = runtime();
        let fx = fixture(ASSIGNED);
        let h = host(fx, store(fx), &rt);
        let ack = crate::exec::bench_ack::object_meta_gate(None, true).unwrap();
        h.set_bench(Arc::clone(&ack));
        ack.mark_replayed();
        let body = resolve_absent();
        let resolve = || h.serve_meta(&lb(), method::RESOLVE_READ, &body, Duration::from_secs(5));
        let code_of = |r: Result<_, MetaFailure>| match r {
            Err(MetaFailure::Failed(e)) => e.code(),
            other => panic!("not a refusal (ok: {})", other.is_ok()),
        };
        // the resolve_absent key: bucket 0x42.., "no/such/key"; another bucket's carrier of the same key first
        let (mut other, receipt) =
            crate::exec::bench_replay_tests::meta(0x43, b"no/such/key", 1, 100);
        other.commit_id = [0xC7; 16];
        // a carrier context of the replay's namespace (it scopes only the marker write, which this test makes none of)
        let ctx = crate::exec::bench_replay_tests::job_of(crate::exec::bench_replay_tests::meta(
            crate::exec::bench_replay_tests::BUCKET,
            b"no/such/key",
            1,
            100,
        ))
        .ctx;
        ack.held.note(&ctx, [0xA7; 16], &other, &receipt);
        assert_eq!(
            code_of(resolve()),
            nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND
        );
        let (mut held, receipt) =
            crate::exec::bench_replay_tests::meta(0x42, b"no/such/key", 2, 100);
        held.bucket = [0x42; 16];
        held.commit_id = [0xC8; 16];
        ack.held.note(&ctx, [0xA7; 16], &held, &receipt);
        assert_eq!(
            code_of(resolve()),
            md::MD_AUTHORITY_UNAVAILABLE,
            "503, never 404"
        );
        assert_eq!(ack.held.counters().1, 1, "counted");
        assert!(ack.held.resolved(&[0xC8; 16]));
        assert_eq!(
            code_of(resolve()),
            nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND
        );
    }

    /// Review M1 raised to HIGH (XO): the read gate holds with `object_meta_one_sync` OFF (no bench state at all), since
    /// a crash with it on may have left answered PUTs only the start's replay publishes. DENY: before the replay
    /// finished a ResolveRead is refused (retryable `MD_AUTHORITY_UNAVAILABLE`); a method that reads no object is
    /// served. PRESERVE: once the exec host's replay sets the gate, the ResolveRead reaches the adapter.
    #[cfg(feature = "bed-config-source")]
    #[test]
    fn with_the_switch_off_no_object_read_is_served_before_the_start_replay_finished() {
        let rt = runtime();
        let fx = fixture(ASSIGNED);
        let h = host(fx, store(fx), &rt);
        let replayed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        h.set_replay_gate(Arc::clone(&replayed));
        let body = resolve_absent();
        match h.serve_meta(&lb(), method::RESOLVE_READ, &body, Duration::from_secs(5)) {
            Err(MetaFailure::Failed(e)) => assert_eq!(e.code(), md::MD_AUTHORITY_UNAVAILABLE),
            other => panic!("served before the replay (ok: {})", other.is_ok()),
        }
        assert!(
            h.serve_meta(
                &lb(),
                method::LOOKUP_CREDENTIAL,
                &lookup(7),
                Duration::from_secs(5)
            )
            .is_ok()
        );
        replayed.store(true, std::sync::atomic::Ordering::Release);
        match h.serve_meta(&lb(), method::RESOLVE_READ, &body, Duration::from_secs(5)) {
            Err(MetaFailure::Failed(e)) => {
                assert_eq!(e.code(), nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND);
            }
            other => panic!("not the adapter's answer (ok: {})", other.is_ok()),
        }
    }

    /// A broker search (`POST /v1/search`, a `KeyPrefix` page) of a bucket of the fixture's namespace.
    fn search() -> Vec<u8> {
        use nv_stx_metadata::broker::{BrokerOp, BrokerRequest, SearchKeyPrefix, encode_request};
        encode_request(&BrokerRequest {
            principal: nv_stx_types::id::PrincipalId::from_bytes([0x08; 16]).unwrap(),
            scope: scope(),
            trace: None,
            op: BrokerOp::Search(SearchKeyPrefix {
                bucket: nv_stx_types::name::BucketName::new("bkt").unwrap(),
                key_prefix: Vec::new(),
                page_size: NonZeroU16::new(10).unwrap(),
                cursor: None,
                content_type: None,
                want_count: false,
                facets: Vec::new(),
                size_range: None,
            }),
        })
        .unwrap()
    }

    /// S6.25 (q77), search vs pending. DENY: a broker search while an answered PUT's publication is pending is not
    /// served until it finishes, and one whose barrier runs out is refused with the retryable `MD_AUTHORITY_UNAVAILABLE`.
    /// ALLOW: once the publication finished the search is served, with exactly the answer the adapter gives with no
    /// background publications at all (the host's own answer before the arm was set).
    #[test]
    fn s625_a_search_waits_for_the_publications_answered_before_it() {
        use crate::broker::{BrokerServe, refusal};
        let rt = runtime();
        let fx = fixture(ASSIGNED);
        let h = host(fx, store(fx), &rt);
        let body = search();
        let served = h.serve_broker(ServiceRole::Agent, &body);
        let unavailable = refusal(md::MD_AUTHORITY_UNAVAILABLE);
        assert_ne!(served, unavailable, "harness: the adapter's own answer");
        let ack = Arc::new(BenchAck::default());
        h.set_bench(Arc::clone(&ack));
        let t = ack
            .admit(BucketId::from_bytes([0x42; 16]).unwrap(), b"k")
            .unwrap();
        // DENY: the barrier runs out behind the pending publication
        assert_eq!(h.serve_broker(ServiceRole::Agent, &body), unavailable);
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            let call = s.spawn(|| {
                let r = h.serve_broker(ServiceRole::Agent, &body);
                done.store(true, std::sync::atomic::Ordering::SeqCst);
                r
            });
            std::thread::sleep(Duration::from_millis(100));
            assert!(
                !done.load(std::sync::atomic::Ordering::SeqCst),
                "the search went ahead of the publication"
            );
            ack.finish(&t);
            // ALLOW: served by the adapter once the publication finished
            assert_eq!(call.join().unwrap(), served);
        });
    }

    /// S6.25 (q77): DENY: before the start's crash replay finished a broker search is refused with the retryable
    /// `MD_AUTHORITY_UNAVAILABLE`, though no publication is pending (after a restart there never is one). ALLOW: once
    /// the replay finished, the same search gets the adapter's answer.
    #[test]
    fn s625_no_search_is_served_before_the_start_replay_finished() {
        use crate::broker::{BrokerServe, refusal};
        let rt = runtime();
        let fx = fixture(ASSIGNED);
        let h = host(fx, store(fx), &rt);
        let body = search();
        let served = h.serve_broker(ServiceRole::Agent, &body);
        let replayed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        h.set_replay_gate(Arc::clone(&replayed));
        assert_eq!(
            h.serve_broker(ServiceRole::Agent, &body),
            refusal(md::MD_AUTHORITY_UNAVAILABLE)
        );
        replayed.store(true, std::sync::atomic::Ordering::Release);
        assert_eq!(h.serve_broker(ServiceRole::Agent, &body), served);
    }
}

/// S6.23 M5a, nv-stx's SEAM-08 conditions on C2 method 14 (`ReadClusterMembership`; the product host's are in
/// `product_meta::tests::cluster_membership`).
mod cluster_membership {
    use super::*;

    use std::sync::atomic::{AtomicUsize, Ordering};

    use zeroize::Zeroizing;

    use nv_stx_cp_019_tikv_metadata::lb_adapter::ServeMetaError;
    use nv_stx_metadata::records::cluster_membership::cluster_membership_key;

    use crate::acceptor::MetaFailure;
    use crate::meta_serve::read_membership_keyed;

    /// The code of a refused read (`None`: it answered).
    fn refused(r: Result<Zeroizing<Vec<u8>>, ServeMetaError>) -> Option<nv_stx_errors::ErrorCode> {
        match r {
            Ok(_) => None,
            Err(ServeMetaError::Failed(e)) => Some(e.code()),
            Err(ServeMetaError::MethodUnsupported) => panic!("not a key refusal"),
        }
    }

    /// DENY: a body other than the ClusterMembership key (one byte changed, a byte more, empty) is `MD_KEY_MALFORMED`
    /// and the record is never read. ALLOW: the exact key reads it once and answers what the read gave.
    #[test]
    fn s623_m5a_a_body_other_than_the_membership_key_is_malformed_and_reads_nothing() {
        let rt = runtime();
        let key = cluster_membership_key().unwrap();
        let reads = AtomicUsize::new(0);
        let read = async |k: Vec<u8>| {
            reads.fetch_add(1, Ordering::SeqCst);
            assert_eq!(k, cluster_membership_key().unwrap());
            Ok(Zeroizing::new(b"members".to_vec()))
        };
        let mut changed = key.clone();
        *changed.last_mut().unwrap() ^= 0x01;
        let mut longer = key.clone();
        longer.push(0);
        for body in [changed, longer, Vec::new()] {
            assert_eq!(
                refused(rt.block_on(read_membership_keyed(&body, &read))),
                Some(md::MD_KEY_MALFORMED)
            );
        }
        assert_eq!(
            reads.load(Ordering::SeqCst),
            0,
            "no read for a malformed key"
        );
        let got = rt
            .block_on(read_membership_keyed(&key, &read))
            .ok()
            .unwrap();
        assert_eq!(got.as_slice(), b"members");
        assert_eq!(reads.load(Ordering::SeqCst), 1);
    }

    /// PRESERVE: a META host the start did not give the membership read (`set_membership` never called, as an older
    /// storage) answers method 14 `METHOD_UNSUPPORTED`, even for the exact key.
    #[test]
    fn s623_m5a_a_host_without_the_membership_authority_answers_method_unsupported() {
        let rt = runtime();
        let fx = fixture(ASSIGNED);
        let h = host(fx, store(fx), &rt);
        let lb = ServiceInstanceRef {
            node: NodeId::from_bytes(ASSIGNED).unwrap(),
            role: ServiceRole::Lb,
        };
        let method = u16::try_from(meta::method::READ_CLUSTER_MEMBERSHIP).unwrap();
        let key = cluster_membership_key().unwrap();
        assert!(matches!(
            h.serve_meta(&lb, method, &key, Duration::from_secs(5)),
            Err(MetaFailure::MethodUnsupported)
        ));
    }
}
