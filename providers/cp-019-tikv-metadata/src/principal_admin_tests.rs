//! CreatePrincipal unit half (S1.14 task 3, PR-A) over the bucket-admin tests' TEST-ONLY in-memory `MetadataAuthority`
//! (never integration evidence, INV-MD-46), whose commit keeps CP-019's rules (marker required and insert-if-absent,
//! R18 coupling, every expectation checked before anything is applied).
//!
//! - allow: the mirror row, the `0x08` record and its `0x45` index are written and read back through CP-019's reader;
//!   the stored secret opens only under the record's own (tenant, namespace, credential);
//! - scope deny: an `ObjectIo` scope and a `BucketAdmin` scope are `MD_SCOPE_VIOLATION` before any transaction;
//! - sealer deny: no `Active` ring member is `AUZ_DEPENDENCY_UNAVAILABLE`, nothing begun or written;
//! - reuse deny: a second create of the same principal is `MD_CONFLICT` and changes nothing;
//! - cross-tenant deny (CP-019 level): the created credential is known through namespace A's endpoint and unknown,
//!   byte-identically to an invented key, through tenant B's endpoint.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::principal_admin::{CreatePrincipalRequest, CreatedPrincipal, create_principal};
use nv_stx_auth::s3cred::seal::{RingSecretOpener, RingSecretSealer};
use nv_stx_auth::s3cred::{SECRET_LEN, SecretOpener};
use nv_stx_errors::auz;
use nv_stx_metadata::authority::{
    OP_CREATE_PRINCIPAL, PrincipalMirrorKey, S3CredentialByIdKey, S3CredentialKey,
};
use nv_stx_metadata::records::credential::S3CredentialBody;
use nv_stx_metadata::records::policy_state::S3CredentialById;
use nv_stx_metadata::records::principal_mirror::PrincipalMirror;
use nv_stx_types::NamespaceScope;
use zeroize::Zeroizing;

const AKID: &str = "NXPPPPPPPPPPPPPPPPPP";
const RING_KEY: [u8; 32] = [0x6b; 32];
const SECRET: [u8; SECRET_LEN] = [0x5c; SECRET_LEN];

/// Namespace `ns` of tenant `t`, as a `PrincipalAdmin` scope of CreatePrincipal (or the given operation).
fn admin_scope(t: u8, ns: u8, op: Option<OperationCode>) -> MetadataScope {
    let tenant = TenantId::from_bytes([t; 16]).unwrap();
    MetadataScope::for_test(TestScopeParts {
        tenant,
        namespace: NamespaceId::from_bytes([ns; 16]).unwrap(),
        principal: PrincipalContext {
            principal: PrincipalId::from_bytes([OWNER; 16]).unwrap(),
            kind: PrincipalKind::LocalUser,
            home: PrincipalHome::Tenant(tenant),
            credential: CredentialRef {
                id: CredentialId::from_bytes([7; 16]).unwrap(),
                generation: CredentialGeneration::new(1).unwrap(),
            },
            authority: AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
        },
        policy_generation: PolicyGeneration::new(4).unwrap(),
        namespace_epoch: NamespaceEpoch::new(2).unwrap(),
        deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
        bucket_admin: op,
    })
}

fn ns_of(s: &MetadataScope) -> NamespaceScope {
    NamespaceScope {
        tenant: s.tenant_id().unwrap(),
        namespace: s.namespace_id().unwrap(),
    }
}

fn principal() -> PrincipalId {
    PrincipalId::from_bytes([0x61; 16]).unwrap()
}

fn credential(c: u8) -> CredentialId {
    CredentialId::from_bytes([c; 16]).unwrap()
}

fn req<'a>(s: &'a MetadataScope, akid: &'a str, cred: u8, c: u8) -> CreatePrincipalRequest<'a> {
    CreatePrincipalRequest {
        scope: s,
        principal: principal(),
        credential: credential(cred),
        access_key_id: akid,
        secret: &SECRET,
        created_at_ms: 1_700_000_000_000,
        commit_id: commit(c),
    }
}

fn sealer() -> RingSecretSealer {
    RingSecretSealer::new(Some((1, Zeroizing::new(RING_KEY)))).unwrap()
}

fn create(mem: &Mem, r: &CreatePrincipalRequest<'_>) -> Result<CreatedPrincipal, MdError> {
    block_on(create_principal(mem, &sealer(), r))
}

#[test]
fn create_principal_writes_the_mirror_and_the_credential() {
    let mem = Mem::default();
    let s = admin_scope(1, A, Some(OP_CREATE_PRINCIPAL));
    let out = create(&mem, &req(&s, AKID, 0x71, 0x81)).unwrap();
    assert_eq!(
        (out.principal, out.credential, out.mirror_generation),
        (principal(), credential(0x71), 1)
    );
    // the mirror row: a local user homed in the scope's tenant, active, generation 1
    let m = mem
        .get::<PrincipalMirror>(
            &s,
            &PrincipalMirrorKey {
                principal: principal(),
            },
        )
        .unwrap()
        .record;
    assert_eq!(
        (
            m.principal().unwrap(),
            m.generation,
            m.principal_kind().unwrap(),
            m.principal_home().unwrap(),
            m.membership_active().unwrap()
        ),
        (
            principal(),
            1,
            PrincipalKind::LocalUser,
            PrincipalHome::Tenant(s.tenant_id().unwrap()),
            true
        )
    );
    // the 0x08 record and its 0x45 index, coupled
    let body = mem
        .get::<S3CredentialBody>(
            &s,
            &S3CredentialKey {
                access_key_id: AKID.as_bytes().to_vec(),
            },
        )
        .unwrap()
        .record;
    assert_eq!(body.credential_id, credential(0x71).as_bytes().to_vec());
    assert_eq!(body.principal_id, principal().as_bytes().to_vec());
    assert_eq!(body.credential_generation, 1);
    let index = mem
        .get::<S3CredentialById>(
            &s,
            &S3CredentialByIdKey {
                credential: credential(0x71),
            },
        )
        .unwrap()
        .record;
    assert_eq!(index.access_key_id, AKID.as_bytes().to_vec());
    // the stored secret is sealed by the Active member, never the clear bytes, and opens only under the record's own
    // scope and credential
    let stored = body.sealed_secret.as_ref().unwrap();
    assert_eq!(stored.key_id, 1);
    assert_ne!(stored.ciphertext.as_slice(), SECRET.as_slice());
    let sealed = nv_stx_auth::s3cred::SealedSecret {
        key_id: stored.key_id,
        nonce: stored.nonce.as_slice().try_into().unwrap(),
        ct: stored.ciphertext.as_slice().try_into().unwrap(),
        tag: stored.tag.as_slice().try_into().unwrap(),
    };
    let opener = RingSecretOpener::new([(1, Zeroizing::new(RING_KEY))]).unwrap();
    assert_eq!(
        *opener.open(ns_of(&s), credential(0x71), &sealed).unwrap(),
        SECRET
    );
    let other = ns_of(&admin_scope(2, B, Some(OP_CREATE_PRINCIPAL)));
    assert!(opener.open(other, credential(0x71), &sealed).is_err());
    // the commit's marker
    assert!(
        mem.get::<PublicationMarker>(
            &s,
            &PublicationMarkerKey::Standalone {
                commit: commit(0x81)
            }
        )
        .is_some()
    );
}

#[test]
fn create_principal_refuses_another_scope_before_any_transaction() {
    let mem = Mem::default();
    for s in [
        admin_scope(1, A, None),
        admin_scope(1, A, Some(OP_CREATE_BUCKET)),
    ] {
        assert_eq!(
            code(create(&mem, &req(&s, AKID, 0x71, 0x81))),
            md::MD_SCOPE_VIOLATION
        );
    }
    assert_eq!(mem.begins.load(Ordering::SeqCst), 0);
    assert!(mem.snapshot().is_empty());
    // PRESERVE pair: the CreatePrincipal scope is served
    let s = admin_scope(1, A, Some(OP_CREATE_PRINCIPAL));
    create(&mem, &req(&s, AKID, 0x71, 0x81)).unwrap();
}

#[test]
fn create_principal_refuses_without_an_active_ring_member() {
    let mem = Mem::default();
    let s = admin_scope(1, A, Some(OP_CREATE_PRINCIPAL));
    let none = RingSecretSealer::new(None).unwrap();
    assert_eq!(
        code(block_on(create_principal(
            &mem,
            &none,
            &req(&s, AKID, 0x71, 0x81)
        ))),
        auz::AUZ_DEPENDENCY_UNAVAILABLE
    );
    assert_eq!(mem.begins.load(Ordering::SeqCst), 0);
    assert!(mem.snapshot().is_empty());
}

#[test]
fn create_principal_refuses_a_malformed_access_key_and_a_reused_principal() {
    let mem = Mem::default();
    let s = admin_scope(1, A, Some(OP_CREATE_PRINCIPAL));
    assert_eq!(
        code(create(&mem, &req(&s, "AKIA0000", 0x71, 0x81))),
        err::ERR_MALFORMED_MESSAGE
    );
    assert_eq!(mem.begins.load(Ordering::SeqCst), 0);
    create(&mem, &req(&s, AKID, 0x71, 0x81)).unwrap();
    let before = mem.snapshot();
    // the same principal again, with a fresh credential and key: its mirror row already exists
    assert_eq!(
        code(create(&mem, &req(&s, "NXQQQQQQQQQQQQQQQQQQ", 0x72, 0x82))),
        md::MD_CONFLICT
    );
    assert_eq!(mem.snapshot(), before, "a refused create wrote nothing");
}

/// The cross-tenant DENY at CP-019 level: CP-019's own `LookupCredential` over the rows CreatePrincipal wrote.
#[test]
fn a_created_credential_is_known_only_through_its_own_namespace_endpoint() {
    use crate::lb_adapter::{AdapterPorts, LbAdapter};
    use crate::test_doubles::{FixtureParts, LbAdapterFixture, MemPolicyStore};
    use nv_stx_auth::s3cred::date_start_ms;
    use nv_stx_metadata::lb_adapter::{LookupCredential, MembershipFact, wire};
    use nv_stx_types::generation::EndpointGeneration;
    use nv_stx_types::id::{EndpointId, NodeId};
    use nv_stx_types::{ServiceInstanceRef, ServiceRole};

    const DATE: [u8; 8] = *b"20261103";
    let mem = Mem::default();
    let sa = admin_scope(1, A, Some(OP_CREATE_PRINCIPAL));
    let sb = admin_scope(2, B, Some(OP_CREATE_PRINCIPAL));
    create(&mem, &req(&sa, AKID, 0x71, 0x81)).unwrap();
    let (a, b) = (ns_of(&sa), ns_of(&sb));
    let lb_node = NodeId::from_bytes([0x4C; 16]).unwrap();
    // endpoint 0x45 serves tenant 1's namespace A, endpoint 0x46 tenant 2's namespace B; the LB serves both, and no
    // stand-in holds the new principal's facts, so only the stored mirror row can answer them
    let fx = LbAdapterFixture::for_test(FixtureParts {
        endpoints: vec![
            (
                EndpointId::from_bytes([0x45; 16]).unwrap(),
                EndpointGeneration::new(1).unwrap(),
                a,
            ),
            (
                EndpointId::from_bytes([0x46; 16]).unwrap(),
                EndpointGeneration::new(1).unwrap(),
                b,
            ),
        ],
        assignments: vec![(lb_node, a), (lb_node, b)],
        credentials: vec![],
        now_ms: date_start_ms(DATE).unwrap() + 3_600_000,
        ring_key: Zeroizing::new(RING_KEY),
        principal_mirrors: vec![],
        principal_facts: vec![],
        tenant_mirrors: vec![],
        namespace_owners: vec![],
        namespace_authorities: vec![],
        token_root: vec![],
        token_root_active: None,
        cluster: ClusterId::from_bytes([0xC1; 16]).unwrap(),
        holders: vec![],
    })
    .unwrap();
    let mut store = MemPolicyStore::default();
    for (k, v) in mem.snapshot() {
        store.insert(k, v);
    }
    let adapter = LbAdapter::new(AdapterPorts {
        endpoints: &fx,
        assignments: &fx,
        store,
        guards: &fx,
        opener: &fx,
        clock: &fx,
        ring: &fx,
        holders: &fx,
        cluster: fx.cluster(),
    });
    let peer = ServiceInstanceRef {
        node: lb_node,
        role: ServiceRole::Lb,
    };
    let request = |e: u8, akid: &str| {
        wire::encode_lookup_credential(&LookupCredential {
            endpoint: EndpointId::from_bytes([e; 16]).unwrap(),
            endpoint_generation: EndpointGeneration::new(1).unwrap(),
            access_key_id: akid.as_bytes().to_vec(),
            date: DATE,
            region: "us-east-1".to_string(),
        })
        .unwrap()
    };
    // PRESERVE: through namespace A's endpoint, the new key derives, with the mirror row's facts and generation
    let bytes = block_on(adapter.lookup_credential(&peer, &request(0x45, AKID))).unwrap();
    let ans = wire::decode_credential_answer(&bytes, &a.namespace).unwrap();
    assert_eq!(
        (
            ans.principal,
            ans.principal_kind,
            ans.principal_home,
            ans.membership,
            ans.principal_mirror_generation.get()
        ),
        (
            principal(),
            PrincipalKind::LocalUser,
            PrincipalHome::Tenant(a.tenant),
            MembershipFact::Active,
            1
        )
    );
    assert_eq!(
        ans.k_signing.expose(),
        &*nv_stx_auth::s3cred::sigv4_signing_key(&SECRET, DATE, "us-east-1")
    );
    // DENY: through tenant B's endpoint the same key is unknown, exactly as an invented key there
    let foreign = block_on(adapter.lookup_credential(&peer, &request(0x46, AKID))).unwrap_err();
    let invented =
        block_on(adapter.lookup_credential(&peer, &request(0x46, "NXZZZZZZZZZZZZZZZZZZ")))
            .unwrap_err();
    assert_eq!(foreign.code(), auz::AUZ_CREDENTIAL_UNKNOWN);
    assert_eq!(format!("{foreign:?}"), format!("{invented:?}"));
}

/// A test-only subscriber recording every event and span field at every level, TRACE included.
#[derive(Default)]
struct AllLog(std::sync::Mutex<Vec<String>>);

struct AllFields(String);

impl tracing::field::Visit for AllFields {
    fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn core::fmt::Debug) {
        self.0.push_str(&format!("{}={v:?};", f.name()));
    }
}

impl tracing::Subscriber for AllLog {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::TRACE)
    }
    fn new_span(&self, a: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        let mut f = AllFields(a.metadata().name().to_owned());
        a.record(&mut f);
        self.0.lock().unwrap().push(f.0);
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, r: &tracing::span::Record<'_>) {
        let mut f = AllFields(String::new());
        r.record(&mut f);
        self.0.lock().unwrap().push(f.0);
    }
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        let mut f = AllFields(String::new());
        e.record(&mut f);
        self.0.lock().unwrap().push(f.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// S1.14 task 3, the KEYS test at the CP-019 boundary (SEAM-07 INV-S3-39, SEAM-14 INV-AUZ-42): under a TRACE-level
/// capture, neither a create nor a refused one logs the secret (raw bytes in any `Debug` spelling, hex or its text
/// form) or the access key ID; the paired allow is that the create succeeds and the stored secret opens back.
#[test]
fn create_principal_logs_no_secret_and_no_access_key_at_trace() {
    let log = std::sync::Arc::new(AllLog::default());
    let mem = Mem::default();
    let s = admin_scope(1, A, Some(OP_CREATE_PRINCIPAL));
    let (ok, refused, malformed) =
        tracing::subscriber::with_default(std::sync::Arc::clone(&log), || {
            tracing::callsite::rebuild_interest_cache();
            let ok = create(&mem, &req(&s, AKID, 0x71, 0x81));
            let none = RingSecretSealer::new(None).unwrap();
            let refused = block_on(create_principal(&mem, &none, &req(&s, AKID, 0x72, 0x82)));
            let malformed = create(&mem, &req(&s, "NXppppppppppppppppPP", 0x73, 0x83));
            (ok, refused, malformed)
        });
    // ALLOW: the create succeeded and wrote the credential record (its secret opening back is the first test's)
    let out = ok.unwrap();
    assert_eq!(out.credential, credential(0x71));
    assert!(
        mem.get::<S3CredentialBody>(
            &s,
            &S3CredentialKey {
                access_key_id: AKID.as_bytes().to_vec(),
            },
        )
        .is_some()
    );
    assert!(refused.is_err() && malformed.is_err());
    // DENY: no captured line carries any spelling of the secret or the access key ID
    let text = nv_stx_auth::s3cred::secret_text(&SECRET);
    let text = core::str::from_utf8(&*text).unwrap().to_owned();
    let raw_debug = format!("{:?}", &SECRET[..4]);
    let raw_debug = raw_debug
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let hex: String = SECRET.iter().take(4).map(|b| format!("{b:02x}")).collect();
    let lines = log.0.lock().unwrap();
    for l in lines.iter() {
        for leak in [
            text.as_str(),
            raw_debug.as_str(),
            hex.as_str(),
            AKID,
            "NXpppp",
        ] {
            assert!(
                !l.contains(leak),
                "a captured line carries a secret spelling: {l}"
            );
        }
    }
}
