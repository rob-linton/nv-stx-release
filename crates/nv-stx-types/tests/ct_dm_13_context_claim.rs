//! SEAM-02 CT-DM-13, the encoding half (0.24): DM-CBE of `ContextClaim` (struct code 0x0202), both halves.
//!
//! Oracle: `tests/vectors/context-claim-v1.txt`, written by the independent reference
//! `tools/fixture-ref/dm_context_claim.py`, from the seam text alone (its own big-endian writer; `--check` reproduces
//! the file). Every `ok` case decodes and re-encodes byte for byte; every `err` case is refused. The halves that build
//! a kernel context need `mint-context` and `mint-ids` (xtask ci tests this crate with `--all-features`). Re-validation
//! (peer, admission, generations) is the kernel's `revalidate`, D9-0.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_types::Cbe;
use nv_stx_types::context::{ContextClaim, ObjectTargetClaim};
use nv_stx_types::error::DomainError;

const VECTORS: &str = include_str!("vectors/context-claim-v1.txt");

struct Case {
    name: String,
    typ: String,
    bytes: Vec<u8>,
    expect: String,
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn cases() -> Vec<Case> {
    let mut out: Vec<Case> = Vec::new();
    for line in VECTORS.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(n) = line
            .strip_prefix("[case ")
            .and_then(|l| l.strip_suffix(']'))
        {
            out.push(Case {
                name: n.to_owned(),
                typ: String::new(),
                bytes: Vec::new(),
                expect: String::new(),
            });
        } else if let Some(t) = line.strip_prefix("type=") {
            out.last_mut().unwrap().typ = t.to_owned();
        } else if let Some(h) = line.strip_prefix("bytes=") {
            out.last_mut().unwrap().bytes = unhex(h);
        } else if let Some(e) = line.strip_prefix("expect=") {
            out.last_mut().unwrap().expect = e.to_owned();
        } else {
            panic!("unexpected vectors line: {line}");
        }
    }
    out
}

fn run(c: &Case) -> Result<Vec<u8>, DomainError> {
    assert_eq!(c.typ, "context-claim", "[{}] type", c.name);
    ContextClaim::from_cbe_slice(&c.bytes).map(|v| v.to_cbe_vec())
}

#[test]
fn ct_dm_13_vectors_cover_both_halves() {
    let c = cases();
    let ok = c.iter().filter(|c| c.expect == "ok").count();
    let err = c.iter().filter(|c| c.expect.starts_with("err")).count();
    assert_eq!(ok + err, c.len(), "every case is ok or err");
    assert_eq!((ok, err), (5, 42), "the oracle's 47 cases");
    for n in [
        "ok-minimal",
        "ok-full",
        "ok-unresolved-id",
        "ok-resolved-delete-marker",
        "ok-resolved-current",
    ] {
        assert!(
            c.iter().any(|c| c.name == n && c.expect == "ok"),
            "PRESERVE case {n} missing"
        );
    }
    // every enum of 0.24 has its 0x0000 and its first unlisted code among the negatives
    for e in [
        "trust-class",
        "principal-kind",
        "principal-home",
        "authority-scope",
        "access-class",
        "object-target",
    ] {
        let n = c
            .iter()
            .filter(|c| c.name.starts_with(&format!("x-{e}-")))
            .count();
        assert_eq!(n, 2, "{e}: zero and unlisted codes");
    }
    // the retired object-target code 0x0002 (0.24's resolved target, no selector) is a negative (SEAM-02 0.33)
    assert!(
        c.iter().any(
            |c| c.name == "x-retired-object-target-0002" && c.expect == "err=MalformedEncoding"
        ),
        "the retired 0x0002 is refused"
    );
}

/// PRESERVE: every reference claim decodes and re-encodes byte for byte.
#[test]
fn ct_dm_13_reference_claims_round_trip() {
    for c in cases().iter().filter(|c| c.expect == "ok") {
        let again = run(c).unwrap_or_else(|e| panic!("[{}] refused: {e:?}", c.name));
        assert_eq!(again, c.bytes, "[{}]", c.name);
    }
}

/// DENY: every reference negative is refused (with its named error, when the vector names one).
#[test]
fn ct_dm_13_reference_negatives_are_refused() {
    for c in cases().iter().filter(|c| c.expect.starts_with("err")) {
        let e = run(c)
            .err()
            .unwrap_or_else(|| panic!("[{}] accepted", c.name));
        if let Some(want) = c.expect.strip_prefix("err=").filter(|w| !w.is_empty()) {
            let got = format!("{e:?}");
            assert!(got.starts_with(want), "[{}] want {want}, got {got}", c.name);
        }
    }
}

/// DENY: every proper prefix of every reference claim is refused (truncation at each byte, so at each field boundary).
#[test]
fn ct_dm_13_every_truncation_is_refused() {
    for c in cases().iter().filter(|c| c.expect == "ok") {
        for n in 0..c.bytes.len() {
            assert!(
                ContextClaim::from_cbe_slice(&c.bytes[..n]).is_err(),
                "[{}] prefix of {n} bytes accepted",
                c.name
            );
        }
    }
}

/// CT-DM-24 (INV-DM-37): the claim's complete field list, each with its type, so nothing secret can be added
/// unnoticed. The pattern has no `..`, so a new field fails to compile here and must be reviewed; every type is a DM
/// value type (IDs, generations, scopes, codes), none holds key material, a credential secret, plaintext, an ACL grant
/// or an RDMA descriptor.
#[test]
fn ct_dm_24_the_claim_carries_only_dm_value_types() {
    use nv_stx_types::BucketContext;
    use nv_stx_types::context::{
        AccessClass, AdmissionRef, EndpointBinding, ExtensionContext, FencingRef, OperationCode,
        StorageFormatVersion,
    };
    use nv_stx_types::generation::PolicyGeneration;
    use nv_stx_types::handle::ByteRange;
    use nv_stx_types::id::RequestId;
    use nv_stx_types::principal::PrincipalContext;
    use nv_stx_types::profile::NamespaceProfileRef;
    use nv_stx_types::scope::NamespaceScope;
    use nv_stx_types::topology::ServiceInstanceRef;

    let full = cases().into_iter().find(|c| c.name == "ok-full").unwrap();
    let ContextClaim {
        request_id,
        issuer,
        scope,
        endpoint,
        profile,
        policy_generation,
        storage_format,
        principal,
        operation,
        access,
        bucket,
        object,
        authorized_range,
        fencing,
        admission,
        extensions,
    } = ContextClaim::from_cbe_slice(&full.bytes).unwrap();
    let _: (RequestId, ServiceInstanceRef, NamespaceScope) = (request_id, issuer, scope);
    let _: (
        Option<EndpointBinding>,
        NamespaceProfileRef,
        PolicyGeneration,
    ) = (endpoint, profile, policy_generation);
    let _: (
        StorageFormatVersion,
        PrincipalContext,
        OperationCode,
        AccessClass,
    ) = (storage_format, principal, operation, access);
    let _: (
        Option<BucketContext>,
        Option<ObjectTargetClaim>,
        Option<ByteRange>,
    ) = (bucket, object, authorized_range);
    let _: (FencingRef, AdmissionRef) = (fencing, admission);
    assert!(extensions.is_empty(), "claim v1 carries no extension entry");
    let _: ExtensionContext = extensions;
}

/// The kernel half: a context built by the kernel's constructor (here through the features the kernel enables).
#[cfg(all(feature = "mint-context", feature = "mint-ids"))]
mod kernel {
    use super::*;
    use nv_stx_types::context::{
        AccessClass, AdmissionRef, BucketEncryptionSummary, EncryptionSummary, EndpointBinding,
        ExtensionContext, FencingRef, ObjectTarget, OperationCode, RequestContext,
        RequestContextParts, StorageFormatVersion,
    };
    use nv_stx_types::generation::{
        AdmissionGeneration, BucketGeneration, CredentialGeneration, EndpointGeneration,
        FencingCounter, NamespaceEpoch, PipelineGeneration, PlacementGeneration, PolicyGeneration,
        ProfileVersion, WriterFenceRef,
    };
    use nv_stx_types::handle::{ByteRange, LogicalLength};
    use nv_stx_types::id::{IdKind, TypedId};
    use nv_stx_types::name::ObjectKey;
    use nv_stx_types::principal::{AuthorityScope, PrincipalContext, PrincipalHome, PrincipalKind};
    use nv_stx_types::profile::{NamespaceProfileRef, Selection, TrustClass};
    use nv_stx_types::scope::{BucketScope, NamespaceScope};
    use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};
    use nv_stx_types::version::{
        ObjectIdentity, ObjectVersionIdentity, PublicVersionId, PublicVersionSelector,
        ResolvedVersion, VersionKind, VersionSeq,
    };
    use nv_stx_types::{BucketContext, CredentialRef};
    use std::time::{Duration, Instant};

    fn tid<K: IdKind>(n: u8) -> TypedId<K> {
        let mut b = [0u8; 16];
        b[0] = 0xA0;
        b[15] = n;
        TypedId::from_bytes(b).unwrap()
    }

    fn scope() -> NamespaceScope {
        NamespaceScope {
            tenant: tid(1),
            namespace: tid(2),
        }
    }

    fn key() -> ObjectKey {
        ObjectKey::from_wire_bytes("photos/2026/cat ü.jpg".as_bytes()).unwrap()
    }

    fn parts(deadline_ms: u64, full: bool) -> RequestContextParts {
        RequestContextParts {
            request_id: tid(3),
            issuer: ServiceInstanceRef {
                node: tid(4),
                role: ServiceRole::Lb,
            },
            scope: scope(),
            endpoint: full.then(|| EndpointBinding {
                endpoint: tid(5),
                generation: EndpointGeneration::new(6).unwrap(),
            }),
            profile: NamespaceProfileRef {
                profile_id: tid(7),
                profile_version: ProfileVersion::new(8).unwrap(),
                trust_class: TrustClass::TrustedInfrastructure,
            },
            policy_generation: PolicyGeneration::new(9).unwrap(),
            storage_format: StorageFormatVersion(1),
            principal: PrincipalContext {
                principal: tid(10),
                kind: PrincipalKind::ServiceAccount,
                home: if full {
                    PrincipalHome::Tenant(tid(1))
                } else {
                    PrincipalHome::System
                },
                credential: CredentialRef {
                    id: tid(11),
                    generation: CredentialGeneration::new(12).unwrap(),
                },
                authority: AuthorityScope::Cluster(tid(13)),
            },
            operation: OperationCode(21),
            access: AccessClass::Read,
            bucket: full.then(|| BucketContext {
                bucket: tid(14),
                bucket_generation: BucketGeneration::new(15).unwrap(),
                pipeline_generation: PipelineGeneration::new(16).unwrap(),
                deduplication: Selection::None,
                compression: Selection::None,
                encryption: BucketEncryptionSummary {
                    id: tid(17),
                    mode: EncryptionSummary::None,
                    security_domain: tid(18),
                },
            }),
            object: full.then(|| ObjectTarget::Unresolved {
                key: key(),
                selector: PublicVersionSelector::Current,
            }),
            authorized_range: full.then(|| ByteRange::new(0, 4096).unwrap()),
            fencing: FencingRef {
                namespace_epoch: NamespaceEpoch::new(19).unwrap(),
                writer: full.then(|| WriterFenceRef {
                    identity_digest: [0x5A; 32],
                    fencing_counter: FencingCounter::new(20).unwrap(),
                    session: tid(21),
                    namespace_epoch: NamespaceEpoch::new(19).unwrap(),
                }),
                placement: full.then(|| PlacementGeneration::new(22).unwrap()),
            },
            admission: AdmissionRef {
                admission: tid(23),
                generation: AdmissionGeneration::new(24).unwrap(),
                service: ServiceInstanceRef {
                    node: tid(4),
                    role: ServiceRole::Lb,
                },
            },
            deadline: nv_stx_errors::Deadline::after(
                Instant::now(),
                Duration::from_millis(deadline_ms),
            ),
        }
    }

    /// PRESERVE: a minted context's claim round-trips, field for field, minimal and full, unresolved and resolved.
    #[test]
    fn ct_dm_13_a_minted_context_round_trips_as_its_claim() {
        let seal = nv_stx_mint_seal::token();
        for full in [false, true] {
            let ctx = RequestContext::mint(&seal, parts(5_000, full)).unwrap();
            let claim = ctx.to_claim();
            let back = ContextClaim::from_cbe_slice(&claim.to_cbe_vec()).unwrap();
            assert_eq!(back, claim, "full={full}");
            assert_eq!(back.scope, *ctx.scope());
            assert_eq!(back.issuer, ctx.issuer());
            assert_eq!(back.principal, *ctx.principal());
            assert_eq!(back.fencing, *ctx.fencing());
            assert_eq!(back.bucket.as_ref(), ctx.bucket());
        }
        // resolved: the claim carries the resolved version as plain values
        let o = ObjectIdentity {
            bucket: BucketScope {
                ns: scope(),
                bucket: tid(14),
            },
            key: key(),
        };
        let r = ResolvedVersion::new(
            &seal,
            ObjectVersionIdentity::new(&seal, o.clone(), tid(30)),
            VersionSeq::new(3).unwrap(),
            PublicVersionId::Null,
            VersionKind::Object,
            Some(tid(31)),
            Some(LogicalLength::new(4096)),
        )
        .unwrap();
        let ctx = RequestContext::mint(&seal, parts(5_000, true))
            .unwrap()
            .with_resolved(&seal, r)
            .unwrap();
        let claim = ctx.to_claim();
        let back = ContextClaim::from_cbe_slice(&claim.to_cbe_vec()).unwrap();
        assert_eq!(back, claim);
        match back.object {
            Some(ObjectTargetClaim::Resolved {
                selector,
                resolved: v,
            }) => {
                // the request's selector survives the claim (SEAM-02 0.33)
                assert_eq!(selector, PublicVersionSelector::Current);
                assert_eq!(v.object, o);
                assert_eq!(v.generation, tid(30));
                assert_eq!(v.manifest, Some(tid(31)));
            }
            other => panic!("{other:?}"),
        }
    }

    /// The deadline never crosses the wire: two contexts that differ only in their deadline give identical bytes.
    #[test]
    fn ct_dm_13_the_deadline_is_not_in_the_claim() {
        let seal = nv_stx_mint_seal::token();
        let a = RequestContext::mint(&seal, parts(1, true))
            .unwrap()
            .to_claim();
        let b = RequestContext::mint(&seal, parts(3_600_000, true))
            .unwrap()
            .to_claim();
        assert_eq!(a.to_cbe_vec(), b.to_cbe_vec());
    }

    /// DENY, field by field: changing any one value of a full claim changes its bytes (no field is dropped), and an
    /// object without a bucket is refused as the kernel's constructor refuses it.
    #[test]
    fn ct_dm_13_every_field_reaches_the_bytes() {
        let base = RequestContext::mint(&nv_stx_mint_seal::token(), parts(5_000, true))
            .unwrap()
            .to_claim();
        let b0 = base.to_cbe_vec();
        let mut variants: Vec<ContextClaim> = Vec::new();
        let mut v = base.clone();
        v.request_id = tid(99);
        variants.push(v);
        let mut v = base.clone();
        v.issuer.role = ServiceRole::Storage;
        variants.push(v);
        let mut v = base.clone();
        v.scope.namespace = tid(99);
        variants.push(v);
        let mut v = base.clone();
        v.endpoint = None;
        variants.push(v);
        let mut v = base.clone();
        v.profile.trust_class = TrustClass::ConfidentialNamespace;
        variants.push(v);
        let mut v = base.clone();
        v.policy_generation = PolicyGeneration::new(10).unwrap();
        variants.push(v);
        let mut v = base.clone();
        v.storage_format = StorageFormatVersion(2);
        variants.push(v);
        let mut v = base.clone();
        v.principal.kind = PrincipalKind::NodeMaintenance;
        variants.push(v);
        let mut v = base.clone();
        v.operation = OperationCode(22);
        variants.push(v);
        let mut v = base.clone();
        v.access = AccessClass::LockControl;
        variants.push(v);
        let mut v = base.clone();
        v.authorized_range = None;
        variants.push(v);
        let mut v = base.clone();
        v.fencing.placement = None;
        variants.push(v);
        let mut v = base.clone();
        v.admission.generation = AdmissionGeneration::new(25).unwrap();
        variants.push(v);
        for (i, v) in variants.iter().enumerate() {
            let b = v.to_cbe_vec();
            assert_ne!(b, b0, "variant {i} encodes like the base");
            assert_eq!(&ContextClaim::from_cbe_slice(&b).unwrap(), v, "variant {i}");
        }
        let mut v = base;
        v.bucket = None;
        assert_eq!(
            ContextClaim::from_cbe_slice(&v.to_cbe_vec()),
            Err(DomainError::ScopeMismatch)
        );
        let _ = ExtensionContext::empty();
    }
}
