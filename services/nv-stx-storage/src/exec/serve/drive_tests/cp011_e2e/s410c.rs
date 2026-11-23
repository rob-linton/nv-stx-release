//! S4.10c: the encrypted bucket a user creates, end to end, over the pinned real TiKV/PD (CP-019's harness,
//! `providers/cp-019-tikv-metadata/tests/real_tikv`, the XO GO of 3 November 2026 for the x86 builder) and the real
//! `nv-stx-kms serve` of this module's KMS bed. `#[ignore]`; run with `--ignored`.
//!
//! The chain, each step the production code's own:
//!
//! 1. the namespace's key-domain registration through the b2-1 writer (CP-019 `record_registration`, the 0xC3 row,
//!    under the purpose-59 scope of a real kernel `SecurityDomainRegister` grant);
//! 2. the PATCH selecting the built-in CP-011 default in that security domain, with no key authority in the body
//!    (CP-019 `update_namespace_profile`, the call CP-023's forward reaches; b2-2 binds it to the 0xC3 row), owner
//!    check against the seeded tenant `0x01` and principal `0x04` rows;
//! 3. CreateBucket (CP-019 `create_bucket` under the `BucketAdmin` scope of a kernel-minted CreateBucket context),
//!    given a stand-in security domain that a selected default must NOT use;
//! 4. the bucket's 0x03 context read back by `read_exec_facts`, the read storage's live view hands the kernel's
//!    `revalidate` (`exec_reads.rs` `active_bucket`), and minted into the PUT's context by the kernel
//!    (`mint_request_context`), never written by hand;
//! 5. a PUT sealed through `cp011::sealer_for` (the PUT route's own admission) against the real KMS, and a GET
//!    through the engine with storage's real opener.
//!
//! The store holds the backup-read world's rows (`test_doubles::backup_read::store`: tenant [`TENANT`] with root
//! [`OWNER`] Active at [`PSG`], namespaces A and B with their stripes), written raw. The KMS bed is pinned to namespace
//! A and started with `other-namespace`, so it also names its own namespace B (assigned by the pool genesis; not the
//! metadata world's B). Object rows (the publication) go to this module's in-memory store, as in the other tests of this module: the
//! join under test is the bucket's encryption, not object publication.
//!
//! **The KMS first-use path is NOT exercised.** The bed has no channel for a `KmsAdmin` op `0x0201` registration (no
//! SCC), so a storage-minted BEP ID would be refused by the KMS; the create is given the bed's own pool BEP ID (CP-019
//! takes every ID from its caller, `bucket_admin.rs` `CreateBucketRequest`). The KMS's first use of a fresh BEP in a
//! registered domain is `services/nv-stx-kms/tests/kms_admin_scc.rs`
//! `binary_register_then_the_first_lease_creates_the_bep_and_round_trips`.
//!
//! - ALLOW: the GET returns the body whole; no 64-byte window of the body is in any pool file.
//! - The 0xC1 row's BEP and security domain are the ones sealing used: each record's KEY_CONTEXT names the row's BEP
//!   and each receipt the row's security domain; the read-back context is the row's projection, in the registered
//!   domain and not the create's stand-in.
//! - DENY, cross-namespace, against the bed's namespace B, whose storage session the KMS admits (the pool genesis
//!   assigns B to this instance). Through storage's opener (the GET's decrypt step; not a GET through the engine,
//!   whose metadata read under B finds no object): A's record opened under a B context carrying A's bucket encryption
//!   fails with its buffer zeroed. That context asks the KMS for key domain (B, A's security domain), which B holds no
//!   key policy for: the KMS refuses the request at its key-domain row, `DENIED_ROLE`, asserted on that exact
//!   `UnwrapDeks` sent through storage's provider (since S4.10e, #3956, the opener renders that policy deny as
//!   the non-retryable `ERR_CONCEALED_DENIED`, `cp011.rs` `key_refusal`). And A's envelope asked under B's OWN key domain reaches
//!   the per-envelope check, which refuses that item `NAMESPACE_MISMATCH` (A's BEP is no profile of B), no DEK.
//!   PRESERVE: the same envelope under A's key domain unwraps, and the record opens to its plaintext under A.
//! - PRESERVE (review M1): a bucket created before the PATCH is read back after it still `none` (the profile is read
//!   at creation only; also CP-019 `bucket_admin_encryption_tests.rs`).
//!
//! Harness failures panic `NO DATA`; product findings panic `PRODUCT FAILURE`. Level generic-host (an x86_64 AWS
//! builder), not a card.
#![allow(
    clippy::print_stdout,
    clippy::duplicate_mod,
    reason = "a real-TiKV test: the CP-019 harness files are shared with the other real-TiKV tests of this crate"
)]

#[allow(dead_code)]
#[path = "../../../../../../../providers/cp-019-tikv-metadata/examples/tikv-pd-fit/config.rs"]
mod config;
#[allow(dead_code)]
#[path = "../../../../../../../providers/cp-019-tikv-metadata/examples/tikv-pd-fit/health.rs"]
mod health;
#[allow(dead_code)]
#[path = "../../../../../../../providers/cp-019-tikv-metadata/examples/tikv-pd-fit/pki.rs"]
mod pki;
#[allow(dead_code)]
#[path = "../../../../../../../providers/cp-019-tikv-metadata/examples/tikv-pd-fit/probe.rs"]
mod probe;
// (its own inner `allow(dead_code)`)
#[path = "../../../../../../../providers/cp-019-tikv-metadata/tests/real_tikv/mod.rs"]
mod real_tikv;
#[allow(dead_code)]
#[path = "../../../../../../../providers/cp-019-tikv-metadata/examples/tikv-pd-fit/verify.rs"]
mod verify;

use nv_stx_cp_019_tikv_metadata::authority::TikvAuthority;
use nv_stx_cp_019_tikv_metadata::bucket_admin::{CreateBucketRequest, create_bucket};
use nv_stx_cp_019_tikv_metadata::client::{MetaCaBundle, MetaLink, MetaTls};
use nv_stx_cp_019_tikv_metadata::lb_adapter::exec_reads::read_exec_facts;
use nv_stx_cp_019_tikv_metadata::namespace_profile::{
    ProfileIdempotency, ProtectionRequest, update_namespace_profile,
};
use nv_stx_cp_019_tikv_metadata::security_domain_registration::{
    RegistrationOutcome, record_registration,
};
use nv_stx_cp_019_tikv_metadata::test_doubles::backup_read::{
    OWNER, PSG, TENANT, fixture, ns_a, principal, store,
};
use nv_stx_cp_019_tikv_metadata::test_doubles::{put_raw_rows, scan_raw_rows};
use nv_stx_kernel::authority::{
    AuthenticatedNamespaceAuthority, LiveNamespace, LocalService, OwnedBucket, RequestParts,
    mint_request_context,
};
use nv_stx_kms_client::provider::{KeyPurpose, KeyStatus};
use nv_stx_kms_client::session::ClientError;
use nv_stx_kms_proto::keyref::KeyDomain;
use nv_stx_metadata::authority::{
    BucketEncryptionProfileKey, MetadataScope, NamespaceKey as _, OP_CREATE_BUCKET,
    OutboxEventDraft, Record as _,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::namespace_security_profile::{
    ENCRYPTION_KIND_SELECTED, EncryptionDefaultBody, ProviderRefBody,
};
use nv_stx_metadata::records::security_domain_registration::{
    RegistrationParts, SecurityDomainRegistration,
};
use nv_stx_types::context::{
    AccessClass, AdmissionRef, BucketContext, EndpointBinding, NamespaceAdminOp, ObjectTarget,
    OperationCode, StorageFormatVersion,
};
use nv_stx_types::generation::{AdmissionGeneration, CredentialGeneration, EndpointGeneration};
use nv_stx_types::id::BucketId;
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use nv_stx_types::profile::{BucketEncryptionProfile, NamespaceProfileRef};
use nv_stx_types::scope::BucketScope;
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};
use nv_stx_types::version::PublicVersionSelector;

use super::*;
use crate::exec::audit_sealer::run_tests::{bucket, tid};
use crate::scc_metadata::security_domain_registration::tests::{admin_scope, client_authority};

/// Why the run did not pass: the harness (NO DATA) or the product.
#[derive(Debug)]
enum Failure {
    NoData(String),
    Product(String),
}

fn check(ok: bool, what: impl FnOnce() -> String) -> Result<(), Failure> {
    if ok {
        Ok(())
    } else {
        Err(Failure::Product(what()))
    }
}

fn product<E: core::fmt::Debug>(what: &'static str) -> impl FnOnce(E) -> Failure {
    move |e| Failure::Product(format!("{what}: {e:?}"))
}

/// The PutObject operation the module's other contexts carry.
const PUT_OBJECT: OperationCode = OperationCode(21);
/// The stand-in security domain storage mints for every create; a selected default must not use it.
const STAND_IN_SD: [u8; 16] = [0x5D; 16];

/// A context the kernel mints for `op` in `scope` as the owner (the tenant's root), at the namespace values `ns` CP-019
/// read, with `bucket` bound (its context taken verbatim) when given: `mint_request_context`, as storage's
/// `revalidate` mints after it compared the lb's claim to the same read.
fn minted(
    scope: NamespaceScope,
    ns: &LiveNamespace,
    op: OperationCode,
    access: AccessClass,
    bucket: Option<BucketContext>,
) -> Result<Arc<RequestContext>, Failure> {
    let issuer = ServiceInstanceRef {
        node: tid(0x1E),
        role: ServiceRole::Storage,
    };
    let service = LocalService {
        issuer,
        admission: AdmissionRef {
            admission: tid(0x1F),
            generation: AdmissionGeneration::new(2).unwrap(),
            service: issuer,
        },
    };
    let authority = AuthenticatedNamespaceAuthority::for_test(
        scope,
        Some(EndpointBinding {
            endpoint: tid(0x0C),
            generation: EndpointGeneration::new(1).unwrap(),
        }),
        PrincipalContext {
            principal: principal(OWNER),
            kind: PrincipalKind::LocalUser,
            home: PrincipalHome::Tenant(nv_stx_types::id::TenantId::from_bytes(TENANT).unwrap()),
            credential: CredentialRef {
                id: tid(0x07),
                generation: CredentialGeneration::new(1).unwrap(),
            },
            authority: AuthorityScope::Cluster(tid(0x12)),
        },
        ns.profile,
        ns.policy_generation,
        ns.storage_format,
        ns.namespace_epoch,
    );
    let object = bucket.as_ref().map(|_| ObjectTarget::Unresolved {
        key: nv_stx_types::name::ObjectKey::from_wire_bytes(b"k").unwrap(),
        selector: PublicVersionSelector::Current,
    });
    let parts = RequestParts {
        request_id: tid(0x0B),
        target_scope: scope,
        operation: op,
        access,
        bucket: bucket.map(|context| OwnedBucket {
            scope: BucketScope {
                ns: scope,
                bucket: context.bucket,
            },
            context,
        }),
        object,
        authorized_range: ByteRange::new(0, 1 << 30),
        writer: None,
        placement: None,
        deadline: nv_stx_errors::Deadline::after(Instant::now(), Duration::from_secs(30)),
    };
    mint_request_context(&authority, &service, parts).map_err(product("kernel mint"))
}

/// The idempotency binding of one owner request under key fingerprint `fp`.
fn idem(fp: u8, operation: &str) -> ProfileIdempotency {
    ProfileIdempotency {
        actor: principal(OWNER),
        key_fingerprint: [fp; 8],
        binding_digest: [fp; 32],
        operation: operation.into(),
        committed_unix_ms: 1_800_000_000_000,
        principal_state_generation: PSG,
    }
}

/// An `audit.required` draft in partition 0 committed with `commit`.
fn audit(
    event: u8,
    commit: CommitId,
    data: &[u8],
) -> Result<(OutboxEventDraft, [u8; 16]), nv_stx_metadata::authority::MdError> {
    Ok((
        OutboxEventDraft {
            event_id: OutboxEventId::from_bytes([event; 16]).unwrap(),
            class: EventClass::AuditRequired,
            partition: 0,
            time_ns: 1,
            commit_id: Some(commit),
            policy_generation: 1,
            trace_id: None,
            data: data.to_vec(),
        },
        [event ^ 0x0F; 16],
    ))
}

/// Namespace A's BucketEncryptionProfile 0xC1 row of `b`, read raw and decoded by its own codec (owner stamp checked).
async fn profile_row(a: &TikvAuthority, b: BucketId) -> Result<BucketEncryptionProfile, Failure> {
    let s = ns_a();
    let key = BucketEncryptionProfileKey { bucket: b }
        .encode_in(&s)
        .map_err(|e| Failure::NoData(format!("0xC1 key: {:?}", e.code())))?;
    let hi = nv_stx_metadata::key::strinc(&key).map_err(|e| Failure::NoData(e.to_string()))?;
    let rows = scan_raw_rows(a, key.clone(), hi, 2)
        .await
        .map_err(|e| Failure::NoData(format!("0xC1 scan: {:?}", e.code())))?;
    let [(k, v)] = rows.as_slice() else {
        return Err(Failure::Product(format!(
            "{} 0xC1 rows for the bucket",
            rows.len()
        )));
    };
    check(*k == key, || "the 0xC1 scan found another key".into())?;
    let (kh, _) = nv_stx_metadata::families::validate_key(k).map_err(product("0xC1 key"))?;
    let value = nv_stx_metadata::value::decode_value(&kh, v, &[]).map_err(product("0xC1 value"))?;
    check(
        value.header.owner_namespace == *s.namespace.as_bytes(),
        || "the 0xC1 row is stamped for another namespace".into(),
    )?;
    BucketEncryptionProfile::decode_body(&value.body, value.header.schema_version)
        .map_err(product("0xC1 body"))
}

/// The run: steps 1-5 of the module docs, then the oracles.
#[allow(
    clippy::too_many_lines,
    reason = "one end-to-end chain, read top to bottom"
)]
async fn run(t: &real_tikv::RealTikv, f: &Fixture) -> Result<Vec<String>, Failure> {
    const RECORD: u64 = 256 << 10;
    let tls = MetaTls {
        ca: MetaCaBundle::from_meta_plane_pem(t.ca.clone()),
        cert: t.client_cert.clone(),
        key: t.client_key.clone(),
    };
    let link = MetaLink::Mtls(tls);
    let connect = TikvAuthority::connect(
        vec![t.pd_addr.to_string()],
        &link,
        Duration::from_secs(10),
        1,
    );
    let a = tokio::time::timeout(Duration::from_secs(60), connect)
        .await
        .map_err(|_| Failure::NoData("connect: no PD connection in 60 s".into()))?
        .map_err(|e| Failure::NoData(format!("connect: {:?}", e.code())))?;
    let mut m = store(vec![1], vec![2]);
    m.set_placement(a.placement());
    put_raw_rows(&a, m.stored_rows())
        .await
        .map_err(|e| Failure::NoData(format!("seed: {:?}", e.code())))?;
    let s = ns_a();
    let fx = fixture(None, true);
    let mut lines = Vec::new();

    // the namespace's values as CP-019 reads them (`ProductHandler::live`'s read)
    let view = read_exec_facts(&a, &&fx, &s, None)
        .await
        .map_err(|e| Failure::NoData(format!("namespace view: {:?}", e.code())))?
        .namespace
        .ok_or_else(|| Failure::NoData("no namespace view of A".into()))?;
    let ns = LiveNamespace {
        profile: NamespaceProfileRef {
            profile_id: view.profile_id,
            profile_version: view.profile_version,
            trust_class: view.trust_class,
        },
        policy_generation: view.policy_generation,
        storage_format: StorageFormatVersion(view.storage_format_version.get()),
        namespace_epoch: view.namespace_epoch,
    };

    // CreateBucket under a kernel-minted CreateBucket context, given the stand-in domain and (encrypted) the bed's BEP
    let create_ctx = minted(s, &ns, OP_CREATE_BUCKET, AccessClass::Write, None)?;
    let create_scope = MetadataScope::for_bucket_admin(&create_ctx).map_err(product("scope"))?;
    let create = |b: BucketId, name: &'static [u8], commit: u8| CreateBucketRequest {
        scope: &create_scope,
        bucket: b,
        name,
        encryption_profile: f.bep,
        security_domain: SecurityDomainId::from_bytes(STAND_IN_SD).unwrap(),
        created_at_ns: 1_800_000_000_000_000_000,
        commit_id: CommitId::from_bytes([commit; 16]).unwrap(),
        object_lock: None,
        metered: false,
    };
    // review M1: a bucket created BEFORE the PATCH (re-read after it below)
    let before: BucketId = tid(0x15);
    create_bucket(&a, &create(before, b"s410c-before", 0xCA))
        .await
        .map_err(product("create_bucket before the PATCH"))?;

    // 1. the b2-1 writer: namespace A's registration of the bed's security domain at the CP-011 suite
    let (key_authority, kms_member) = client_authority();
    let reg_commit = CommitId::from_bytes([0xC3; 16]).unwrap();
    let reg_scope = admin_scope(
        NamespaceAdminOp::SecurityDomainRegister,
        s,
        ns,
        reg_commit,
        principal(OWNER),
    );
    let registration = SecurityDomainRegistration::new(&RegistrationParts {
        security_domain: f.security_domain,
        suite: crate::cp011::SUITE,
        key_authority,
        kms_member,
        registered_by: principal(OWNER),
        registered_at_ms: 1_800_000_000_000,
    });
    let out = record_registration(
        &a,
        &reg_scope,
        &registration,
        &idem(0xC3, "namespaces.keys.security_domains.register"),
        b"{}",
        || audit(0xE3, reg_commit, b"security domain registered"),
    )
    .await
    .map_err(product("record_registration"))?;
    check(matches!(out, RegistrationOutcome::Inserted(_)), || {
        format!("registration: {out:?}")
    })?;
    lines.push("1 registration: 0xC3 inserted for the bed's security domain".to_owned());

    // 2. the PATCH: the built-in CP-011 default in that domain, no key authority (b2-2 fills the registration's)
    let profile_commit = CommitId::from_bytes([0xC0; 16]).unwrap();
    let profile_scope = admin_scope(
        NamespaceAdminOp::SecurityProfileUpdate,
        s,
        ns,
        profile_commit,
        principal(OWNER),
    );
    let body = EncryptionDefaultBody {
        kind: ENCRYPTION_KIND_SELECTED,
        provider: Some(ProviderRefBody::of(
            &nv_stx_types::profile::BUILTIN_CP011_PROVIDER,
        )),
        suite_code: u32::from(crate::cp011::SUITE.code),
        suite_version: u32::from(crate::cp011::SUITE.version),
        settings: Vec::new(),
        settings_digest: nv_stx_types::profile::BUILTIN_CP011_SETTINGS_DIGEST.to_vec(),
        key_authority: None,
        security_domain_id: f.security_domain.as_bytes().to_vec(),
    };
    let updated = update_namespace_profile(
        &a,
        &profile_scope,
        0,
        body,
        ProtectionRequest::Keep,
        &idem(0xC0, "namespaces.security_profile.update"),
        |from, to| {
            audit(
                0xE0,
                profile_commit,
                format!("profile {from}->{to}").as_bytes(),
            )
        },
    )
    .await
    .map_err(product("update_namespace_profile"))?;
    check(updated.version == 1, || {
        format!("profile version {}", updated.version)
    })?;
    lines.push(
        "2 PATCH: namespace profile version 1 selects CP-011 in the registered domain".to_owned(),
    );

    // PRESERVE (review M1): the bucket created before the PATCH is still explicit none after it
    let old = read_exec_facts(&a, &&fx, &s, Some(before))
        .await
        .map_err(product("read_exec_facts before"))?
        .bucket
        .ok_or_else(|| Failure::Product("the bucket created before the PATCH is gone".into()))?;
    check(old.encryption.mode == EncryptionSummary::None, || {
        format!(
            "a bucket created before the PATCH reads {:?}",
            old.encryption.mode
        )
    })?;
    lines.push("PRESERVE M1: the bucket created before the PATCH still reads none".to_owned());

    // 3. CreateBucket of the encrypted bucket
    create_bucket(&a, &create(bucket(), b"s410c-encrypted", 0xCB))
        .await
        .map_err(product("create_bucket"))?;
    lines.push("3 CreateBucket: committed".to_owned());

    // 4. the 0x03 context read back by storage's live-view read, and the 0xC1 row
    let facts = read_exec_facts(&a, &&fx, &s, Some(bucket()))
        .await
        .map_err(product("read_exec_facts"))?;
    let context = facts
        .bucket
        .ok_or_else(|| Failure::Product("the created bucket is not read back".into()))?;
    let row = profile_row(&a, bucket()).await?;
    check(row.summary() == context.encryption, || {
        format!(
            "0x03 encryption {:?} is not the 0xC1 row's projection {:?}",
            context.encryption,
            row.summary()
        )
    })?;
    check(
        row.id() == f.bep
            && row.security_domain() == f.security_domain
            && row.bucket() == bucket()
            && *row.owner() == s,
        || format!("0xC1 row {row:?}"),
    )?;
    check(
        context.encryption.mode == EncryptionSummary::encrypted(crate::cp011::SUITE).unwrap(),
        || format!("0x03 mode {:?}", context.encryption.mode),
    )?;
    check(
        *context.encryption.security_domain.as_bytes() != STAND_IN_SD,
        || "the encrypted bucket took the create's stand-in domain".into(),
    )?;
    lines.push(
        "4 read-back: 0x03 context = 0xC1 projection (encrypted, bed BEP, registered domain, not the stand-in)"
            .to_owned(),
    );

    // 5. the PUT, sealed through the route's own admission, and the GET with storage's opener
    let ctx = minted(s, &ns, PUT_OBJECT, AccessClass::Read, Some(context.clone()))?;
    let ids = Arc::new(SegIds(AtomicU64::new(0)));
    let (pool_id, alloc) = ([0x94; 16], [0xA4; 16]);
    let (root, store, allocation) = sealed_pool(&s, pool_id, alloc, &ids, "s410c");
    let set = Arc::new(DriveSet::new(vec![store], DriveConfig::GENERIC).unwrap());
    let pools = vec![PoolData {
        id: pool_id,
        allocations: vec![allocation],
        placement: None,
    }];
    set.bind_allocation(alloc, pool_id).unwrap();
    let home = write_scopes(&pools, &ctx, CAP).unwrap()[0].1.clone();
    let len = (2 * RECORD + 4099) as usize;
    let body: Vec<u8> = (0..len)
        .map(|i| (i % 253) as u8 ^ (i >> 11) as u8)
        .collect();
    let limits = EngineLimits {
        record_size: RECORD,
        ..EngineLimits::DEFAULT
    };
    let sealer = crate::cp011::sealer_for(&f.keys, &ctx, false, len as u64, RECORD)
        .map_err(|e| Failure::Product(format!("sealer_for: {:?}", e.code())))?
        .ok_or_else(|| Failure::Product("the encrypted bucket's PUT takes the raw path".into()))?;
    let md = Mem::default();
    let receipts = put_publish(
        &set,
        home,
        &ctx,
        &md,
        b"s410c-object",
        &body,
        &limits,
        Box::new(sealer),
        0,
    )
    .await;
    check(receipts.len() == 3, || {
        format!("{} receipts", receipts.len())
    })?;
    for r in &receipts {
        check(r.representation.encryption == crate::cp011::SUITE, || {
            format!("a record stored as {:?}", r.representation.encryption)
        })?;
        check(r.security_domain == row.security_domain(), || {
            "a record sealed in another security domain than the 0xC1 row's".into()
        })?;
    }
    let disk = all_bytes(&root.0);
    check(walk(&root.0) >= len as u64, || {
        "the records are not on disk".into()
    })?;
    for at in [0, 4096, RECORD as usize + 17, 2 * RECORD as usize + 4000] {
        check(!contains(&disk, &body[at..at + 64]), || {
            format!("plaintext at {at} is on disk")
        })?;
    }
    // each record's KEY_CONTEXT names the 0xC1 row's BEP
    let rscope = super::super::store_scope_only(&pools[0], &ctx);
    let mut first = None;
    for rc in &receipts {
        let mut raw = vec![0u8; rc.stored_length as usize];
        let rec = set
            .read_record(
                &rscope,
                ReadRequest {
                    record_id: rc.record_id,
                    security_domain: rc.security_domain,
                    locator: rc.locator,
                    range: None,
                },
                &mut raw,
            )
            .await
            .map_err(|e| Failure::Product(format!("read back: {e:?}")))?;
        let kc = rec
            .header
            .tlvs
            .iter()
            .find(|t| t.typ == TLV_KEY_CONTEXT)
            .ok_or_else(|| Failure::Product("a sealed record has no KEY_CONTEXT".into()))?;
        let kc = nv_stx_kms_proto::envelope::KeyContext::from_bytes(&kc.value)
            .map_err(product("KEY_CONTEXT"))?;
        check(kc.bep == row.id(), || {
            "a record sealed under another BEP than the 0xC1 row's".into()
        })?;
        if first.is_none() {
            first = Some((rec.header.clone(), rec.payload.to_vec()));
        }
    }
    lines.push(
        "5 PUT: 3 records sealed (suite, receipt domain = 0xC1 domain, KEY_CONTEXT BEP = 0xC1 BEP), no plaintext on disk"
            .to_owned(),
    );
    let opener = Arc::new(Cp011Opener::new(f.keys.clone()));
    let get_engine = engine(rows_of(&md), &set);
    check(
        get_engine.set_record_opener(Arc::clone(&opener) as Arc<dyn RecordOpener>),
        || "the GET engine refused the opener".into(),
    )?;
    let get = GetRequest {
        bucket: bucket(),
        key: nv_stx_types::name::ObjectKey::from_wire_bytes(b"s410c-object").unwrap(),
        version: VersionSelector::Current,
        range: None.into(),
    };
    let (got, failure) = drain(
        &get_engine,
        &ctx,
        &get,
        read_scopes(&pools, &ctx, CAP).unwrap(),
    )
    .await;
    check(failure.is_none() && got == body, || {
        format!("GET: {} bytes back, failure {failure:?}", got.len())
    })?;
    lines.push(format!("ALLOW GET: {len} bytes back, equal to the body"));

    // DENY, cross-namespace, against the bed's namespace B (a session the KMS admits)
    let (header, stored) = first.ok_or_else(|| Failure::NoData("no record read back".into()))?;
    let (Some(b_scope), Some(b_sd)) = (f.other_scope, f.other_security_domain) else {
        return Err(Failure::NoData("the bed names no namespace B".into()));
    };
    let tlv = |typ: u16| {
        header
            .tlvs
            .iter()
            .find(|t| t.typ == typ)
            .map(|t| t.value.clone())
            .ok_or_else(|| Failure::Product(format!("the record has no TLV {typ:#06x}")))
    };
    let item = nv_stx_kms_client::pool::UnwrapRequest {
        bep: row.id(),
        key_context: tlv(TLV_KEY_CONTEXT)?
            .as_slice()
            .try_into()
            .map_err(product("KEY_CONTEXT length"))?,
        wrapped_dek_value: tlv(TLV_WRAPPED_DEK)?,
        record_id: nv_stx_types::id::RecordId::from_bytes(header.record_id)
            .map_err(product("record id"))?,
    };
    let domain = |scope: NamespaceScope, sd: SecurityDomainId| {
        KeyDomain::new(scope, Some(sd), KeyPurpose::ObjectRecord).map_err(product("key domain"))
    };
    // (a) through storage's opener: A's record under a B context carrying A's bucket encryption; zero bytes
    let other = minted(b_scope, &ns, PUT_OBJECT, AccessClass::Read, Some(context))?;
    let mut buf = stored.clone();
    let opened = opener.open(&other, &header, None, &mut buf);
    check(opened.is_err(), || {
        "a record opened under namespace B".into()
    })?;
    check(buf.iter().all(|b| *b == 0), || {
        "bytes survived a failed open under namespace B".into()
    })?;
    // ... and the exact UnwrapDeks that open sends, key domain (B, A's security domain), is refused by the KMS at its
    // key-domain row: B holds no key policy there (DENIED_ROLE), never a transport or session failure
    let asked = f.keys.unwrap_deks(
        domain(b_scope, f.security_domain)?,
        core::slice::from_ref(&item),
        [0; 32],
    );
    check(
        matches!(
            asked,
            Err(ClientError::Refused {
                status: KeyStatus::DeniedRole,
                ..
            })
        ),
        || format!("B's request for A's key domain: {:?}", asked.as_ref().err()),
    )?;
    // (b) A's envelope under B's OWN key domain reaches the per-envelope check: A's BEP is no profile of B
    let per_item = f
        .keys
        .unwrap_deks(
            domain(b_scope, b_sd)?,
            core::slice::from_ref(&item),
            [0; 32],
        )
        .map_err(|e| Failure::Product(format!("B's own key domain refused whole: {e:?}")))?;
    check(
        matches!(per_item.as_slice(), [Err(KeyStatus::NamespaceMismatch)]),
        || {
            format!(
                "A's envelope under B's key domain: {:?}",
                per_item
                    .iter()
                    .map(|r| r.as_ref().err())
                    .collect::<Vec<_>>()
            )
        },
    )?;
    // PRESERVE: the same envelope under A's key domain unwraps
    let own = f
        .keys
        .unwrap_deks(
            domain(s, f.security_domain)?,
            core::slice::from_ref(&item),
            [0; 32],
        )
        .map_err(|e| Failure::Product(format!("A's own unwrap refused: {e:?}")))?;
    check(matches!(own.as_slice(), [Ok(_)]), || {
        "A's envelope does not unwrap under A's key domain".into()
    })?;
    drop(own);
    // PRESERVE: the same record opens under its own context
    let mut buf = stored;
    opener
        .open(&ctx, &header, None, &mut buf)
        .map_err(product("open under A"))?;
    check(buf == body[..RECORD as usize], || {
        "the first record does not open to its plaintext".into()
    })?;
    lines.push(format!(
        "DENY ns B (KMS-admitted): opener {:?}, zero bytes; that UnwrapDeks (B, A's domain) = DENIED_ROLE; \
         A's envelope under B's own key domain = [NAMESPACE_MISMATCH]; PRESERVE: unwraps and opens under A",
        opened.err()
    ));
    Ok(lines)
}

fn target_tmp() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.ancestors().nth(3).map(|t| t.join("tmp")))
        .unwrap_or_else(|| real_tikv::no_data("no target directory for the run"))
}

#[test]
#[ignore = "real TiKV/PD (downloads the pinned x86_64 v8.5.8, CP-019's harness) and a real nv-stx-kms serve (nested build); run with --ignored (XO GO 3 Nov 2026)"]
fn s410c_encrypted_bucket_e2e_on_pinned_tikv_pd_and_real_kms() {
    // the KMS bed first (its nested build is the long step), pinned to namespace A of the metadata world
    let (bed, f) = start_bed_tagged("s410c", Some("other-namespace"), Some(ns_a()));
    let t = real_tikv::start(&target_tmp(), "s410c");
    let rt = nv_stx_runtime::service::build_runtime(&nv_stx_runtime::service::RuntimeSpec::new(
        "storage-s410c-test",
    ))
    .expect("harness: runtime");
    let _log = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_test_writer()
            .finish(),
    );
    // a panic inside the run is a product finding, and PD/TiKV are stopped either way
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        rt.block_on(Box::pin(async {
            tokio::time::timeout(Duration::from_secs(300), Box::pin(run(&t, &f)))
                .await
                .unwrap_or_else(|_| Err(Failure::NoData("the run exceeded 300 s".into())))
        }))
    }))
    .unwrap_or_else(|p| {
        let why = p
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_owned()))
            .unwrap_or_else(|| "a panic".to_owned());
        if why.contains("NO DATA") {
            Err(Failure::NoData(why))
        } else {
            Err(Failure::Product(format!("panicked: {why}")))
        }
    });
    let end = t.finish(outcome.is_err());
    drop(bed);
    let evidence = serde_json::json!({
        "tool": "nv-stx-storage exec::serve::drive_tests::cp011_e2e::s410c",
        "host": "generic-host (x86_64 AWS builder; not a card)",
        "kms_first_use": "not exercised (the bed's pool BEP ID; see the module docs)",
        "harness": if end.healthy { "healthy" } else { "unhealthy" },
        "pre_stop": end.pre_stop.err().unwrap_or_else(|| "healthy".into()),
        "outcome": match &outcome { Ok(l) => serde_json::json!(l), Err(f) => serde_json::json!(format!("{f:?}")) },
        "stopped": end.stopped, "data_removed": end.data_removed, "logs_on_failure": end.logs,
    });
    println!("S410C-E2E-EVIDENCE {evidence}");
    if !end.healthy {
        real_tikv::no_data("the PD health probe failed during the run");
    }
    match outcome {
        Ok(_) => {
            assert!(end.stopped, "PD/TiKV did not stop");
            assert!(end.data_removed, "the run directory was not removed");
        }
        Err(Failure::NoData(why)) => real_tikv::no_data(why),
        Err(Failure::Product(why)) => panic!("PRODUCT FAILURE: {why}"),
    }
}
