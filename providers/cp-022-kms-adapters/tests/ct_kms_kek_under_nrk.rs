//! S4.14 CP-022 slice 2: a `local-software` KEK generated under the namespace's NRK. Its persistence form is
//! `kms-kwp-ctx-v1(NRK, KekWrapContext, KEK)` (SEAM-22 §3.4); the KEK the session holds is the one that form opens to;
//! a context or root of another namespace, or one that does not bind the KEK and NRK version, is refused before the
//! provider sees it and leaves no KEK behind.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_cp_022_kms_adapters::software::LocalSoftwareProvider;
use nv_stx_kms_core::custody::{
    CustodyError, CustodyProviderId, Id16, KEY_LEN, KekWrapContext, KeyAuthorityId, KeyDomain,
    KeyId, KeyPurpose, KeyRef, KeyVersion, NamespaceId, NamespaceScope, NamespaceSession,
    ProviderCredentialRef, ProviderOperation, ProviderResult, SecretArena, SecretSlot,
    SecurityDomainId, TenantId, WorkingKeyWrapContext, kwp_ctx_v1_unwrap,
};

fn id16(tag: u8, b: u8) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[0] = tag;
    a[15] = b;
    a
}

fn scope(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes(id16(0x01, 7)).unwrap(),
        namespace: NamespaceId::from_bytes(id16(0x02, n)).unwrap(),
    }
}

fn keyref(s: NamespaceScope, kid: u8, version: u64) -> KeyRef {
    KeyRef::new(
        KeyAuthorityId::from_bytes(id16(0x0a, 1)).unwrap(),
        KeyDomain::new(
            s,
            Some(SecurityDomainId::from_bytes(id16(0x05, 1)).unwrap()),
            KeyPurpose::ObjectRecord,
        )
        .unwrap(),
        KeyId::from_bytes(id16(0x06, kid)).unwrap(),
        KeyVersion::new(version).unwrap(),
    )
}

/// The NRK→KEK context, built field by field from SEAM-22 §3.4 (0x0301).
fn kek_ctx(k: &KeyRef, nrk_version: u64) -> KekWrapContext {
    let d = k.domain();
    KekWrapContext {
        authority_id: Id16(*k.authority().as_bytes()),
        tenant_id: Id16(*d.scope().tenant.as_bytes()),
        namespace_id: Id16(*d.scope().namespace.as_bytes()),
        security_domain_id: d
            .security_domain()
            .map_or(Id16::ZERO, |x| Id16(*x.as_bytes())),
        purpose: d.purpose().code(),
        kek_key_id: Id16(*k.key_id().as_bytes()),
        kek_version: k.version().get(),
        nrk_version,
    }
}

fn open(s: NamespaceScope) -> NamespaceSession {
    let p = LocalSoftwareProvider::new(CustodyProviderId::from_bytes(id16(0x71, 1)).unwrap());
    NamespaceSession::open(&p, &s, &ProviderCredentialRef::None).unwrap()
}

fn nrk(arena: &SecretArena, byte: u8) -> SecretSlot {
    let mut s = arena.alloc().unwrap();
    s.fill(|b| b.fill(byte)).unwrap();
    s
}

fn under_root(
    s: &mut NamespaceSession,
    key: KeyRef,
    root: KeyRef,
    nrk: &SecretSlot,
    ctx: KekWrapContext,
) -> Result<Vec<u8>, CustodyError> {
    match s.execute(ProviderOperation::GenerateKekUnderRoot {
        key,
        root,
        nrk,
        ctx,
    })? {
        ProviderResult::KekWrapped { key: k, blob } => {
            assert_eq!(k, key);
            Ok(blob)
        }
        other => panic!("{other:?}"),
    }
}

/// ALLOW: the blob opens under the NRK and the test's own context to 32 bytes; the session holds that very KEK (a
/// working key it wraps opens under the unwrapped bytes); a second KEK is independent.
#[test]
fn a_kek_generated_under_the_nrk_opens_with_the_nrk_and_is_the_one_the_session_holds() {
    let arena = SecretArena::new(4096, KEY_LEN).unwrap();
    let root_slot = nrk(&arena, 0x3c);
    let s = scope(1);
    let root = keyref(s, 0x90, 1);
    let mut session = open(s);
    let kek = keyref(s, 0x11, 3);
    let blob = under_root(&mut session, kek, root, &root_slot, kek_ctx(&kek, 1)).unwrap();
    let kek_bytes = kwp_ctx_v1_unwrap(&[0x3c; KEY_LEN], &kek_ctx(&kek, 1), &blob).unwrap();
    assert_eq!(kek_bytes.len(), KEY_LEN);
    // the session's KEK is the persisted one: a working key it wraps opens under the oracle's KEK bytes
    let wk = nrk(&arena, 0x77);
    let wctx = WorkingKeyWrapContext {
        authority_id: Id16(*kek.authority().as_bytes()),
        tenant_id: Id16(*s.tenant.as_bytes()),
        namespace_id: Id16(*s.namespace.as_bytes()),
        security_domain_id: Id16(id16(0x05, 1)),
        purpose: KeyPurpose::ObjectRecord.code(),
        working_key_id: Id16(id16(0x08, 1)),
        working_version: 1,
        kek_key_id: Id16(*kek.key_id().as_bytes()),
        kek_version: 3,
    };
    let wrapped = match session
        .execute(ProviderOperation::Wrap {
            wrapping: kek,
            ctx: wctx,
            secret: &wk,
        })
        .unwrap()
    {
        ProviderResult::Wrapped { blob, .. } => blob,
        other => panic!("{other:?}"),
    };
    let k: [u8; KEY_LEN] = kek_bytes.as_slice().try_into().unwrap();
    assert_eq!(
        kwp_ctx_v1_unwrap(&k, &wctx, &wrapped).unwrap().as_slice(),
        &[0x77; KEY_LEN]
    );
    // another version: other material, and the first context does not open its blob
    let kek4 = keyref(s, 0x11, 4);
    let blob4 = under_root(&mut session, kek4, root, &root_slot, kek_ctx(&kek4, 1)).unwrap();
    let k4 = kwp_ctx_v1_unwrap(&[0x3c; KEY_LEN], &kek_ctx(&kek4, 1), &blob4).unwrap();
    assert_ne!(k4.as_slice(), kek_bytes.as_slice(), "SEAM-22 INV-KMS-04");
    assert!(kwp_ctx_v1_unwrap(&[0x3c; KEY_LEN], &kek_ctx(&kek, 1), &blob4).is_err());
    // another NRK does not open it
    assert!(kwp_ctx_v1_unwrap(&[0x3d; KEY_LEN], &kek_ctx(&kek, 1), &blob).is_err());
}

/// DENY then PRESERVE: a root of another namespace, a context naming another namespace, another KEK or another NRK
/// version are refused before the provider call and leave no KEK; the correct call then succeeds for the same key.
#[test]
fn a_kek_under_a_foreign_root_or_unbound_context_is_refused_and_leaves_nothing() {
    let arena = SecretArena::new(4096, KEY_LEN).unwrap();
    let root_slot = nrk(&arena, 0x3c);
    let (a, b) = (scope(1), scope(2));
    let root = keyref(a, 0x90, 1);
    let mut session = open(a);
    let kek = keyref(a, 0x11, 3);
    let mut foreign_ns = kek_ctx(&kek, 1);
    foreign_ns.namespace_id = Id16(*b.namespace.as_bytes());
    let cases: [(&str, KeyRef, KekWrapContext, CustodyError); 4] = [
        (
            "root of B",
            keyref(b, 0x90, 1),
            kek_ctx(&kek, 1),
            CustodyError::NamespaceMismatch,
        ),
        (
            "context of B",
            root,
            foreign_ns,
            CustodyError::NamespaceMismatch,
        ),
        (
            "context of another KEK",
            root,
            kek_ctx(&keyref(a, 0x12, 3), 1),
            CustodyError::ContextMismatch,
        ),
        (
            "context of another NRK version",
            root,
            kek_ctx(&kek, 2),
            CustodyError::ContextMismatch,
        ),
    ];
    for (label, r, c, want) in cases {
        let got = under_root(&mut session, kek, r, &root_slot, c);
        assert_eq!(got.unwrap_err(), want, "{label}");
    }
    // a KEK of B in A's session never reaches the provider either
    let kb = keyref(b, 0x11, 3);
    assert_eq!(
        under_root(
            &mut session,
            kb,
            keyref(b, 0x90, 1),
            &root_slot,
            kek_ctx(&kb, 1)
        )
        .unwrap_err(),
        CustodyError::NamespaceMismatch
    );
    // nothing was left behind: the same KEK is still generated now
    let blob = under_root(&mut session, kek, root, &root_slot, kek_ctx(&kek, 1)).unwrap();
    assert!(kwp_ctx_v1_unwrap(&[0x3c; KEY_LEN], &kek_ctx(&kek, 1), &blob).is_ok());
    assert_eq!(
        under_root(&mut session, kek, root, &root_slot, kek_ctx(&kek, 1)).unwrap_err(),
        CustodyError::KeyExists,
        "a version is generated once"
    );
}
