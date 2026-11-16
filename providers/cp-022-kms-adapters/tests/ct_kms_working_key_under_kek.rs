//! S4.15 MV-a: a `metadata-value` working key opened through custody (`ProviderOperation::UnwrapWorkingKey`). Its
//! persistence form is `kms-kwp-ctx-v1(KEK, WorkingKeyWrapContext, working key)` (SEAM-22 §3.4, 0x0302) under a KEK
//! whose own form is `kms-kwp-ctx-v1(NRK, KekWrapContext, KEK)`; the contexts and the wraps here are built by the test
//! from the raw constructions, field by field (the oracle), not by the code under test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_cp_022_kms_adapters::software::LocalSoftwareProvider;
use nv_stx_kms_core::custody::{
    CustodyError, CustodyProviderId, Id16, KEY_LEN, KekWrapContext, KeyAuthorityId, KeyDomain,
    KeyId, KeyPurpose, KeyRef, KeyVersion, NamespaceId, NamespaceScope, NamespaceSession, PoolKek,
    ProviderCredentialRef, ProviderOperation, ProviderResult, SecretArena, SecretSlot,
    SecurityDomainId, TenantId, WorkingKeyWrapContext, kwp_ctx_v1_wrap,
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

fn mv_ref(s: NamespaceScope, kid: u8, version: u64) -> KeyRef {
    KeyRef::new(
        KeyAuthorityId::from_bytes(id16(0x0a, 1)).unwrap(),
        KeyDomain::new(s, None, KeyPurpose::MetadataValue).unwrap(),
        KeyId::from_bytes(id16(0x06, kid)).unwrap(),
        KeyVersion::new(version).unwrap(),
    )
}

fn kek_ctx(k: &KeyRef, nrk_version: u64) -> KekWrapContext {
    let d = k.domain();
    KekWrapContext {
        authority_id: Id16(*k.authority().as_bytes()),
        tenant_id: Id16(*d.scope().tenant.as_bytes()),
        namespace_id: Id16(*d.scope().namespace.as_bytes()),
        security_domain_id: Id16::ZERO,
        purpose: d.purpose().code(),
        kek_key_id: Id16(*k.key_id().as_bytes()),
        kek_version: k.version().get(),
        nrk_version,
    }
}

fn wk_ctx(w: &KeyRef, k: &KeyRef) -> WorkingKeyWrapContext {
    let d = w.domain();
    WorkingKeyWrapContext {
        authority_id: Id16(*w.authority().as_bytes()),
        tenant_id: Id16(*d.scope().tenant.as_bytes()),
        namespace_id: Id16(*d.scope().namespace.as_bytes()),
        security_domain_id: Id16::ZERO,
        purpose: KeyPurpose::MetadataValue.code(),
        working_key_id: Id16(*w.key_id().as_bytes()),
        working_version: w.version().get(),
        kek_key_id: Id16(*k.key_id().as_bytes()),
        kek_version: k.version().get(),
    }
}

fn open(s: NamespaceScope) -> NamespaceSession {
    let p = LocalSoftwareProvider::new(CustodyProviderId::from_bytes(id16(0x71, 1)).unwrap());
    NamespaceSession::open(&p, &s, &ProviderCredentialRef::None).unwrap()
}

const NRK: [u8; KEY_LEN] = [0x3c; KEY_LEN];
const KEK: [u8; KEY_LEN] = [0x4d; KEY_LEN];
const WK: [u8; KEY_LEN] = [0x77; KEY_LEN];

fn unwrap_wk(
    s: NamespaceScope,
    kek: KeyRef,
    kek_blob: &[u8],
    nrk: &SecretSlot,
    working: KeyRef,
    ctx: WorkingKeyWrapContext,
    blob: &[u8],
) -> Result<Vec<u8>, CustodyError> {
    let root = mv_ref(s, 0x90, 1);
    let lent = PoolKek {
        kek,
        root,
        nrk,
        kek_blob,
        kek_ctx: kek_ctx(&kek, 1),
    };
    match open(s).execute(ProviderOperation::UnwrapWorkingKey {
        kek: lent,
        working,
        ctx,
        blob,
    })? {
        ProviderResult::WorkingKey { key, secret } => {
            assert_eq!(key, working);
            Ok(secret.expose(<[u8]>::to_vec).unwrap())
        }
        other => panic!("{other:?}"),
    }
}

/// ALLOW: the working key opens to exactly its 32 bytes in a locked slot. DENY: a context naming another working-key
/// version, a working key of another key domain or namespace, and a tampered blob are refused (the first three before
/// the provider sees them), and nothing opens.
#[test]
fn a_working_key_opens_only_under_its_own_kek_and_context() {
    let arena = SecretArena::new(4096, KEY_LEN).unwrap();
    let mut nrk = arena.alloc().unwrap();
    nrk.fill(|b| b.copy_from_slice(&NRK)).unwrap();
    let a = scope(1);
    let kek = mv_ref(a, 0x11, 1);
    let working = mv_ref(a, 0x12, 1);
    let kek_blob = kwp_ctx_v1_wrap(&NRK, &kek_ctx(&kek, 1), &KEK).unwrap();
    let blob = kwp_ctx_v1_wrap(&KEK, &wk_ctx(&working, &kek), &WK).unwrap();
    // ALLOW
    let got = unwrap_wk(
        a,
        kek,
        &kek_blob,
        &nrk,
        working,
        wk_ctx(&working, &kek),
        &blob,
    )
    .unwrap();
    assert_eq!(got.as_slice(), &WK);
    // DENY: the context names another working-key version
    let v2 = mv_ref(a, 0x12, 2);
    assert_eq!(
        unwrap_wk(a, kek, &kek_blob, &nrk, working, wk_ctx(&v2, &kek), &blob),
        Err(CustodyError::ContextMismatch)
    );
    // DENY: a working key of another key domain (object-record) under the metadata-value KEK
    let other_domain = KeyRef::new(
        *working.authority(),
        KeyDomain::new(
            a,
            Some(SecurityDomainId::from_bytes(id16(0x05, 1)).unwrap()),
            KeyPurpose::ObjectRecord,
        )
        .unwrap(),
        *working.key_id(),
        working.version(),
    );
    assert_eq!(
        unwrap_wk(
            a,
            kek,
            &kek_blob,
            &nrk,
            other_domain,
            wk_ctx(&working, &kek),
            &blob
        ),
        Err(CustodyError::DomainMismatch)
    );
    // DENY: another namespace's working key in this namespace's session
    let b = scope(2);
    let foreign = mv_ref(b, 0x12, 1);
    let lent = PoolKek {
        kek,
        root: mv_ref(a, 0x90, 1),
        nrk: &nrk,
        kek_blob: &kek_blob,
        kek_ctx: kek_ctx(&kek, 1),
    };
    assert_eq!(
        open(a)
            .execute(ProviderOperation::UnwrapWorkingKey {
                kek: lent,
                working: foreign,
                ctx: wk_ctx(&foreign, &kek),
                blob: &blob,
            })
            .map(|_| ()),
        Err(CustodyError::NamespaceMismatch)
    );
    // DENY: a tampered blob does not authenticate
    let mut tampered = blob.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert_eq!(
        unwrap_wk(
            a,
            kek,
            &kek_blob,
            &nrk,
            working,
            wk_ctx(&working, &kek),
            &tampered
        ),
        Err(CustodyError::UnwrapFailed)
    );
}
