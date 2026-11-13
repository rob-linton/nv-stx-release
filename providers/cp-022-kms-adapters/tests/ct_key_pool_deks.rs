//! WP-M0-20 task 4c slice 2a: `local-software` pool DEKs (SEAM-22 §3.17 `IssuePoolDeks` / `UnwrapPoolDek`, §3.10
//! "Pool batches" and "Remote unwrap" row 13; SEAM-15 mode 2). The KEK is lent as its persistence form under the NRK;
//! each DEK is fresh from the OS generator and wrapped with SEAM-15 `aes256-kwp-ctx-v1` under the KEK and a typed
//! `WrapContext v1`. Oracle: the KEK bytes the test itself wrapped under the NRK, and kms-core's `aes256-kwp-ctx-v1`,
//! which `crates/nv-stx-kms-core/tests/ct_key_aes256_kwp_ctx_v1.rs` holds to the independent Python reference. Each
//! denial is paired with the permitted case (MVP §18 L1291).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_cp_022_kms_adapters::software::LocalSoftwareProvider;
use nv_stx_kms_core::custody::{
    CustodyError, CustodyProviderId, KEY_LEN, KeyAuthorityId, KeyDomain, KeyId, KeyPurpose, KeyRef,
    KeyVersion, NamespaceId, NamespaceScope, NamespaceSession, PoolKek, ProviderCredentialRef,
    ProviderOperation, ProviderResult, SecretArena, SecretSlot, SecurityDomainId, TenantId,
    WrapAlg, WrapContext, kek_wrap_context, key_wrap_v1_unwrap_into, kwp_ctx_v1_wrap,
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

/// `WrapContext v1` of a DEK wrapped under `k`, built byte by byte from SEAM-15 §3.7.2 (104 bytes, big-endian).
fn wrap_ctx(k: &KeyRef) -> WrapContext {
    let d = k.domain();
    let mut b = Vec::with_capacity(104);
    b.extend_from_slice(b"NXA1");
    b.extend_from_slice(&3u16.to_be_bytes());
    b.extend_from_slice(d.scope().tenant.as_bytes());
    b.extend_from_slice(d.scope().namespace.as_bytes());
    b.extend_from_slice(&id16(0x0b, 1)); // BEP
    b.extend_from_slice(d.security_domain().unwrap().as_bytes());
    b.extend_from_slice(&d.purpose().code().to_be_bytes());
    b.extend_from_slice(&k.version().get().to_be_bytes());
    b.extend_from_slice(k.key_id().as_bytes());
    b.extend_from_slice(&0x0202u16.to_be_bytes()); // aes-256-gcm
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes()); // aes256-kwp-ctx-v1
    b.extend_from_slice(&1u16.to_be_bytes()); // envelope_version
    let ctx = WrapContext::from_bytes(&b).unwrap();
    assert_eq!(ctx.wrap_alg(), WrapAlg::Aes256KwpCtxV1);
    ctx
}

const NRK: [u8; KEY_LEN] = [0x3c; KEY_LEN];
const KEK: [u8; KEY_LEN] = [0x6e; KEY_LEN];

/// The namespace's NRK in a locked slot, its version, and the KEK `kek`'s persistence form under it (the test's own
/// KEK bytes).
struct Roots {
    _arena: SecretArena,
    nrk: SecretSlot,
    root: KeyRef,
    blob: Vec<u8>,
}

fn roots(kek: &KeyRef) -> Roots {
    let arena = SecretArena::new(4096, KEY_LEN).unwrap();
    let mut nrk = arena.alloc().unwrap();
    nrk.fill(|b| b.copy_from_slice(&NRK)).unwrap();
    let root = keyref(*kek.domain().scope(), 0x90, 1);
    let blob = kwp_ctx_v1_wrap(&NRK, &kek_wrap_context(kek, &root), &KEK).unwrap();
    Roots {
        _arena: arena,
        nrk,
        root,
        blob,
    }
}

fn pool<'a>(kek: &KeyRef, r: &'a Roots) -> PoolKek<'a> {
    PoolKek {
        kek: *kek,
        root: r.root,
        nrk: &r.nrk,
        kek_blob: &r.blob,
        kek_ctx: kek_wrap_context(kek, &r.root),
    }
}

fn open(s: NamespaceScope) -> NamespaceSession {
    let p = LocalSoftwareProvider::new(CustodyProviderId::from_bytes(id16(0x71, 1)).unwrap());
    NamespaceSession::open(&p, &s, &ProviderCredentialRef::None).unwrap()
}

fn bytes(slot: &SecretSlot) -> [u8; KEY_LEN] {
    slot.expose(|b| <[u8; KEY_LEN]>::try_from(b).unwrap())
        .unwrap()
}

fn unwrap(
    s: &mut NamespaceSession,
    k: PoolKek<'_>,
    ctx: WrapContext,
    w: &[u8],
) -> Result<[u8; KEY_LEN], CustodyError> {
    match s.execute(ProviderOperation::UnwrapPoolDek(k, ctx, w))? {
        ProviderResult::Unwrapped { secret, .. } => Ok(bytes(&secret)),
        other => panic!("{other:?}"),
    }
}

/// ALLOW: a batch of 3 is 3 distinct, non-zero DEKs in locked slots, each wrapped under the persisted KEK (the oracle
/// opens every wrap under the test's KEK bytes to the same DEK), and `UnwrapPoolDek` of each wrap returns that DEK.
#[test]
fn issued_pool_deks_are_fresh_wrapped_under_the_persisted_kek_and_unwrap_to_themselves() {
    let s = scope(1);
    let kek = keyref(s, 0x11, 3);
    let r = roots(&kek);
    let mut session = open(s);
    let deks = match session
        .execute(ProviderOperation::IssuePoolDeks(
            pool(&kek, &r),
            wrap_ctx(&kek),
            3,
        ))
        .unwrap()
    {
        ProviderResult::PoolDeks { kek: k, deks } => {
            assert_eq!(k, kek);
            deks
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(deks.len(), 3);
    let plain: Vec<[u8; KEY_LEN]> = deks.iter().map(|d| bytes(&d.dek)).collect();
    assert!(plain.iter().all(|d| *d != [0u8; KEY_LEN]));
    assert!(plain[0] != plain[1] && plain[1] != plain[2] && plain[0] != plain[2]);
    for (d, p) in deks.iter().zip(&plain) {
        let mut oracle = [0u8; KEY_LEN];
        key_wrap_v1_unwrap_into(&KEK, &wrap_ctx(&kek), &d.wrapped, &mut oracle).unwrap();
        assert_eq!(oracle, *p);
        assert_eq!(
            unwrap(&mut session, pool(&kek, &r), wrap_ctx(&kek), &d.wrapped).unwrap(),
            *p
        );
    }
    // a second batch is independent of the first
    let again = match session
        .execute(ProviderOperation::IssuePoolDeks(
            pool(&kek, &r),
            wrap_ctx(&kek),
            1,
        ))
        .unwrap()
    {
        ProviderResult::PoolDeks { deks, .. } => bytes(&deks[0].dek),
        other => panic!("{other:?}"),
    };
    assert!(!plain.contains(&again));
}

/// DENY: a tampered wrap, a tampered KEK persistence form and a wrap under another KEK version's context are
/// `UnwrapFailed` (no DEK); another namespace's KEK, or this KEK with another namespace's `WrapContext`, is refused
/// before the provider sees it. PRESERVE: the honest unwrap of the same wrap returns the DEK.
#[test]
fn tampered_or_foreign_pool_unwraps_are_refused() {
    let (a, b) = (scope(1), scope(2));
    let kek = keyref(a, 0x11, 3);
    let r = roots(&kek);
    let mut session = open(a);
    let (dek, wrapped) = match session
        .execute(ProviderOperation::IssuePoolDeks(
            pool(&kek, &r),
            wrap_ctx(&kek),
            1,
        ))
        .unwrap()
    {
        ProviderResult::PoolDeks { deks, .. } => (bytes(&deks[0].dek), deks[0].wrapped),
        other => panic!("{other:?}"),
    };
    assert_eq!(
        unwrap(&mut session, pool(&kek, &r), wrap_ctx(&kek), &wrapped).unwrap(),
        dek
    );

    let mut t = wrapped;
    t[17] ^= 0x01;
    assert_eq!(
        unwrap(&mut session, pool(&kek, &r), wrap_ctx(&kek), &t),
        Err(CustodyError::UnwrapFailed)
    );
    let mut bad_blob = roots(&kek);
    bad_blob.blob[3] ^= 0x01;
    assert_eq!(
        unwrap(
            &mut session,
            pool(&kek, &bad_blob),
            wrap_ctx(&kek),
            &wrapped
        ),
        Err(CustodyError::UnwrapFailed)
    );
    // the same KEK bytes persisted for version 4: its context differs, so version 3's wrap does not open under it
    let v4 = keyref(a, 0x11, 4);
    let r4 = roots(&v4);
    assert_eq!(
        unwrap(&mut session, pool(&v4, &r4), wrap_ctx(&v4), &wrapped),
        Err(CustodyError::UnwrapFailed)
    );

    let kb = keyref(b, 0x11, 3);
    let rb = roots(&kb);
    assert_eq!(
        unwrap(&mut session, pool(&kb, &rb), wrap_ctx(&kb), &wrapped),
        Err(CustodyError::NamespaceMismatch)
    );
    assert_eq!(
        unwrap(&mut session, pool(&kek, &r), wrap_ctx(&kb), &wrapped),
        Err(CustodyError::NamespaceMismatch)
    );
}
