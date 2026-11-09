//! CT-KMS-17 (unit part): `local-software` custody keeps namespaces apart. Every `execute` re-checks that the
//! `KeyRef`'s namespace, domain and purpose belong to the session's namespace (SEAM-22 §3.17, INV-KMS-17). Each denial
//! is paired with the permitted case (MVP §18 L1291).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_cp_022_kms_adapters::software::LocalSoftwareProvider;
use nv_stx_kms_core::custody::{
    CustodyError, CustodyProvider, CustodyProviderId, Id16, KMS_KWP_CTX_V1, KeyAuthorityId,
    KeyDomain, KeyId, KeyPurpose, KeyRef, KeyVersion, NamespaceId, NamespaceScope,
    NamespaceSession, ProviderCredentialRef, ProviderOperation, ProviderResult, SecretArena,
    SecretSlot, SecurityDomainId, TenantId, WorkingKeyWrapContext,
};

fn id16(tag: u8, b: u8) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[0] = tag;
    a[15] = b;
    a
}

fn provider() -> LocalSoftwareProvider {
    LocalSoftwareProvider::new(CustodyProviderId::from_bytes(id16(0x71, 1)).unwrap())
}

fn scope(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes(id16(0x01, 7)).unwrap(),
        namespace: NamespaceId::from_bytes(id16(0x02, n)).unwrap(),
    }
}

fn kek_ref(s: NamespaceScope, purpose: KeyPurpose, kid: u8) -> KeyRef {
    let sd = if purpose.is_namespace_wide() {
        None
    } else {
        Some(SecurityDomainId::from_bytes(id16(0x05, 1)).unwrap())
    };
    KeyRef::new(
        KeyAuthorityId::from_bytes(id16(0x0a, 1)).unwrap(),
        KeyDomain::new(s, sd, purpose).unwrap(),
        KeyId::from_bytes(id16(0x06, kid)).unwrap(),
        KeyVersion::new(1).unwrap(),
    )
}

fn ctx(k: &KeyRef, working: u8) -> WorkingKeyWrapContext {
    let d = k.domain();
    WorkingKeyWrapContext {
        authority_id: Id16(*k.authority().as_bytes()),
        tenant_id: Id16(*d.scope().tenant.as_bytes()),
        namespace_id: Id16(*d.scope().namespace.as_bytes()),
        security_domain_id: d
            .security_domain()
            .map_or(Id16::ZERO, |x| Id16(*x.as_bytes())),
        purpose: d.purpose().code(),
        working_key_id: Id16(id16(0x08, working)),
        working_version: 1,
        kek_key_id: Id16(*k.key_id().as_bytes()),
        kek_version: k.version().get(),
    }
}

fn open(p: &LocalSoftwareProvider, s: NamespaceScope) -> NamespaceSession {
    NamespaceSession::open(p, &s, &ProviderCredentialRef::None).unwrap()
}

fn generate(s: &mut NamespaceSession, k: KeyRef) {
    let r = s
        .execute(ProviderOperation::GenerateKek { key: k })
        .unwrap();
    assert!(matches!(r, ProviderResult::KekGenerated { key } if key == k));
}

/// A secret of 32 bytes in the caller's own locked arena.
fn secret(arena: &SecretArena, byte: u8) -> SecretSlot {
    let mut s = arena.alloc().unwrap();
    s.fill(|b| b.fill(byte)).unwrap();
    s
}

fn wrap(
    s: &mut NamespaceSession,
    k: KeyRef,
    c: WorkingKeyWrapContext,
    sec: &SecretSlot,
) -> Vec<u8> {
    match s.execute(ProviderOperation::Wrap {
        wrapping: k,
        ctx: c,
        secret: sec,
    }) {
        Ok(ProviderResult::Wrapped { wrapping, blob }) => {
            assert_eq!(wrapping, k);
            blob
        }
        other => panic!("wrap: {other:?}"),
    }
}

fn err<T: std::fmt::Debug>(r: Result<T, CustodyError>) -> CustodyError {
    r.unwrap_err()
}

#[test]
fn ct_kms_17_descriptor_and_capabilities_claim_no_hardware_custody() {
    let p = provider();
    assert_eq!(p.descriptor().class.as_str(), "local-software");
    let c = p.capabilities();
    assert!(
        !c.non_exportable_roots,
        "software custody claims no non-exportability"
    );
    assert_eq!(c.wrap_algs, vec![KMS_KWP_CTX_V1]);
    assert!(c.sig_algs.is_empty());
}

#[test]
fn ct_kms_17_allow_generate_wrap_unwrap_round_trip_in_one_namespace() {
    let p = provider();
    let a = scope(1);
    let mut sa = open(&p, a);
    assert_eq!(sa.scope(), &a);
    let k = kek_ref(a, KeyPurpose::ObjectRecord, 1);
    generate(&mut sa, k);
    let caller = SecretArena::new(4096, 32).unwrap();
    let plain = secret(&caller, 0xA7);
    let blob = wrap(&mut sa, k, ctx(&k, 1), &plain);
    assert_eq!(blob.len(), 40, "KWP of a 32-byte key");
    let out = sa
        .execute(ProviderOperation::Unwrap {
            wrapping: k,
            ctx: ctx(&k, 1),
            blob,
        })
        .unwrap();
    let ProviderResult::Unwrapped { wrapping, secret } = out else {
        panic!("unwrap returned {out:?}");
    };
    assert_eq!(wrapping, k);
    // Compared inside the two locked slots; no plain copy of either secret is made.
    let equal = secret
        .expose(|got| plain.expose(|want| got == want))
        .flatten();
    assert_eq!(equal, Some(true));
    // The returned slot's Debug never shows the bytes.
    assert_eq!(format!("{secret:?}"), "SecretSlot(<redacted>)");
}

#[test]
fn ct_kms_17_deny_generate_kek_of_other_namespace() {
    let p = provider();
    let (a, b) = (scope(1), scope(2));
    let mut sa = open(&p, a);
    // DENY: a KeyRef of namespace B on A's session.
    let r = sa.execute(ProviderOperation::GenerateKek {
        key: kek_ref(b, KeyPurpose::MetadataValue, 1),
    });
    assert_eq!(err(r), CustodyError::NamespaceMismatch);
    // DENY: the same key ID under another tenant.
    let other_tenant = NamespaceScope {
        tenant: TenantId::from_bytes(id16(0x01, 8)).unwrap(),
        namespace: a.namespace,
    };
    let r = sa.execute(ProviderOperation::GenerateKek {
        key: kek_ref(other_tenant, KeyPurpose::MetadataValue, 1),
    });
    assert_eq!(err(r), CustodyError::NamespaceMismatch);
    // ALLOW: A's own KeyRef; a second generate of the same version is refused.
    generate(&mut sa, kek_ref(a, KeyPurpose::MetadataValue, 1));
    let r = sa.execute(ProviderOperation::GenerateKek {
        key: kek_ref(a, KeyPurpose::MetadataValue, 1),
    });
    assert_eq!(err(r), CustodyError::KeyExists);
}

#[test]
fn ct_kms_17_deny_wrap_and_unwrap_with_other_namespace_keyref() {
    let p = provider();
    let (a, b) = (scope(1), scope(2));
    let (mut sa, mut sb) = (open(&p, a), open(&p, b));
    let ka = kek_ref(a, KeyPurpose::MetadataValue, 1);
    let kb = kek_ref(b, KeyPurpose::MetadataValue, 1);
    generate(&mut sa, ka);
    generate(&mut sb, kb);
    let caller = SecretArena::new(4096, 32).unwrap();
    let plain = secret(&caller, 0x3C);
    let blob_b = wrap(&mut sb, kb, ctx(&kb, 1), &plain);
    // DENY: B's KeyRef (and B's context) executed on A's session, for wrap and unwrap.
    let r = sa.execute(ProviderOperation::Wrap {
        wrapping: kb,
        ctx: ctx(&kb, 1),
        secret: &plain,
    });
    assert_eq!(err(r), CustodyError::NamespaceMismatch);
    let r = sa.execute(ProviderOperation::Unwrap {
        wrapping: kb,
        ctx: ctx(&kb, 1),
        blob: blob_b.clone(),
    });
    assert_eq!(err(r), CustodyError::NamespaceMismatch);
    // DENY: A's KeyRef with B's context.
    let r = sa.execute(ProviderOperation::Unwrap {
        wrapping: ka,
        ctx: ctx(&kb, 1),
        blob: blob_b.clone(),
    });
    assert_eq!(err(r), CustodyError::NamespaceMismatch);
    // DENY: the same key ID and version exist in both namespaces, but A's KEK and context never open B's blob.
    let r = sa.execute(ProviderOperation::Unwrap {
        wrapping: ka,
        ctx: ctx(&ka, 1),
        blob: blob_b.clone(),
    });
    assert_eq!(err(r), CustodyError::UnwrapFailed);
    // ALLOW: B's own session opens it.
    let r = sb.execute(ProviderOperation::Unwrap {
        wrapping: kb,
        ctx: ctx(&kb, 1),
        blob: blob_b,
    });
    assert!(matches!(r, Ok(ProviderResult::Unwrapped { .. })));
}

#[test]
fn ct_kms_17_deny_wrong_purpose() {
    let p = provider();
    let a = scope(1);
    let mut sa = open(&p, a);
    let k = kek_ref(a, KeyPurpose::MetadataValue, 1);
    generate(&mut sa, k);
    let caller = SecretArena::new(4096, 32).unwrap();
    let plain = secret(&caller, 0x11);
    // DENY: the held KEK's key ID and version, presented with another purpose (and a context that binds it).
    let wrong = kek_ref(a, KeyPurpose::BackupWrap, 1);
    let r = sa.execute(ProviderOperation::Wrap {
        wrapping: wrong,
        ctx: ctx(&wrong, 1),
        secret: &plain,
    });
    assert_eq!(err(r), CustodyError::DomainMismatch);
    // DENY: the right KeyRef with a context of another purpose.
    let r = sa.execute(ProviderOperation::Wrap {
        wrapping: k,
        ctx: ctx(&wrong, 1),
        secret: &plain,
    });
    assert_eq!(err(r), CustodyError::ContextMismatch);
    // DENY: a purpose needing a security domain, same key ID: a different domain too.
    let wrong_sd = kek_ref(a, KeyPurpose::ObjectRecord, 1);
    let r = sa.execute(ProviderOperation::Unwrap {
        wrapping: wrong_sd,
        ctx: ctx(&wrong_sd, 1),
        blob: vec![0; 40],
    });
    assert_eq!(err(r), CustodyError::DomainMismatch);
    // DENY: a key ID the session never generated.
    let unknown = kek_ref(a, KeyPurpose::MetadataValue, 9);
    let r = sa.execute(ProviderOperation::Wrap {
        wrapping: unknown,
        ctx: ctx(&unknown, 1),
        secret: &plain,
    });
    assert_eq!(err(r), CustodyError::KeyUnknown);
    // ALLOW: the held purpose.
    assert_eq!(wrap(&mut sa, k, ctx(&k, 1), &plain).len(), 40);
}

#[test]
fn ct_kms_17_deny_unwrap_under_other_context() {
    let p = provider();
    let a = scope(1);
    let mut sa = open(&p, a);
    let k = kek_ref(a, KeyPurpose::ObjectRecord, 1);
    generate(&mut sa, k);
    let caller = SecretArena::new(4096, 32).unwrap();
    let plain = secret(&caller, 0x5E);
    let blob = wrap(&mut sa, k, ctx(&k, 1), &plain);
    // DENY: the context binds another working key ID; the KWP tag does not authenticate.
    let r = sa.execute(ProviderOperation::Unwrap {
        wrapping: k,
        ctx: ctx(&k, 2),
        blob: blob.clone(),
    });
    assert_eq!(err(r), CustodyError::UnwrapFailed);
    // DENY: another working version.
    let mut c = ctx(&k, 1);
    c.working_version = 2;
    let r = sa.execute(ProviderOperation::Unwrap {
        wrapping: k,
        ctx: c,
        blob: blob.clone(),
    });
    assert_eq!(err(r), CustodyError::UnwrapFailed);
    // DENY: a tampered blob.
    let mut t = blob.clone();
    t[5] ^= 1;
    let r = sa.execute(ProviderOperation::Unwrap {
        wrapping: k,
        ctx: ctx(&k, 1),
        blob: t,
    });
    assert_eq!(err(r), CustodyError::UnwrapFailed);
    // ALLOW: the wrapping context.
    let r = sa.execute(ProviderOperation::Unwrap {
        wrapping: k,
        ctx: ctx(&k, 1),
        blob,
    });
    assert!(matches!(r, Ok(ProviderResult::Unwrapped { .. })));
}

#[test]
fn ct_kms_17_deny_secret_that_is_not_32_bytes() {
    let p = provider();
    let a = scope(1);
    let mut sa = open(&p, a);
    let k = kek_ref(a, KeyPurpose::MetadataValue, 1);
    generate(&mut sa, k);
    let wide = SecretArena::new(4096, 64).unwrap();
    let s64 = secret(&wide, 0x22);
    let r = sa.execute(ProviderOperation::Wrap {
        wrapping: k,
        ctx: ctx(&k, 1),
        secret: &s64,
    });
    assert_eq!(err(r), CustodyError::BadSecretLength);
}
