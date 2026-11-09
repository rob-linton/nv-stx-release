//! CT-MD-65 (unit half, adapter answers): the SEAM-03 §3.16 `CredentialAnswer` and `CandidateHolder` as written.
//! The signing key is never logged (redacted `Debug`, DENY) but still usable (`expose()` returns the real bytes,
//! PRESERVE), and it is wiped on zeroize. The restriction bounds are accepted at 64 and refused at 65. An answer for
//! another namespace than the endpoint's is refused. The bounds are written out by hand from §3.16.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use core::num::NonZeroU64;
use nv_stx_metadata::lb_adapter::wire::encode_credential_answer;
use nv_stx_metadata::lb_adapter::{
    CANDIDATES_MAX, CandidateHolder, CredentialAnswer, MembershipFact, SigningKey,
};
use nv_stx_types::CredentialRef;
use nv_stx_types::InstanceRef;
use nv_stx_types::generation::{CredentialGeneration, InstanceGeneration};
use nv_stx_types::id::{BucketId, CredentialId, InstanceId, NamespaceId, PrincipalId, TenantId};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A key whose bytes are easy to spot in any rendering: 0xA5 repeated, i.e. "a5a5..." in hex and "165" in decimal.
const KEY: [u8; 32] = [0xA5; 32];

fn answer(buckets: usize, actions: usize, ns: [u8; 16]) -> CredentialAnswer {
    CredentialAnswer {
        k_signing: SigningKey::new(KEY),
        credential: CredentialRef {
            id: CredentialId::from_bytes([0x18; 16]).unwrap(),
            generation: CredentialGeneration::new(4).unwrap(),
        },
        principal: PrincipalId::from_bytes([0x0F; 16]).unwrap(),
        namespace_id: NamespaceId::from_bytes(ns).unwrap(),
        restriction: Some((
            (0..buckets)
                .map(|i| BucketId::from_bytes([u8::try_from(i % 250).unwrap() + 1; 16]).unwrap())
                .collect(),
            (0..actions).map(|i| format!("s3:GetObject{i}")).collect(),
        )),
        not_after_ms: 1_793_491_200_000,
        principal_kind: PrincipalKind::LocalUser,
        principal_home: PrincipalHome::Tenant(TenantId::from_bytes([0x11; 16]).unwrap()),
        membership: MembershipFact::Active,
        principal_mirror_generation: NonZeroU64::new(7).unwrap(),
    }
}

/// (0.32) The largest valid answer, the figure SEAM-08 §3.28 states against `MAX_CREDENTIAL_ANSWER` (16,384): 64 bucket
/// IDs, 64 action texts of 128 bytes, a `not_after_ms` of 10 varint bytes, a tenant home, the three facts and a
/// `principal_mirror_generation` of `u64::MAX` (10 varint bytes). 9,683 bytes, the same figure
/// `tools/fixture-ref/md_lb_adapter.py`'s hand-laid wire gives (9,646 before the facts, + 4 + 20 + 2 + 11). A shorter
/// home, a smaller not-after or a smaller generation only makes it smaller.
#[test]
fn ct_md_65_the_largest_credential_answer_is_9683_bytes() {
    let mut a = answer(64, 0, [0x22; 16]);
    a.restriction = a
        .restriction
        .map(|(b, _)| (b, (0..64).map(|_| "a".repeat(128)).collect()));
    a.not_after_ms = u64::MAX;
    a.membership = MembershipFact::Inactive;
    a.principal_mirror_generation = NonZeroU64::MAX;
    let bytes = encode_credential_answer(&a).unwrap();
    assert_eq!(bytes.len(), 9_683);
    // the System home is 16 bytes shorter, so never the maximum
    a.principal_home = PrincipalHome::System;
    assert_eq!(encode_credential_answer(&a).unwrap().len(), 9_667);
}

#[test]
fn ct_md_65_signing_key_is_never_rendered_but_still_usable() {
    let a = answer(1, 1, [0x22; 16]);
    let shown = format!("{a:?}");
    // DENY: no rendering of the key bytes, in hex (either case) or as Rust's decimal array form
    for needle in ["a5a5", "A5A5", "165, 165"] {
        assert!(!shown.contains(needle), "key leaked via Debug: {shown}");
    }
    assert!(shown.contains("SigningKey(<redacted>)"), "{shown}");
    // the rest of the answer still renders (the redaction is targeted, not a blanket)
    assert!(shown.contains("not_after_ms"), "{shown}");
    // PRESERVE: the holder still gets the real key for the HMAC
    assert_eq!(a.k_signing.expose(), &KEY);
}

#[test]
fn ct_md_65_signing_key_is_wiped_on_zeroize_and_drop() {
    fn zeroize_on_drop<T: ZeroizeOnDrop>(_: &T) {}
    let mut k = SigningKey::new(KEY);
    zeroize_on_drop(&k); // the type promises wipe-on-drop (its Drop calls zeroize)
    assert_eq!(k.expose(), &KEY, "positive control");
    k.zeroize();
    assert_eq!(k.expose(), &[0u8; 32]);
}

#[test]
fn ct_md_65_credential_answer_restriction_bounds() {
    // PRESERVE: no restriction, and the 64/64 limits
    let mut none = answer(0, 0, [0x22; 16]);
    none.restriction = None;
    assert!(none.check_shape().is_ok());
    assert!(answer(64, 64, [0x22; 16]).check_shape().is_ok());
    // DENY: one past either limit
    assert!(answer(65, 1, [0x22; 16]).check_shape().is_err());
    assert!(answer(1, 65, [0x22; 16]).check_shape().is_err());
}

#[test]
fn ct_md_65_credential_answer_namespace_must_be_the_endpoints() {
    let endpoint_ns = NamespaceId::from_bytes([0x22; 16]).unwrap();
    // PRESERVE: the endpoint's own namespace
    assert!(
        answer(1, 1, [0x22; 16])
            .check_namespace(&endpoint_ns)
            .is_ok()
    );
    // DENY: any other namespace
    let r = answer(1, 1, [0x23; 16]).check_namespace(&endpoint_ns);
    assert!(r.is_err());
    assert!(!r.unwrap_err().is_evidence_rejection());
}

#[test]
fn ct_md_65_candidate_holder_from_an_instance_ref() {
    let worker = InstanceRef {
        id: InstanceId::from_bytes([0x2B; 16]).unwrap(),
        generation: InstanceGeneration::new(7).unwrap(),
    };
    let c = CandidateHolder {
        worker,
        local_encoded_bytes: 1 << 20,
    };
    assert_eq!(c.worker, worker);
    assert_eq!(
        CANDIDATES_MAX, 4,
        "§3.16: at most 4 useful holders per page"
    );
}

/// WP-D2-05 slice 1 (SEAM-14, nv-stx7). DENY: a credential answer naming an extension job's principal kind (0x0006)
/// is refused at decode, so the lb never authorizes a request as an extension job: the kind holds no S3 credential.
/// ALLOW: the same answer with a local user's kind decodes.
#[test]
fn ct_md_65_an_extension_job_kind_in_a_credential_answer_is_refused() {
    use nv_stx_metadata::lb_adapter::wire::decode_credential_answer;
    let ns = NamespaceId::from_bytes([0x0E; 16]).unwrap();
    let ok = answer(1, 1, [0x0E; 16]);
    let bytes = encode_credential_answer(&ok).unwrap();
    assert_eq!(
        decode_credential_answer(&bytes, &ns)
            .unwrap()
            .principal_kind,
        PrincipalKind::LocalUser
    );
    let mut job = answer(1, 1, [0x0E; 16]);
    job.principal_kind = PrincipalKind::ExtensionJob;
    let bytes = encode_credential_answer(&job).unwrap();
    assert!(decode_credential_answer(&bytes, &ns).is_err());
}
