//! S4.21 `internal.auz.evaluate`: `read_namespace_authz` over the in-memory double, with the profile tests' fixtures
//! (this module is their child). nv-stx5's SEAM-03 ruling of 14 November 2026: one deny and one allow per rule.
//!
//! - ALLOW: the subject's own Active rows, NsPolicy stripe 0 and its `0x04` (tenant or system home), one read.
//! - DENY: another principal's row and the subject's Revoked row never leave the broker; another namespace's rows are
//!   not read; a namespace at the scan bound is `MD_BOUND_EXCEEDED` (never truncated); any other purpose is refused
//!   before a read.

use super::*;
use crate::namespace_authz::read_namespace_authz;
use nv_stx_auth::catalogue::{ROLE_NAMESPACE_ADMIN, ROLE_NAMESPACE_KEY_ADMIN};
use nv_stx_metadata::authority::{MAX_SCAN_READ, PolicyStripeKey, StripeScope};
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_metadata::records::role_binding::{RoleBindingState, binding_subject::Subject};
use nv_stx_types::principal::PrincipalHome;

const A: u8 = 2;
const B: u8 = 3;
const SUBJECT: [u8; 16] = [0xA1; 16];

fn authz_scope(ns: u8, subject: [u8; 16]) -> MetadataScope {
    MetadataScope::for_test_namespace_authz_read(
        TenantId::from_bytes(TENANT).unwrap(),
        NamespaceId::from_bytes([ns; 16]).unwrap(),
        PrincipalId::from_bytes(subject).unwrap(),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
    )
}

/// Stores NsPolicy stripe 0 of namespace `ns` at `generation`, as CP-019 stores a namespace row.
fn plant_stripe0(mem: &Mem, ns: u8, generation: u64) {
    type R = PolicyStripe;
    let key = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    }
    .encode(&grant_scope(ns))
    .unwrap();
    let mut body = Vec::new();
    Record::encode_body(
        &PolicyStripe {
            policy_generation: generation,
        },
        &mut body,
    )
    .unwrap();
    let header = ValueHeader {
        domain: <R as Record>::DOMAIN,
        family: <R as Record>::FAMILY,
        protection: ValueProtection::None,
        schema_id: <R as Record>::SCHEMA_ID,
        schema_version: <R as Record>::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: TENANT,
        owner_namespace: [ns; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    let bytes = encode_value(&kh, &header, &body).unwrap();
    crate::authority::decode_record::<R>(&key, &bytes).unwrap();
    mem.insert_value(key, bytes);
}

fn subject_binding(
    id: u8,
    role: [u8; 16],
    on: u8,
) -> nv_stx_metadata::records::role_binding::NamespaceRoleBinding {
    binding(id, Subject::PrincipalId(SUBJECT.to_vec()), role, on)
}

#[test]
fn s421_the_subjects_active_rows_stripe_and_principal_are_read_and_nobody_elses() {
    let mem = owned();
    principal_row(&mem, Some(TENANT), SUBJECT, PRINCIPAL_ACTIVE, GEN);
    plant_stripe0(&mem, A, 7);
    plant_binding(&mem, A, &subject_binding(0x11, ROLE_NAMESPACE_ADMIN, A));
    // DENY: another principal's row, and the subject's Revoked row
    plant_binding(
        &mem,
        A,
        &binding(
            0x12,
            Subject::PrincipalId(OTHER.to_vec()),
            ROLE_NAMESPACE_ADMIN,
            A,
        ),
    );
    let mut revoked = subject_binding(0x13, ROLE_NAMESPACE_KEY_ADMIN, A);
    revoked.state = RoleBindingState::Revoked as i32;
    plant_binding(&mem, A, &revoked);
    // DENY: the subject's row in another namespace is not this namespace's
    plant_binding(&mem, B, &subject_binding(0x14, ROLE_NAMESPACE_ADMIN, B));
    let before = mem.snapshot();
    let f = block_on(read_namespace_authz(&mem, &authz_scope(A, SUBJECT))).unwrap();
    assert_eq!(f.policy_generation, Some(7));
    let (p, home) = f.principal.unwrap();
    assert_eq!(
        home,
        PrincipalHome::Tenant(TenantId::from_bytes(TENANT).unwrap())
    );
    assert_eq!(p.principal_id, SUBJECT.to_vec());
    assert_eq!(f.bindings.len(), 1);
    assert_eq!(f.bindings[0].binding_id, vec![0x11; 16]);
    // read only: nothing written
    assert_eq!(mem.snapshot(), before);
    // PRESERVE: the other principal reads its own row and never the subject's
    principal_row(&mem, Some(TENANT), OTHER, PRINCIPAL_ACTIVE, GEN);
    let f = block_on(read_namespace_authz(&mem, &authz_scope(A, OTHER))).unwrap();
    assert_eq!(f.bindings.len(), 1);
    assert_eq!(f.bindings[0].binding_id, vec![0x12; 16]);
}

#[test]
fn s421_a_system_home_subject_is_found_under_the_system_home_and_an_absent_one_is_none() {
    let mem = owned();
    principal_row(&mem, None, SUBJECT, PRINCIPAL_ACTIVE, GEN);
    plant_stripe0(&mem, A, 2);
    let f = block_on(read_namespace_authz(&mem, &authz_scope(A, SUBJECT))).unwrap();
    assert_eq!(
        f.principal.as_ref().map(|(_, h)| *h),
        Some(PrincipalHome::System)
    );
    assert!(f.bindings.is_empty());
    // an unknown subject and an unknown namespace: absent, never an error, never a default
    let f = block_on(read_namespace_authz(&mem, &authz_scope(B, [0xA9; 16]))).unwrap();
    assert!(f.principal.is_none() && f.policy_generation.is_none() && f.bindings.is_empty());
}

#[test]
fn s421_a_namespace_at_the_scan_bound_is_refused_never_truncated() {
    let mem = owned();
    principal_row(&mem, Some(TENANT), SUBJECT, PRINCIPAL_ACTIVE, GEN);
    plant_stripe0(&mem, A, 2);
    plant_binding(&mem, A, &subject_binding(0x11, ROLE_NAMESPACE_ADMIN, A));
    for i in 0..u8::try_from(MAX_SCAN_READ - 2).unwrap() {
        let mut b = binding(
            0,
            Subject::PrincipalId(OTHER.to_vec()),
            ROLE_NAMESPACE_ADMIN,
            A,
        );
        b.binding_id = [[0xC0; 15].as_slice(), &[i]].concat();
        plant_binding(&mem, A, &b);
    }
    // PRESERVE: 255 rows read whole
    let f = block_on(read_namespace_authz(&mem, &authz_scope(A, SUBJECT))).unwrap();
    assert_eq!(f.bindings.len(), 1);
    // DENY: the 256th row reaches the bound
    let mut b = binding(
        0,
        Subject::PrincipalId(OTHER.to_vec()),
        ROLE_NAMESPACE_ADMIN,
        A,
    );
    b.binding_id = [[0xC1; 15].as_slice(), &[0]].concat();
    plant_binding(&mem, A, &b);
    assert_eq!(
        code(block_on(read_namespace_authz(
            &mem,
            &authz_scope(A, SUBJECT)
        ))),
        nv_stx_errors::md::MD_BOUND_EXCEEDED
    );
}

/// nv-stx5's conditions 1 and 3 (owner conditions on PR/auz-evaluate). ALLOW: the stripe-0 get and the `0x43` range
/// read come from one transaction at one start timestamp: with the double's unlocked reads frozen at a snapshot, a stripe
/// bump and a new binding committed after it are seen by neither read. The generation answered is the stripe's value at
/// that snapshot, and the next read (a new transaction) sees the bumped value: nothing is cached across reads.
#[test]
fn s421_c1_c3_the_stripe_and_the_bindings_are_read_at_one_snapshot_and_never_cached() {
    let mem = owned();
    principal_row(&mem, Some(TENANT), SUBJECT, PRINCIPAL_ACTIVE, GEN);
    plant_stripe0(&mem, A, 7);
    plant_binding(&mem, A, &subject_binding(0x11, ROLE_NAMESPACE_ADMIN, A));
    mem.freeze();
    // committed after the evaluate transaction's start timestamp
    plant_stripe0(&mem, A, 8);
    plant_binding(&mem, A, &subject_binding(0x15, ROLE_NAMESPACE_KEY_ADMIN, A));
    let begins = mem.begins();
    let f = block_on(read_namespace_authz(&mem, &authz_scope(A, SUBJECT))).unwrap();
    assert_eq!(mem.begins(), begins + 1, "one transaction");
    assert_eq!(f.policy_generation, Some(7));
    assert_eq!(f.bindings.len(), 1);
    assert_eq!(f.bindings[0].binding_id, vec![0x11; 16]);
    mem.thaw();
    // condition 3: the next read is a new snapshot; the generation is the stripe's, read again, never kept
    let f = block_on(read_namespace_authz(&mem, &authz_scope(A, SUBJECT))).unwrap();
    assert_eq!(f.policy_generation, Some(8));
    assert_eq!(f.bindings.len(), 2);
}

/// nv-stx5's condition 4: a stripe row that fails its read is the read's error, never absent and never generation 0
/// (quorum loss through the whole evaluate path: storage's `s421_quorum_loss_is_unavailable_with_its_own_code`).
#[test]
fn s421_c4_a_stripe_that_does_not_decode_fails_the_read_never_absent() {
    let mem = owned();
    principal_row(&mem, Some(TENANT), SUBJECT, PRINCIPAL_ACTIVE, GEN);
    plant_stripe0(&mem, A, 7);
    // a stored stripe that does not decode fails the read; it never reads as absent or as generation 0
    let key = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    }
    .encode(&grant_scope(A))
    .unwrap();
    mem.insert_value(key, vec![0xFF; 3]);
    assert!(block_on(read_namespace_authz(&mem, &authz_scope(A, SUBJECT))).is_err());
}

#[test]
fn s421_any_other_purpose_is_refused_before_a_read() {
    let mem = owned();
    assert_eq!(
        code(block_on(read_namespace_authz(&mem, &grant_scope(A)))),
        nv_stx_errors::md::MD_SCOPE_VIOLATION
    );
}
