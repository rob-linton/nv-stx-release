//! SEAM-24 §3.3 kind-4 restore handle (S4.18 T4-3c; security-relevant: SEAM-02 INV-DM-19).
//! ALLOW: a round trip returns the sealed restore_id, plan_digest and stage_generation; a handle sealed under a key the
//! ring has since moved to VerifyOnly still opens. DENY, each the one `BAK_RESTORE_HANDLE_INVALID`: a tampered tag, a
//! kind-3 (lock token) envelope under the same key, an expired handle, no trusted time, another cluster's handle, an
//! unknown key_id, another namespace's scope. Seal refuses a ring with no Active member.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use nv_stx_locks::time::TimeEvidenceId;
use nv_stx_types::generation::TimePolicyGeneration;
use nv_stx_types::id::{NamespaceId, NodeId, RestoreId, TenantId};

use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Active,
    VerifyOnly,
    Retired,
}

/// A test ring that answers by the SEAM-13 §3.19 state rule the trait documents.
struct Ring {
    members: BTreeMap<u32, ([u8; 32], State)>,
    /// What `active_key_id` reports (a lying ring may name a non-Active member).
    active: Option<u32>,
}

impl Ring {
    fn one_active(key_id: u32) -> Self {
        let mut members = BTreeMap::new();
        members.insert(key_id, ([0x5A; 32], State::Active));
        Self {
            members,
            active: Some(key_id),
        }
    }
}

impl HandleKeyRing for Ring {
    fn active_key_id(&self) -> Option<u32> {
        self.active
    }

    fn root_key(&self, key_id: u32, key_use: KeyUse) -> Option<&[u8; 32]> {
        let (k, st) = self.members.get(&key_id)?;
        match (st, key_use) {
            (State::Active, _) | (State::VerifyOnly, KeyUse::Open) => Some(k),
            _ => None,
        }
    }
}

const EXPIRES: u64 = 2_000_000;

fn cluster(b: u8) -> ClusterId {
    ClusterId::from_bytes([b; 16]).unwrap()
}

fn scope(ns: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([ns; 16]).unwrap(),
    }
}

fn here() -> HandleScope {
    HandleScope {
        cluster: cluster(0xC1),
        scope: scope(0x21),
    }
}

fn fence() -> StageFence {
    StageFence {
        restore: RestoreId::from_bytes([0xD1; 16]).unwrap(),
        plan_digest: [0xAB; 32],
        generation: NonZeroU64::new(3).unwrap(),
    }
}

/// Qualified time `[lower, upper]`.
fn at(lower: i64, upper: i64) -> QualifiedNow {
    QualifiedNow::new(
        UnixMillis::from_millis(lower),
        UnixMillis::from_millis(upper),
        TimePolicyGeneration::new(1).unwrap(),
        TimeEvidenceId::new(1).unwrap(),
        NodeId::from_bytes([7; 16]).unwrap(),
    )
    .unwrap()
}

fn now() -> QualifiedNow {
    at(1_000_000, 1_000_040)
}

fn sealed(ring: &Ring) -> Vec<u8> {
    seal(ring, &here(), &fence(), NonZeroU64::new(EXPIRES).unwrap()).unwrap()
}

fn open_here(ring: &Ring, bytes: &[u8]) -> Result<StageFence, RestoreHandleInvalid> {
    open(ring, bytes, &here(), Some(&now()))
}

#[test]
fn t43c_allow_round_trip_returns_the_sealed_fence() {
    let ring = Ring::one_active(7);
    let h = sealed(&ring);
    assert_eq!(h.len(), RESTORE_HANDLE_LEN);
    assert_eq!(RESTORE_HANDLE_LEN, 177);
    let got = open_here(&ring, &h).unwrap();
    assert_eq!(got.restore, fence().restore);
    assert_eq!(got.plan_digest, fence().plan_digest);
    assert_eq!(got.generation, fence().generation);
    // the envelope is the SEAM-02 one: kind 4, cluster authority, the namespace scope, no bucket, the ring key_id,
    // scope_generation = stage_generation, and the payload is not in the clear
    let s = token::split(&h).unwrap();
    assert_eq!(s.header.kind, TokenKind::RestoreHandle);
    assert_eq!(s.header.authority, AuthorityScope::Cluster(cluster(0xC1)));
    assert_eq!(s.header.scope, scope(0x21));
    assert_eq!(s.header.bucket, None);
    assert_eq!(s.header.sealing_key_id, 7);
    assert_eq!(s.header.scope_generation, 3);
    assert_eq!(s.header.expires_at_ms.get(), EXPIRES);
    assert_ne!(s.ciphertext, &fence().handle_payload()[..]);
    // a fresh random nonce per handle
    assert_ne!(sealed(&ring), h);
}

#[test]
fn t43c_allow_handle_under_a_now_verify_only_key_still_opens() {
    let mut ring = Ring::one_active(7);
    let h = sealed(&ring);
    // rotation: key 7 becomes VerifyOnly, key 8 is the new Active
    ring.members.insert(7, ([0x5A; 32], State::VerifyOnly));
    ring.members.insert(8, ([0x6B; 32], State::Active));
    ring.active = Some(8);
    assert_eq!(open_here(&ring, &h).unwrap(), fence());
    // new handles are sealed under key 8, and both open
    let h8 = sealed(&ring);
    assert_eq!(token::split(&h8).unwrap().header.sealing_key_id, 8);
    assert_eq!(open_here(&ring, &h8).unwrap(), fence());
}

#[test]
fn t43c_deny_tampered_tag() {
    let ring = Ring::one_active(7);
    let mut h = sealed(&ring);
    let last = h.len() - 1;
    h[last] ^= 0x01;
    assert_eq!(open_here(&ring, &h), Err(RestoreHandleInvalid));
    // a flipped ciphertext byte and a flipped header byte (the AAD) are refused the same way
    let mut c = sealed(&ring);
    c[HEADER_LEN] ^= 0x80;
    assert_eq!(open_here(&ring, &c), Err(RestoreHandleInvalid));
    let mut a = sealed(&ring);
    a[69 + 7] ^= 0x01; // scope_generation's low byte
    assert_eq!(open_here(&ring, &a), Err(RestoreHandleInvalid));
}

#[test]
fn t43c_deny_kind_3_lock_token_presented_as_a_restore_handle() {
    let ring = Ring::one_active(7);
    // a kind-3 envelope with the same scope, payload and key: only the kind differs, and the tag verifies
    let header = TokenHeader {
        kind: TokenKind::WriterLock,
        authority: AuthorityScope::Cluster(cluster(0xC1)),
        scope: scope(0x21),
        bucket: None,
        scope_generation: 3,
        expires_at_ms: NonZeroU64::new(EXPIRES).unwrap(),
        sealing_key_id: 7,
    };
    let key = handle_key(&[0x5A; 32], &cluster(0xC1)).unwrap();
    let lock = seal_envelope(&header, &fence().handle_payload(), &key, [9; NONCE_LEN]).unwrap();
    assert_eq!(lock.len(), RESTORE_HANDLE_LEN);
    assert_eq!(open_here(&ring, &lock), Err(RestoreHandleInvalid));
    // the same bytes with kind 4 do open, so the refusal above is the kind's
    let ok = seal_envelope(
        &TokenHeader {
            kind: TokenKind::RestoreHandle,
            ..header
        },
        &fence().handle_payload(),
        &key,
        [9; NONCE_LEN],
    )
    .unwrap();
    assert_eq!(open_here(&ring, &ok), Ok(fence()));
    // a SEAM-06 lock token's own length (210 bytes) is refused before any parse
    assert_eq!(open_here(&ring, &[0u8; 210]), Err(RestoreHandleInvalid));
}

#[test]
fn t43c_deny_expired_handle() {
    let ring = Ring::one_active(7);
    let h = sealed(&ring);
    let e = i64::try_from(EXPIRES).unwrap();
    // certainly past, exactly at, and possibly at (upper bound reaches expiry) are all refused
    for t in [at(e + 1, e + 5), at(e, e), at(e - 10, e)] {
        assert_eq!(
            open(&ring, &h, &here(), Some(&t)),
            Err(RestoreHandleInvalid)
        );
    }
    // one millisecond before, with the upper bound still short of expiry, opens
    assert_eq!(
        open(&ring, &h, &here(), Some(&at(e - 10, e - 1))),
        Ok(fence())
    );
}

#[test]
fn t43c_deny_expiry_inside_the_uncertainty_window() {
    // The SEAM-13 owner's ruling (23 Nov 2026): lower < expires_at < upper is refused, the handle may have expired; the
    // lock token's lower-bound rule (INV-LK-35) would still accept it
    let ring = Ring::one_active(7);
    let h = sealed(&ring);
    let e = i64::try_from(EXPIRES).unwrap();
    for t in [at(e - 10, e + 5), at(e - 1, e + 1), at(e - 1000, e + 1000)] {
        assert_eq!(
            open(&ring, &h, &here(), Some(&t)),
            Err(RestoreHandleInvalid)
        );
    }
}

#[test]
fn t43c_deny_untrusted_time() {
    let ring = Ring::one_active(7);
    let h = sealed(&ring);
    assert_eq!(open(&ring, &h, &here(), None), Err(RestoreHandleInvalid));
}

#[test]
fn t43c_deny_another_clusters_handle() {
    let ring = Ring::one_active(7);
    // sealed by cluster C2 with the same ring root and namespace
    let other = HandleScope {
        cluster: cluster(0xC2),
        ..here()
    };
    let h = seal(&ring, &other, &fence(), NonZeroU64::new(EXPIRES).unwrap()).unwrap();
    assert_eq!(open_here(&ring, &h), Err(RestoreHandleInvalid));
    // rewriting the header's authority_id to this cluster does not help: the key is cluster-bound and the header is AAD
    let mut forged = h.clone();
    forged[5..21].copy_from_slice(&[0xC1; 16]);
    assert_eq!(open_here(&ring, &forged), Err(RestoreHandleInvalid));
    // the C2 handle opens only for C2
    assert_eq!(open(&ring, &h, &other, Some(&now())), Ok(fence()));
}

#[test]
fn t43c_deny_unknown_key_id() {
    let ring = Ring::one_active(7);
    let h = sealed(&ring);
    // a ring that no longer holds key 7
    let mut gone = Ring::one_active(8);
    gone.members.insert(8, ([0x5A; 32], State::Active));
    assert_eq!(open_here(&gone, &h), Err(RestoreHandleInvalid));
    // a ring where key 7 is Retired
    let mut retired = Ring::one_active(8);
    retired.members.insert(7, ([0x5A; 32], State::Retired));
    assert_eq!(open_here(&retired, &h), Err(RestoreHandleInvalid));
}

#[test]
fn t43c_deny_another_namespaces_scope() {
    let ring = Ring::one_active(7);
    let h = sealed(&ring);
    let other_ns = HandleScope {
        scope: scope(0x22),
        ..here()
    };
    assert_eq!(
        open(&ring, &h, &other_ns, Some(&now())),
        Err(RestoreHandleInvalid)
    );
    let other_tenant = HandleScope {
        scope: NamespaceScope {
            tenant: TenantId::from_bytes([0x12; 16]).unwrap(),
            namespace: scope(0x21).namespace,
        },
        ..here()
    };
    assert_eq!(
        open(&ring, &h, &other_tenant, Some(&now())),
        Err(RestoreHandleInvalid)
    );
}

#[test]
fn t43c_seal_refuses_a_verify_only_ring() {
    let mut members = BTreeMap::new();
    members.insert(7, ([0x5A; 32], State::VerifyOnly));
    // a ring with no Active member
    let none = Ring {
        members: members.clone(),
        active: None,
    };
    let r = seal(&none, &here(), &fence(), NonZeroU64::new(EXPIRES).unwrap());
    assert_eq!(r.unwrap_err().code(), err::ERR_INTERNAL);
    // a ring that names its VerifyOnly member as the one to seal with is refused too
    let lying = Ring {
        members,
        active: Some(7),
    };
    let r = seal(&lying, &here(), &fence(), NonZeroU64::new(EXPIRES).unwrap());
    assert_eq!(r.unwrap_err().reason(), "active key does not seal");
}

#[test]
fn t43c_seal_refuses_an_expiry_a_verifier_cannot_compare() {
    let ring = Ring::one_active(7);
    let r = seal(&ring, &here(), &fence(), NonZeroU64::new(u64::MAX).unwrap());
    assert!(r.is_err());
}

#[test]
fn t43c_refusal_is_the_registered_code() {
    assert_eq!(RestoreHandleInvalid.code(), bak::BAK_RESTORE_HANDLE_INVALID);
    let e = nv_stx_errors::registry::lookup(bak::BAK_RESTORE_HANDLE_INVALID).unwrap();
    assert_eq!(e.kind(), nv_stx_errors::ErrorKind::InvalidArgument);
    assert_eq!(e.retry(), nv_stx_errors::RetryClass::No);
}

#[test]
fn t43c_key_label_is_its_own() {
    assert_eq!(
        RESTORE_HANDLE_KEY_LABEL,
        b"nv-stx/SEAM-24/restore-handle/v1"
    );
    assert_ne!(RESTORE_HANDLE_KEY_LABEL, b"list-token");
    assert_ne!(RESTORE_HANDLE_KEY_LABEL, b"nv-stx/SEAM-06/lock-token/v1");
}
