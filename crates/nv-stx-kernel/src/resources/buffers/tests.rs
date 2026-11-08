//! The host buffer broker's tests through the kernel's public path (WP-D0-13 S1.2; nv-stx's list of 2 Nov 2026). Each
//! refusal is paired with an acceptance on the same pool. Request contexts come from the kernel's own minting path
//! (`authority::mint_request_context`), as every real grant's does.
//!
//! The broker is the kernel crate nv-stx-kernel-buffers, re-exported here (SEAM-01 0.69). Tests that read its private
//! state moved with it and take their leases through its private `grant_scope`. Each of them that went through `grant`
//! has a public-API twin here ("twin of …"), so the real grant path, from a kernel-minted context, is still exercised
//! end to end. Where a moved test reads a freed slot through the ledger, its twin reads the next owner's `spare`
//! region, the bytes that owner would get.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::authority::{
    AuthenticatedNamespaceAuthority, LocalService, RequestParts, mint_request_context,
};
use nv_stx_alloc_count::{CountingAlloc, count};
use nv_stx_errors::Deadline;
use nv_stx_transport::class::NarrowError;
use nv_stx_transport::error::TransportError;
use nv_stx_types::context::{
    AccessClass, AdmissionRef, OperationCode, RequestContext, StorageFormatVersion,
};
use nv_stx_types::generation::{
    AdmissionGeneration, CredentialGeneration, ExecutionGeneration, NamespaceEpoch,
    PolicyGeneration, ProfileVersion,
};
use nv_stx_types::id::{
    AdmissionId, ClusterId, CredentialId, NamespaceId, NamespaceProfileId, NodeId, PrincipalId,
    RequestId, TenantId,
};
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use nv_stx_types::profile::{NamespaceProfileRef, TrustClass};
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};
use std::sync::Arc;
use std::time::{Duration, Instant};

// The kernel's unit-test binary counts allocations only inside `count`, per thread; every other test is unaffected.
#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

fn ns(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

fn local() -> LocalService {
    let issuer = ServiceInstanceRef {
        node: NodeId::from_bytes([8; 16]).unwrap(),
        role: ServiceRole::Storage,
    };
    LocalService {
        issuer,
        admission: AdmissionRef {
            admission: AdmissionId::from_bytes([10; 16]).unwrap(),
            generation: AdmissionGeneration::new(1).unwrap(),
            service: issuer,
        },
    }
}

/// A kernel-minted request context for namespace `n`, request `r`.
fn ctx(n: u8, r: u8) -> Arc<RequestContext> {
    let auth = AuthenticatedNamespaceAuthority::for_test(
        ns(n),
        None,
        PrincipalContext {
            principal: PrincipalId::from_bytes([6; 16]).unwrap(),
            kind: PrincipalKind::LocalUser,
            home: PrincipalHome::Tenant(TenantId::from_bytes([1; 16]).unwrap()),
            credential: CredentialRef {
                id: CredentialId::from_bytes([7; 16]).unwrap(),
                generation: CredentialGeneration::new(1).unwrap(),
            },
            authority: AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
        },
        NamespaceProfileRef {
            profile_id: NamespaceProfileId::from_bytes([9; 16]).unwrap(),
            profile_version: ProfileVersion::new(3).unwrap(),
            trust_class: TrustClass::TrustedInfrastructure,
        },
        PolicyGeneration::new(4).unwrap(),
        StorageFormatVersion(1),
        NamespaceEpoch::new(1).unwrap(),
    );
    let parts = RequestParts {
        request_id: RequestId::from_bytes([r; 16]).unwrap(),
        target_scope: ns(n),
        operation: OperationCode(1),
        access: AccessClass::Write,
        bucket: None,
        object: None,
        authorized_range: None,
        writer: None,
        placement: None,
        deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
    };
    mint_request_context(&auth, &local(), parts).unwrap()
}

fn exec() -> ExecutionGeneration {
    ExecutionGeneration::new(1).unwrap()
}

fn pool(slots: u32, slot_bytes: u64) -> HostPool {
    HostPool::new(PoolConfig {
        slots,
        slot_bytes,
        align: 64,
    })
    .unwrap()
}

/// The bytes the next owner of a one-slot pool `p` would get: a fresh grant's whole `spare` region, read and
/// released. The public stand-in for the broker crate's `free_window`.
fn next_owner_window(p: &HostPool, slot_bytes: u64) -> Vec<u8> {
    let mut l = p.grant(&ctx(9, 99), exec()).unwrap();
    let bytes = l.spare(slot_bytes).unwrap().to_vec();
    l.release();
    bytes
}

/// Twin of Test 1 (reuse isolation). DENY: namespace B, granted the slot namespace A wrote and released, sees exactly
/// its own `len`, and none of A's bytes in the rest of its window. PRESERVE: B reads back exactly what it wrote.
#[test]
fn twin_reuse_isolation_b_never_sees_a_and_reads_back_its_own_bytes() {
    let p = pool(1, 4096);
    let mut a = p.grant(&ctx(1, 1), exec()).unwrap();
    a.write(&[0xA5; 1000]).unwrap();
    assert_eq!(a.view(), &[0xA5; 1000][..]);
    let slot = a.index();
    a.release();
    let mut b = p.grant(&ctx(2, 2), exec()).unwrap();
    assert_eq!(b.index(), slot, "the same slot is reused");
    assert_eq!(b.view(), &[] as &[u8], "a fresh grant shows nothing");
    b.write(b"namespace-B").unwrap();
    assert_eq!(b.view(), b"namespace-B");
    assert_eq!(b.buf().len(), 11);
    // the rest of the window holds no byte of A's (B wrote fewer bytes than A did)
    assert!(
        !b.spare(4096 - 11).unwrap().contains(&0xA5),
        "an A byte survived the clear"
    );
}

/// Twin of Test 2 (INV-TR-31), the half the public path can reach: every real grant of one slot carries a strictly
/// higher ownership generation than the last. (The refusal of a presented stale or skipped generation needs the private
/// `grant_scope`, and is tested in nv-stx-kernel-buffers.)
#[test]
fn twin_each_real_grant_of_a_slot_carries_the_next_generation() {
    let p = pool(1, 64);
    let c = ctx(1, 1);
    for want in 1..=3 {
        let l = p.grant(&c, exec()).unwrap();
        assert_eq!(l.buf().slot().owner_gen().get(), want);
        l.release();
    }
    assert_eq!(p.stats().stale_refused, 0);
}

/// Test 3. DENY: a write or a spare region beyond the slot is refused and the lease is unchanged. PRESERVE: exactly
/// the capacity is accepted.
#[test]
fn writes_beyond_the_slot_are_refused_and_exactly_the_capacity_fits() {
    let p = pool(1, 128);
    let mut l = p.grant(&ctx(1, 1), exec()).unwrap();
    l.write(&[1; 100]).unwrap();
    assert_eq!(
        l.write(&[2; 29]).err(),
        Some(TransportError::DescriptorInvalid)
    );
    assert_eq!(l.spare(29).err(), Some(TransportError::DescriptorInvalid));
    assert_eq!(l.view(), &[1; 100][..], "unchanged after the refusals");
    // a commit larger than the spare region is refused
    l.spare(10).unwrap().fill(3);
    assert_eq!(l.commit(11).err(), Some(TransportError::DescriptorInvalid));
    l.commit(10).unwrap();
    // exactly the capacity
    l.write(&[4; 18]).unwrap();
    assert_eq!(l.buf().len(), 128);
    assert_eq!(l.view().len(), 128);
}

/// Test 4. DENY: with every slot leased a grant is refused with TR_BACKPRESSURE, counted, and allocates nothing.
/// PRESERVE: after one release, a grant succeeds.
#[test]
fn an_exhausted_pool_refuses_without_allocating_and_grants_after_a_release() {
    let p = pool(2, 64);
    let a = p.grant(&ctx(1, 1), exec()).unwrap();
    let _b = p.grant(&ctx(1, 2), exec()).unwrap();
    assert_eq!(p.available(), 0);
    let c = ctx(1, 3);
    let (r, s) = count(|| p.grant(&c, exec()).map(|_| ()));
    assert_eq!(r, Err(TransportError::Backpressure));
    assert_eq!(
        (s.allocs, s.reallocs),
        (0, 0),
        "the refusal allocated: {s:?}"
    );
    assert_eq!(p.stats().refusals, 1);
    drop(a);
    assert!(p.grant(&c, exec()).is_ok());
}

/// Twin of Test 5 (INV-TR-05). After a release the next owner's window reads zero, including bytes a provider wrote
/// into a spare region beyond what was committed.
#[test]
fn twin_a_released_slot_is_zero_including_uncommitted_spare_bytes() {
    let p = pool(1, 256);
    let mut l = p.grant(&ctx(1, 1), exec()).unwrap();
    l.write(&[7; 40]).unwrap();
    // a provider fills 100 bytes of spare but only 30 count
    l.spare(100).unwrap().fill(9);
    l.commit(30).unwrap();
    assert_eq!(l.buf().len(), 70);
    l.release();
    assert_eq!(p.stats().in_use, 0);
    let next = next_owner_window(&p, 256);
    assert_eq!(next.len(), 256);
    assert!(
        next.iter().all(|b| *b == 0),
        "a written byte survived release"
    );
}

/// Test 6. MVP §18 L1229. With the counting allocator, a steady-state grant → write → view → release allocates
/// nothing. The positive control (a 4096-byte Vec is counted) runs before and after, so an inert counter fails here
/// rather than reading zero.
#[test]
fn the_steady_state_grant_write_release_allocates_nothing() {
    let control = || {
        let (v, s) = count(|| vec![0u8; 4096]);
        assert!(s.allocs >= 1 && s.bytes >= 4096, "harness: {s:?}");
        drop(v);
    };
    control();
    let p = pool(4, 4096);
    let c = ctx(1, 1);
    let payload = [0x5Au8; 1000];
    // warm: one full cycle outside the count (first-touch effects of the pool itself)
    p.grant(&c, exec()).unwrap().write(&payload).unwrap();
    let (r, s) = count(|| {
        for _ in 0..16 {
            let mut l = p.grant(&c, exec())?;
            l.write(&payload)?;
            assert_eq!(l.view().len(), 1000);
            let spare = l.spare(100)?;
            spare[0] = 1;
            l.commit(1)?;
            l.release();
        }
        Ok::<(), TransportError>(())
    });
    r.unwrap();
    assert_eq!(
        (s.allocs, s.reallocs),
        (0, 0),
        "steady state allocated: {s:?}"
    );
    control();
}

/// Twin of Test 7 (construction). DENY: an empty budget, an empty slot, a non-power-of-two alignment and an
/// overflowing size are refused. PRESERVE: every granted slot's window, seen through `spare` from `len` 0, is aligned
/// and exactly `slot_bytes` long.
#[test]
fn twin_construction_bounds_and_aligned_windows() {
    assert_eq!(
        PoolConfig::from_budget(100, 4096, 64),
        Err(PoolConfigError::ZeroSlots)
    );
    assert_eq!(
        PoolConfig::from_budget(4096, 0, 64),
        Err(PoolConfigError::ZeroSlots)
    );
    assert_eq!(
        PoolConfig::from_budget(8192, 4096, 48),
        Err(PoolConfigError::BadAlign)
    );
    assert_eq!(
        PoolConfig::from_budget(u64::MAX, 1, 64),
        Err(PoolConfigError::TooManySlots)
    );
    assert_eq!(
        HostPool::new(PoolConfig {
            slots: 1,
            slot_bytes: u64::MAX,
            align: 64
        })
        .err(),
        Some(PoolConfigError::Overflow)
    );
    let cfg = PoolConfig::from_budget(4 * 4096 + 7, 4096, 4096).unwrap();
    assert_eq!(cfg.slots, 4);
    let p = HostPool::new(cfg).unwrap();
    let mut held = Vec::new();
    for r in 1..=4 {
        let mut l = p.grant(&ctx(1, r), exec()).unwrap();
        let index = l.index();
        let w = l.spare(4096).unwrap();
        assert_eq!(w.len(), 4096);
        assert_eq!(w.as_ptr() as usize % 4096, 0, "slot {index} unaligned");
        assert_eq!(l.spare(4097).err(), Some(TransportError::DescriptorInvalid));
        held.push(l);
    }
}

/// `{:?}` of a pool or a lease never prints slot bytes. DENY: a pattern written into a slot (leased, and after its
/// release) and the free slots' contents never appear, so a logged pool neither leaks nor floods. PRESERVE: the
/// output still carries the ledger facts (the memory size, the lease's index and `len`).
#[test]
fn debug_never_prints_slot_bytes() {
    let p = pool(2, 4096);
    let mut a = p.grant(&ctx(1, 1), exec()).unwrap();
    a.write(&[0xAB; 64]).unwrap();
    let lease = format!("{a:?}");
    let leased = format!("{p:?}");
    a.release();
    let freed = format!("{p:?}");
    for s in [&lease, &leased, &freed] {
        assert!(
            !s.contains("171"),
            "a slot byte (0xAB = 171) was printed: {s}"
        );
        assert!(
            s.len() < 4096,
            "the Debug output grows with the pool's memory: {} bytes",
            s.len()
        );
    }
    assert!(
        leased.contains("mem_bytes") && freed.contains("mem_bytes"),
        "{freed}"
    );
    assert!(
        lease.contains("len: 64") && lease.contains("index"),
        "{lease}"
    );
}

/// Test 8. Authority (SEAM-09 L77). Each lease's owner scope is its request context's tenant, namespace and request;
/// no API names a namespace. DENY: B's lease does not carry A's namespace or request. PRESERVE: each carries its own.
#[test]
fn a_lease_carries_its_contexts_scope_and_request() {
    let p = pool(1, 64);
    let (ca, cb) = (ctx(1, 11), ctx(2, 22));
    let a = p.grant(&ca, exec()).unwrap();
    assert_eq!(a.buf().scope().namespace, ca.scope().namespace);
    assert_eq!(a.buf().scope().request, ca.request_id());
    a.release();
    let b = p.grant(&cb, exec()).unwrap();
    assert_eq!(b.buf().scope().tenant, cb.scope().tenant);
    assert_eq!(b.buf().scope().namespace, cb.scope().namespace);
    assert_ne!(b.buf().scope().namespace, ca.scope().namespace);
    assert_eq!(b.buf().scope().request, cb.request_id());
    assert_eq!(b.buf().scope().execution_gen, exec());
}

/// Twin of the poisoning test, through the public path: a lease dropped while its thread panics (during the unwind)
/// still zeroes and returns its slot. (Poisoning the ledger lock itself needs the private ledger, and is tested in
/// nv-stx-kernel-buffers.)
#[test]
fn twin_a_lease_dropped_by_a_panicking_thread_still_clears_and_frees_the_slot() {
    let p = pool(1, 64);
    let mut l = p.grant(&ctx(1, 1), exec()).unwrap();
    l.write(&[8; 64]).unwrap();
    let joined = std::thread::spawn(move || {
        let _held = l;
        panic!("drop the lease in the unwind");
    })
    .join();
    assert!(joined.is_err(), "the thread panicked");
    assert_eq!(p.available(), 1);
    assert!(next_owner_window(&p, 64).iter().all(|b| *b == 0));
}

// ---- SEAM-09 0.12: the sealed record verifier on a kernel lease (CT-TR-56, CT-TR-57) ----

fn record(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 13 + 1) as u8).collect()
}

fn facts(stored_length: u64) -> RecordFacts {
    RecordFacts {
        record_id: [7; 16],
        security_domain: [8; 16],
        stored_length,
        repr: RecordRepr::NONE,
    }
}

fn whole(bytes: &[u8]) -> RecordCheck<'static> {
    RecordCheck {
        directory: facts(bytes.len() as u64),
        // the product CRC-32C (the transport's test checks it against an independent implementation)
        payload_crc32c: nv_stx_transport::local_ipc::channel::WindowCrc::crc32c(
            &nv_stx_transport::local_ipc::channel::Crc32c,
            bytes,
        ),
        range: CheckRange::Whole,
    }
}

/// Twin of CT-TR-56 (INV-TR-45), through `grant(ctx)` and the re-exported types. PRESERVE: a lease holding a record
/// whose CRC matches becomes a `VerifiedLease` over the same slot, with the same scope and bytes. DENY: one flipped
/// byte comes back as the unchanged `HostLease` with the CRC refusal, and dropping it zeroes and frees the slot.
#[test]
fn twin_ct_tr_56_a_lease_verifies_only_its_own_matching_bytes() {
    let p = pool(1, 8192);
    let rec = record(5000);
    let check = whole(&rec);
    let mut l = p.grant(&ctx(1, 1), exec()).unwrap();
    l.write(&rec).unwrap();
    let scope = *l.buf().scope();
    let v = l.into_verified(&facts(5000), &check).unwrap();
    assert_eq!(v.view(), &rec[..]);
    assert_eq!(*v.buf().scope(), scope);
    drop(v);
    assert_eq!(p.available(), 1);
    assert!(next_owner_window(&p, 8192).iter().all(|b| *b == 0));

    let mut bad = rec.clone();
    bad[2500] ^= 0x10;
    let mut l = p.grant(&ctx(2, 2), exec()).unwrap();
    l.write(&bad).unwrap();
    let (back, e) = l.into_verified(&facts(5000), &check).err().unwrap();
    assert!(matches!(e, VerifyError::Crc { block: None, .. }), "{e:?}");
    assert_eq!(back.view(), &bad[..], "the refused lease is unchanged");
    assert_eq!(p.available(), 0, "a refused lease still holds its slot");
    back.release();
    assert_eq!(p.available(), 1);
    assert!(next_owner_window(&p, 8192).iter().all(|b| *b == 0));
}

/// Twin of CT-TR-57 (INV-TR-46 and INV-TR-13), through `grant(ctx)`. A narrowed `VerifiedLease` shows exactly its
/// range and keeps the slot leased, unzeroed, for as long as it is held. Once it is dropped the slot is zeroed and
/// granted again. A range outside the lease is refused with the lease unchanged.
#[test]
fn twin_ct_tr_57_a_narrowed_lease_holds_its_slot_until_dropped() {
    let p = pool(1, 8192);
    let rec = record(6000);
    let mut l = p.grant(&ctx(1, 1), exec()).unwrap();
    l.write(&rec).unwrap();
    let v = l.into_verified(&facts(6000), &whole(&rec)).unwrap();
    let (v, e) = v.narrow(5000, 1001).err().unwrap();
    assert!(matches!(e, NarrowError::OutOfRange { .. }), "{e:?}");
    assert_eq!(
        v.view(),
        &rec[..],
        "a refused narrow leaves the lease as it was"
    );
    let n = v.narrow(1000, 2000).unwrap();
    assert_eq!(n.view(), &rec[1000..3000]);
    let n = n.narrow(500, 10).unwrap();
    assert_eq!(n.view(), &rec[1500..1510]);
    // held: the slot is not free, so no other request (here another namespace) can get it
    assert_eq!(p.available(), 0);
    assert!(matches!(
        p.grant(&ctx(2, 2), exec()).err(),
        Some(TransportError::Backpressure)
    ));
    assert_eq!(n.view(), &rec[1500..1510], "bytes intact while held");
    drop(n);
    assert_eq!(p.available(), 1);
    assert!(next_owner_window(&p, 8192).iter().all(|b| *b == 0));
    assert!(p.grant(&ctx(2, 2), exec()).is_ok());
}

/// CT-TR-56: the read side's steady state (grant, fill, verify, narrow, release) allocates nothing per window.
#[test]
fn ct_tr_56_verify_and_narrow_allocate_nothing() {
    let p = pool(2, 8192);
    let c = ctx(1, 1);
    let rec = record(4096);
    let check = whole(&rec);
    let h = facts(4096);
    // warm one cycle outside the count
    let mut w = p.grant(&c, exec()).unwrap();
    w.write(&rec).unwrap();
    drop(w.into_verified(&h, &check).unwrap());
    let (r, s) = count(|| {
        for _ in 0..16 {
            let mut l = p.grant(&c, exec())?;
            l.write(&rec)?;
            let v = l
                .into_verified(&h, &check)
                .map_err(|_| TransportError::DescriptorInvalid)?;
            let n = v
                .narrow(100, 200)
                .map_err(|_| TransportError::DescriptorInvalid)?;
            assert_eq!(n.view().len(), 200);
        }
        Ok::<(), TransportError>(())
    });
    r.unwrap();
    assert_eq!(
        (s.allocs, s.reallocs),
        (0, 0),
        "verify path allocated: {s:?}"
    );
    // positive control: the counter sees an allocation
    let (v, s) = count(|| vec![0u8; 64]);
    assert!(s.allocs >= 1, "harness: {s:?}");
    drop(v);
}

/// Twin of R-E K1 (read into the relay slot), through `grant_slot(index, ctx)` and the re-exported types: the lease
/// carries its context's scope, the read lands in the lb's slot, and the hand-off leaves it there. DENY: `grant` takes
/// no relay slot (the lb picks them), and another namespace's regrant of the handed-off slot sees only zeros. ALLOW:
/// the same namespace's regrant, write, verify and hand-off cycle allocates nothing in the steady state.
#[test]
fn twin_k1_grant_slot_from_a_context_reads_into_the_slot_and_hands_it_off() {
    use nv_stx_transport::local_ipc::relay::{RelayPool, SLOT_SIZE};
    let lb = RelayPool::create(2, SLOT_SIZE).unwrap();
    let fd = lb.fd().try_clone_to_owned().unwrap();
    let storage = Arc::new(RelayPool::adopt(fd, 2, SLOT_SIZE).unwrap());
    let p = HostPool::over_slots(storage.slot_memory(), Reuse::SameNamespace).unwrap();
    let rec = record(5000);
    let check = whole(&rec);
    let c = ctx(1, 1);
    let mut l = p.grant_slot(1, &c, exec()).unwrap();
    assert_eq!(l.buf().scope().namespace, c.scope().namespace);
    assert_eq!(l.buf().scope().request, c.request_id());
    l.write(&rec).unwrap();
    let v = l.into_verified(&facts(5000), &check).unwrap();
    assert_eq!(v.hand_off(), 1);
    assert_eq!(&*lb.read(1, 5000).unwrap(), &rec[..]);
    assert_eq!(
        p.grant(&ctx(1, 2), exec()).err(),
        Some(TransportError::DescriptorInvalid)
    );

    // the steady state: regrant, write, verify, hand off, with no allocation
    let h = facts(5000);
    let (r, s) = count(|| {
        for _ in 0..16 {
            let mut l = p.grant_slot(1, &c, exec())?;
            l.write(&rec)?;
            let v = l
                .into_verified(&h, &check)
                .map_err(|_| TransportError::DescriptorInvalid)?;
            v.hand_off();
        }
        Ok::<(), TransportError>(())
    });
    r.unwrap();
    assert_eq!(
        (s.allocs, s.reallocs),
        (0, 0),
        "relay-slot path allocated: {s:?}"
    );
    assert_eq!(&*lb.read(1, 5000).unwrap(), &rec[..]);

    let mut b = p.grant_slot(1, &ctx(2, 3), exec()).unwrap();
    assert!(b.spare(SLOT_SIZE as u64).unwrap().iter().all(|x| *x == 0));
}
