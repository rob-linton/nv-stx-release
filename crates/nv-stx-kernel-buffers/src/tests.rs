//! The host buffer broker's tests of private state (WP-D0-13 S1.2; nv-stx's list of 2 Nov 2026), moved from
//! nv-stx-kernel's `resources/buffers/tests.rs` with the broker (SEAM-01 0.69, CT-WS-66). Each refusal is paired with
//! an acceptance on the same pool. This crate cannot mint a `RequestContext` (only the kernel can), so these tests take
//! their leases through the private `grant_scope` with a hand-built `OwnerScope`; the kernel keeps every test of the
//! public `grant(ctx)` path, plus a public-API twin of each test here that went through `grant`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use nv_stx_types::id::{NamespaceId, RequestId, TenantId};

fn exec() -> ExecutionGeneration {
    ExecutionGeneration::new(1).unwrap()
}

/// The owner scope a kernel-minted context for namespace `n`, request `r` maps to (tenant 1, as the kernel's tests use).
fn scope(n: u8, r: u8, owner_gen: OwnershipGeneration) -> OwnerScope {
    OwnerScope {
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
        request: RequestId::from_bytes([r; 16]).unwrap(),
        execution_gen: exec(),
        owner_gen,
    }
}

/// A real grant (the pool picks the next generation) for namespace `n`, request `r`.
fn grant(p: &HostPool, n: u8, r: u8) -> Result<HostLease, TransportError> {
    p.grant_scope(|g| scope(n, r, g), None)
}

fn pool(slots: u32, slot_bytes: u64) -> HostPool {
    HostPool::new(PoolConfig {
        slots,
        slot_bytes,
        align: 64,
    })
    .unwrap()
}

/// The free slot `i`'s window, read through the ledger (the bytes a next owner would get).
fn free_window(p: &HostPool, i: u32) -> Vec<u8> {
    let ledger = p.inner.ledger();
    let mem = ledger.entries[i as usize].mem.as_deref().unwrap();
    let off = mem.as_ptr().align_offset(p.inner.cfg.align);
    mem[off..off + p.inner.cfg.slot_bytes as usize].to_vec()
}

/// Test 1. Reuse isolation. DENY: namespace B, granted the slot namespace A wrote and released, sees exactly its own
/// `len`, and none of A's bytes, also after writing fewer bytes than A. PRESERVE: B reads back exactly what it wrote.
#[test]
fn reuse_isolation_b_never_sees_a_and_reads_back_its_own_bytes() {
    let p = pool(1, 4096);
    let mut a = grant(&p, 1, 1).unwrap();
    a.write(&[0xA5; 1000]).unwrap();
    assert_eq!(a.view(), &[0xA5; 1000][..]);
    let slot = a.index();
    a.release();
    let mut b = grant(&p, 2, 2).unwrap();
    assert_eq!(b.index(), slot, "the same slot is reused");
    assert_eq!(b.view(), &[] as &[u8], "a fresh grant shows nothing");
    b.write(b"namespace-B").unwrap();
    assert_eq!(b.view(), b"namespace-B");
    assert_eq!(b.buf().len(), 11);
    // the whole window holds no byte of A's (B wrote fewer bytes than A did)
    assert!(
        !b.core.window().contains(&0xA5),
        "an A byte survived the clear"
    );
}

/// Test 2. INV-TR-31. DENY: a stale (replayed) and a skipped ownership generation are refused with the slot unchanged
/// and still grantable. PRESERVE: the next generation is accepted, and every real grant of one slot carries a strictly
/// higher generation than the last.
#[test]
fn stale_and_skipped_generations_are_refused_and_the_next_is_accepted() {
    let p = pool(1, 64);
    let scope_at = |g: OwnershipGeneration| scope(1, 1, g);
    let first = grant(&p, 1, 1).unwrap();
    assert_eq!(first.buf().slot().owner_gen().get(), 1);
    first.release();
    // generation 1 again (a replay) and generation 5 (a skip): both refused, nothing changes
    for g in [1, 5] {
        assert_eq!(
            p.grant_scope(scope_at, Some(g)).err(),
            Some(TransportError::StaleGeneration)
        );
        assert_eq!(p.available(), 1, "the slot stays free");
    }
    assert_eq!(p.stats().stale_refused, 2);
    // the next one is accepted
    let second = p.grant_scope(scope_at, Some(2)).unwrap();
    assert_eq!(second.buf().slot().owner_gen().get(), 2);
    second.release();
    let third = grant(&p, 1, 1).unwrap();
    assert_eq!(third.buf().slot().owner_gen().get(), 3);
}

/// Test 5. INV-TR-05. After a release the slot's bytes read zero before the next grant, including bytes a provider
/// wrote into a spare region beyond what was committed. PRESERVE: bytes past the high-water mark were never written.
#[test]
fn a_released_slot_is_zero_including_uncommitted_spare_bytes() {
    let p = pool(1, 256);
    let mut l = grant(&p, 1, 1).unwrap();
    l.write(&[7; 40]).unwrap();
    // a provider fills 100 bytes of spare but only 30 count
    l.spare(100).unwrap().fill(9);
    l.commit(30).unwrap();
    assert_eq!(l.buf().len(), 70);
    let i = l.index();
    l.release();
    assert!(
        free_window(&p, i).iter().all(|b| *b == 0),
        "a written byte survived release"
    );
    assert_eq!(p.stats().in_use, 0);
}

/// Test 7. Construction. DENY: an empty budget, an empty slot, a non-power-of-two alignment and an overflowing size are
/// refused. PRESERVE: every slot window of a built pool is aligned and exactly `slot_bytes` long.
#[test]
fn construction_bounds_and_aligned_windows() {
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
        let l = grant(&p, 1, r).unwrap();
        let w = l.core.window();
        assert_eq!(w.len(), 4096);
        assert_eq!(
            w.as_ptr() as usize % 4096,
            0,
            "slot {} unaligned",
            l.index()
        );
        held.push(l);
    }
}

/// The window offset is exact address arithmetic, checked to fit at construction (nv-stx's review LOW: `align_offset`
/// may return `usize::MAX`). PRESERVE: for every address residue the offset is the distance to the next aligned
/// address, `< align`, and the window fits a `slot + align - 1` block exactly. DENY: a block one byte short, a zero
/// alignment, and a window ending past `usize::MAX` are refused, never assumed to fit.
#[test]
fn window_offset_is_exact_and_refuses_what_does_not_fit() {
    let (align, slot) = (64usize, 4096usize);
    let raw = slot + align - 1;
    for addr in [0usize, 1, 63, 64, 65, 4096 + 1, usize::MAX - 62] {
        let off = window_offset(addr, align, raw, slot).unwrap();
        assert!(off < align, "addr {addr}: offset {off}");
        assert_eq!(
            addr.wrapping_add(off) % align,
            0,
            "addr {addr}: not aligned"
        );
        assert!(off + slot <= raw);
    }
    assert_eq!(window_offset(1, align, raw, slot), Some(63));
    assert_eq!(window_offset(64, align, raw, slot), Some(0));
    // DENY: one byte short of the worst case
    assert_eq!(window_offset(1, align, raw - 1, slot), None);
    assert_eq!(window_offset(1, 0, raw, slot), None);
    assert_eq!(window_offset(1, align, usize::MAX, usize::MAX), None);
}

/// A release after another thread panicked while holding the ledger lock still zeroes and returns the slot.
#[test]
fn a_release_after_a_poisoning_panic_still_clears_and_frees_the_slot() {
    let p = pool(1, 64);
    let mut l = grant(&p, 1, 1).unwrap();
    l.write(&[8; 64]).unwrap();
    let inner = Arc::clone(&p.inner);
    let _ = std::thread::spawn(move || {
        let _g = inner.ledger.lock().unwrap();
        panic!("poison the ledger");
    })
    .join();
    assert!(p.inner.ledger.is_poisoned());
    let i = l.index();
    l.release();
    assert_eq!(p.available(), 1);
    assert!(free_window(&p, i).iter().all(|b| *b == 0));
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

/// CT-TR-56, INV-TR-45. PRESERVE: a lease holding a record whose CRC matches becomes a `VerifiedLease` over the same
/// slot, with the same scope and bytes. DENY: one flipped byte comes back as the unchanged `HostLease` with the CRC
/// refusal, and dropping it zeroes and frees the slot (rule (d)).
#[test]
fn ct_tr_56_a_lease_verifies_only_its_own_matching_bytes() {
    let p = pool(1, 8192);
    let rec = record(5000);
    let check = whole(&rec);
    let mut l = grant(&p, 1, 1).unwrap();
    l.write(&rec).unwrap();
    let scope = *l.buf().scope();
    let v = l.into_verified(&facts(5000), &check).unwrap();
    assert_eq!(v.view(), &rec[..]);
    assert_eq!(*v.buf().scope(), scope);
    let i = v.index();
    drop(v);
    assert_eq!(p.available(), 1);
    assert!(free_window(&p, i).iter().all(|b| *b == 0));

    let mut bad = rec.clone();
    bad[2500] ^= 0x10;
    let mut l = grant(&p, 2, 2).unwrap();
    l.write(&bad).unwrap();
    let (back, e) = l.into_verified(&facts(5000), &check).err().unwrap();
    assert!(matches!(e, VerifyError::Crc { block: None, .. }), "{e:?}");
    assert_eq!(back.view(), &bad[..], "the refused lease is unchanged");
    assert_eq!(p.available(), 0, "a refused lease still holds its slot");
    back.release();
    assert_eq!(p.available(), 1);
    assert!(free_window(&p, i).iter().all(|b| *b == 0));
}

/// CT-TR-57, INV-TR-46 and INV-TR-13. A narrowed `VerifiedLease` shows exactly its range and keeps the slot leased,
/// unzeroed, for as long as it is held: no other request can be granted that slot. Once it is dropped the slot is
/// zeroed and granted again. A range outside the lease is refused with the lease unchanged.
#[test]
fn ct_tr_57_a_narrowed_lease_holds_its_slot_until_dropped() {
    let p = pool(1, 8192);
    let rec = record(6000);
    let mut l = grant(&p, 1, 1).unwrap();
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
        grant(&p, 2, 2).err(),
        Some(TransportError::Backpressure)
    ));
    assert_eq!(n.view(), &rec[1500..1510], "bytes intact while held");
    let i = n.index();
    drop(n);
    assert_eq!(p.available(), 1);
    assert!(free_window(&p, i).iter().all(|b| *b == 0));
    assert!(grant(&p, 2, 2).is_ok());
}

// ---- q46 "Allow same-namespace" (operator, 8 Nov 2026): Reuse::SameNamespace, the storage GET pool's rule ----

fn reuse_pool(slots: u32, slot_bytes: u64) -> HostPool {
    HostPool::with_reuse(
        PoolConfig {
            slots,
            slot_bytes,
            align: 64,
        },
        Reuse::SameNamespace,
    )
    .unwrap()
}

/// A verified lease of namespace `n` holding `rec`, as a GET read leaves it.
fn verified(p: &HostPool, n: u8, r: u8, rec: &[u8]) -> VerifiedLease {
    let mut l = grant(p, n, r).unwrap();
    l.write(rec).unwrap();
    l.into_verified(&facts(rec.len() as u64), &whole(rec))
        .unwrap()
}

/// q46 ALLOW, INV-TR-05. A verified release keeps its bytes (no wipe), the same namespace's next grant is relabelled
/// (a higher owner_gen) and starts with an empty view, and it reads back exactly its own record.
#[test]
fn q46_same_namespace_reuse_skips_the_wipe_and_reads_back_its_own_bytes() {
    let p = reuse_pool(1, 8192);
    let first = record(5000);
    let v = verified(&p, 1, 1, &first);
    let (i, gen1) = (v.index(), v.buf().slot().owner_gen().get());
    drop(v);
    assert_eq!(
        &free_window(&p, i)[..5000],
        &first[..],
        "a verified release in a SameNamespace pool is not wiped"
    );
    let mut l = grant(&p, 1, 2).unwrap();
    assert_eq!(l.index(), i);
    assert!(l.buf().slot().owner_gen().get() > gen1, "still relabelled");
    assert_eq!(l.view(), &[] as &[u8], "a fresh grant shows nothing");
    let second: Vec<u8> = (0..5000).map(|i| (i * 7 + 3) as u8).collect();
    l.write(&second).unwrap();
    let v = l.into_verified(&facts(5000), &whole(&second)).unwrap();
    assert_eq!(v.view(), &second[..]);
}

/// q46 DENY 1 (cross-namespace hand-over), INV-TR-05. Namespace A's kept bytes are zeroed when the slot is granted to
/// namespace B: B's whole window is zero before it writes, and after a shorter write B's slot holds no A byte. The same
/// holds for another tenant with the same namespace bytes.
#[test]
fn q46_deny_a_cross_namespace_grant_zeroes_the_kept_bytes() {
    let p = reuse_pool(1, 8192);
    let a = record(5000);
    drop(verified(&p, 1, 1, &a));
    let mut b = grant(&p, 2, 2).unwrap();
    assert!(
        b.core.window().iter().all(|x| *x == 0),
        "an A byte reached namespace B's grant"
    );
    b.write(b"namespace-B").unwrap();
    assert_eq!(b.view(), b"namespace-B");
    let i = b.index();
    b.release();
    assert!(
        free_window(&p, i).iter().all(|x| *x == 0),
        "B never verified: wiped"
    );

    // another tenant, same namespace bytes: also a different owner
    drop(verified(&p, 1, 1, &a));
    let other_tenant = p
        .grant_scope(
            |g| OwnerScope {
                tenant: TenantId::from_bytes([9; 16]).unwrap(),
                ..scope(1, 3, g)
            },
            None,
        )
        .unwrap();
    assert!(
        other_tenant.core.window().iter().all(|x| *x == 0),
        "an A byte reached another tenant"
    );
}

/// q46 DENY 2 (a read never sees another owner's bytes; a short read), INV-TR-05. A same-namespace owner that inherits
/// a longer record and reads short sees only its own `len` bytes, and the verifier refuses it; its release (it never
/// verified) zeroes the inherited bytes too, so the next same-namespace grant inherits nothing.
#[test]
fn q46_deny_a_short_same_namespace_read_sees_only_its_bytes_and_is_wiped() {
    let p = reuse_pool(1, 8192);
    let first = record(6000);
    drop(verified(&p, 1, 1, &first));
    let mut l = grant(&p, 1, 2).unwrap();
    // a provider reads into 6000 bytes of spare but only 100 arrive (a short pread)
    let region = l.spare(6000).unwrap();
    region[..100].fill(0x5A);
    l.commit(100).unwrap();
    assert_eq!(
        l.view(),
        &[0x5A; 100][..],
        "the view is exactly the owner's bytes"
    );
    let (back, e) = l.into_verified(&facts(6000), &whole(&first)).err().unwrap();
    assert!(matches!(e, VerifyError::Length { .. }), "{e:?}");
    let i = back.index();
    back.release();
    assert!(
        free_window(&p, i).iter().all(|x| *x == 0),
        "a refused lease's inherited bytes survived its release"
    );
    let next = grant(&p, 1, 3).unwrap();
    assert!(next.core.window().iter().all(|x| *x == 0));
}

/// q46 DENY 3 (failed, uncertain or quarantined state), INV-TR-05. Within one namespace: a lease that fails
/// verification, and a lease dropped before it ever verified (a cancel, an error mid-read: an uncertain state), both
/// zero every byte they wrote or inherited before the slot's next grant.
#[test]
fn q46_deny_failed_and_uncertain_releases_wipe_even_within_a_namespace() {
    let p = reuse_pool(1, 8192);
    let rec = record(5000);
    // a failed verify (one flipped byte)
    drop(verified(&p, 1, 1, &rec));
    let mut bad = rec.clone();
    bad[100] ^= 1;
    let mut l = grant(&p, 1, 2).unwrap();
    l.write(&bad).unwrap();
    let (back, e) = l.into_verified(&facts(5000), &whole(&rec)).err().unwrap();
    assert!(matches!(e, VerifyError::Crc { .. }), "{e:?}");
    let i = back.index();
    back.release();
    assert!(
        free_window(&p, i).iter().all(|x| *x == 0),
        "failed verify: wiped"
    );

    // a lease that verified but whose record then failed a further check: discarded, so wiped
    let v = verified(&p, 1, 5, &rec);
    v.discard();
    assert!(
        free_window(&p, i).iter().all(|x| *x == 0),
        "a discarded verified lease kept its bytes"
    );

    // an uncertain release: written (even shorter than the kept record), never verified, dropped
    drop(verified(&p, 1, 3, &rec));
    let mut l = grant(&p, 1, 4).unwrap();
    l.write(&[1; 10]).unwrap();
    drop(l);
    assert!(
        free_window(&p, i).iter().all(|x| *x == 0),
        "an uncertain release left kept bytes behind"
    );
}

/// PRESERVE: a default pool (every pool but the storage GET pool) still wipes a verified release.
#[test]
fn q46_a_wipe_on_release_pool_still_wipes_a_verified_release() {
    let p = pool(1, 8192);
    let v = verified(&p, 1, 1, &record(5000));
    let i = v.index();
    drop(v);
    assert!(free_window(&p, i).iter().all(|x| *x == 0));
}

// ---- S4.13 slice 4 (WP-D3-13 task 2): a slot exposed to a device is never regranted until it comes back ----

/// SEAM-09 INV-TR-03, INV-TR-05. DENY: while a slot is exposed (`Registered`), the pool never grants it, even when it
/// is the only one. ALLOW: when the `ExposedSlot` drops (its holder drops it only after the device's last reference),
/// the slot is free again with its whole window zeroed (a device may have written anywhere in it) and the next grant
/// carries the next ownership generation.
#[test]
fn s413_deny_an_exposed_slot_is_not_regranted_allow_after_its_drop_zeroed() {
    let p = pool(1, 4096);
    let mut l = grant(&p, 1, 1).unwrap();
    l.write(&[0xC3; 100]).unwrap();
    let mut x = l.expose().unwrap();
    assert_eq!(
        p.inner.ledger().entries[0].machine.state(),
        SlotState::Registered
    );
    let w = x.device_window();
    assert_eq!((w.len(), x.len()), (4096, 4096));
    assert_eq!(
        w.cast::<u8>().as_ptr() as usize % 64,
        0,
        "the aligned window"
    );
    // DENY: the exposed slot is never granted
    assert_eq!(grant(&p, 2, 2).err(), Some(TransportError::Backpressure));
    assert_eq!((p.available(), p.stats().in_use), (0, 1));
    // ALLOW: dropped, it comes back zeroed, under the next generation
    drop(x);
    assert_eq!((p.available(), p.stats().in_use), (1, 0));
    assert!(free_window(&p, 0).iter().all(|b| *b == 0), "zeroed");
    let next = grant(&p, 2, 2).unwrap();
    assert_eq!(next.buf().slot().owner_gen().get(), 2);
    assert_eq!(p.stats().quarantined, 0);
}

/// SEAM-09 INV-TR-35, heap pool. DENY: a lease whose release the ledger refuses (its slot is `Registered`: a device
/// registration the lease does not know about) is neither returned nor granted again, and is counted quarantined.
/// PRESERVE: the pool's other slot is still granted and released as usual.
#[test]
fn s413_deny_a_refused_release_quarantines_the_heap_slot() {
    let p = pool(2, 4096);
    let mut l = grant(&p, 1, 1).unwrap();
    l.write(&[0x5A; 64]).unwrap();
    let i = l.index();
    p.inner.ledger().entries[i as usize]
        .machine
        .apply(Event::Expose)
        .unwrap();
    drop(l);
    assert_eq!(p.stats().quarantined, 1);
    assert_eq!(
        p.inner.ledger().entries[i as usize].machine.state(),
        SlotState::Registered
    );
    let other = grant(&p, 2, 2).unwrap();
    assert_ne!(other.index(), i);
    assert_eq!(grant(&p, 3, 3).err(), Some(TransportError::Backpressure));
    other.release();
    assert_eq!(p.available(), 1);
}

/// The paired refusal: a stale owner cannot expose (the ledger refuses), and the lease comes back usable.
#[test]
fn s413_expose_refused_returns_the_lease() {
    let p = pool(1, 64);
    let l = grant(&p, 1, 1).unwrap();
    // the slot is no longer this owner's to expose (Owned -> Registered by someone else)
    p.inner.ledger().entries[0]
        .machine
        .apply(Event::Expose)
        .unwrap();
    let (mut back, e) = l.expose().unwrap_err();
    assert_eq!(e, TransportError::StaleGeneration);
    back.write(b"still mine").unwrap();
    assert_eq!(back.view(), b"still mine");
    drop(back);
    assert_eq!(p.stats().quarantined, 1);
}

/// SEAM-09 §3.17 (S5.10 task 3, buffer retirement): a heap pool's slot bytes count in `pool="host"` from construction
/// until its last holder drops. Dropping the pool handle while a lease is live retires nothing; releasing the lease
/// brings the gauge back to its idle value. DENY: a quarantined slot is never retired, so its bytes stay counted.
#[test]
fn host_registered_bytes_return_to_idle_only_after_the_last_lease() {
    static G: Gauge = Gauge::new();
    let cfg = PoolConfig {
        slots: 4,
        slot_bytes: 4096,
        align: 64,
    };
    assert_eq!(G.bytes(RegisteredPool::Host), 0, "idle");
    let p = HostPool::with_reuse_in(cfg, Reuse::WipeOnRelease, &G).unwrap();
    assert_eq!(G.bytes(RegisteredPool::Host), 4 * 4096);
    let mut l = grant(&p, 1, 1).unwrap();
    l.write(&[0xA5; 100]).unwrap();
    drop(p);
    assert_eq!(
        G.bytes(RegisteredPool::Host),
        4 * 4096,
        "a live lease keeps the pool's memory"
    );
    l.release();
    assert_eq!(G.bytes(RegisteredPool::Host), 0, "back to idle");
    assert_eq!(G.bytes(RegisteredPool::Relay), 0);

    let p = HostPool::with_reuse_in(cfg, Reuse::WipeOnRelease, &G).unwrap();
    let l = grant(&p, 1, 2).unwrap();
    p.inner.ledger().entries[l.index() as usize]
        .machine
        .apply(Event::Expose)
        .unwrap();
    drop(l);
    assert_eq!(p.stats().quarantined, 1);
    drop(p);
    assert_eq!(
        G.bytes(RegisteredPool::Host),
        4096,
        "the quarantined slot is held, never retired"
    );
}

// ---- R-E K1: read into the relay slot, and the hand-off (the SEAM-09 owner's ruling of 8 November 2026) ----

#[cfg(feature = "relay-slots")]
mod relay_slots {
    use super::*;
    use nv_stx_transport::local_ipc::relay::{RelayPool, SLOT_SIZE};

    /// The lb's pool and storage's mapping of it (as `BindRelayPool` leaves them), and storage's pool over the slots.
    fn session(slots: usize, reuse: Reuse) -> (RelayPool, Arc<RelayPool>, HostPool) {
        let lb = RelayPool::create(slots, SLOT_SIZE).unwrap();
        let fd = lb.fd().try_clone_to_owned().unwrap();
        let storage = Arc::new(RelayPool::adopt(fd, slots, SLOT_SIZE).unwrap());
        let p = HostPool::over_slots(storage.slot_memory(), reuse).unwrap();
        (lb, storage, p)
    }

    /// The lb's grant of slot `i` to namespace `n`, request `r`.
    fn grant_slot(p: &HostPool, i: u32, n: u8, r: u8) -> Result<HostLease, TransportError> {
        p.grant_slot_scope(i, |g| scope(n, r, g), None)
    }

    /// Slot `i` read, written, verified and handed off by namespace `n`, request `r`.
    fn hand_off(p: &HostPool, i: u32, n: u8, r: u8, rec: &[u8]) -> u32 {
        let mut l = grant_slot(p, i, n, r).unwrap();
        l.write(rec).unwrap();
        l.into_verified(&facts(rec.len() as u64), &whole(rec))
            .unwrap()
            .hand_off()
    }

    fn state(p: &HostPool, i: u32) -> SlotState {
        p.inner.ledger().entries[i as usize].machine.state()
    }

    /// S4.13 slice 4 (SEAM-09 INV-TR-03, INV-TR-35), the `LeaseCore::drop` trap. DENY: when the ledger refuses a
    /// release (the slot is `Registered`: a device registration the lease does not know about), the drop neither
    /// zeroes the slot (the lb's own mapping still reads every byte the lease wrote) nor ends its lend (storage still
    /// cannot write it), and the slot is never granted again. Main zeroed it and ended the lend here. PRESERVE: the
    /// other slot is granted, written and released as usual.
    #[test]
    fn s413_deny_a_refused_release_neither_zeroes_nor_frees_the_slot() {
        let (lb, storage, p) = session(2, Reuse::WipeOnRelease);
        let mut l = grant_slot(&p, 1, 1, 1).unwrap();
        l.write(&[0x5A; 4096]).unwrap();
        p.inner.ledger().entries[1]
            .machine
            .apply(Event::Expose)
            .unwrap();
        drop(l);
        assert!(
            lb.read(1, 4096).unwrap().iter().all(|b| *b == 0x5A),
            "a refused release zeroed the slot"
        );
        assert!(!storage.write(1, b"x"), "a refused release ended the lend");
        assert_eq!(state(&p, 1), SlotState::Registered);
        assert_eq!(p.stats().quarantined, 1);
        assert_eq!(
            grant_slot(&p, 1, 2, 2).err(),
            Some(TransportError::StaleGeneration)
        );
        // PRESERVE
        let mut ok = grant_slot(&p, 0, 2, 3).unwrap();
        ok.write(b"fine").unwrap();
        drop(ok);
        assert_eq!(state(&p, 0), SlotState::Cleared);
        assert!(lb.read(0, 4).unwrap().iter().all(|b| *b == 0));
    }

    /// Exposure is for heap pools only in this slice: a relay slot's lease is refused and comes back usable.
    #[test]
    fn s413_a_relay_slot_is_not_exposed() {
        let (_lb, _storage, p) = session(1, Reuse::WipeOnRelease);
        let l = grant_slot(&p, 0, 1, 1).unwrap();
        let (mut back, e) = l.expose().unwrap_err();
        assert_eq!(e, TransportError::DescriptorInvalid);
        back.write(b"ok").unwrap();
        assert_eq!(state(&p, 0), SlotState::Owned);
    }

    /// K1, hand-off never zeroes: the read lands in the slot itself (the lb's own mapping shows the lease's bytes
    /// before any copy), and after the hand-off the lb still reads exactly the verified record there; the slot is
    /// `HandedOff` and out of the free list. A discard before the hand-off, and a lease dropped unverified, zero it.
    #[test]
    fn k1_hand_off_never_zeroes_and_a_discard_or_drop_before_it_does() {
        let (lb, _storage, p) = session(4, Reuse::SameNamespace);
        assert_eq!(
            (p.config().slots, p.config().slot_bytes),
            (4, SLOT_SIZE as u64)
        );
        let rec = record(200_000);
        let mut l = grant_slot(&p, 2, 1, 1).unwrap();
        l.write(&rec).unwrap();
        assert_eq!(
            &*lb.read(2, rec.len()).unwrap(),
            &rec[..],
            "read into the slot"
        );
        let v = l
            .into_verified(&facts(rec.len() as u64), &whole(&rec))
            .unwrap();
        assert_eq!(v.view(), &rec[..], "verified over the slot's bytes");
        assert_eq!(v.hand_off(), 2);
        assert_eq!(&*lb.read(2, rec.len()).unwrap(), &rec[..], "never zeroed");
        assert_eq!(state(&p, 2), SlotState::HandedOff);
        assert_eq!((p.available(), p.stats().in_use), (3, 0));

        // a discard before the hand-off zeroes, even in a SameNamespace pool
        let mut l = grant_slot(&p, 1, 1, 2).unwrap();
        l.write(&rec).unwrap();
        l.into_verified(&facts(rec.len() as u64), &whole(&rec))
            .unwrap()
            .discard();
        assert!(lb.read(1, SLOT_SIZE).unwrap().iter().all(|b| *b == 0));
        assert_eq!(state(&p, 1), SlotState::Cleared);
        // as does a lease dropped before it verified (a cancel, a failed read)
        let mut l = grant_slot(&p, 1, 1, 3).unwrap();
        l.spare(1000).unwrap().fill(0x5A);
        l.commit(10).unwrap();
        drop(l);
        assert!(lb.read(1, SLOT_SIZE).unwrap().iter().all(|b| *b == 0));
        assert_eq!(p.available(), 3);
    }

    /// K1 DENY. Once namespace A hands slot 0 off, nothing in storage writes it: the relay pool's own write and clear
    /// are refused, `grant` never hands any relay slot out (the lb picks them), a second ledger over the same slots is
    /// refused, a grant of a slot a live lease holds is out of turn, and an index past the pool is invalid. The lb's
    /// regrant of the slot to namespace B passes `Clearing` -> `Zeroed` first: B's whole slot, and the lb's view of
    /// it, holds no byte of A's, also after B writes fewer bytes than A did.
    #[test]
    fn k1_deny_a_handed_off_slot_is_never_written_and_another_namespace_gets_it_zeroed() {
        let (lb, storage, p) = session(2, Reuse::SameNamespace);
        let a = vec![0xA5u8; 100_000];
        hand_off(&p, 0, 1, 1, &a);
        assert!(!storage.write(0, b"x"), "a write of a handed-off slot");
        assert!(!storage.clear(0), "a clear of a handed-off slot");
        assert_eq!(
            grant(&p, 1, 2).err(),
            Some(TransportError::DescriptorInvalid)
        );
        assert_eq!(
            HostPool::over_slots(storage.slot_memory(), Reuse::SameNamespace).err(),
            Some(PoolConfigError::SlotsBound)
        );
        let held = grant_slot(&p, 1, 1, 3).unwrap();
        assert_eq!(
            grant_slot(&p, 1, 2, 4).err(),
            Some(TransportError::StaleGeneration),
            "a slot a live lease holds"
        );
        drop(held);
        assert_eq!(
            grant_slot(&p, 2, 2, 4).err(),
            Some(TransportError::DescriptorInvalid)
        );
        assert_eq!(
            &*lb.read(0, a.len()).unwrap(),
            &a[..],
            "nothing above touched it"
        );

        // the lb's regrant to namespace B: zeroed before B's lease exists, and relabelled
        let mut b = grant_slot(&p, 0, 2, 5).unwrap();
        assert_eq!(b.buf().slot().owner_gen().get(), 2);
        assert!(
            b.spare(SLOT_SIZE as u64).unwrap().iter().all(|x| *x == 0),
            "an A byte reached namespace B"
        );
        b.commit(0).unwrap();
        b.write(b"namespace-B").unwrap();
        assert_eq!(b.view(), b"namespace-B");
        let lb_view = lb.read(0, SLOT_SIZE).unwrap();
        assert_eq!(&lb_view[..11], b"namespace-B");
        assert!(!lb_view.contains(&0xA5), "an A byte survived the reclaim");
    }

    /// K1 ALLOW. The lb's regrant of a handed-off slot to the same namespace: granted (relabelled, an empty view),
    /// written, verified and handed off again, and the lb reads the new record. PRESERVE: the regrant does not zero
    /// (q46: the bytes stay within their namespace). In a WipeOnRelease pool the same regrant is zeroed first.
    #[test]
    fn k1_allow_a_same_namespace_regrant_writes_verifies_and_hands_off_again() {
        let (lb, _storage, p) = session(1, Reuse::SameNamespace);
        let first = record(150_000);
        hand_off(&p, 0, 1, 1, &first);
        let mut l = grant_slot(&p, 0, 1, 2).unwrap();
        assert_eq!(l.buf().slot().owner_gen().get(), 2);
        assert_eq!(l.view(), &[] as &[u8], "a fresh grant shows nothing");
        let second: Vec<u8> = (0..120_000).map(|i| (i * 7 + 3) as u8).collect();
        assert_eq!(
            &l.spare(first.len() as u64).unwrap()[second.len()..],
            &first[second.len()..],
            "the same namespace's bytes are not zeroed"
        );
        l.commit(0).unwrap();
        l.write(&second).unwrap();
        let v = l
            .into_verified(&facts(second.len() as u64), &whole(&second))
            .unwrap();
        assert_eq!(v.hand_off(), 0);
        assert_eq!(&*lb.read(0, second.len()).unwrap(), &second[..]);
        assert_eq!(state(&p, 0), SlotState::HandedOff);

        let (lb, _storage, p) = session(1, Reuse::WipeOnRelease);
        hand_off(&p, 0, 1, 1, &first);
        let mut l = grant_slot(&p, 0, 1, 2).unwrap();
        assert!(l.spare(SLOT_SIZE as u64).unwrap().iter().all(|x| *x == 0));
        l.commit(0).unwrap();
        drop(l);
        assert!(lb.read(0, SLOT_SIZE).unwrap().iter().all(|x| *x == 0));
    }
}
