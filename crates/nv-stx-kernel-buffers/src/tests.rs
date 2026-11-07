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

/// The windowed verify: the lease carries the verifier's per-window CRCs, equal to a separate pass over each window
/// of its view, for that window size only; a narrowing to all of its bytes keeps them and any other drops them. DENY:
/// a flipped byte is refused as by `into_verified`, the lease coming back unchanged.
#[test]
fn a_windowed_verify_carries_window_crcs_only_for_its_unnarrowed_bytes() {
    let crc = |b: &[u8]| {
        nv_stx_transport::local_ipc::channel::WindowCrc::crc32c(
            &nv_stx_transport::local_ipc::channel::Crc32c,
            b,
        )
    };
    let p = pool(1, 8192);
    let rec = record(5000);
    let mut l = grant(&p, 1, 1).unwrap();
    l.write(&rec).unwrap();
    let v = l
        .into_verified_windowed(&facts(5000), &whole(&rec), 2048)
        .unwrap();
    let want: Vec<u32> = rec.chunks(2048).map(crc).collect();
    assert_eq!(v.window_crcs(2048), Some(&want[..]));
    assert_eq!(v.window_crcs(4096), None, "another window size has none");
    let v = v.narrow(0, 5000).unwrap();
    assert_eq!(
        v.window_crcs(2048),
        Some(&want[..]),
        "a narrowing to all of it keeps them"
    );
    let v = v.narrow(1, 4999).unwrap();
    assert_eq!(
        v.window_crcs(2048),
        None,
        "a narrowing that moves the start drops them"
    );
    drop(v);

    let mut bad = rec.clone();
    bad[4000] ^= 0x10;
    let mut l = grant(&p, 2, 2).unwrap();
    l.write(&bad).unwrap();
    let (back, e) = l
        .into_verified_windowed(&facts(5000), &whole(&rec), 2048)
        .err()
        .unwrap();
    assert!(matches!(e, VerifyError::Crc { block: None, .. }), "{e:?}");
    assert_eq!(back.view(), &bad[..], "the refused lease is unchanged");
    back.release();
    assert_eq!(p.available(), 1);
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
