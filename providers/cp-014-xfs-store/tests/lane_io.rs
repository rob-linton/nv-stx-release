//! D36 WP-D0-15 S4a: the CP-014 lane on a real filesystem (SEAM-04 §3.4, §3.15, §3.17).
//!
//! - T1: round trip at the size edges; receipts after the sync, monotone `sync_seq`; locators decode and match.
//! - T2: integrity, both halves. A flipped payload byte fails exactly the reads that touch its block, and no byte is
//!   returned (CT-PF-12 unit half on the write path). A flipped prefix byte is refused.
//! - T3: ownership, both halves. The wrong tenant, namespace, allocation, record ID or segment is refused; the right
//!   owner reads (INV-PF-09). A record of another owner is refused before any write, and the lane stays usable.
//! - T6: confinement, both halves. A symlink at `s/` or at the allocation directory, or a missing allocation
//!   directory, is refused and nothing is written outside the root (INV-PF-10).
//!
//! Development evidence on the test filesystem: no durability qualification is claimed (flush profile 99).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

mod common;

use std::io::{Read, Seek, SeekFrom, Write};

use common::*;
use nv_stx_cp_014_xfs_store::lane::{
    Lane, LaneReceipt, ReadScratch, RecordWrite, SegmentOwner, SegmentReader, allocation_dir,
    segment_path,
};
use nv_stx_errors::{ErrorCode, pf};
use nv_stx_format::crc32c::crc32c;
use nv_stx_format::locator::{decode_locator, encode_locator};
use nv_stx_format::record::{DecodeOptions, TRAILER_LEN, decode_record_prefix};

const SIZES: [usize; 7] = [0, 1, 4095, 4096, 4097, 1 << 20, (1 << 20) + 1];

fn code(e: &nv_stx_errors::NvStxError) -> ErrorCode {
    e.code()
}

/// T1b: record alignment and the first record offset (SEAM-04 0.9 §3.7: `max(4096, record_alignment)`).
/// - PRESERVE at 512: the first record starts at 4096, never at 512 inside the header block, and the header still
///   decodes after the append.
/// - PRESERVE at 65536: the first record starts at 65536, the gap after the header block is never written (it reads
///   back as zeros from the sparse file), and every offset and span is a multiple of the alignment.
/// - In both cases two records read back and the file ends where the last span ends.
/// - DENY: an alignment outside 512..=65536 is refused before anything is written.
#[test]
fn t1b_first_record_offset_follows_the_alignment() {
    let pool = Pool::new(&OWNER);
    let mut h = segment_header(&OWNER, test_id(0x5A, 1), 1 << 30);
    h.record_alignment = 131_072;
    h.check_block_size = 65536;
    let e = Lane::create(pool.fd(), h).err().unwrap();
    assert_eq!(code(&e), pf::PF_FORMAT_UNSUPPORTED);
    assert!(
        !pool
            .file(&format!("{}/s", allocation_dir(&OWNER.allocation_id)))
            .exists()
    );

    // (alignment, check_block_size, expected first record offset), the offsets written out from §3.7 by hand
    for (n, (align, cbs, first)) in [(512u32, 4096u32, 4096u64), (65536, 65536, 65536)]
        .into_iter()
        .enumerate()
    {
        let seg = test_id(0x5A, 2 + n as u64);
        let mut h = segment_header(&OWNER, seg, 1 << 30);
        h.record_alignment = align;
        h.check_block_size = cbs;
        let mut lane = Lane::create(pool.fd(), h).unwrap();
        let (p0, p1) = (pattern(5, 9000), pattern(6, 70_000));
        let mut b = [
            RecordWrite {
                header: record_header(&OWNER, test_id(0xA5, 2 * n as u64), p0.len() as u64),
                payload: &p0,
            },
            RecordWrite {
                header: record_header(&OWNER, test_id(0xA5, 2 * n as u64 + 1), p1.len() as u64),
                payload: &p1,
            },
        ];
        let mut out = Vec::new();
        lane.append(&mut b, &RawCodes, &mut out).unwrap();
        let a = u64::from(align);
        assert_eq!(out[0].locator.offset, first, "alignment {align}");
        assert_eq!(
            out[1].locator.offset,
            first + u64::from(out[0].locator.span_len)
        );
        for r in &out {
            assert_eq!(r.locator.offset % a, 0);
            assert_eq!(u64::from(r.locator.span_len) % a, 0);
        }
        let end = out[1].locator.offset + u64::from(out[1].locator.span_len);
        assert_eq!(lane.synced_len(), end);
        let path = pool.file(&segment_path(&OWNER.allocation_id, &seg));
        let bytes = std::fs::read(&path).unwrap();
        // zero-ahead (D36): the file may run past the records with written zeros, never with anything else
        assert!(bytes.len() as u64 >= end);
        assert!(bytes[end as usize..].iter().all(|&x| x == 0));
        assert!(bytes[4096..first as usize].iter().all(|&x| x == 0));

        let reader = SegmentReader::open(pool.fd(), &seg, &OWNER).unwrap();
        assert_eq!(reader.header().record_alignment, align);
        for (r, p) in out.iter().zip([&p0, &p1]) {
            let mut back = vec![0u8; p.len()];
            reader
                .read_range(
                    &r.locator,
                    &r.record_id,
                    0,
                    &mut back,
                    &RawCodes,
                    &mut ReadScratch::default(),
                )
                .unwrap();
            assert_eq!(&back, p);
        }
    }
}

/// Writes one batch of SIZES and returns (lane, payloads, receipts).
fn write_sizes(pool: &Pool, seg: [u8; 16]) -> (Lane, Vec<Vec<u8>>, Vec<LaneReceipt>) {
    let mut lane = Lane::create(pool.fd(), segment_header(&OWNER, seg, 1 << 30)).unwrap();
    let payloads: Vec<Vec<u8>> = SIZES
        .iter()
        .enumerate()
        .map(|(i, n)| pattern(i as u64, *n))
        .collect();
    let mut batch: Vec<RecordWrite<'_>> = payloads
        .iter()
        .enumerate()
        .map(|(i, p)| RecordWrite {
            header: record_header(&OWNER, test_id(0xA0, i as u64), p.len() as u64),
            payload: p,
        })
        .collect();
    let mut out = Vec::new();
    lane.append(&mut batch, &RawCodes, &mut out).unwrap();
    drop(batch);
    (lane, payloads, out)
}

#[test]
fn t1_round_trip_at_the_size_edges() {
    let pool = Pool::new(&OWNER);
    let seg = test_id(0x51, 1);
    let (mut lane, payloads, receipts) = write_sizes(&pool, seg);
    assert_eq!(receipts.len(), SIZES.len());
    assert!(receipts.iter().all(|r| r.sync_seq == 1));
    assert_eq!(lane.synced_len(), {
        let l = receipts.last().unwrap().locator;
        l.offset + u64::from(l.span_len)
    });
    // a second batch: the next sync
    let more = pattern(99, 10_000);
    let mut b2 = [RecordWrite {
        header: record_header(&OWNER, test_id(0xA1, 0), more.len() as u64),
        payload: &more,
    }];
    let mut out2 = Vec::new();
    lane.append(&mut b2, &RawCodes, &mut out2).unwrap();
    assert_eq!(out2[0].sync_seq, 2);
    assert_eq!(out2[0].record_sequence, SIZES.len() as u64 + 1);
    assert_eq!(
        out2[0].locator.offset,
        lane.synced_len() - u64::from(out2[0].locator.span_len)
    );

    let reader = SegmentReader::open(pool.fd(), &seg, &OWNER).unwrap();
    let mut scratch = ReadScratch::default();
    for (r, p) in receipts.iter().zip(&payloads) {
        // the locator round-trips its 80-byte form and names this segment
        let l = decode_locator(&encode_locator(&r.locator).unwrap()).unwrap();
        assert_eq!(l, r.locator);
        l.check_segment(reader.header()).unwrap();
        assert_eq!(r.stored_length, p.len() as u64);
        // the receipt's payload CRC (combined from the block table since the lane makes one CRC pass per record)
        // equals the byte-table reference CRC of the caller's bytes: an oracle independent of crc-fast and the combine
        assert_eq!(
            r.payload_crc32c,
            nv_stx_format::crc32c::crc32c_table(0, p),
            "payload of {} bytes",
            p.len()
        );
        // full read (trailer and payload CRC checked)
        let mut all = vec![0u8; p.len()];
        reader
            .read_range(
                &r.locator,
                &r.record_id,
                0,
                &mut all,
                &RawCodes,
                &mut scratch,
            )
            .unwrap();
        assert_eq!(&all, p);
        // partial, unaligned ranges across block edges
        for (s, n) in [(1usize, 5000usize), (4095, 2), (4096, 4096), (0, 1)] {
            if s + n <= p.len() {
                let mut part = vec![0u8; n];
                reader
                    .read_range(
                        &r.locator,
                        &r.record_id,
                        s as u64,
                        &mut part,
                        &RawCodes,
                        &mut scratch,
                    )
                    .unwrap();
                assert_eq!(&part[..], &p[s..s + n], "size {} range {s}+{n}", p.len());
            }
        }
        // a range past the payload is refused
        let mut over = vec![0u8; 2];
        let e = reader
            .read_range(
                &r.locator,
                &r.record_id,
                p.len() as u64,
                &mut over,
                &RawCodes,
                &mut scratch,
            )
            .unwrap_err();
        assert_eq!(code(&e), pf::PF_LENGTH_OVERFLOW);
    }
    // the second batch's record reads too
    let mut back = vec![0u8; more.len()];
    reader
        .read_range(
            &out2[0].locator,
            &out2[0].record_id,
            0,
            &mut back,
            &RawCodes,
            &mut scratch,
        )
        .unwrap();
    assert_eq!(back, more);
}

fn prefix_len_on_disk(pool: &Pool, seg: &[u8; 16], r: &LaneReceipt) -> u64 {
    let mut f = std::fs::File::open(pool.file(&segment_path(&OWNER.allocation_id, seg))).unwrap();
    let mut b = vec![0u8; 32 * 1024];
    f.seek(SeekFrom::Start(r.locator.offset)).unwrap();
    let n = f.read(&mut b).unwrap();
    decode_record_prefix(&b[..n], &RawCodes, DecodeOptions::default())
        .unwrap()
        .prefix_len as u64
}

fn flip(pool: &Pool, seg: &[u8; 16], at: u64) {
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(pool.file(&segment_path(&OWNER.allocation_id, seg)))
        .unwrap();
    let mut b = [0u8; 1];
    f.seek(SeekFrom::Start(at)).unwrap();
    f.read_exact(&mut b).unwrap();
    b[0] ^= 0x40;
    f.seek(SeekFrom::Start(at)).unwrap();
    f.write_all(&b).unwrap();
}

/// Rewrites `len` bytes of the segment at `at` through `f`; returns the bytes as they were.
fn rewrite(pool: &Pool, seg: &[u8; 16], at: u64, len: usize, f: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(pool.file(&segment_path(&OWNER.allocation_id, seg)))
        .unwrap();
    let mut b = vec![0u8; len];
    file.seek(SeekFrom::Start(at)).unwrap();
    file.read_exact(&mut b).unwrap();
    let before = b.clone();
    f(&mut b);
    file.seek(SeekFrom::Start(at)).unwrap();
    file.write_all(&b).unwrap();
    before
}

/// T2b (S6.9 follow-up; SEAM-04 §3.17 step 4, INV-PF-13): a window that ends the record checks the trailer, as a full
/// read does, so a whole read in read-window pieces never releases its last piece with a bad trailer.
/// - DENY: a damaged trailer (its own CRC), and a self-consistent trailer whose payload CRC differs from the block
///   table, each refuse every read that ends at the record's end, the full read included; no byte is returned.
/// - PRESERVE: windows that stop short of the end still read the right bytes; with the trailer restored, the end
///   window reads again.
#[test]
fn t2b_a_window_that_ends_the_record_checks_the_trailer() {
    let pool = Pool::new(&OWNER);
    let seg = test_id(0x53, 1);
    let (_lane, payloads, receipts) = write_sizes(&pool, seg);
    let reader = SegmentReader::open(pool.fd(), &seg, &OWNER).unwrap();
    let mut scratch = ReadScratch::default();
    // the 1 MiB + 1 byte record: 257 blocks, the last one byte
    let (r, p) = (&receipts[6], &payloads[6]);
    let n = p.len() as u64;
    let toff = r.locator.offset + u64::from(r.locator.span_len) - TRAILER_LEN as u64;
    let mut read = |s: u64, len: usize| {
        let mut out = vec![0xEEu8; len];
        let res = reader.read_range(
            &r.locator,
            &r.record_id,
            s,
            &mut out,
            &RawCodes,
            &mut scratch,
        );
        (res, out)
    };
    let (res, out) = read(n - 1, 1);
    res.unwrap();
    assert_eq!(out[..], p[p.len() - 1..]);
    type Damage = fn(&mut [u8]);
    let damage: [(&str, Damage); 2] = [
        ("own crc", |t| t[5] ^= 0x40),
        ("payload crc", |t| {
            t[36] ^= 0x01;
            let own = crc32c(&t[..44]);
            t[44..48].copy_from_slice(&own.to_le_bytes());
        }),
    ];
    for (name, f) in damage {
        let before = rewrite(&pool, &seg, toff, TRAILER_LEN, f);
        let tail = (n - (1 << 19)) as usize;
        for (s, len) in [(n - 1, 1usize), (1 << 19, tail), (0, p.len())] {
            let (res, out) = read(s, len);
            let e = res.unwrap_err();
            assert_eq!(code(&e), pf::PF_CHECKSUM_MISMATCH, "{name}: {s}+{len}");
            let untouched = out.iter().all(|b| *b == 0xEE);
            assert!(untouched, "{name}: no byte for {s}+{len}");
        }
        for (s, len) in [(0u64, 4096usize), (4096, (1 << 20) - 4096)] {
            let (res, out) = read(s, len);
            res.unwrap();
            let want = &p[s as usize..s as usize + len];
            assert_eq!(out[..], *want, "{name}: {s}+{len}");
        }
        let restore = |t: &mut [u8]| t.copy_from_slice(&before);
        rewrite(&pool, &seg, toff, TRAILER_LEN, restore);
    }
    let (res, out) = read(n - 1, 1);
    res.unwrap();
    assert_eq!(out[..], p[p.len() - 1..]);
}

#[test]
fn t2_a_corrupt_block_fails_only_the_reads_that_touch_it() {
    let pool = Pool::new(&OWNER);
    let seg = test_id(0x52, 1);
    let (_lane, payloads, receipts) = write_sizes(&pool, seg);
    let reader = SegmentReader::open(pool.fd(), &seg, &OWNER).unwrap();
    let mut scratch = ReadScratch::default();
    // the 1 MiB record: corrupt one byte in block 1
    let (r, p) = (&receipts[5], &payloads[5]);
    let pl = prefix_len_on_disk(&pool, &seg, r);
    flip(&pool, &seg, r.locator.offset + pl + 5000);
    // DENY: block 1 alone, a range across it, and the full read; the caller's buffer is untouched
    for (s, n) in [(4096u64, 100usize), (4000, 2000), (0, p.len())] {
        let mut out = vec![0xEEu8; n];
        let e = reader
            .read_range(
                &r.locator,
                &r.record_id,
                s,
                &mut out,
                &RawCodes,
                &mut scratch,
            )
            .unwrap_err();
        assert_eq!(code(&e), pf::PF_CHECKSUM_MISMATCH, "range {s}+{n}");
        assert!(
            out.iter().all(|b| *b == 0xEE),
            "no byte returned for {s}+{n}"
        );
    }
    // PRESERVE: blocks 0 and 2 still read, with the right bytes
    for (s, n) in [(0u64, 4096usize), (8192, 4096), (8200, 10)] {
        let mut out = vec![0u8; n];
        reader
            .read_range(
                &r.locator,
                &r.record_id,
                s,
                &mut out,
                &RawCodes,
                &mut scratch,
            )
            .unwrap();
        assert_eq!(&out[..], &p[s as usize..s as usize + n]);
    }
    // a flipped prefix byte of another record: refused (prefix CRC), never read as a record
    let r2 = &receipts[4];
    flip(&pool, &seg, r2.locator.offset + 50);
    let mut out = vec![0u8; 10];
    let e = reader
        .read_range(
            &r2.locator,
            &r2.record_id,
            0,
            &mut out,
            &RawCodes,
            &mut scratch,
        )
        .unwrap_err();
    assert_eq!(code(&e), pf::PF_CHECKSUM_MISMATCH);
    // other records are unaffected
    let mut ok = vec![0u8; payloads[3].len()];
    reader
        .read_range(
            &receipts[3].locator,
            &receipts[3].record_id,
            0,
            &mut ok,
            &RawCodes,
            &mut scratch,
        )
        .unwrap();
    assert_eq!(ok, payloads[3]);
}

#[test]
fn t3_only_the_owner_reads_and_writes() {
    let pool = Pool::new(&OWNER);
    let seg = test_id(0x53, 1);
    let (mut lane, payloads, receipts) = write_sizes(&pool, seg);
    // DENY: another tenant, namespace or security domain opening the segment
    for other in [
        SegmentOwner {
            tenant_id: [0xD3; 16],
            ..OWNER
        },
        SegmentOwner {
            namespace_id: [0xD4; 16],
            ..OWNER
        },
        SegmentOwner {
            security_domain_id: [0xD5; 16],
            ..OWNER
        },
        SegmentOwner {
            pool_id: [0xD1; 16],
            ..OWNER
        },
    ] {
        let e = SegmentReader::open(pool.fd(), &seg, &other).err().unwrap();
        assert_eq!(code(&e), pf::PF_OWNERSHIP_MISMATCH);
    }
    // another allocation names another path: absent, refused, never created
    let other_alloc = SegmentOwner {
        allocation_id: [0xD2; 16],
        ..OWNER
    };
    let e = SegmentReader::open(pool.fd(), &seg, &other_alloc)
        .err()
        .unwrap();
    assert_eq!(code(&e), pf::PF_OWNERSHIP_MISMATCH);
    assert!(
        !pool
            .file(&allocation_dir(&other_alloc.allocation_id))
            .exists()
    );
    // PRESERVE: the owner reads
    let reader = SegmentReader::open(pool.fd(), &seg, &OWNER).unwrap();
    let mut scratch = ReadScratch::default();
    let (r, p) = (&receipts[2], &payloads[2]);
    let mut out = vec![0u8; p.len()];
    reader
        .read_range(
            &r.locator,
            &r.record_id,
            0,
            &mut out,
            &RawCodes,
            &mut scratch,
        )
        .unwrap();
    assert_eq!(&out, p);
    // DENY: the right locator with another record ID, and a locator for another segment
    let e = reader
        .read_range(
            &r.locator,
            &test_id(0xEE, 9),
            0,
            &mut out,
            &RawCodes,
            &mut scratch,
        )
        .unwrap_err();
    assert_eq!(code(&e), pf::PF_OWNERSHIP_MISMATCH);
    let mut foreign = r.locator;
    foreign.segment_id = test_id(0x99, 9);
    let e = reader
        .read_range(&foreign, &r.record_id, 0, &mut out, &RawCodes, &mut scratch)
        .unwrap_err();
    assert_eq!(code(&e), pf::PF_OWNERSHIP_MISMATCH);
    // a record of another namespace is refused before any write; the lane stays usable
    let before = lane.synced_len();
    let x = pattern(7, 100);
    let mut bad = [RecordWrite {
        header: record_header(
            &SegmentOwner {
                namespace_id: [0xD4; 16],
                ..OWNER
            },
            test_id(0xB0, 0),
            100,
        ),
        payload: &x,
    }];
    let mut outr = Vec::new();
    let e = lane.append(&mut bad, &RawCodes, &mut outr).unwrap_err();
    assert_eq!(code(&e), pf::PF_OWNERSHIP_MISMATCH);
    assert!(outr.is_empty());
    assert_eq!(lane.synced_len(), before);
    let mut good = [RecordWrite {
        header: record_header(&OWNER, test_id(0xB1, 0), 100),
        payload: &x,
    }];
    lane.append(&mut good, &RawCodes, &mut outr).unwrap();
    assert_eq!(outr.len(), 1);
    assert_eq!(outr[0].locator.offset, before);
}

#[cfg(unix)]
#[test]
fn t6_paths_stay_beneath_the_pool_root() {
    use std::os::unix::fs::symlink;
    let pool = Pool::new(&OWNER);
    let outside = pool.path.with_extension("outside");
    std::fs::create_dir_all(&outside).unwrap();
    // DENY: `s` is a symlink out of the root
    let alloc = pool.file(&allocation_dir(&OWNER.allocation_id));
    symlink(&outside, alloc.join("s")).unwrap();
    let e = Lane::create(pool.fd(), segment_header(&OWNER, test_id(0x56, 1), 1 << 30))
        .err()
        .unwrap();
    assert_eq!(code(&e), pf::PF_OWNERSHIP_MISMATCH);
    assert!(is_empty_dir(&outside), "nothing written outside the root");
    // DENY: the allocation directory itself is a symlink out of the root
    let o2 = SegmentOwner {
        allocation_id: [0xE2; 16],
        ..OWNER
    };
    let a2 = pool.file(&allocation_dir(&o2.allocation_id));
    std::fs::create_dir_all(a2.parent().unwrap()).unwrap();
    symlink(&outside, &a2).unwrap();
    let e = Lane::create(pool.fd(), segment_header(&o2, test_id(0x56, 2), 1 << 30))
        .err()
        .unwrap();
    assert_eq!(code(&e), pf::PF_OWNERSHIP_MISMATCH);
    assert!(is_empty_dir(&outside));
    // DENY: a missing allocation directory is refused and not created
    let o3 = SegmentOwner {
        allocation_id: [0xE3; 16],
        ..OWNER
    };
    let e = Lane::create(pool.fd(), segment_header(&o3, test_id(0x56, 3), 1 << 30))
        .err()
        .unwrap();
    assert_eq!(code(&e), pf::PF_OWNERSHIP_MISMATCH);
    assert!(!pool.file(&allocation_dir(&o3.allocation_id)).exists());
    // PRESERVE: a clean allocation creates its segment beneath the root
    let pool2 = Pool::new(&OWNER);
    let seg = test_id(0x56, 4);
    Lane::create(pool2.fd(), segment_header(&OWNER, seg, 1 << 30)).unwrap();
    assert!(
        pool2
            .file(&segment_path(&OWNER.allocation_id, &seg))
            .is_file()
    );
    let _ = std::fs::remove_dir_all(&outside);
}
