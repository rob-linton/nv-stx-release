//! S4.18 T2-1e: the §3.10.3 inventory entry and part codec and the two §3.8 roots, against hand-laid bytes.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use super::*;

fn sha(b: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    let mut o = [0u8; 32];
    o.copy_from_slice(d.as_ref());
    o
}

fn entry(rid: u8) -> Entry {
    Entry {
        record_id: [rid; 16],
        stored_len: 0x0102_0304,
        sha256: [0xAB; 32],
        representation: 0x0201,
        security_domain: [0x5D; 16],
        op: OP_PRESENT,
    }
}

#[test]
fn an_entry_is_the_75_bytes_of_the_section_3_10_3_row_big_endian() {
    let e = entry(0x11);
    let b = e.encode();
    // the oracle: the row laid out by hand
    let mut want = vec![0x11; 16];
    want.extend_from_slice(&[0, 0, 0, 0, 1, 2, 3, 4]);
    want.extend_from_slice(&[0xAB; 32]);
    want.extend_from_slice(&[0x02, 0x01]);
    want.extend_from_slice(&[0x5D; 16]);
    want.push(1);
    assert_eq!(b.to_vec(), want);
    assert_eq!(Entry::decode(&b), Some(e));
    // DENY: another length or an op other than 1 or 2
    assert_eq!(Entry::decode(&b[..74]), None);
    let mut bad = b;
    bad[74] = 3;
    assert_eq!(Entry::decode(&bad), None);
}

#[test]
fn a_part_is_strictly_ascending_entries_and_round_trips() {
    let es = [entry(1), entry(2), entry(9)];
    let body = encode_part(&es).unwrap();
    assert_eq!(body.len(), 3 * ENTRY_LEN);
    assert_eq!(decode_part(&body).unwrap(), es.to_vec());
    // DENY: unsorted or duplicated entries, a partial entry
    assert_eq!(encode_part(&[entry(2), entry(1)]), None);
    assert_eq!(encode_part(&[entry(2), entry(2)]), None);
    let swapped = [&body[ENTRY_LEN..2 * ENTRY_LEN], &body[..ENTRY_LEN]].concat();
    assert_eq!(decode_part(&swapped), None);
    assert_eq!(decode_part(&body[..body.len() - 1]), None);
    // a loopback part fits the 128 KiB inline bound
    const { assert!(PART_ENTRIES * ENTRY_LEN < 128 * 1024) };
}

#[test]
fn the_roots_are_the_container_merkle_over_sorted_leaves() {
    // the empty inventory and the empty data are the empty root
    let empty = sha(b"NXBK-empty");
    assert_eq!(merkle_root(&[], &sha).unwrap(), empty);
    let none = data_commitment(&[], &sha).unwrap();
    assert_eq!((none.merkle_root, none.objects, none.bytes), (empty, 0, 0));
    // one entry: leaf = SHA-256(0x00 ‖ entry)
    let e = entry(4);
    assert_eq!(
        merkle_root(&[e], &sha).unwrap(),
        sha(&[&[0u8][..], &e.encode()].concat())
    );
    assert_eq!(
        merkle_root(&[entry(5), entry(4)], &sha),
        Err(MerkleError::NotSorted)
    );
    // data: key ‖ sha256 ‖ size, sorted by key; counts and bytes
    let a = ("rec/aa/x/00000000.rc".to_string(), [1u8; 32], 10u64);
    let b = ("rec/aa/x/00000001.rc".to_string(), [2u8; 32], 7u64);
    let c = data_commitment(&[a.clone(), b.clone()], &sha).unwrap();
    let leaf = |o: &RecObject| sha(&[&[0u8][..], &data_leaf(&o.0, &o.1, o.2)].concat());
    let mut node = vec![1u8];
    node.extend_from_slice(&leaf(&a));
    node.extend_from_slice(&leaf(&b));
    assert_eq!((c.merkle_root, c.objects, c.bytes), (sha(&node), 2, 17));
    assert_eq!(
        &data_leaf(&a.0, &a.1, a.2)[a.0.len() + 32..],
        &10u64.to_be_bytes()
    );
    assert_eq!(data_commitment(&[b, a], &sha), Err(MerkleError::NotSorted));
}
