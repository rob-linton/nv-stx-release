//! S4.12b A1: the publication of a body of several erasure-coded stripes (`publication_ec.rs`), on the publication unit
//! tests' metadata double.

use super::*;
use crate::pipeline::ec::{EcRows, EcStripeRows};
use nv_stx_format::crc32c::crc32c;
use nv_stx_format::stripe::{
    CODING_MATRIX_VERSION_1, CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, STRIPE_AUTH_TAG_LEN,
    StripeAuthKey, StripeDescriptorV1, StripeFragment, StripeMember, encode_stripe_descriptor,
    encode_stripe_descriptor_v2,
};
use nv_stx_metadata::authority::StripeDescriptorKey;
use nv_stx_metadata::records::record_directory::{RecordDirectoryEntry, StripeDescriptorBody};
use nv_stx_types::id::EcGroupId;

/// Every record of the case is this long (one fragment length).
const RS: u64 = 1000;

/// The rows of a 4+2 body of `data` receipts (a multiple of 4) cut into stripes of 4 ([`rows_k`]).
fn rows(
    ctx: &RequestContext,
    data: &[DurabilityReceipt],
    group: impl Fn(usize) -> [u8; 32],
) -> EcRows {
    rows_k(ctx, data, 4, group)
}

/// The rows of a `k`+2 body of `data` receipts (a multiple of `k`) cut into stripes of `k`: stripe `j` has ID
/// `[j, 0xEC, 0xEC, ..]`, parity records `[j, 0xC7 + i, 0xC7, ..]` (`i` 0 and 1), and group digest `group(j)`.
fn rows_k(
    ctx: &RequestContext,
    data: &[DurabilityReceipt],
    k: u8,
    group: impl Fn(usize) -> [u8; 32],
) -> EcRows {
    let scope = ctx.scope();
    let stripes = data
        .chunks(usize::from(k))
        .enumerate()
        .map(|(j, d)| {
            let j8 = u8::try_from(j).unwrap();
            let parity: Vec<DurabilityReceipt> = (0..2u8)
                .map(|i| {
                    let mut r = receipt(0xF0, RS, 2);
                    let mut id = [0xC7; 16];
                    id[0] = j8;
                    id[1] = 0xC7 + i;
                    r.record_id = RecordId::from_bytes(id).unwrap();
                    r
                })
                .collect();
            let all: Vec<&DurabilityReceipt> = d.iter().chain(&parity).collect();
            let mut sid = [0xEC; 16];
            sid[0] = j8;
            let stripe_id = EcGroupId::from_bytes(sid).unwrap();
            let desc = StripeDescriptorV1 {
                k,
                m: 2,
                coding_scheme: CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL,
                coding_matrix_version: CODING_MATRIX_VERSION_1,
                stripe_id: *stripe_id.as_bytes(),
                tenant_id: *scope.tenant.as_bytes(),
                namespace_id: *scope.namespace.as_bytes(),
                security_domain_id: [15; 16],
                stripe_generation: 1,
                topology_generation: 1,
                stripe_data_length: d.iter().map(|r| r.stored_length).sum(),
                fragment_length: RS,
                members: all
                    .iter()
                    .enumerate()
                    .map(|(i, r)| StripeMember {
                        record_id: *r.record_id.as_bytes(),
                        group_offset: i as u64 * RS,
                        span: u32::try_from(r.stored_length).unwrap(),
                    })
                    .collect(),
                fragments: (0..k + 2)
                    .map(|i| StripeFragment {
                        fragment_index: i,
                        fragment_crc32c: crc32c(&[i]),
                    })
                    .collect(),
                group_sha256: group(j),
            };
            // S4.12b C2: a stripe of sealed data members publishes a tagged (v2) descriptor, a raw one an untagged (v1)
            let sealed = d
                .iter()
                .any(|r| r.representation.encryption != crate::pipeline::put::RAW.encryption);
            let descriptor = if sealed {
                let key = StripeAuthKey {
                    key_id: [0x4b; 16],
                    key_version: 1,
                };
                encode_stripe_descriptor_v2(&desc, key, |_| {
                    Ok::<_, ()>([0x7a; STRIPE_AUTH_TAG_LEN])
                })
                .unwrap()
                .unwrap()
            } else {
                encode_stripe_descriptor(&desc).unwrap()
            };
            EcStripeRows {
                stripe_id,
                descriptor,
                parity,
            }
        })
        .collect();
    EcRows { k, m: 2, stripes }
}

fn publish_with(
    md: &Mem,
    ctx: &RequestContext,
    c: &Case,
    ec: &EcRows,
) -> Result<PublishOutcome, NvStxError> {
    let mut req = c.req(ctx);
    req.ec = Some(ec);
    block_on(publish_paced(md, &req, &TestPacer::new()))
}

/// Each stripe's own digest: distinct per stripe, never the whole object's.
fn own(j: usize) -> [u8; 32] {
    sha(&[b's', u8::try_from(j).unwrap()])
}

/// ALLOW: a body of two 4+2 stripes (8 data records) publishes both StripeDescriptor rows verbatim in one commit;
/// every data record's directory entry names its own stripe at its member index (record i: stripe i / 4, member
/// i mod 4), and each parity record has its entry (member 4 or 5 of its stripe) and its RecordOwner row.
#[test]
fn s412b_a1_two_stripes_publish_their_descriptors_and_stamp_every_member() {
    let ctx = context();
    let md = Mem::default();
    let c = Case::new(0x12, 0x62, &[RS; 8]);
    let ec = rows(&ctx, &c.receipts, own);
    publish_with(&md, &ctx, &c, &ec).unwrap();
    assert_eq!(counts(&md).1, 1, "one commit");
    for (j, s) in ec.stripes().iter().enumerate() {
        let body = read::<StripeDescriptorBody>(
            &md,
            &ctx,
            &StripeDescriptorKey {
                stripe: s.stripe_id(),
            },
        )
        .unwrap_or_else(|| panic!("stripe {j}'s descriptor row"));
        assert_eq!(
            body.record.as_bytes(),
            s.descriptor(),
            "stripe {j} verbatim"
        );
        for (i, r) in c.receipts[j * 4..j * 4 + 4]
            .iter()
            .chain(s.parity())
            .enumerate()
        {
            let e = read::<RecordDirectoryEntry>(&md, &ctx, &c.dir_key(r.record_id))
                .unwrap_or_else(|| panic!("stripe {j} member {i}'s entry"))
                .record;
            let sref = e.stripe.expect("every member names its stripe");
            assert_eq!(
                sref.stripe_id,
                s.stripe_id().as_bytes().to_vec(),
                "stripe {j} member {i}"
            );
            assert_eq!(
                sref.member_index,
                u32::try_from(i).unwrap(),
                "stripe {j} member {i}"
            );
        }
    }
    // 8 data and 4 parity records: one directory row and one owner row each
    let all: Vec<DurabilityReceipt> = c
        .receipts
        .iter()
        .cloned()
        .chain(ec.stripes().iter().flat_map(|s| s.parity().to_vec()))
        .collect();
    assert_eq!(all.len(), 12);
    assert_every_entry_has_its_owner(&md, &ctx, &c.put, &all);
}

/// DENY (SEAM-04 owner ruling 1(c)): a raw stripe of a body of several stripes whose group digest is the whole
/// object's (the verdict's) is refused `ERR_INTERNAL` before any transaction, and so is a stripe set that does not cover
/// the records; nothing is written. PRESERVE: the same body with each stripe's own digest
/// publishes (the ALLOW above); a zero group is R-F's (the test below).
#[test]
fn s412b_a1_deny_a_whole_object_or_zero_group_digest_publishes_nothing() {
    let ctx = context();
    let c = Case::new(0x12, 0x62, &[RS; 8]);
    let whole = *c.verdict.digest().expect("whole digest");
    let mut short = rows(&ctx, &c.receipts, own);
    short.stripes.pop();
    for (what, ec) in [
        (
            "whole-object digest",
            rows(&ctx, &c.receipts, |j| if j == 1 { whole } else { own(j) }),
        ),
        ("a stripe missing", short),
    ] {
        let md = Mem::default();
        let e = publish_with(&md, &ctx, &c, &ec).unwrap_err();
        assert_eq!(e.code(), err::ERR_INTERNAL, "{what}");
        assert_eq!(counts(&md), (0, 0, 0, 0), "{what}: nothing written");
    }
}

/// R-F (operator q44, one SHA-256 per PUT byte; XO ruling of 17 November 2026, option (d)). ALLOW: a raw body of two
/// stripes whose groups are zero (no group digest) publishes both descriptors verbatim in one commit; a descriptor
/// written before the ruling, with each stripe's own SHA-256, still publishes (the A1 ALLOW above). DENY: a SEALED body
/// of two stripes with a zero group is refused before any transaction (its ciphertext digest is what its tag binds),
/// and nothing is written.
#[test]
fn rf_raw_stripes_publish_without_a_group_digest_and_sealed_ones_never_do() {
    let ctx = context();
    let c = Case::new(0x12, 0x62, &[RS; 8]);
    let md = Mem::default();
    let ec = rows(&ctx, &c.receipts, |_| [0; 32]);
    publish_with(&md, &ctx, &c, &ec).unwrap();
    assert_eq!(counts(&md).1, 1, "one commit");
    for (j, s) in ec.stripes().iter().enumerate() {
        let body = read::<StripeDescriptorBody>(
            &md,
            &ctx,
            &StripeDescriptorKey {
                stripe: s.stripe_id(),
            },
        )
        .unwrap_or_else(|| panic!("stripe {j}'s descriptor row"));
        assert_eq!(
            body.record.as_bytes(),
            s.descriptor(),
            "stripe {j} verbatim"
        );
    }
    let mut sealed = Case::new(0x12, 0x62, &[RS; 8]);
    for r in &mut sealed.receipts {
        r.representation.encryption = nv_stx_types::repr::ReprTag {
            code: 0x0202,
            version: 1,
        };
    }
    let md = Mem::default();
    let zero = rows(&ctx, &sealed.receipts, |j| {
        if j == 1 { [0; 32] } else { own(j) }
    });
    let e = publish_with(&md, &ctx, &sealed, &zero).unwrap_err();
    assert_eq!(e.code(), err::ERR_INTERNAL, "sealed: zero group");
    assert_eq!(counts(&md), (0, 0, 0, 0), "sealed: nothing written");
}

/// S4.12b C1 (SEAM-04 owner's ruling on #2514): the group rule follows the stripe's own data members. ALLOW: a raw
/// one-stripe body whose group is the verdict's (plaintext) digest; a sealed one-stripe and a sealed two-stripe body
/// whose groups are their own (ciphertext) digests. DENY: a sealed stripe whose group is the verdict's plaintext digest
/// or zero; a raw one-stripe body whose group is not the verdict's (no regression); a sealed stripe with sealed parity.
#[test]
fn s412b_c1_a_sealed_stripe_never_takes_the_plaintext_digest_and_a_raw_one_stripe_must() {
    let ctx = context();
    let check = |c: &Case, ec: &EcRows| {
        let mut req = c.req(&ctx);
        req.ec = Some(ec);
        crate::pipeline::publication::stripe::check(&req).map_err(|e| e.code())
    };
    let sealed = |c: &mut Case| {
        for r in &mut c.receipts {
            r.representation.encryption = nv_stx_types::repr::ReprTag {
                code: 0x0202,
                version: 1,
            };
        }
    };
    let deny = Err(err::ERR_INTERNAL);
    let mut one = Case::new(0x12, 0x62, &[RS; 4]);
    let whole = *one.verdict.digest().expect("whole digest");
    assert_eq!(
        check(&one, &rows(&ctx, &one.receipts, |_| whole)),
        Ok(()),
        "raw: the verdict's"
    );
    assert_eq!(
        check(&one, &rows(&ctx, &one.receipts, own)),
        deny,
        "raw: not the verdict's"
    );
    sealed(&mut one);
    assert_eq!(
        check(&one, &rows(&ctx, &one.receipts, own)),
        Ok(()),
        "sealed: its own"
    );
    assert_eq!(
        check(&one, &rows(&ctx, &one.receipts, |_| whole)),
        deny,
        "sealed: plaintext"
    );
    assert_eq!(
        check(&one, &rows(&ctx, &one.receipts, |_| [0; 32])),
        deny,
        "sealed: zero"
    );
    let mut parity = rows(&ctx, &one.receipts, own);
    parity.stripes[0].parity[1].representation.encryption =
        one.receipts[0].representation.encryption;
    assert_eq!(check(&one, &parity), deny, "sealed parity");
    let mut two = Case::new(0x12, 0x62, &[RS; 8]);
    sealed(&mut two);
    let whole = *two.verdict.digest().expect("whole digest");
    assert_eq!(
        check(&two, &rows(&ctx, &two.receipts, own)),
        Ok(()),
        "two sealed: their own"
    );
    assert_eq!(
        check(
            &two,
            &rows(&ctx, &two.receipts, |j| if j == 1 { whole } else { own(j) })
        ),
        deny,
        "two sealed: one plaintext"
    );
}

// ---- S4.12b A2: an erasure-coded body over one page, published in chunks ----

/// The index of `md`'s applied commit (in order) that wrote the row `key` encodes to, if any.
fn commit_of(md: &Mem, key: &[u8]) -> Option<usize> {
    md.0.lock()
        .unwrap()
        .applied
        .iter()
        .position(|w| w.iter().any(|(k, _)| k.as_slice() == key))
}

/// The encoded keys of stripe `s`'s descriptor and of its parity records' directory entries and owners.
fn stripe_keys(ctx: &RequestContext, c: &Case, s: &EcStripeRows) -> Vec<Vec<u8>> {
    let sc = scope(ctx);
    let mut keys = vec![
        StripeDescriptorKey {
            stripe: s.stripe_id(),
        }
        .encode(&sc)
        .unwrap(),
    ];
    for p in s.parity() {
        keys.push(c.dir_key(p.record_id).encode(&sc).unwrap());
        keys.push(
            RecordOwnerKey {
                record: p.record_id,
            }
            .encode(&sc)
            .unwrap(),
        );
    }
    keys
}

/// S4.12b A2 ALLOW (SEAM-05 INV-IO-04), on the double's per-commit write log: a body of 40 records over one page is
/// published in 3 chunk transactions (16, 16, 8 records) and the version's, at 4+2 (10 stripes, 4 per full chunk) and
/// at 5+2 (8 stripes; 5 does not divide 16, so stripes 3 and 6 span two chunks). Each stripe's descriptor and its parity
/// records' directory entries and owners commit in the chunk of its last data record (record `j × k + k - 1`), none in
/// the version transaction; every data entry commits in its own chunk naming its stripe and member, a spanning stripe's
/// first members one chunk before its descriptor; every entry has its owner in its own commit.
#[test]
fn s412b_a2_chunked_stripes_commit_in_the_chunk_of_their_last_data_record_at_4_2_and_5_2() {
    let ctx = context();
    for (k, descriptors_per_commit, rows_per_commit) in [
        (
            4u8,
            vec![4, 4, 2, 0],
            vec![(24, 24), (24, 24), (12, 12), (0, 0)],
        ),
        (
            5u8,
            vec![3, 3, 2, 0],
            vec![(22, 22), (22, 22), (12, 12), (0, 0)],
        ),
    ] {
        let md = Mem::default();
        let c = Case::new(0x12, 0x62, &[RS; 40]);
        let ec = rows_k(&ctx, &c.receipts, k, own);
        let chunks = owned_chunks(chunk_count(c.receipts.len()));
        assert_eq!(chunks.len(), 3, "harness: three chunks");
        let mut req = c.req(&ctx);
        req.chunks = &chunks;
        req.ec = Some(&ec);
        block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap();
        assert_eq!(
            counts(&md).1,
            4,
            "k {k}: three chunk commits and the version's"
        );
        let sc = scope(&ctx);
        let kk = usize::from(k);
        let mut per = vec![0usize; 4];
        for (j, s) in ec.stripes().iter().enumerate() {
            let closing = (j * kk + kk - 1) / 16;
            for key in stripe_keys(&ctx, &c, s) {
                assert_eq!(
                    commit_of(&md, &key),
                    Some(closing),
                    "k {k}: stripe {j}'s rows in the chunk of its last data record"
                );
            }
            per[closing] += 1;
            let body = read::<StripeDescriptorBody>(
                &md,
                &ctx,
                &StripeDescriptorKey {
                    stripe: s.stripe_id(),
                },
            )
            .unwrap();
            assert_eq!(body.record.as_bytes(), s.descriptor(), "k {k}: verbatim");
        }
        assert_eq!(per, descriptors_per_commit, "k {k}: descriptors per commit");
        for (i, r) in c.receipts.iter().enumerate() {
            let key = c.dir_key(r.record_id);
            assert_eq!(
                commit_of(&md, &key.encode(&sc).unwrap()),
                Some(i / 16),
                "k {k}: record {i} in its own chunk"
            );
            let sref = read::<RecordDirectoryEntry>(&md, &ctx, &key)
                .unwrap()
                .record
                .stripe
                .expect("every data entry names its stripe");
            assert_eq!(
                (sref.stripe_id, sref.member_index),
                (
                    ec.stripes()[i / kk].stripe_id().as_bytes().to_vec(),
                    u32::try_from(i % kk).unwrap()
                ),
                "k {k}: record {i}"
            );
        }
        assert_eq!(owners_per_commit(&md, &ctx), rows_per_commit, "k {k}");
        let all: Vec<DurabilityReceipt> = c
            .receipts
            .iter()
            .cloned()
            .chain(ec.stripes().iter().flat_map(|s| s.parity().to_vec()))
            .collect();
        assert_every_entry_has_its_owner(&md, &ctx, &c.put, &all);
    }
}

/// S4.12b A2 DENY (plan row A2: crash after a chunk -> only unreferenced staging, parity included; SEAM-05 INV-IO-02,
/// INV-IO-23), at 5+2 over 40 records: chunk 1's commit fails (as a crash between chunk transactions leaves it), so the
/// PUT is `IO_CANDIDATE_ABANDONED` with no head and no version. Only chunk 0 is staged: records 0..16's entries, and the
/// parity entries and descriptors of the stripes closing in it (0, 1, 2); stripe 3 spans the cut (records 15..19): its
/// record 15 names it, but it has no descriptor and its parity no row (orphans for the sweep), nor has any later stripe.
/// CP-017's staged-chunk retire (the lease no longer live, no version of the generation) then flips every staged row
/// `Retiring`: the 16 data entries and, through the descriptors, the 6 parity entries no chunk page names.
#[test]
fn s412b_a2_deny_a_crash_after_a_chunk_leaves_only_unreferenced_staging_and_its_parity_retires() {
    let ctx = context();
    let md = Mem::default();
    let c = Case::new(0x12, 0x62, &[RS; 40]);
    let ec = rows_k(&ctx, &c.receipts, 5, own);
    let chunks = owned_chunks(chunk_count(c.receipts.len()));
    let mut req = c.req(&ctx);
    req.chunks = &chunks;
    req.ec = Some(&ec);
    md.0.lock().unwrap().conflict_on.insert(2);
    let e = block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap_err();
    assert_eq!(e.code(), io::IO_CANDIDATE_ABANDONED, "{e:?}");
    assert!(
        read::<ObjectHead>(&md, &ctx, &head_key()).is_none(),
        "no head"
    );
    assert!(
        read::<ObjectVersion>(&md, &ctx, &version_key(0x12)).is_none(),
        "no version"
    );
    let entry = |id: RecordId| read::<RecordDirectoryEntry>(&md, &ctx, &c.dir_key(id));
    let descriptor = |s: &EcStripeRows| {
        read::<StripeDescriptorBody>(
            &md,
            &ctx,
            &StripeDescriptorKey {
                stripe: s.stripe_id(),
            },
        )
    };
    for (i, r) in c.receipts.iter().enumerate() {
        assert_eq!(entry(r.record_id).is_some(), i < 16, "record {i}");
    }
    assert_eq!(
        entry(c.receipts[15].record_id)
            .unwrap()
            .record
            .stripe
            .unwrap()
            .stripe_id,
        ec.stripes()[3].stripe_id().as_bytes().to_vec(),
        "record 15 names the spanning stripe 3"
    );
    let mut parity = Vec::new();
    for (j, s) in ec.stripes().iter().enumerate() {
        assert_eq!(descriptor(s).is_some(), j < 3, "stripe {j}'s descriptor");
        for p in s.parity() {
            assert_eq!(entry(p.record_id).is_some(), j < 3, "stripe {j}'s parity");
            if j < 3 {
                parity.push(p.record_id);
            }
        }
    }
    assert_eq!(parity.len(), 6);

    // CP-017: the PUT's handoff names every chunk; its lease is not live and no version exists
    let staged = crate::pipeline::reclaim::StagedChunks {
        bucket: c.put.bucket,
        key: c.put.key.clone(),
        generation: c.put.generation,
        lease: c.receipts[0].staging_lease_id,
        chunks: chunks.iter().map(|x| x.manifest_id).collect(),
    };
    let maintenance = MetadataScope::for_maintenance(
        &ctx,
        Deadline::after(
            std::time::Instant::now(),
            std::time::Duration::from_secs(30),
        ),
    );
    let next = std::sync::atomic::AtomicU8::new(1);
    let flipped = block_on(crate::pipeline::reclaim::retire_staged_chunks(
        &md,
        &maintenance,
        &staged,
        &crate::pipeline::reclaim::LiveLeases::default(),
        1_000,
        || {
            let n = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(CommitId::from_bytes([0x5C, n, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]).unwrap())
        },
    ))
    .unwrap();
    assert_eq!(flipped, Some(22), "16 data and 6 parity rows");
    for id in c.receipts[..16].iter().map(|r| r.record_id).chain(parity) {
        assert_eq!(
            entry(id).unwrap().record.protection_state,
            ProtectionState::Retiring as i32,
            "{id:?} retiring"
        );
    }
}

/// S4.12b A2 x B1 (merge of #2511 into #2519): a published chunked PUT's version is an ASSEMBLY over its chunks, which
/// B1's reclaim reads as one record group per chunk; at 5+2 over 40 records stripes 3 (records 15..19) and 6 (30..34)
/// span two chunks. ALLOW: once an overwrite supersedes the version, its retire flips every data entry and the parity
/// entries of all 8 stripes, the spanning ones included (40 + 16 rows), and drops every stripe's descriptor. DENY of
/// the per-chunk-group reading this guards against: stripes 3 and 6 would keep their parity `Protected` (52 rows).
#[test]
fn s412b_a2_retiring_a_chunked_5_2_version_frees_the_parity_of_stripes_spanning_chunks() {
    let ctx = context();
    let md = Mem::default();
    // the reclaimer retires only in a bucket whose row says Unversioned (or Suspended): fail closed without one
    set_versioning(&md, &ctx, Versioning::Unversioned);
    let c = Case::new(0x12, 0x62, &[RS; 40]);
    let ec = rows_k(&ctx, &c.receipts, 5, own);
    let chunks = owned_chunks(chunk_count(c.receipts.len()));
    let mut req = c.req(&ctx);
    req.chunks = &chunks;
    req.ec = Some(&ec);
    block_on(publish_paced(&md, &req, &TestPacer::new())).unwrap();
    // the overwrite that supersedes it (generation 0x17: its record 0xB8 is past the 40 records 0x90..=0xB7)
    run_v(&md, &ctx, &Case::new(0x17, 0x67, &[10])).unwrap();
    let maintenance = MetadataScope::for_maintenance(
        &ctx,
        Deadline::after(
            std::time::Instant::now(),
            std::time::Duration::from_secs(30),
        ),
    );
    let next = std::sync::atomic::AtomicU8::new(1);
    let flipped = block_on(crate::pipeline::reclaim::retire(
        &md,
        &maintenance,
        &crate::pipeline::reclaim::Superseded {
            bucket: c.put.bucket,
            key: c.put.key.clone(),
            generation: c.put.generation,
            root: None,
        },
        1_000,
        || {
            let n = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(CommitId::from_bytes([0x5D, n, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]).unwrap())
        },
    ))
    .unwrap();
    assert_eq!(flipped, 56, "40 data and 8 x 2 parity rows");
    let entry = |id: RecordId| read::<RecordDirectoryEntry>(&md, &ctx, &c.dir_key(id));
    for (j, s) in ec.stripes().iter().enumerate() {
        for p in s.parity() {
            assert_eq!(
                entry(p.record_id).unwrap().record.protection_state,
                ProtectionState::Retiring as i32,
                "stripe {j}'s parity retiring"
            );
        }
        assert!(
            read::<StripeDescriptorBody>(
                &md,
                &ctx,
                &StripeDescriptorKey {
                    stripe: s.stripe_id(),
                },
            )
            .is_none(),
            "stripe {j}'s descriptor dropped"
        );
    }
    for r in &c.receipts {
        assert_eq!(
            entry(r.record_id).unwrap().record.protection_state,
            ProtectionState::Retiring as i32,
            "{:?} retiring",
            r.record_id
        );
    }
}

// ---- S4.12b B2: a coded multipart part over one page, each stripe's rows with the leaf page of its last data record ----

/// S4.12b B2: commits `c`, coded as `ec`, as part 1 of the multipart tests' upload, two-sync, with one fresh leaf commit
/// per 16 records (`[0xD0 + i; 16]`) and its kind-7 handoff ID, as storage's part arm builds its request.
fn commit_coded_part(
    md: &Mem,
    ctx: &RequestContext,
    c: &Case,
    ec: &EcRows,
) -> Result<crate::pipeline::multipart::PartOutcome, NvStxError> {
    use crate::pipeline::multipart::tests::{E1, c7::leaf_commits, upload_id};
    use crate::pipeline::multipart::{PartCommitRequest, commit_part};
    let leaves = leaf_commits(chunk_count(c.receipts.len()), 0xD0);
    let mut staged = c.req(ctx);
    staged.etag = E1.to_vec();
    staged.staged_event_id = Some(nv_stx_types::id::OutboxEventId::from_bytes([0x7E; 16]).unwrap());
    staged.ec = Some(ec);
    block_on(commit_part(
        md,
        &PartCommitRequest {
            staged: &staged,
            upload_id: upload_id(),
            part_number: 1,
            checksum_alg: 0,
            checksum: None,
            leaves: &leaves,
        },
    ))
}

/// The multipart tests' upload's part 1 row, if any.
fn part_one(
    md: &Mem,
    ctx: &RequestContext,
) -> Option<nv_stx_metadata::records::multipart::MultipartPart> {
    read::<nv_stx_metadata::records::multipart::MultipartPart>(
        md,
        ctx,
        &nv_stx_metadata::authority::MultipartPartKey {
            bucket: bucket_ctx().bucket,
            upload: crate::pipeline::multipart::tests::upload_id(),
            part: 1,
        },
    )
    .map(|p| p.record)
}

/// S4.12b B2 ALLOW (SEAM-05 INV-IO-04), on the double's per-commit write log: an UploadPart of 40 records over one page
/// commits as three leaf transactions (16, 16, 8 records) and its part transaction, at 4+2 (10 stripes) and at 5+2 (8
/// stripes; 5 does not divide 16, so stripes 3 and 6 span two leaves). Each stripe's descriptor and its parity records'
/// directory entries and owners commit with the leaf of its last data record (record `j × k + k - 1`), none in the part
/// transaction; every data entry commits with its own leaf naming its stripe and member, a spanning stripe's first
/// members one leaf before its descriptor; every entry has its owner in its own commit; each descriptor is stored
/// verbatim. The part row names the manifest. DENY of the rule B2 replaced: before B2 such a part was refused
/// `ERR_INTERNAL` before any transaction (`staged.ec` with leaves).
#[test]
fn s412b_b2_a_coded_part_over_one_page_commits_each_stripes_rows_with_its_closing_leaf_at_4_2_and_5_2()
 {
    use crate::pipeline::multipart::tests::{create, seed_bucket};
    let ctx = context();
    for (k, descriptors_per_commit, rows_per_commit) in [
        (
            4u8,
            vec![4, 4, 2, 0],
            vec![(24, 24), (24, 24), (12, 12), (0, 0)],
        ),
        (
            5u8,
            vec![3, 3, 2, 0],
            vec![(22, 22), (22, 22), (12, 12), (0, 0)],
        ),
    ] {
        let md = Mem::default();
        seed_bucket(&md, &ctx, Versioning::Unversioned);
        create(&md, &ctx, KEY).unwrap();
        let c = Case::new(0x21, 0x31, &[RS; 40]);
        let ec = rows_k(&ctx, &c.receipts, k, own);
        let base = md.0.lock().unwrap().applied.len();
        commit_coded_part(&md, &ctx, &c, &ec).unwrap();
        assert_eq!(
            md.0.lock().unwrap().applied.len(),
            base + 4,
            "k {k}: three leaf transactions and the part's"
        );
        let p = part_one(&md, &ctx).expect("the part row");
        assert_eq!(p.staged_manifest_id, c.manifest.as_bytes().to_vec());
        assert_eq!(p.size, RS * 40);
        let sc = scope(&ctx);
        let kk = usize::from(k);
        let mut per = vec![0usize; 4];
        for (j, s) in ec.stripes().iter().enumerate() {
            let closing = (j * kk + kk - 1) / 16;
            for key in stripe_keys(&ctx, &c, s) {
                assert_eq!(
                    commit_of(&md, &key),
                    Some(base + closing),
                    "k {k}: stripe {j}'s rows with the leaf of its last data record"
                );
            }
            per[closing] += 1;
            let body = read::<StripeDescriptorBody>(
                &md,
                &ctx,
                &StripeDescriptorKey {
                    stripe: s.stripe_id(),
                },
            )
            .unwrap();
            assert_eq!(body.record.as_bytes(), s.descriptor(), "k {k}: verbatim");
        }
        assert_eq!(per, descriptors_per_commit, "k {k}: descriptors per commit");
        for (i, r) in c.receipts.iter().enumerate() {
            let key = c.dir_key(r.record_id);
            assert_eq!(
                commit_of(&md, &key.encode(&sc).unwrap()),
                Some(base + i / 16),
                "k {k}: record {i} with its own leaf"
            );
            let sref = read::<RecordDirectoryEntry>(&md, &ctx, &key)
                .unwrap()
                .record
                .stripe
                .expect("every data entry names its stripe");
            assert_eq!(
                (sref.stripe_id, sref.member_index),
                (
                    ec.stripes()[i / kk].stripe_id().as_bytes().to_vec(),
                    u32::try_from(i % kk).unwrap()
                ),
                "k {k}: record {i}"
            );
        }
        let owners = owners_per_commit(&md, &ctx);
        assert_eq!(owners[base..], rows_per_commit[..], "k {k}");
        let all: Vec<DurabilityReceipt> = c
            .receipts
            .iter()
            .cloned()
            .chain(ec.stripes().iter().flat_map(|s| s.parity().to_vec()))
            .collect();
        assert_every_entry_has_its_owner(&md, &ctx, &c.put, &all);
    }
}

/// S4.12b B2 DENY (plan row B2: crash after a leaf of a page-crossing part -> only unreferenced staging, parity
/// included; SEAM-05 INV-IO-02, INV-IO-23; A2's crash test for a part), at 5+2 over 40 records: leaf 2's commit fails
/// (as a crash between leaf transactions leaves it), so the part is `IO_CANDIDATE_ABANDONED` with no part row and no
/// root page. Only leaf 1 is staged: records 0..16's entries, and the parity entries and descriptors of the stripes
/// closing in it (0, 1, 2); stripe 3 spans the cut (records 15..19): its record 15 names it, but it has no descriptor
/// and its parity no row (orphans for the sweep), nor has any later stripe. The first leaf committed the part's kind-7
/// handoff; CP-017's `retire_part_pages` (no part row names the manifest, the lease no longer live) flips every staged
/// row `Retiring`: the 16 data entries and, through the descriptors, the 6 parity entries no leaf page names; and then
/// drops the three staged descriptors. Without B2's parity step it would flip 16 and keep the parity `Protected`.
#[test]
fn s412b_b2_deny_a_crash_after_a_leaf_of_a_coded_part_leaves_only_unreferenced_staging_and_its_parity_retires()
 {
    use crate::pipeline::gc_handoff::Handoff;
    use crate::pipeline::multipart::tests::{create, page_key_in, seed_bucket};
    use crate::pipeline::publication::tests::handoffs;
    use nv_stx_metadata::records::record_directory::ManifestPageBody;
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    create(&md, &ctx, KEY).unwrap();
    let c = Case::new(0x21, 0x31, &[RS; 40]);
    let ec = rows_k(&ctx, &c.receipts, 5, own);
    let n = md.0.lock().unwrap().commits;
    md.0.lock().unwrap().conflict_on.insert(n + 2);
    let e = commit_coded_part(&md, &ctx, &c, &ec).unwrap_err();
    assert_eq!(e.code(), io::IO_CANDIDATE_ABANDONED, "{e:?}");
    assert!(part_one(&md, &ctx).is_none(), "no part row");
    assert!(
        read::<ManifestPageBody>(&md, &ctx, &page_key_in(KEY, c.manifest, 0)).is_none(),
        "no root page"
    );
    assert!(
        read::<ManifestPageBody>(&md, &ctx, &page_key_in(KEY, c.manifest, 1)).is_some(),
        "leaf 1 is staged"
    );
    let entry = |id: RecordId| read::<RecordDirectoryEntry>(&md, &ctx, &c.dir_key(id));
    let descriptor = |s: &EcStripeRows| {
        read::<StripeDescriptorBody>(
            &md,
            &ctx,
            &StripeDescriptorKey {
                stripe: s.stripe_id(),
            },
        )
    };
    for (i, r) in c.receipts.iter().enumerate() {
        assert_eq!(entry(r.record_id).is_some(), i < 16, "record {i}");
    }
    assert_eq!(
        entry(c.receipts[15].record_id)
            .unwrap()
            .record
            .stripe
            .unwrap()
            .stripe_id,
        ec.stripes()[3].stripe_id().as_bytes().to_vec(),
        "record 15 names the spanning stripe 3"
    );
    let mut parity = Vec::new();
    for (j, s) in ec.stripes().iter().enumerate() {
        assert_eq!(descriptor(s).is_some(), j < 3, "stripe {j}'s descriptor");
        for p in s.parity() {
            assert_eq!(entry(p.record_id).is_some(), j < 3, "stripe {j}'s parity");
            if j < 3 {
                parity.push(p.record_id);
            }
        }
    }
    assert_eq!(parity.len(), 6);

    // CP-017: the kind-7 handoff the first leaf committed; no part row names the manifest, no lease is live
    let staged = handoffs(&md, &ctx)
        .into_iter()
        .find_map(|(_, _, h)| match h {
            Handoff::PartStagedPages {
                bucket,
                key,
                generation,
                upload,
                part_number,
                manifest,
                lease,
                leaves,
            } => Some(crate::pipeline::reclaim::PartStagedPages {
                bucket,
                key,
                generation,
                upload,
                part_number,
                manifest,
                lease,
                leaves,
            }),
            _ => None,
        })
        .expect("the first leaf committed the part's kind-7 handoff");
    assert_eq!((staged.leaves, staged.manifest), (3, c.manifest));
    let maintenance = MetadataScope::for_maintenance(
        &ctx,
        Deadline::after(
            std::time::Instant::now(),
            std::time::Duration::from_secs(30),
        ),
    );
    let next = std::sync::atomic::AtomicU8::new(1);
    let flipped = block_on(crate::pipeline::reclaim::retire_part_pages(
        &md,
        &maintenance,
        &staged,
        &crate::pipeline::reclaim::LiveLeases::default(),
        1_000,
        || {
            let n = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(CommitId::from_bytes([0x5E, n, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]).unwrap())
        },
    ))
    .unwrap();
    assert_eq!(flipped, Some(22), "16 data and 6 parity rows");
    for id in c.receipts[..16].iter().map(|r| r.record_id).chain(parity) {
        assert_eq!(
            entry(id).unwrap().record.protection_state,
            ProtectionState::Retiring as i32,
            "{id:?} retiring"
        );
    }
    for (j, s) in ec.stripes().iter().enumerate() {
        assert!(descriptor(s).is_none(), "stripe {j}: no descriptor left");
    }
}
