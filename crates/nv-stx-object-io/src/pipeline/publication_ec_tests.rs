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

/// The rows of a 4+2 body of `data` receipts (a multiple of 4) cut into stripes of 4: stripe `j` has ID
/// `[0xE0 + j; 16]`, parity records `0xF0 + 2j` and `0xF1 + 2j`, and group digest `group(j)`.
fn rows(
    ctx: &RequestContext,
    data: &[DurabilityReceipt],
    group: impl Fn(usize) -> [u8; 32],
) -> EcRows {
    let scope = ctx.scope();
    let stripes = data
        .chunks(4)
        .enumerate()
        .map(|(j, d)| {
            let j8 = u8::try_from(j).unwrap();
            let parity = vec![receipt(0xF0 + 2 * j8, RS, 2), receipt(0xF1 + 2 * j8, RS, 2)];
            let all: Vec<&DurabilityReceipt> = d.iter().chain(&parity).collect();
            let stripe_id = EcGroupId::from_bytes([0xE0 + j8; 16]).unwrap();
            let desc = StripeDescriptorV1 {
                k: 4,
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
                fragments: (0..6u8)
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
    EcRows {
        k: 4,
        m: 2,
        stripes,
    }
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

/// DENY (SEAM-04 owner ruling 1(c)): a stripe of a body of several stripes whose group digest is the whole object's
/// (the verdict's) or zero is refused `ERR_INTERNAL` before any transaction, and so is a stripe set that does not cover
/// the records; nothing is written. PRESERVE: the same body with each stripe's own digest
/// publishes (the ALLOW above).
#[test]
fn s412b_a1_deny_a_whole_object_or_zero_group_digest_publishes_nothing() {
    let ctx = context();
    let c = Case::new(0x12, 0x62, &[RS; 8]);
    let whole = *c.verdict.digest();
    let mut short = rows(&ctx, &c.receipts, own);
    short.stripes.pop();
    for (what, ec) in [
        (
            "whole-object digest",
            rows(&ctx, &c.receipts, |j| if j == 1 { whole } else { own(j) }),
        ),
        (
            "zero digest",
            rows(&ctx, &c.receipts, |j| if j == 0 { [0; 32] } else { own(j) }),
        ),
        ("a stripe missing", short),
    ] {
        let md = Mem::default();
        let e = publish_with(&md, &ctx, &c, &ec).unwrap_err();
        assert_eq!(e.code(), err::ERR_INTERNAL, "{what}");
        assert_eq!(counts(&md), (0, 0, 0, 0), "{what}: nothing written");
    }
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
    let whole = *one.verdict.digest();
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
    let whole = *two.verdict.digest();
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
