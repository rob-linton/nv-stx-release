//! S4.12 slice 1 (cargo feature `ec-provisional`): the rows an erasure-coded PUT's publication writes for its stripes,
//! in the one version transaction (SEAM-05 INV-IO-04: per stripe m + 1 more keys plus its parity owners; S4.12b A1: at
//! most one page of data records, so at most 16 / k stripes, bounded by the page, never by the object).
//! S4.12 B1: a coded multipart part writes the same rows in its part commit (`super::super::multipart::commit_part`).
//!
//! - every data record's RecordDirectory `0x22` entry names its stripe (`stripe = {stripe_id, member_index}`): data
//!   record `i` is member `i mod k` of stripe `i / k`;
//! - each parity record gets its own RecordDirectory entry (its receipt's placement, member `k + j` of its stripe) and
//!   its RecordOwner `0x2B` intent, as a data record does, so the segment sweep finds it through its object;
//! - each stripe's StripeDescriptor `0x25` row holds its SEAM-04 §3.12 descriptor bytes verbatim.

use nv_stx_errors::{NvStxError, err};
use nv_stx_format::stripe::decode_stripe_descriptor_authenticated;
use nv_stx_metadata::authority::StripeDescriptorKey;
use nv_stx_metadata::records::record_directory::{StripeDescriptorBody, StripeRef};

use super::super::put::RAW;
use super::{PublishRequest, StagedManifest, directory_entry, owner_row, refuse};
use nv_stx_metadata::authority::RecordDirectoryKey;

/// The stripes' rows agree with the publication before any transaction: a whole-object PUT or (S4.12 B1) a multipart
/// part of exactly `n × k` data records (no chunks, not inline), every descriptor decodes, belongs to the request's
/// tenant and namespace, and names its own `k` data receipts in order and then its `m` parity receipts; the stripes are
/// distinct and their data lengths add up to the PUT's or part's length. Group digests (SEAM-04 owner ruling 1(c)): a
/// one-stripe body's is the body's own digest (the verdict's, a part's own); a stripe of a body of several stripes has
/// its own, never zero and never the whole body's.
///
/// # Errors
/// `ERR_INTERNAL` for any disagreement (a wiring fault, never a client's input).
pub(crate) fn check(req: &PublishRequest<'_>) -> Result<(), NvStxError> {
    let Some(ec) = req.ec else {
        return Ok(());
    };
    let bad = || refuse(err::ERR_INTERNAL);
    if req.inline.is_some() || !req.chunks.is_empty() || req.job.is_some() {
        return Err(bad());
    }
    let (k, m) = (usize::from(ec.k), usize::from(ec.m));
    let n = ec.stripes.len();
    if k == 0 || m == 0 || n == 0 || req.receipts.len() != n.checked_mul(k).ok_or_else(bad)? {
        return Err(bad());
    }
    let scope = req.ctx.scope();
    let mut total = 0u64;
    for (j, (s, data)) in ec.stripes.iter().zip(req.receipts.chunks(k)).enumerate() {
        let (d, tag) = decode_stripe_descriptor_authenticated(&s.descriptor).map_err(|_| bad())?;
        // SEAM-04 INV-PF-06: a stripe holds one namespace's data, this request's
        if d.k != ec.k
            || d.m != ec.m
            || d.stripe_id != *s.stripe_id.as_bytes()
            || d.tenant_id != *scope.tenant.as_bytes()
            || d.namespace_id != *scope.namespace.as_bytes()
            || s.parity.len() != m
            || ec
                .stripes
                .iter()
                .take(j)
                .any(|o| o.stripe_id == s.stripe_id)
        {
            return Err(bad());
        }
        // S4.12b C1 (SEAM-04 owner's ruling on #2514): a sealed stripe, known from its own data members, has the digest
        // of its stored ciphertext at any N, so the N > 1 rule; the plaintext equality holds for a raw one-stripe body
        let sealed = data
            .iter()
            .any(|r| r.representation.encryption != RAW.encryption);
        // S4.12b C2 (SEAM-04 owner's C2 ruling): a stripe whose data members are sealed publishes a tagged (v2)
        // descriptor, a raw one an untagged (v1) descriptor; the tag itself was computed by this PUT's own authenticator
        if tag.is_some() != sealed {
            return Err(bad());
        }
        let group_ok = if n == 1 && !sealed {
            d.group_sha256 == *req.verdict.digest()
        } else {
            // owner ruling 1(c): the group is the stripe's data; a zero or whole-object digest is refused
            d.group_sha256 != [0u8; 32] && d.group_sha256 != *req.verdict.digest()
        };
        if !group_ok {
            return Err(bad());
        }
        total = total.checked_add(d.stripe_data_length).ok_or_else(bad)?;
        for (member, r) in d.members.iter().zip(data.iter().chain(&s.parity)) {
            if member.record_id != *r.record_id.as_bytes()
                || u64::from(member.span) != r.stored_length
                || r.security_domain.as_bytes() != &d.security_domain_id
            {
                return Err(bad());
            }
        }
    }
    if total != req.put.len {
        return Err(bad());
    }
    // S4.12b C1 (SEAM-04 owner's q125 condition 4): the data members carry one representation (the bucket's suite, or
    // raw), and parity is always raw: it is computed over the members' stored bytes and needs no key (INV-PF-05)
    let data_repr = req.receipts.first().map(|r| r.representation);
    if req
        .receipts
        .iter()
        .any(|r| Some(r.representation) != data_repr)
        || ec
            .stripes
            .iter()
            .flat_map(|s| &s.parity)
            .any(|p| p.representation != RAW)
    {
        return Err(bad());
    }
    Ok(())
}

/// Stamps the stripes on a PUT's staged manifest: data entry `i` names stripe `i / k` at member `i mod k`, and each
/// stripe's parity records' directory entries and RecordOwner intents join the ones the transaction writes. Nothing
/// without a stripe.
///
/// # Errors
/// `ERR_INTERNAL` when the staged entries are not the stripes' data records, or a parity entry cannot be built.
pub(crate) fn stamp(
    req: &PublishRequest<'_>,
    staged: &mut StagedManifest,
) -> Result<(), NvStxError> {
    let Some(ec) = req.ec else {
        return Ok(());
    };
    let k = usize::from(ec.k);
    if k == 0 || Some(staged.directory.len()) != ec.stripes.len().checked_mul(k) {
        return Err(refuse(err::ERR_INTERNAL));
    }
    let index = |i: usize| u32::try_from(i).map_err(|_| refuse(err::ERR_INTERNAL));
    for (i, (_, entry)) in staged.directory.iter_mut().enumerate() {
        let s = ec
            .stripes
            .get(i / k)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        entry.stripe = Some(StripeRef {
            stripe_id: s.stripe_id.as_bytes().to_vec(),
            member_index: index(i % k)?,
        });
    }
    for s in &ec.stripes {
        for (j, p) in s.parity.iter().enumerate() {
            let mut entry = directory_entry(p, &[], req.placement_generation)?;
            entry.stripe = Some(StripeRef {
                stripe_id: s.stripe_id.as_bytes().to_vec(),
                member_index: index(k.saturating_add(j))?,
            });
            // D37 K2: the parity entry sits in its object's group, beside the data entries
            staged.directory.push((
                RecordDirectoryKey {
                    bucket: req.put.bucket,
                    key: req.put.key.clone(),
                    record: p.record_id,
                },
                entry,
            ));
            staged.owners.push(owner_row(req, p));
        }
    }
    Ok(())
}

/// The StripeDescriptor `0x25` rows of an erasure-coded PUT, one per stripe in object order; none for every other
/// publication.
///
/// # Errors
/// `MD_VALUE_MALFORMED` from the body's bound check (never for a descriptor [`check`] accepted).
pub(crate) fn descriptor_rows(
    req: &PublishRequest<'_>,
) -> Result<Vec<(StripeDescriptorKey, StripeDescriptorBody)>, NvStxError> {
    let Some(ec) = req.ec else {
        return Ok(Vec::new());
    };
    ec.stripes
        .iter()
        .map(|s| {
            Ok((
                StripeDescriptorKey {
                    stripe: s.stripe_id,
                },
                StripeDescriptorBody::new(s.descriptor.clone())?,
            ))
        })
        .collect()
}
