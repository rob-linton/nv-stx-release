//! S4.12 slice 1 (cargo feature `ec-provisional`): the rows an erasure-coded PUT's publication writes for its stripes
//! (SEAM-05 INV-IO-04: per stripe m + 1 more keys plus its parity owners). A body of one page (S4.12b A1: at most 16 / k
//! stripes) writes them all in the one version transaction; a body over one page (S4.12b A2, published in chunks of 16
//! records) writes each stripe's rows in the transaction of the chunk that holds its last data record, so a chunk
//! transaction carries at most its 16 records' stripes, bounded by the chunk width, never by the object.
//! S4.12 B1: a coded multipart part writes the same rows in its part commit (`super::super::multipart::commit_part`);
//! S4.12b B2: a coded part over one page writes each stripe's rows with the leaf page of its last data record
//! (`stage_part_leaves`), as a chunk does.
//!
//! - every data record's RecordDirectory `0x22` entry names its stripe (`stripe = {stripe_id, member_index}`): data
//!   record `i` is member `i mod k` of stripe `i / k`, in the transaction that writes the record's entry (for a stripe
//!   of a `k` that does not divide 16, one chunk before the stripe's descriptor);
//! - each parity record gets its own RecordDirectory entry (its receipt's placement, member `k + j` of its stripe) and
//!   its RecordOwner `0x2B` intent, as a data record does, so the segment sweep finds it through its object;
//! - each stripe's StripeDescriptor `0x25` row holds its SEAM-04 §3.12 descriptor bytes verbatim.
//!
//! The record-range builders ([`stamp_records`], [`descriptor_rows_closing`]) serve any publication that writes its
//! records' entries a page at a time (a chunk here; a part's leaf pages for B2).

use core::ops::Range;

use nv_stx_errors::{NvStxError, err};
use nv_stx_format::stripe::decode_stripe_descriptor_authenticated;
use nv_stx_metadata::authority::StripeDescriptorKey;
use nv_stx_metadata::records::record_directory::{StripeDescriptorBody, StripeRef};

use super::super::put::RAW;
use super::{PublishRequest, StagedManifest, directory_entry, owner_row, refuse};
use nv_stx_metadata::authority::RecordDirectoryKey;

/// The stripes' rows agree with the publication before any transaction: a whole-object PUT or (S4.12 B1) a multipart
/// part of exactly `n × k` data records (not inline; S4.12b A2: one page, or chunks), every descriptor decodes, belongs
/// to the request's tenant and namespace, and names its own `k` data receipts in order and then its `m` parity
/// receipts; the stripes are distinct and their data lengths add up to the PUT's or part's length. Group digests
/// (SEAM-04 owner ruling 1(c); R-F, XO ruling of 17 November 2026, option (d)): a one-stripe raw body's is the body's
/// own digest (the verdict's, a part's own); a sealed stripe has its ciphertext's, never zero; a raw stripe of a body of
/// several has none (zero) or, written before the ruling, its own; never the whole body's.
///
/// # Errors
/// `ERR_INTERNAL` for any disagreement (a wiring fault, never a client's input).
pub(crate) fn check(req: &PublishRequest<'_>) -> Result<(), NvStxError> {
    let Some(ec) = req.ec else {
        return Ok(());
    };
    let bad = || refuse(err::ERR_INTERNAL);
    if req.inline.is_some() || req.job.is_some() {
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
        // q143 = B: a one-stripe raw body is within its session's whole-digest bound, so the verdict has the body's
        // digest; one without it is refused here, never compared with zeros
        let group_ok = if n == 1 && !sealed {
            req.verdict.digest() == Some(&d.group_sha256)
        } else if sealed {
            // owner ruling 1(c), C1: a sealed stripe's group is its ciphertext's SHA-256, bound by the descriptor's tag; a
            // zero or whole-object digest is refused
            d.group_sha256 != [0u8; 32] && req.verdict.digest() != Some(&d.group_sha256)
        } else {
            // R-F (operator q44; XO ruling of 17 November 2026, option (d)): a raw stripe of several carries no group
            // digest (zero); a descriptor written before the ruling carries its stripe's SHA-256, never the whole
            // object's
            req.verdict.digest() != Some(&d.group_sha256)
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

/// The stripes whose last data record is one of the records `[first, end)` (object order): stripe `j` closes at record
/// `j × k + k - 1`, so `j` runs over `first / k .. end / k`. Every stripe closes in exactly one of a body's consecutive
/// record ranges.
fn closing(k: usize, first: usize, end: usize) -> Range<usize> {
    match (first.checked_div(k), end.checked_div(k)) {
        (Some(a), Some(b)) if a <= b => a..b,
        _ => 0..0,
    }
}

/// Stamps the stripes on a one-page PUT's staged manifest: every data entry (all `n × k` of them) and every stripe's
/// parity rows ([`stamp_records`] over the whole body). Nothing without a stripe.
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
    if Some(staged.directory.len()) != ec.stripes.len().checked_mul(usize::from(ec.k)) {
        return Err(refuse(err::ERR_INTERNAL));
    }
    stamp_records(req, 0, staged)
}

/// S4.12b A2: stamps the stripes on the staged entries of the data records `[first, first + staged.directory.len())`
/// (one chunk of a chunked PUT, or the whole one-page body at `first` 0): data entry `i` (object order) names stripe
/// `i / k` at member `i mod k`, and each stripe that closes in this range ([`closing`]) adds its parity records'
/// directory entries and RecordOwner intents to the ones the range's transaction writes. Called on the data entries
/// only, before any parity entry joins them. Nothing without a stripe.
///
/// # Errors
/// `ERR_INTERNAL` when the range is not within the stripes' data records, or a parity entry cannot be built.
pub(crate) fn stamp_records(
    req: &PublishRequest<'_>,
    first: usize,
    staged: &mut StagedManifest,
) -> Result<(), NvStxError> {
    let Some(ec) = req.ec else {
        return Ok(());
    };
    let k = usize::from(ec.k);
    let end = first
        .checked_add(staged.directory.len())
        .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    if k == 0 || Some(end) > ec.stripes.len().checked_mul(k) {
        return Err(refuse(err::ERR_INTERNAL));
    }
    let index = |i: usize| u32::try_from(i).map_err(|_| refuse(err::ERR_INTERNAL));
    // SEAM-03 INV-MD-38: (S4.32 S5e part 3, nv-stx7 condition (1)) a stripe row names its k + m (the bound of its
    // field 16) exactly when it carries field 16 (built by the caller at floor >= 5); otherwise none, byte-identical
    let members = if req.coverage.is_some() {
        index(k.saturating_add(usize::from(ec.m)))?
    } else {
        0
    };
    for (i, (key, entry)) in (first..).zip(staged.directory.iter_mut()) {
        let s = ec
            .stripes
            .get(i / k)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        // the entry is the receipt's own record at object index i
        if req.receipts.get(i).map(|r| r.record_id) != Some(key.record) {
            return Err(refuse(err::ERR_INTERNAL));
        }
        entry.stripe = Some(StripeRef {
            stripe_id: s.stripe_id.as_bytes().to_vec(),
            member_index: index(i % k)?,
            member_count: members,
        });
    }
    for s in ec.stripes.get(closing(k, first, end)).unwrap_or(&[]) {
        for (j, p) in s.parity.iter().enumerate() {
            let mut entry =
                directory_entry(p, &[], req.placement_generation, req.coverage.as_ref())?;
            entry.stripe = Some(StripeRef {
                stripe_id: s.stripe_id.as_bytes().to_vec(),
                member_index: index(k.saturating_add(j))?,
                member_count: members,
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

/// The StripeDescriptor `0x25` rows the version transaction writes: every stripe's, in object order, for a one-page
/// erasure-coded PUT; none for a chunked one (S4.12b A2: its chunks wrote them, [`descriptor_rows_closing`]) and for
/// every other publication.
///
/// # Errors
/// `MD_VALUE_MALFORMED` from the body's bound check (never for a descriptor [`check`] accepted).
pub(crate) fn descriptor_rows(
    req: &PublishRequest<'_>,
) -> Result<Vec<(StripeDescriptorKey, StripeDescriptorBody)>, NvStxError> {
    match req.ec {
        Some(ec) if req.chunks.is_empty() => {
            descriptor_rows_closing(req, 0, ec.stripes.len().saturating_mul(usize::from(ec.k)))
        }
        _ => Ok(Vec::new()),
    }
}

/// S4.12b A2: the StripeDescriptor `0x25` rows of the stripes that close in the data records `[first, end)`
/// ([`closing`]), in object order: the rows the transaction writing those records' entries commits. None without a
/// stripe.
///
/// # Errors
/// `MD_VALUE_MALFORMED` from the body's bound check (never for a descriptor [`check`] accepted).
pub(crate) fn descriptor_rows_closing(
    req: &PublishRequest<'_>,
    first: usize,
    end: usize,
) -> Result<Vec<(StripeDescriptorKey, StripeDescriptorBody)>, NvStxError> {
    let Some(ec) = req.ec else {
        return Ok(Vec::new());
    };
    ec.stripes
        .get(closing(usize::from(ec.k), first, end))
        .unwrap_or(&[])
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
