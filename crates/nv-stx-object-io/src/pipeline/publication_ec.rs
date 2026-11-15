//! S4.12 slice 1 (cargo feature `ec-provisional`): the rows an erasure-coded PUT's publication writes for its stripe,
//! in the one version transaction (SEAM-05 INV-IO-04: m + 1 more keys, bounded by the layout, never by the object).
//! S4.12 B1: a coded multipart part writes the same rows in its part commit (`super::super::multipart::commit_part`).
//!
//! - every data record's RecordDirectory `0x22` entry names the stripe (`stripe = {stripe_id, member_index}`);
//! - each parity record gets its own RecordDirectory entry (its receipt's placement, member `k + j`) and its RecordOwner
//!   `0x2B` intent, as a data record does, so the segment sweep finds it through its object;
//! - the StripeDescriptor `0x25` row holds the SEAM-04 §3.12 descriptor bytes verbatim.

use nv_stx_errors::{NvStxError, err};
use nv_stx_format::stripe::decode_stripe_descriptor_authenticated;
use nv_stx_metadata::authority::StripeDescriptorKey;
use nv_stx_metadata::records::record_directory::{StripeDescriptorBody, StripeRef};

use super::{PublishRequest, StagedManifest, directory_entry, owner_row, refuse};
use nv_stx_metadata::authority::RecordDirectoryKey;

/// The stripe's rows agree with the publication before any transaction: a whole-object PUT or (S4.12 B1) a multipart
/// part of exactly its `k` data records (no chunks, not inline), the descriptor decodes, belongs to the request's
/// tenant and namespace, covers the PUT's or part's length and digest, and names the data receipts in order and then
/// the parity receipts.
///
/// # Errors
/// `ERR_INTERNAL` for any disagreement (a wiring fault, never a client's input).
pub(super) fn check(req: &PublishRequest<'_>) -> Result<(), NvStxError> {
    let Some(ec) = req.ec else {
        return Ok(());
    };
    let bad = || refuse(err::ERR_INTERNAL);
    if req.inline.is_some() || !req.chunks.is_empty() || req.job.is_some() {
        return Err(bad());
    }
    let (d, tag) = decode_stripe_descriptor_authenticated(&ec.descriptor).map_err(|_| bad())?;
    // S4.12b C2 (SEAM-04 owner's C2 ruling): a stripe whose data members are sealed publishes a tagged (v2) descriptor,
    // a raw one an untagged (v1) descriptor; the tag itself was computed by this PUT's own authenticator
    let sealed = req
        .receipts
        .iter()
        .any(|r| r.representation.encryption != super::super::put::RAW.encryption);
    if tag.is_some() != sealed {
        return Err(bad());
    }
    let scope = req.ctx.scope();
    let (k, m) = (usize::from(d.k), usize::from(d.m));
    // SEAM-04 INV-PF-06: a stripe holds one namespace's data, this request's
    if d.k != ec.k
        || d.m != ec.m
        || d.stripe_id != *ec.stripe_id.as_bytes()
        || d.tenant_id != *scope.tenant.as_bytes()
        || d.namespace_id != *scope.namespace.as_bytes()
        || d.stripe_data_length != req.put.len
        || req.receipts.len() != k
        || ec.parity.len() != m
        || d.group_sha256 != *req.verdict.digest()
    {
        return Err(bad());
    }
    for (member, r) in d.members.iter().zip(req.receipts.iter().chain(&ec.parity)) {
        if member.record_id != *r.record_id.as_bytes()
            || u64::from(member.span) != r.stored_length
            || r.security_domain.as_bytes() != &d.security_domain_id
        {
            return Err(bad());
        }
    }
    Ok(())
}

/// Stamps the stripe on a PUT's staged manifest: the data entries name it, and the parity records' directory entries and
/// RecordOwner intents join the ones the transaction writes. Nothing without a stripe.
///
/// # Errors
/// `ERR_INTERNAL` when the staged entries are not the stripe's data records, or a parity entry cannot be built.
pub(super) fn stamp(
    req: &PublishRequest<'_>,
    staged: &mut StagedManifest,
) -> Result<(), NvStxError> {
    let Some(ec) = req.ec else {
        return Ok(());
    };
    let k = usize::from(ec.k);
    if staged.directory.len() != k {
        return Err(refuse(err::ERR_INTERNAL));
    }
    let stripe_id = ec.stripe_id.as_bytes().to_vec();
    for (i, (_, entry)) in staged.directory.iter_mut().enumerate() {
        entry.stripe = Some(StripeRef {
            stripe_id: stripe_id.clone(),
            member_index: u32::try_from(i).map_err(|_| refuse(err::ERR_INTERNAL))?,
        });
    }
    for (j, p) in ec.parity.iter().enumerate() {
        let mut entry = directory_entry(p, &[], req.placement_generation)?;
        entry.stripe = Some(StripeRef {
            stripe_id: stripe_id.clone(),
            member_index: u32::try_from(k.saturating_add(j))
                .map_err(|_| refuse(err::ERR_INTERNAL))?,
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
    Ok(())
}

/// The StripeDescriptor `0x25` row of an erasure-coded PUT; `None` for every other publication.
///
/// # Errors
/// `MD_VALUE_MALFORMED` from the body's bound check (never for a descriptor [`check`] accepted).
pub(super) fn descriptor_row(
    req: &PublishRequest<'_>,
) -> Result<Option<(StripeDescriptorKey, StripeDescriptorBody)>, NvStxError> {
    let Some(ec) = req.ec else {
        return Ok(None);
    };
    Ok(Some((
        StripeDescriptorKey {
            stripe: ec.stripe_id,
        },
        StripeDescriptorBody::new(ec.descriptor.clone())?,
    )))
}
