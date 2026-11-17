//! S4.12 slice 1 (cargo feature `ec-provisional`): the degraded GET of an erasure-coded record.
//!
//! Planning reads, in the GET's one snapshot (SEAM-05 INV-IO-28), the StripeDescriptor `0x25` of every stripe a read
//! record names and every member's RecordDirectory `0x22` entry, and checks them against each other; only then, and
//! only with an injected [`ParityCoder`] of the descriptor's scheme, does a read carry its stripe. A healthy read is
//! unchanged (the code is systematic). A read whose record fails (a store refusal, a CRC or window mismatch) or whose
//! pool is not open here is rebuilt: any `k` other members are read whole under this GET's own kernel READ scopes, each
//! checked against its descriptor CRC32C (written at PUT time from the bytes as written), the missing data fragments
//! are reconstructed, each checked against its descriptor CRC32C, and the record goes out only through the sealed
//! record verifier against its directory entry's `payload_crc32c` (SEAM-05 INV-IO-12). Fewer than `k` usable members is
//! `IO_INTEGRITY_FAILURE` (HTTP 500 InternalError; its registered meaning is "failed its integrity check on every
//! usable source; no bytes were released"), raised before any byte of the failed window; when the loss is known at open
//! (pools not open on this node), before any byte of the GET. (A record read in S6.9 pieces may have released earlier
//! pieces, each verified against its own table CRCs, before a later piece's read fails, as for a plain record.)

use std::sync::{Arc, Mutex, OnceLock};

use nv_stx_encoded_store::store::{EncodedStore, ReadRequest, Representation, StoreScope};
use nv_stx_format::crc32c::crc32c;
use nv_stx_format::ec_fragment::{EcFragment, EscrowEntry, TLV_EC_ESCROW, decode_escrow};
use nv_stx_format::locator::decode_locator;
use nv_stx_format::record::{
    RecordHeaderV1, RecordKind, TLV_EC_FRAGMENT, TLV_SEGMENT_BINDING, Tlv,
};
use nv_stx_types::id::{BucketId, StagingLeaseId};
use nv_stx_types::name::ObjectKey;

use super::super::repair::{RepairIntent, RepairQueue};
use nv_stx_format::stripe::{StripeDescriptorV1, decode_stripe_descriptor_authenticated};
use nv_stx_kernel::resources::buffers::HostPool;
use nv_stx_metadata::authority::{
    GuardedTxn, MdError, ReadSnapshot, RecordDirectoryKey, StripeDescriptorKey, Versioned,
};
use nv_stx_metadata::records::record_directory::{
    RecordDirectoryEntry, StripeDescriptorBody, StripeRef,
};
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{EcGroupId, InternalGenerationId, RecordId, SecurityDomainId};

use super::super::ec::{CoderBufs, ParityCoder};
use super::super::engine::GetRequest;
use super::super::stripe_auth::{DescriptorAuth, DescriptorRefusal, check_descriptor};
use super::{
    CheckRange, GetError, Integrity, MAX_READ_WINDOW, PlannedRead, RecordCheck, Served,
    Unsupported, VerifyError, Window, expected_from_directory, fetch, md, record_check, reported,
    verify_now,
};

/// One member of a stripe: how to read it and what it must be.
struct Member {
    req: ReadRequest,
    /// The record's stored length (its descriptor span).
    span: usize,
    /// The descriptor's CRC32C of the fragment as written.
    crc: u32,
    allocation: [u8; 16],
    pool: [u8; 16],
}

/// A stripe a GET reads, as its snapshot names it: its descriptor's shape and members, the coder, the members' READ
/// scopes under this GET (set at open), and the data fragments once rebuilt (shared by every window of the stripe).
pub(super) struct EcStripe {
    stripe_id: EcGroupId,
    tenant: [u8; 16],
    namespace: [u8; 16],
    k: u8,
    m: u8,
    fragment_length: usize,
    members: Vec<Member>,
    coder: Arc<dyn ParityCoder>,
    /// S4.12b C1: the data members are sealed and the parity is kind 3 with their escrow (StorageFormatVersion 2).
    sealed: bool,
    scopes: OnceLock<Vec<Option<Arc<StoreScope>>>>,
    rebuilt: Mutex<Option<Arc<Rebuilt>>>,
    /// S4.12b R1a: the object the stripe belongs to, and the host's repair queue (none: nothing is offered).
    bucket: BucketId,
    key: ObjectKey,
    repair: Option<Arc<RepairQueue>>,
    /// S4.12b R1a: a verified data member's non-physical header fields, kept by the rebuild for a repair of another.
    sibling: Mutex<Option<Sibling>>,
    /// S4.12b R1h (XO MAJOR, 17 November 2026): a sealed stripe's verified parity header fields, the frame a lost parity
    /// member's repair is written with ([`ParityTemplate`]).
    parity_template: Mutex<ParityTemplate>,
    /// S4.12b R1a (XO MAJOR): the context of the GET that bound the stripe (its tenant and namespace checked at bind):
    /// a repair intent lends it the namespace only, as the start's replay does, so a namespace that only serves GETs is
    /// repaired too.
    origin: OnceLock<Arc<RequestContext>>,
}

/// A verified data member's kind, representation, staging lease and TLVs (one PUT wrote every data member with them).
#[derive(Clone, PartialEq)]
struct Sibling {
    kind: RecordKind,
    representation: Representation,
    staging_lease: StagingLeaseId,
    tlvs: Vec<Tlv>,
}

/// S4.12b R1h: the non-physical header fields of a sealed stripe's parity records, as read from the ones that checked out
/// ([`read_member`]: kind 3, the descriptor's identity, span and CRC32C, and an EC_FRAGMENT and EC_ESCROW naming this
/// stripe and its data members). The PUT wrote every parity record of a stripe with the same kind, representation
/// (raw), staging lease and TLVs (PROFILE_CONTEXT, EC_FRAGMENT, EC_ESCROW), only EC_FRAGMENT's `fragment_index`
/// differing (`put_ec`, `ParityEscrow::tlvs`), so the TLVs are kept with that index set to `k` and SEGMENT_BINDING (a
/// physical field) left out ([`parity_tlvs`]).
enum ParityTemplate {
    /// No sealed parity record has checked out yet.
    Unseen,
    Kept(Sibling),
    /// Two verified parity records disagree beyond their index: no lost parity member is framed from either.
    Conflict,
}

/// A stripe's `k` data fragments as stored (unpadded; a sealed stripe's are ciphertext) and, for a sealed stripe, the
/// escrow of its data members, from a parity record that checked out against the descriptor.
struct Rebuilt {
    frags: Vec<Vec<u8>>,
    escrow: Option<Vec<EscrowEntry>>,
}

/// Why a stripe a record names is not used for this GET (logged at warn; the record is then read as a plain one).
fn unusable(stripe: &[u8], why: &'static str) {
    tracing::warn!(
        stripe = ?stripe,
        why,
        "io.get: an erasure-coded record's stripe does not check out; it is read without its stripe"
    );
}

/// The stripes one plan has read, so the records of one stripe share it.
pub(super) struct StripeCache<'a>(
    Vec<Arc<EcStripe>>,
    /// S4.12b C2: the engine's manifest-auth authenticator, a sealed stripe's descriptor tag is checked with; (C3)
    /// borrowed from the engine, never cloned per plan.
    Option<&'a dyn DescriptorAuth>,
);

impl<'a> StripeCache<'a> {
    /// An empty cache whose sealed stripes' descriptors are checked with `auth`.
    pub(super) fn new(auth: Option<&'a dyn DescriptorAuth>) -> Self {
        Self(Vec::new(), auth)
    }

    /// The stripe `sref` names, for the record of `entry`, read once per plan from `snap`, and that record's member
    /// index; `None` when the stripe does not check out (warned), so the record is read without it.
    ///
    /// # Errors
    /// A metadata failure of the snapshot ([`md`]).
    #[allow(
        clippy::too_many_arguments,
        reason = "the plan's snapshot and request, the coder, the repair queue, the record's stripe and entry, sealed"
    )]
    pub(super) async fn stripe_of<Sn: ReadSnapshot>(
        &mut self,
        snap: &mut Sn,
        req: &GetRequest,
        coder: &Arc<dyn ParityCoder>,
        repair: Option<&Arc<RepairQueue>>,
        sref: &StripeRef,
        entry: &RecordDirectoryEntry,
        sealed: bool,
    ) -> Result<Option<(Arc<EcStripe>, usize)>, GetError> {
        let Ok(raw) = <[u8; 16]>::try_from(sref.stripe_id.as_slice()) else {
            unusable(&sref.stripe_id, "stripe_id is not 16 bytes");
            return Ok(None);
        };
        let index = usize::try_from(sref.member_index).map_err(|_| GetError::Internal)?;
        let stripe = match self.0.iter().find(|s| *s.stripe_id.as_bytes() == raw) {
            Some(s) if s.sealed != sealed => {
                unusable(&raw, "the stripe's records are not all sealed or all raw");
                return Ok(None);
            }
            Some(s) => Some(Arc::clone(s)),
            None => {
                let s = read_stripe(
                    &mut SnapRows(snap),
                    req.bucket,
                    &req.key,
                    coder,
                    repair,
                    raw,
                    Some(sealed),
                    self.1,
                )
                .await?;
                if let Some(s) = &s {
                    self.0.push(Arc::clone(s));
                }
                s
            }
        };
        let Some(stripe) = stripe else {
            return Ok(None);
        };
        // the record is a data member of the stripe, at the index its entry names
        let ok = index < usize::from(stripe.k)
            && stripe.members.get(index).is_some_and(|m| {
                m.req.record_id.as_bytes().as_slice() == entry.record_id.as_slice()
            });
        if !ok {
            unusable(&raw, "the record is not the data member its entry names");
            return Ok(None);
        }
        Ok(Some((stripe, index)))
    }
}

/// Where [`read_stripe`] reads a stripe's descriptor and its members' directory entries: a GET's snapshot
/// ([`SnapRows`]), or (S4.12b R1e) the scrub's read-only transaction under the host's maintenance scope ([`TxnRows`]:
/// SEAM-03 §3.7b serves a snapshot only to an `ObjectIo` scope, and the reclaimer reads its rows in transactions).
pub(super) trait StripeRows: Send {
    fn descriptor(
        &mut self,
        k: &StripeDescriptorKey,
    ) -> impl Future<Output = Result<Option<Versioned<StripeDescriptorBody>>, MdError>> + Send;
    fn entries(
        &mut self,
        ks: &[RecordDirectoryKey],
    ) -> impl Future<Output = Result<Vec<Option<Versioned<RecordDirectoryEntry>>>, MdError>> + Send;
}

/// A GET's snapshot as [`StripeRows`].
pub(super) struct SnapRows<'a, Sn>(pub(super) &'a mut Sn);

impl<Sn: ReadSnapshot> StripeRows for SnapRows<'_, Sn> {
    fn descriptor(
        &mut self,
        k: &StripeDescriptorKey,
    ) -> impl Future<Output = Result<Option<Versioned<StripeDescriptorBody>>, MdError>> + Send {
        self.0.get::<StripeDescriptorBody>(k)
    }
    fn entries(
        &mut self,
        ks: &[RecordDirectoryKey],
    ) -> impl Future<Output = Result<Vec<Option<Versioned<RecordDirectoryEntry>>>, MdError>> + Send
    {
        self.0.get_many::<RecordDirectoryEntry>(ks)
    }
}

/// S4.12b R1e: a read-only transaction as [`StripeRows`] (nothing locked, nothing written; the caller rolls it back).
pub(super) struct TxnRows<'a, T>(pub(super) &'a mut T);

impl<T: GuardedTxn> StripeRows for TxnRows<'_, T> {
    fn descriptor(
        &mut self,
        k: &StripeDescriptorKey,
    ) -> impl Future<Output = Result<Option<Versioned<StripeDescriptorBody>>, MdError>> + Send {
        self.0.get::<StripeDescriptorBody>(k)
    }
    fn entries(
        &mut self,
        ks: &[RecordDirectoryKey],
    ) -> impl Future<Output = Result<Vec<Option<Versioned<RecordDirectoryEntry>>>, MdError>> + Send
    {
        self.0.get_many::<RecordDirectoryEntry>(ks, false)
    }
}

/// S4.12b C2 (SEAM-04 §3.12 [ARCH], the SEAM-04 owner's C2 ruling): a sealed stripe's descriptor is v2 with a tag that
/// verifies under the domain's manifest-auth key, a raw one's v1; a strip, injection or bad tag is an integrity failure
/// before any byte, never a read of the record without its stripe. `Ok(None)` is an unusable (undecodable) descriptor.
fn authenticated_descriptor(
    raw: &[u8; 16],
    bytes: &[u8],
    sealed: bool,
    auth: Option<&dyn DescriptorAuth>,
) -> Result<Option<StripeDescriptorV1>, GetError> {
    match check_descriptor(bytes, sealed, auth) {
        Ok(d) => Ok(Some(d)),
        Err(DescriptorRefusal::Malformed) => {
            unusable(raw, "the descriptor does not decode");
            Ok(None)
        }
        Err(DescriptorRefusal::Integrity(why)) => {
            tracing::warn!(
                stripe = ?raw,
                why,
                "io.get: an erasure-coded record's stripe descriptor failed its authentication; refused before any byte"
            );
            Err(GetError::Integrity(Integrity::Stripe))
        }
        Err(DescriptorRefusal::Key(e)) => Err(GetError::Key(e)),
    }
}

/// Reads and cross-checks one stripe of the object `(bucket, key)`: its descriptor and every member's directory entry,
/// in the GET's snapshot (or the scrub's transaction). A GET knows `sealed` from its version and authenticates the
/// descriptor first; the scrub (`sealed` `None`) learns it from the members' own entries and authenticates the
/// descriptor with that before it returns, so before any record byte is read (S4.12b C2 with the R1 fold).
#[allow(clippy::too_many_arguments)]
async fn read_stripe<Sn: StripeRows>(
    snap: &mut Sn,
    bucket: BucketId,
    key: &ObjectKey,
    coder: &Arc<dyn ParityCoder>,
    repair: Option<&Arc<RepairQueue>>,
    raw: [u8; 16],
    sealed: Option<bool>,
    auth: Option<&dyn DescriptorAuth>,
) -> Result<Option<Arc<EcStripe>>, GetError> {
    let Ok(stripe_id) = EcGroupId::from_bytes(raw) else {
        unusable(&raw, "stripe_id is not an EcGroupId");
        return Ok(None);
    };
    let Some(body) = snap
        .descriptor(&StripeDescriptorKey { stripe: stripe_id })
        .await
        .map_err(md)?
    else {
        unusable(&raw, "no StripeDescriptor row");
        return Ok(None);
    };
    let bytes = body.record.as_bytes();
    // a GET authenticates the descriptor before it reads anything else; the scrub decodes it only to name the members
    // whose entries say whether the stripe is sealed, and authenticates it below, before it returns
    let d = match sealed {
        Some(s) => match authenticated_descriptor(&raw, bytes, s, auth)? {
            Some(d) => d,
            None => return Ok(None),
        },
        None => match decode_stripe_descriptor_authenticated(bytes) {
            Ok((d, _)) => d,
            Err(_) => {
                unusable(&raw, "the descriptor does not decode");
                return Ok(None);
            }
        },
    };
    if d.stripe_id != raw {
        unusable(&raw, "the descriptor names another stripe");
        return Ok(None);
    }
    if coder.scheme() != (d.coding_scheme, d.coding_matrix_version) {
        unusable(&raw, "the injected coder computes another scheme");
        return Ok(None);
    }
    let mut keys = Vec::with_capacity(d.members.len());
    for m in &d.members {
        let Ok(record) = RecordId::from_bytes(m.record_id) else {
            unusable(&raw, "a member is not a RecordId");
            return Ok(None);
        };
        keys.push(RecordDirectoryKey {
            bucket,
            key: key.clone(),
            record,
        });
    }
    // SEAM-05 INV-IO-14: the members' entries are read under the request's own scope, in this GET's snapshot
    let entries = snap.entries(&keys).await.map_err(md)?;
    if entries.len() != keys.len() {
        return Err(GetError::Internal);
    }
    // S4.12b R1 fold (R1e's scrub with C1's sealed stripes): a GET knows from its version whether the stripe is sealed; the
    // scrub reads a stripe outside any version, so the first data member's own representation says it, and every
    // member below is still checked against that (a stripe of mixed members stays unusable)
    let sealed = match sealed {
        Some(s) => s,
        None => {
            let s = entries
                .first()
                .and_then(Option::as_ref)
                .and_then(|v| super::expected_from_directory(&v.record, true).ok())
                .is_some_and(|x| super::sealed_repr(&x.facts().repr));
            // S4.12b C2: the scrub's descriptor is authenticated as its members say the stripe is (a stripped tag on a
            // sealed stripe, or an injected one on a raw stripe, is the same integrity failure a GET gets)
            if authenticated_descriptor(&raw, bytes, s, auth)?.is_none() {
                return Ok(None);
            }
            s
        }
    };
    let mut members = Vec::with_capacity(keys.len());
    for (i, ((m, f), (key, e))) in d
        .members
        .iter()
        .zip(&d.fragments)
        .zip(keys.iter().zip(entries))
        .enumerate()
    {
        let Some(e) = e.map(|v| v.record) else {
            unusable(&raw, "a member has no directory entry");
            return Ok(None);
        };
        let names_it = e.stripe.as_ref().is_some_and(|s| {
            s.stripe_id.as_slice() == raw.as_slice()
                && usize::try_from(s.member_index).ok() == Some(i)
        });
        // a plain stripe's members are raw; a sealed stripe's data members are sealed (S4.12b C1) and its parity raw
        let data_sealed = sealed && i < usize::from(d.k);
        let Ok(expected) = expected_from_directory(&e, data_sealed) else {
            unusable(&raw, "a member's directory entry is unusable");
            return Ok(None);
        };
        if super::sealed_repr(&expected.facts().repr) != data_sealed {
            unusable(
                &raw,
                "a member's representation is not its stripe's (sealed data, raw parity)",
            );
            return Ok(None);
        }
        let span = u64::from(m.span);
        let placement = e.placements.first();
        let locator = placement.and_then(|p| decode_locator(&p.locator).ok());
        let security_domain = SecurityDomainId::from_bytes(expected.facts().security_domain).ok();
        let (Some(locator), Some(security_domain), true) = (
            locator,
            security_domain,
            names_it
                && e.stored_length == span
                && e.logical_length == span
                && e.payload_crc32c == f.fragment_crc32c
                && expected.facts().security_domain == d.security_domain_id,
        ) else {
            unusable(
                &raw,
                "a member's directory entry disagrees with the descriptor",
            );
            return Ok(None);
        };
        let (allocation, pool) = (locator.allocation_id, locator.pool_id);
        members.push(Member {
            req: ReadRequest {
                record_id: key.record,
                security_domain,
                locator,
                range: None,
            },
            span: usize::try_from(span).map_err(|_| GetError::Internal)?,
            crc: f.fragment_crc32c,
            allocation,
            pool,
        });
    }
    Ok(Some(Arc::new(EcStripe {
        stripe_id,
        tenant: d.tenant_id,
        namespace: d.namespace_id,
        k: d.k,
        m: d.m,
        fragment_length: usize::try_from(d.fragment_length).map_err(|_| GetError::Internal)?,
        members,
        coder: Arc::clone(coder),
        sealed,
        scopes: OnceLock::new(),
        rebuilt: Mutex::new(None),
        bucket,
        key: key.clone(),
        repair: repair.cloned(),
        sibling: Mutex::new(None),
        parity_template: Mutex::new(ParityTemplate::Unseen),
        origin: OnceLock::new(),
    })))
}

/// At open: each stripe's members under this GET's own kernel READ scopes (a member with none, or on a pool not open
/// here, is unavailable), the descriptor's owner checked against the request, and a record whose pool is not open here
/// refused before any byte when fewer than `k` other members are available.
///
/// # Errors
/// `IO_INTEGRITY_FAILURE` ([`Integrity::Stripe`]) for a stripe of another tenant or namespace, or one that cannot
/// rebuild a record this GET must rebuild; [`GetError::NotLocal`] when a record this GET must rebuild belongs to a stripe
/// none of whose members is on this node (another node's stripe).
pub(super) fn bind_stripes(
    ctx: &Arc<RequestContext>,
    scopes: &[Arc<StoreScope>],
    local_pools: &[[u8; 16]],
    reads: &[PlannedRead],
    degraded: &[bool],
    generation: &InternalGenerationId,
) -> Result<(), GetError> {
    let own = ctx.scope();
    for (r, lost) in reads.iter().zip(degraded) {
        let Some((stripe, index)) = &r.ec else {
            continue;
        };
        // SEAM-04 INV-PF-06: a stripe is one namespace's; another's is an isolation alarm, never read
        if stripe.tenant != *own.tenant.as_bytes() || stripe.namespace != *own.namespace.as_bytes()
        {
            return Err(reported(
                GetError::Integrity(Integrity::Stripe),
                generation,
                Some(
                    &stripe
                        .members
                        .get(*index)
                        .map_or([0; 16], |m| *m.req.record_id.as_bytes()),
                ),
            ));
        }
        let _ = stripe.origin.set(Arc::clone(ctx));
        let bound = stripe.scopes.get_or_init(|| {
            stripe
                .members
                .iter()
                .map(|m| {
                    scopes
                        .iter()
                        .find(|s| *s.allocation.as_bytes() == m.allocation)
                        .filter(|_| local_pools.is_empty() || local_pools.contains(&m.pool))
                        .map(Arc::clone)
                })
                .collect()
        });
        if *lost {
            // S4.12 review M2: no member of the stripe is on this node, so nothing is lost here: the stripe is another
            // node's, and the GET goes to the records' holder as a plain record's does (E4, SEAM-08 SOURCE_MOVED),
            // never IO_INTEGRITY_FAILURE
            if bound.iter().all(Option::is_none) {
                return Err(GetError::NotLocal);
            }
            let usable = bound
                .iter()
                .enumerate()
                .filter(|(i, s)| *i != *index && s.is_some())
                .count();
            if usable < usize::from(stripe.k) {
                let missing: Vec<usize> = bound
                    .iter()
                    .enumerate()
                    .filter(|(i, s)| *i == *index || s.is_none())
                    .map(|(i, _)| i)
                    .collect();
                tracing::warn!(
                    stripe = ?stripe.stripe_id,
                    missing = ?missing,
                    k = stripe.k,
                    m = stripe.m,
                    "io.get: more members of an erasure-coded stripe are unavailable than it can lose; refused before any byte"
                );
                return Err(reported(
                    GetError::Integrity(Integrity::Stripe),
                    generation,
                    Some(r.req.record_id.as_bytes()),
                ));
            }
        }
    }
    Ok(())
}

/// Whether a failed read of a stripe member is worth a rebuild: the store refused it or its bytes failed their check.
fn recoverable(e: &GetError) -> bool {
    matches!(
        e,
        GetError::Store(_) | GetError::Integrity(Integrity::Record(_) | Integrity::WindowMismatch)
    )
}

/// The read of an erasure-coded record's window: the record's own read, as any record's; when that fails recoverably,
/// or its pool is not open here, the record rebuilt from its stripe.
pub(super) async fn fetch_or_rebuild<S: EncodedStore>(
    store: &S,
    pool: &HostPool,
    win: Window,
) -> Result<Served, GetError> {
    let Some((stripe, index)) = win.ec.clone() else {
        return fetch(store, pool, win).await.and_then(verify_now);
    };
    // S4.12b R1a: only a member whose own read failed is offered for repair (a pool not open here is R1d's)
    let mut own_read_failed = false;
    if !win.degraded {
        match fetch(store, pool, win.clone()).await.and_then(verify_now) {
            Ok(s) => return Ok(s),
            Err(e) if recoverable(&e) => {
                own_read_failed = true;
                tracing::warn!(
                    stripe = ?stripe.stripe_id,
                    member = index,
                    "io.get: an erasure-coded record's read failed; it is rebuilt from its stripe"
                );
            }
            Err(e) => return Err(e),
        }
    }
    let data = stripe
        .data(store, index, Some(&win.generation), &win.live)
        .await?;
    let bytes = data.frags.get(index).ok_or(GetError::Internal)?;
    if own_read_failed {
        stripe.offer_repair(index, bytes, None);
    }
    serve_rebuilt(pool, win, bytes)
}

/// S4.12b R1e (XO MAJOR, 16 November 2026: a parity member is read only by a rebuild, so its loss with every data member
/// readable was never found): the host's scrub of stripe `raw` of the object `(bucket, key)`, first half: the stripe
/// read and cross-checked from `rows` (the scrub's read-only transaction), with `queue` as its repair queue; `None`
/// when it does not check out (warned). [`scrub_read`] is the second half.
///
/// # Errors
/// A metadata failure of the transaction.
pub(super) async fn scrub_stripe_of<R: StripeRows>(
    rows: &mut R,
    coder: &Arc<dyn ParityCoder>,
    queue: &Arc<RepairQueue>,
    bucket: BucketId,
    key: &ObjectKey,
    raw: [u8; 16],
    auth: Option<&dyn DescriptorAuth>,
) -> Result<Option<Arc<EcStripe>>, GetError> {
    read_stripe(rows, bucket, key, coder, Some(queue), raw, None, auth).await
}

/// The scrub's second half, with no metadata transaction held: EVERY member, data and parity, on a pool `scopes` (the
/// kernel's READ scopes of the context `ctx`, lent for its namespace only) reaches is read whole and checked against its
/// descriptor (identity, span, CRC32C). When one is unreadable, the stripe's `k` data fragments are read (rebuilt
/// without it) and every unreadable member is offered for repair as a GET's rebuild offers it (R1a: a data member with
/// its rebuilt bytes; R1b: parity re-encoded by the stripe's coder and checked against its CRC32C, which since R1h holds
/// for a sealed stripe's parity too, framed from a verified sibling parity record; R1g: a sealed stripe's data member
/// only by its own verified open, never here). Returns the member indexes found unreadable.
///
/// S4.12b R1e-2 (XO MAJOR, 16 November 2026): the scrub read parity only, so a lost DATA member of a record no GET
/// reads stayed one member short until a second fault (MVP §11 L812: scrub and repair before redundancy is exhausted).
///
/// # Errors
/// `IO_INTEGRITY_FAILURE` ([`Integrity::Stripe`]) for a stripe of another tenant or namespace than `ctx`'s, or one with
/// fewer than `k` usable members.
pub(super) async fn scrub_read<S: EncodedStore>(
    stripe: &Arc<EcStripe>,
    store: &S,
    ctx: &Arc<RequestContext>,
    scopes: &[Arc<StoreScope>],
) -> Result<Vec<usize>, GetError> {
    // SEAM-04 INV-PF-06: a stripe is one namespace's; another's is an isolation alarm, never read
    let own = ctx.scope();
    if stripe.tenant != *own.tenant.as_bytes() || stripe.namespace != *own.namespace.as_bytes() {
        return Err(GetError::Integrity(Integrity::Stripe));
    }
    let _ = stripe.origin.set(Arc::clone(ctx));
    let bound = stripe.scopes.get_or_init(|| {
        stripe
            .members
            .iter()
            .map(|m| {
                scopes
                    .iter()
                    .find(|s| *s.allocation.as_bytes() == m.allocation)
                    .map(Arc::clone)
            })
            .collect()
    });
    let mut bad = Vec::new();
    for (i, (member, scope)) in stripe.members.iter().zip(bound).enumerate() {
        let Some(scope) = scope else {
            continue;
        };
        match read_member(store, scope, member, stripe, i).await {
            // S4.12b R1h: a sealed parity record that checked out frames a lost sibling parity member's repair
            Some((_, h, Some(_))) => stripe.keep_parity(i, &h),
            Some(_) => {}
            None => bad.push(i),
        }
    }
    let Some(&first) = bad.first() else {
        return Ok(bad);
    };
    tracing::warn!(
        stripe = ?stripe.stripe_id,
        members = ?bad,
        k = stripe.k,
        "io.scrub: a member of an erasure-coded stripe is unreadable; the stripe's data is read (rebuilt without it) to repair it"
    );
    let live = std::sync::atomic::AtomicBool::new(true);
    let data = stripe.data(store, first, None, &live).await?;
    stripe.offer_unreadable(&data.frags, &bad);
    Ok(bad)
}

/// S4.12b C1: the read of a sealed stripe's data record. Healthy, it is read and opened as any sealed record. When that
/// read fails recoverably, or its pool is not open here, its ciphertext is rebuilt from the stripe (each member and the
/// result checked against the descriptor's CRC32C, as for a raw stripe), framed with the header its seal bound (the
/// raw data-record header with the escrowed suite and TLVs, from a parity record that checked out), and opened through
/// the same checks and opener as a stored one: the directory's facts and `payload_crc32c`, then the tag over the AAD of
/// that header. A tampered escrow fails the open, so nothing is released (SEAM-15 INV-KEY-28).
pub(super) async fn fetch_sealed_or_rebuild<S: EncodedStore>(
    store: &S,
    pool: &HostPool,
    win: Window,
) -> Result<Served, GetError> {
    let Some((stripe, index)) = win.ec.clone() else {
        return super::fetch_sealed(store, pool, win).await;
    };
    // S4.12b R1g: as the raw read's, only a member whose own read failed is offered for repair
    let mut own_read_failed = false;
    if !win.degraded {
        match super::fetch_sealed(store, pool, win.clone()).await {
            Ok(s) => return Ok(s),
            Err(e) if recoverable(&e) => {
                own_read_failed = true;
                tracing::warn!(
                    stripe = ?stripe.stripe_id,
                    member = index,
                    "io.get: a sealed erasure-coded record's read failed; it is rebuilt from its stripe"
                );
            }
            Err(e) => return Err(e),
        }
    }
    let data = stripe
        .data(store, index, Some(&win.generation), &win.live)
        .await?;
    let escrow = data
        .escrow
        .as_ref()
        .and_then(|e| e.get(index))
        .ok_or_else(|| {
            reported(
                GetError::Integrity(Integrity::Stripe),
                &win.generation,
                Some(&win.expected.facts().record_id),
            )
        })?;
    let mut bytes = data.frags.get(index).ok_or(GetError::Internal)?.clone();
    let mut header = super::super::put::data_header(
        stripe.tenant,
        stripe.namespace,
        win.expected.facts().security_domain,
        escrow.record_id,
        u64::try_from(bytes.len()).map_err(|_| GetError::Internal)?,
        escrow.tlvs.clone(),
    );
    header.encryption_code = escrow.encryption_code;
    header.encryption_version = escrow.encryption_version;
    let out = super::open_sealed(pool, &win, &header, &mut bytes);
    super::wipe(&mut bytes);
    // S4.12b R1g (XO MAJOR, 16 November 2026; SEAM-15 INV-KEY-28, verify before act): the stored ciphertext (checked
    // against the descriptor by the rebuild) is offered with its escrowed header only once that header has opened it:
    // a tampered escrow never yields a repair that would rewrite a member which never opens and switch its row back as
    // if the stripe were whole
    if own_read_failed && out.is_ok() {
        stripe.offer_repair(
            index,
            data.frags.get(index).ok_or(GetError::Internal)?,
            Some(escrow),
        );
    }
    out
}

impl EcStripe {
    /// S4.12b R1a: offers the rebuilt data member `index` (its bytes checked against the descriptor CRC32C by the
    /// rebuild), or since R1b a re-encoded parity member (the PUT wrote both with the same non-physical header fields),
    /// to the host's repair queue, with a verified sibling's header fields; nothing without a queue or a
    /// sibling (logged), and never more than once per member while queued ([`RepairQueue::offer`]). S4.12b R1g: a
    /// sealed stripe's data member is offered with its own sealed header from `escrow` (its parity's escrow entry,
    /// the one naming its record ID): the suite and the sealing and IN_AAD TLVs its seal bound, never a sibling's; only
    /// the kind and staging lease (one PUT wrote every data member with them, outside the seal) are a sibling's. A
    /// sealed member with no matching escrow entry is not offered (logged); a sealed data member is offered only by its
    /// own window, after its escrow-framed header has opened it (verify before act). S4.12b R1h (XO MAJOR, 17 November
    /// 2026): a sealed stripe's parity member (raw, computed over the data members' ciphertext, so re-encoded with no
    /// key) is offered with the header of a verified sibling parity record ([`ParityTemplate`]): its kind 3, raw
    /// representation, staging lease and TLVs, EC_ESCROW byte for byte, EC_FRAGMENT with this member's index; never a
    /// data member's header, and nothing without such a record or when two disagree (logged).
    fn offer_repair(&self, index: usize, bytes: &[u8], escrow: Option<&EscrowEntry>) {
        let Some(queue) = &self.repair else {
            return;
        };
        let (Some(member), Ok(member_index)) = (self.members.get(index), u32::try_from(index))
        else {
            return;
        };
        // SEAM-04 INV-PF-20: S4.12b R1h, a sealed stripe's parity is rewritten under its own record ID with the
        // non-physical header fields the PUT wrote it with, taken from a parity record of the same stripe that checked
        // out (its escrow included, never rebuilt or invented); no key is needed, the payload being the ciphertext's parity
        let parity = self.sealed && index >= usize::from(self.k);
        let parity_frame = if parity {
            let Some(frame) = self.parity_frame(index) else {
                return;
            };
            Some(frame)
        } else {
            None
        };
        // SEAM-15 INV-KEY-28: a sealed member's header is its own escrowed one, never a sibling's
        let sealed = if self.sealed && !parity {
            let Some(e) = escrow.filter(|e| e.record_id == *member.req.record_id.as_bytes()) else {
                tracing::warn!(
                    stripe = ?self.stripe_id,
                    member = index,
                    "io.get: a sealed stripe's lost data member has no escrow entry naming it; it is not offered for repair"
                );
                return;
            };
            Some(e)
        } else {
            None
        };
        // the lost member's own READ scope names the capability the host mints the repair's scopes under
        let (Some(ctx), Some(capability)) = (
            self.origin.get(),
            self.scopes
                .get()
                .and_then(|s| s.get(index))
                .and_then(|s| s.as_ref())
                .map(|s| *s.capability.as_bytes()),
        ) else {
            return;
        };
        let Some(s) = parity_frame.or_else(|| self.sibling.lock().ok().and_then(|s| s.clone()))
        else {
            tracing::warn!(
                stripe = ?self.stripe_id,
                member = index,
                "io.get: a rebuilt stripe member has no verified sibling header; it is not offered for repair"
            );
            return;
        };
        let (representation, tlvs) = match sealed {
            Some(e) => {
                let mut r = s.representation;
                r.encryption = nv_stx_types::ReprTag {
                    code: e.encryption_code,
                    version: e.encryption_version,
                };
                (r, e.tlvs.clone())
            }
            None => (s.representation, s.tlvs),
        };
        let offered = queue.offer(RepairIntent {
            ctx: Arc::clone(ctx),
            capability,
            bucket: self.bucket,
            key: self.key.clone(),
            stripe: self.stripe_id,
            member_index,
            record_id: member.req.record_id,
            security_domain: member.req.security_domain,
            replaces: member.req.locator,
            crc: member.crc,
            payload: bytes.to_vec(),
            kind: s.kind,
            representation,
            staging_lease: s.staging_lease,
            tlvs,
        });
        if offered {
            tracing::warn!(
                stripe = ?self.stripe_id,
                member = index,
                "io.get: a lost erasure-coded stripe member is queued for repair"
            );
        }
    }

    /// S4.12b R1a: keeps the first verified data member's header fields (index `i` < k).
    fn keep_sibling(&self, i: usize, h: &RecordHeaderV1) {
        if i >= usize::from(self.k) {
            return;
        }
        let Ok(staging_lease) = StagingLeaseId::from_bytes(h.staging_lease_id) else {
            return;
        };
        if let Ok(mut s) = self.sibling.lock()
            && s.is_none()
        {
            *s = Some(Sibling {
                kind: h.kind,
                representation: Representation::of(h),
                staging_lease,
                tlvs: h.tlvs.clone(),
            });
        }
    }

    /// S4.12b R1h: keeps the header fields of sealed parity record `i` (`h`, a record [`read_member`] checked out, with
    /// its escrow) as the stripe's [`ParityTemplate`]; a later verified parity record that differs beyond its index
    /// turns it into `Conflict` (an integrity finding, logged), so no lost parity member is framed from either.
    fn keep_parity(&self, i: usize, h: &RecordHeaderV1) {
        if !self.sealed || i < usize::from(self.k) {
            return;
        }
        let (Ok(staging_lease), Some(tlvs)) = (
            StagingLeaseId::from_bytes(h.staging_lease_id),
            parity_tlvs(&h.tlvs, self.k),
        ) else {
            return;
        };
        let seen = Sibling {
            kind: h.kind,
            representation: Representation::of(h),
            staging_lease,
            tlvs,
        };
        let Ok(mut t) = self.parity_template.lock() else {
            return;
        };
        match &*t {
            ParityTemplate::Unseen => *t = ParityTemplate::Kept(seen),
            ParityTemplate::Kept(kept) if *kept != seen => {
                tracing::warn!(
                    stripe = ?self.stripe_id,
                    member = i,
                    "io.get: integrity finding: two verified parity records of a sealed stripe carry different headers; no lost parity member is repaired from them"
                );
                *t = ParityTemplate::Conflict;
            }
            ParityTemplate::Kept(_) | ParityTemplate::Conflict => {}
        }
    }

    /// S4.12b R1h: sealed parity member `index`'s header fields, from the stripe's [`ParityTemplate`] with EC_FRAGMENT's
    /// index set to `index`; `None` (logged) without a verified parity record or when two disagree.
    fn parity_frame(&self, index: usize) -> Option<Sibling> {
        let kept = match self.parity_template.lock().ok().as_deref() {
            Some(ParityTemplate::Kept(s)) => Some(s.clone()),
            _ => None,
        };
        let frame = kept.and_then(|s| {
            let tlvs = parity_tlvs(&s.tlvs, u8::try_from(index).ok()?)?;
            Some(Sibling { tlvs, ..s })
        });
        if frame.is_none() {
            tracing::warn!(
                stripe = ?self.stripe_id,
                member = index,
                "io.get: a sealed stripe's lost parity member has no verified sibling parity header (or two disagree); it is not offered for repair"
            );
        }
        frame
    }
}

/// S4.12b R1h: a sealed stripe's parity record TLVs `tlvs` as parity member `index`'s: every TLV verbatim and in order
/// (PROFILE_CONTEXT, EC_ESCROW byte for byte), but EC_FRAGMENT re-encoded with `fragment_index` = `index` (every other
/// field of it is the stripe's, as the PUT wrote it) and SEGMENT_BINDING left out (physical: the store binds the copy to
/// its own segment). `None` unless there is exactly one EC_FRAGMENT and it re-encodes.
fn parity_tlvs(tlvs: &[Tlv], index: u8) -> Option<Vec<Tlv>> {
    let mut fragments = 0usize;
    let mut out = Vec::with_capacity(tlvs.len());
    for t in tlvs {
        // SEAM-04 INV-PF-18: SEGMENT_BINDING is the segment's own, never carried to another copy
        if t.typ == TLV_SEGMENT_BINDING {
            continue;
        }
        if t.typ == TLV_EC_FRAGMENT {
            fragments = fragments.saturating_add(1);
            let value = EcFragment {
                fragment_index: index,
                ..EcFragment::decode(&t.value).ok()?
            }
            .encode()
            .ok()?;
            out.push(Tlv {
                typ: t.typ,
                flags: t.flags,
                value,
            });
        } else {
            out.push(t.clone());
        }
    }
    (fragments == 1).then_some(out)
}

impl EcStripe {
    /// The stripe's `k` data fragments (unpadded): rebuilt once, from any `k` usable members other than `lost`, and
    /// shared by every window of the stripe. `live` is the window's GET (`Window::live`): once that GET has failed or
    /// been dropped, no further member is read (S4.12b A3, 15 November 2026: a refused or dropped GET's in-flight
    /// window went on reading members for bytes nobody reads, disk reads and coder work competing with live GETs).
    async fn data<S: EncodedStore>(
        &self,
        store: &S,
        lost: usize,
        // the GET's pinned generation, for the integrity report only (`None`: the scrub, which reads no version)
        generation: Option<&InternalGenerationId>,
        live: &std::sync::atomic::AtomicBool,
    ) -> Result<Arc<Rebuilt>, GetError> {
        if let Some(d) = self.rebuilt.lock().map_err(|_| GetError::Internal)?.clone() {
            return Ok(d);
        }
        let fail = |missing: &[usize]| {
            tracing::warn!(
                stripe = ?self.stripe_id,
                missing = ?missing,
                k = self.k,
                m = self.m,
                "io.get: an erasure-coded stripe has fewer than k usable members; nothing of the record is released"
            );
            let e = GetError::Integrity(Integrity::Stripe);
            match generation {
                Some(g) => reported(
                    e,
                    g,
                    self.members.get(lost).map(|m| m.req.record_id.as_bytes()),
                ),
                None => e,
            }
        };
        let scopes = self.scopes.get().ok_or(GetError::Internal)?;
        let (k, n) = (usize::from(self.k), self.members.len());
        let mut frags: Vec<Option<Vec<u8>>> = vec![None; n];
        let mut missing = vec![lost];
        // S4.12b R1b: the members whose own read failed here (bound on this node, not a pool absent: that is R1d's)
        let mut unreadable = Vec::new();
        let mut have = 0usize;
        let mut escrow: Option<Vec<EscrowEntry>> = None;
        for (i, (member, scope)) in self.members.iter().zip(scopes).enumerate() {
            // S4.12b R1h: a sealed stripe's rebuild also holds one parity record that checked out (its escrow, and the
            // frame of a lost parity member's repair), read past the k members when every data member read (a scrub
            // of a stripe whose only loss is parity)
            if have == k && (!self.sealed || escrow.is_some()) {
                break;
            }
            if i == lost {
                continue;
            }
            let Some(scope) = scope else {
                missing.push(i);
                continue;
            };
            // as `fetch` does for a window of a gone GET: no read, and the result is discarded at the emitter (R7)
            if !live.load(std::sync::atomic::Ordering::Acquire) {
                return Err(GetError::Backpressure);
            }
            match read_member(store, scope, member, self, i).await {
                Some((mut b, h, e)) => {
                    self.keep_sibling(i, &h);
                    if e.is_some() {
                        self.keep_parity(i, &h);
                    }
                    if escrow.is_none() {
                        escrow = e;
                    }
                    // read for its escrow only: the coder takes exactly the k members already read
                    if have == k {
                        continue;
                    }
                    // a data fragment is zero-padded to the fragment length for the computation (SEAM-04 §3.12)
                    b.resize(self.fragment_length, 0);
                    if let Some(slot) = frags.get_mut(i) {
                        *slot = Some(b);
                    }
                    have = have.saturating_add(1);
                }
                None => {
                    missing.push(i);
                    unreadable.push(i);
                }
            }
        }
        // a sealed stripe's member opens only with its escrow: rebuilding a data member reads at least one parity record
        if have < k || n > 64 || (self.sealed && escrow.is_none()) {
            return Err(fail(&missing));
        }
        // the members read are lent to the coder (S4.12 slice 2: no staging copy, SEAM-16 §3.19.4), named by `present`
        let mut present = 0u64;
        let mut inputs: Vec<Box<[u8]>> = Vec::with_capacity(k);
        for (i, f) in frags.into_iter().enumerate() {
            if let Some(b) = f {
                present |= 1u64 << i;
                inputs.push(b.into_boxed_slice());
            }
        }
        let outputs: Vec<Box<[u8]>> = (0..k)
            .map(|_| vec![0u8; self.fragment_length].into_boxed_slice())
            .collect();
        // SEAM-16 INV-EXT-39: a coder refusal is an explicit failure, never guessed bytes
        let back =
            match self
                .coder
                .reconstruct(self.k, self.m, present, CoderBufs { inputs, outputs })
            {
                Ok(b) if b.outputs.len() == k => b,
                Ok(_) | Err(_) => return Err(fail(&missing)),
            };
        let mut out: Vec<Vec<u8>> = back.outputs.into_iter().map(Vec::from).collect();
        // every rebuilt data fragment is checked against the CRC32C its PUT recorded from the bytes it wrote
        for (frag, member) in out.iter_mut().zip(&self.members) {
            frag.truncate(member.span);
            if crc32c(frag) != member.crc {
                return Err(fail(&missing));
            }
        }
        // every reconstruction is visible: a warn with the stripe and the members it did without
        tracing::warn!(
            stripe = ?self.stripe_id,
            missing = ?missing,
            k = self.k,
            m = self.m,
            "io.get: an erasure-coded record rebuilt from its stripe"
        );
        self.offer_unreadable(&out, &unreadable);
        let out = Arc::new(Rebuilt { frags: out, escrow });
        *self.rebuilt.lock().map_err(|_| GetError::Internal)? = Some(Arc::clone(&out));
        Ok(out)
    }

    /// S4.12b R1b: offers for repair every member this rebuild found unreadable: a data member with its rebuilt bytes,
    /// a parity member with its parity re-encoded from the `k` data fragments by the stripe's coder (the PUT's), each
    /// checked against its descriptor CRC32C here (and again by the repair); a coder refusal or a mismatch offers
    /// nothing (logged), never guessed bytes (SEAM-16 INV-EXT-39). S4.12b R1h: a sealed stripe's `data` is its stored
    /// ciphertext, which its parity was computed over, so its parity members are re-encoded and checked the same way.
    fn offer_unreadable(&self, data: &[Vec<u8>], unreadable: &[usize]) {
        if self.repair.is_none() || unreadable.is_empty() {
            return;
        }
        let k = usize::from(self.k);
        // S4.12b R1g (XO MAJOR): a sealed data member another member's rebuild found unreadable is never offered here,
        // where no open has checked its escrowed header; its own window's verified open offers it
        for &i in unreadable.iter().filter(|&&i| i < k && !self.sealed) {
            if let Some(bytes) = data.get(i) {
                self.offer_repair(i, bytes, None);
            }
        }
        if unreadable.iter().all(|&i| i < k) {
            return;
        }
        // the data fragments zero-padded to the fragment length, as the PUT encoded them (SEAM-04 §3.12)
        let inputs: Vec<Box<[u8]>> = data
            .iter()
            .map(|d| {
                let mut b = d.clone();
                b.resize(self.fragment_length, 0);
                b.into_boxed_slice()
            })
            .collect();
        let outputs: Vec<Box<[u8]>> = (0..self.m)
            .map(|_| vec![0u8; self.fragment_length].into_boxed_slice())
            .collect();
        let parity = match self
            .coder
            .encode(self.k, self.m, CoderBufs { inputs, outputs })
        {
            Ok(b) if b.outputs.len() == usize::from(self.m) => b.outputs,
            Ok(_) | Err(_) => {
                tracing::warn!(
                    stripe = ?self.stripe_id,
                    "io.get: the stripe's parity could not be re-encoded; an unreadable parity member is not offered for repair"
                );
                return;
            }
        };
        for &i in unreadable.iter().filter(|&&i| i >= k) {
            let (Some(p), Some(member)) = (
                i.checked_sub(k).and_then(|j| parity.get(j)),
                self.members.get(i),
            ) else {
                continue;
            };
            let Some(bytes) = p.get(..member.span) else {
                continue;
            };
            // SEAM-05 INV-IO-12: S4.12b R1h, raw and sealed alike, verify before act: only bytes that check against
            // the descriptor's CRC32C are offered; a mismatch is an integrity finding, never a repair
            if crc32c(bytes) != member.crc {
                tracing::warn!(
                    stripe = ?self.stripe_id,
                    member = i,
                    "io.get: integrity finding: a re-encoded parity member differs from its descriptor CRC32C; it is not offered for repair"
                );
                continue;
            }
            self.offer_repair(i, bytes, None);
        }
    }
}

/// Whether a member read is the member its descriptor names: a record of the member's `kind` (kind 1, or a sealed
/// stripe's kind-3 parity; a raw stripe never holds kind 3, S4.12b C0) with the member's record ID, span and descriptor
/// CRC32C.
fn member_matches(
    h: &RecordHeaderV1,
    kind: RecordKind,
    record_id: &[u8; 16],
    span: usize,
    crc: u32,
    payload: &[u8],
) -> bool {
    h.kind == kind && h.record_id == *record_id && payload.len() == span && crc32c(payload) == crc
}

/// S4.12b C1: a sealed stripe's parity record `index`, checked against its stripe: its EC_FRAGMENT names this stripe,
/// shape and index, and its EC_ESCROW holds exactly the stripe's data members, in member order. Returns the escrow;
/// `None` when the record does not check out (it is then not used).
fn parity_escrow(h: &RecordHeaderV1, stripe: &EcStripe, index: usize) -> Option<Vec<EscrowEntry>> {
    let value = |typ| {
        h.tlvs
            .iter()
            .find(|t| t.typ == typ)
            .map(|t| t.value.as_slice())
    };
    let f = EcFragment::decode(value(TLV_EC_FRAGMENT)?).ok()?;
    let fragment_length = u64::try_from(stripe.fragment_length).ok()?;
    if f.stripe_id != *stripe.stripe_id.as_bytes()
        || f.k != stripe.k
        || f.m != stripe.m
        || usize::from(f.fragment_index) != index
        || f.fragment_length != fragment_length
        || h.tenant != stripe.tenant
        || h.namespace != stripe.namespace
    {
        return None;
    }
    let escrow = decode_escrow(value(TLV_EC_ESCROW)?).ok()?;
    let k = usize::from(stripe.k);
    // the escrow is the stripe's own data members, in order (the open still authenticates every escrowed byte)
    (escrow.len() == k
        && escrow
            .iter()
            .zip(&stripe.members)
            .all(|(e, m)| e.record_id == *m.req.record_id.as_bytes()))
    .then_some(escrow)
}

/// One member read whole under its own scope, checked against its identity, kind, span and descriptor CRC32C, with a
/// sealed stripe's parity also checked against its stripe ([`parity_escrow`]); `None` (logged) when it is unusable.
/// Returns its stored bytes and, for a sealed stripe's parity, the escrow it carries.
async fn read_member<S: EncodedStore>(
    store: &S,
    scope: &StoreScope,
    member: &Member,
    stripe: &EcStripe,
    index: usize,
) -> Option<(Vec<u8>, RecordHeaderV1, Option<Vec<EscrowEntry>>)> {
    let mut buf = vec![0u8; member.span];
    // S4.12b C1: a sealed stripe's parity is kind 3 (StorageFormatVersion 2); every other member is kind 1
    let parity3 = stripe.sealed && index >= usize::from(stripe.k);
    let kind = if parity3 {
        RecordKind::EcFragment
    } else {
        RecordKind::DataChunk
    };
    match store.read_record(scope, member.req, &mut buf).await {
        Ok(rec) => {
            // S4.12b C0: a kind-3 record is a member only as a sealed stripe's parity; anywhere else it is not used, so
            // the stripe is rebuilt from the others or fails
            if !member_matches(
                &rec.header,
                kind,
                member.req.record_id.as_bytes(),
                member.span,
                member.crc,
                rec.payload,
            ) {
                tracing::warn!(
                    record = ?member.req.record_id,
                    kind = ?rec.header.kind,
                    "io.get: a stripe member failed its descriptor check (identity, kind, span or CRC); it is not used"
                );
                return None;
            }
            let escrow = if parity3 {
                let Some(e) = parity_escrow(&rec.header, stripe, index) else {
                    tracing::warn!(
                        record = ?member.req.record_id,
                        "io.get: a sealed stripe's parity record does not name its stripe or its data members; it is not used"
                    );
                    return None;
                };
                Some(e)
            } else {
                None
            };
            Some((rec.payload.to_vec(), rec.header, escrow))
        }
        Err(e) => {
            tracing::warn!(
                record = ?member.req.record_id,
                store.code = %e.code(),
                "io.get: a stripe member could not be read; it is not used"
            );
            None
        }
    }
}

/// A rebuilt record's window: the whole record into a lease of the window's own request, through the sealed record
/// verifier against the directory's `payload_crc32c` (SEAM-05 INV-IO-12), then narrowed to the window's part. An S6.9
/// piece of a whole record takes only its piece ([`serve_rebuilt_piece`]).
fn serve_rebuilt(pool: &HostPool, win: Window, bytes: &[u8]) -> Result<Served, GetError> {
    if !win.live.load(std::sync::atomic::Ordering::Acquire) {
        return Err(GetError::Backpressure);
    }
    let stored = win.expected.facts().stored_length;
    let report = |k: Integrity| {
        reported(
            GetError::Integrity(k),
            &win.generation,
            Some(&win.expected.facts().record_id),
        )
    };
    if u64::try_from(bytes.len()).ok() != Some(stored) {
        return Err(report(Integrity::Stripe));
    }
    if win.whole.is_some() {
        return serve_rebuilt_piece(pool, win, bytes);
    }
    // SEAM-09 INV-TR-01: the lease's owner scope is this window's request
    let mut lease = match &win.slot {
        Some((slots, index)) => slots
            .grant_slot(*index, &win.ctx, win.exec)
            .map_err(|_| GetError::Internal)?,
        None => pool
            .grant(&win.ctx, win.exec)
            .map_err(|_| GetError::Backpressure)?,
    };
    lease
        .write(bytes)
        .map_err(|_| GetError::Unsupported(Unsupported::RecordLargerThanSlot))?;
    let check = record_check(&win.expected, None);
    // SEAM-05 INV-IO-12: a rebuilt record's bytes go on only as the verifier's output, against the directory's CRC
    let verified = lease
        .into_verified(win.expected.facts(), &check)
        .map_err(|(_refused, e)| report(Integrity::Record(e)))?;
    let lease = verified.narrow(win.start, win.len).map_err(|(lease, _)| {
        lease.discard();
        GetError::Internal
    })?;
    Ok(Served { lease, wire: None })
}

/// S4.12 C6: a rebuilt record's S6.9 piece. Only the piece goes into the window's lease, as a read piece does: the
/// lease may be one of the relay's slots, which hold one read window (`MAX_READ_WINDOW`, 1 MiB) and so never the whole
/// record of a pieced read (bind_slots admits a pieced GET for its pieces), where writing the whole record refused every
/// rebuilt window with `RecordLargerThanSlot` (501 before the first byte, a reset after it). The whole rebuilt record is
/// first checked against the directory's `payload_crc32c` (SEAM-05 INV-IO-12), before any of its pieces is released;
/// the piece then goes on only as the sealed verifier's output over the piece, one block of the read window at the
/// piece's place (pieces start on read-window boundaries and tile the record), and counts toward the record's whole
/// check as a read piece does.
fn serve_rebuilt_piece(pool: &HostPool, win: Window, bytes: &[u8]) -> Result<Served, GetError> {
    let report = |k: Integrity| {
        reported(
            GetError::Integrity(k),
            &win.generation,
            Some(&win.expected.facts().record_id),
        )
    };
    let Some((pieces, i)) = win.whole.as_ref() else {
        return Err(GetError::Internal);
    };
    let expected = win.expected.payload_crc32c();
    // SEAM-05 INV-IO-12: the rebuilt record is the directory's record before any piece of it goes on
    let actual = crc32c(bytes);
    if actual != expected {
        return Err(report(Integrity::Record(VerifyError::Crc {
            block: None,
            expected,
            actual,
        })));
    }
    let start = usize::try_from(win.start).map_err(|_| GetError::Internal)?;
    let end = start
        .checked_add(usize::try_from(win.len).map_err(|_| GetError::Internal)?)
        .ok_or(GetError::Internal)?;
    let piece = bytes.get(start..end).ok_or(GetError::Internal)?;
    let block = u32::try_from(MAX_READ_WINDOW).map_err(|_| GetError::Internal)?;
    if !win.start.is_multiple_of(MAX_READ_WINDOW) || win.len > MAX_READ_WINDOW {
        return Err(GetError::Internal);
    }
    // SEAM-09 INV-TR-01: the lease's owner scope is this window's request
    let mut lease = match &win.slot {
        Some((slots, index)) => slots
            .grant_slot(*index, &win.ctx, win.exec)
            .map_err(|_| GetError::Internal)?,
        None => pool
            .grant(&win.ctx, win.exec)
            .map_err(|_| GetError::Backpressure)?,
    };
    lease
        .write(piece)
        .map_err(|_| GetError::Unsupported(Unsupported::RecordLargerThanSlot))?;
    let crcs = [crc32c(piece)];
    let check = RecordCheck {
        directory: *win.expected.facts(),
        payload_crc32c: expected,
        range: CheckRange::Blocks {
            check_block_size: block,
            first_block: win.start / MAX_READ_WINDOW,
            block_crcs: &crcs,
        },
    };
    // SEAM-05 INV-IO-12: the piece goes on only as the verifier's output
    let verified = lease
        .into_verified(win.expected.facts(), &check)
        .map_err(|(_refused, e)| report(Integrity::Record(e)))?;
    // S6.9: the piece counts toward the record's whole check as a read piece does
    let failed = match pieces.record(*i, crcs[0]) {
        Some(None) => Some(report(Integrity::WindowMismatch)),
        Some(Some(actual)) if actual != expected => Some(report(Integrity::WindowMismatch)),
        _ => None,
    };
    if let Some(e) = failed {
        verified.discard();
        return Err(e);
    }
    let lease = verified.narrow(0, win.len).map_err(|(lease, _)| {
        lease.discard();
        GetError::Internal
    })?;
    Ok(Served { lease, wire: None })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use nv_stx_format::record::{RecordHeaderV1, RecordKind};

    use super::{crc32c, member_matches};

    fn header(kind: RecordKind) -> RecordHeaderV1 {
        RecordHeaderV1 {
            required_features: 0,
            optional_features: 0,
            kind,
            representation_version: 1,
            chunking_code: 0x0301,
            chunking_version: 1,
            checksum_code: 1,
            compression_code: 0x0101,
            compression_version: 1,
            encryption_code: 0x0201,
            encryption_version: 1,
            tenant: [1; 16],
            namespace: [2; 16],
            security_domain: [3; 16],
            record_id: [4; 16],
            allocation_id: [5; 16],
            allocation_generation: 1,
            segment_generation: 1,
            logical_length: 8,
            stored_length: 8,
            check_block_size: 4096,
            record_sequence: 1,
            staging_lease_id: [6; 16],
            tlvs: Vec::new(),
        }
    }

    /// S4.12b C0/C1. ALLOW: a member of the expected kind with its descriptor's record ID, span and CRC is used: kind 1
    /// for data (and a raw stripe's parity), kind 3 for a sealed stripe's parity. DENY: a kind-3 record where kind 1 is
    /// expected (a raw stripe never uses one), a kind-1 record where a sealed stripe's kind-3 parity is expected, and a
    /// member whose ID, span or CRC differs.
    #[test]
    fn a_member_is_used_only_with_its_kind_identity_span_and_crc() {
        let p = [7u8; 8];
        let crc = crc32c(&p);
        let (data, parity) = (RecordKind::DataChunk, RecordKind::EcFragment);
        assert!(member_matches(&header(data), data, &[4; 16], 8, crc, &p));
        assert!(member_matches(
            &header(parity),
            parity,
            &[4; 16],
            8,
            crc,
            &p
        ));
        assert!(!member_matches(&header(parity), data, &[4; 16], 8, crc, &p));
        assert!(!member_matches(&header(data), parity, &[4; 16], 8, crc, &p));
        assert!(!member_matches(&header(data), data, &[9; 16], 8, crc, &p));
        assert!(!member_matches(&header(data), data, &[4; 16], 9, crc, &p));
        assert!(!member_matches(
            &header(data),
            data,
            &[4; 16],
            8,
            crc ^ 1,
            &p
        ));
    }

    // ---- S4.12b R1h: a lost sealed parity member is framed only from one verified parity template (fail closed) ----

    use std::sync::{Arc, Mutex, OnceLock};

    use nv_stx_encoded_store::store::{ReadRequest, Representation, StoreOps, StoreScope};
    use nv_stx_errors::NvStxError;
    use nv_stx_format::ec_fragment::{EcFragment, TLV_EC_ESCROW};
    use nv_stx_format::locator::RecordLocatorV1;
    use nv_stx_format::record::{TLV_EC_FRAGMENT, Tlv};
    use nv_stx_format::stripe::{
        CODING_MATRIX_VERSION_1, CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL,
    };
    use nv_stx_types::id::{
        AllocationId, BucketId, EcGroupId, NamespaceId, RecordId, ScopedCapabilityId,
        SecurityDomainId, StagingLeaseId, TenantId,
    };
    use nv_stx_types::name::ObjectKey;

    use super::super::super::ec::{CoderBufs, ParityCoder};
    use super::super::super::repair::RepairQueue;
    use super::{EcStripe, Member, ParityTemplate, Sibling};

    /// A 4+3 stripe: a lost parity member (6) can sit beside two parity records that checked out (4 and 5).
    const K: u8 = 4;
    const M: u8 = 3;
    const STRIPE: [u8; 16] = [0x5E; 16];
    /// The lost parity member's re-encoded bytes (as `offer_unreadable` hands them over, already CRC-checked).
    const PAYLOAD: [u8; 8] = [0xA5; 8];

    /// A coder the offer path never calls (`offer_repair` takes parity already re-encoded and checked).
    struct Unused;

    impl ParityCoder for Unused {
        fn scheme(&self) -> (u16, u16) {
            (
                CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL,
                CODING_MATRIX_VERSION_1,
            )
        }

        fn encode(&self, _: u8, _: u8, bufs: CoderBufs) -> Result<CoderBufs, NvStxError> {
            Ok(bufs)
        }

        fn reconstruct(
            &self,
            _: u8,
            _: u8,
            _: u64,
            bufs: CoderBufs,
        ) -> Result<CoderBufs, NvStxError> {
            Ok(bufs)
        }
    }

    fn member(i: u8) -> Member {
        Member {
            req: ReadRequest {
                record_id: RecordId::from_bytes([0x10 + i; 16]).unwrap(),
                security_domain: SecurityDomainId::from_bytes([3; 16]).unwrap(),
                locator: RecordLocatorV1 {
                    span_len: 8,
                    offset: 4096,
                    segment_generation: 1,
                    pool_id: [0x20 + i; 16],
                    allocation_id: [0x30 + i; 16],
                    segment_id: [0x40 + i; 16],
                    prefix_crc: 0,
                },
                range: None,
            },
            span: PAYLOAD.len(),
            crc: crc32c(&PAYLOAD),
            allocation: [0x30 + i; 16],
            pool: [0x20 + i; 16],
        }
    }

    /// A sealed 4+3 stripe bound as the scrub binds it (every member's READ scope, the scrub's context as origin) with
    /// `queue` as its repair queue, and a verified DATA member's header kept as its sibling: the header a lost parity
    /// member must never be framed from (kind 1, the sealed suite, no escrow), present so a fall-through would offer.
    fn sealed_stripe(queue: &Arc<RepairQueue>) -> EcStripe {
        let members: Vec<Member> = (0..K + M).map(member).collect();
        let scopes = members
            .iter()
            .map(|m| {
                Some(Arc::new(StoreScope {
                    capability: ScopedCapabilityId::from_bytes([0x50; 16]).unwrap(),
                    tenant: TenantId::from_bytes([1; 16]).unwrap(),
                    namespace: NamespaceId::from_bytes([2; 16]).unwrap(),
                    allocation: AllocationId::from_bytes(m.allocation).unwrap(),
                    allocation_generation: 1,
                    ops: StoreOps::READ,
                    writer_epoch: None,
                }))
            })
            .collect();
        let s = EcStripe {
            stripe_id: EcGroupId::from_bytes(STRIPE).unwrap(),
            tenant: [1; 16],
            namespace: [2; 16],
            k: K,
            m: M,
            fragment_length: PAYLOAD.len(),
            members,
            coder: Arc::new(Unused),
            sealed: true,
            scopes: OnceLock::new(),
            rebuilt: Mutex::new(None),
            bucket: BucketId::from_bytes([0x0B; 16]).unwrap(),
            key: ObjectKey::from_wire_bytes(b"r1h-unit").unwrap(),
            repair: Some(Arc::clone(queue)),
            sibling: Mutex::new(None),
            parity_template: Mutex::new(ParityTemplate::Unseen),
            origin: OnceLock::new(),
        };
        assert!(s.scopes.set(scopes).is_ok());
        assert!(
            s.origin
                .set(super::super::super::publication::tests::context())
                .is_ok()
        );
        let data = header(RecordKind::DataChunk);
        *s.sibling.lock().unwrap() = Some(Sibling {
            kind: data.kind,
            representation: Representation::of(&data),
            staging_lease: StagingLeaseId::from_bytes(data.staging_lease_id).unwrap(),
            tlvs: vec![Tlv {
                typ: 0x7F00,
                flags: 0,
                value: vec![0xDA; 4],
            }],
        });
        s
    }

    fn ec_fragment(index: u8) -> Tlv {
        Tlv {
            typ: TLV_EC_FRAGMENT,
            flags: 0,
            value: EcFragment {
                stripe_id: STRIPE,
                coding_scheme: CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL,
                coding_matrix_version: CODING_MATRIX_VERSION_1,
                k: K,
                m: M,
                fragment_index: index,
                stripe_data_length: 32,
                fragment_length: 8,
                stripe_generation: 1,
                topology_generation: 1,
            }
            .encode()
            .unwrap(),
        }
    }

    /// Sealed parity record `index`'s header as a verified read hands it to `keep_parity`: kind 3, staging lease
    /// `lease`, and EC_FRAGMENT (this index) and EC_ESCROW (`escrow`) TLVs.
    fn parity_header(index: u8, lease: u8, escrow: u8) -> RecordHeaderV1 {
        let mut h = header(RecordKind::EcFragment);
        h.staging_lease_id = [lease; 16];
        h.tlvs = vec![
            ec_fragment(index),
            Tlv {
                typ: TLV_EC_ESCROW,
                flags: 0,
                value: vec![escrow; 24],
            },
        ];
        h
    }

    /// S4.12b R1h DENY (fail closed, pilot review MED on #2889): a sealed stripe's lost parity member 6, its re-encoded
    /// bytes in hand, with NO parity record of the stripe verified (the template `Unseen`) is not offered, though a
    /// verified data member's header is kept as the sibling (falling through to it would queue a kind-1, no-escrow
    /// header under a parity record ID). ALLOW control on the same stripe (the harness reaches the queue): once parity
    /// record 4 has checked out, member 6 is offered with record 4's kind 3, raw representation, staging lease and
    /// EC_ESCROW byte for byte, and EC_FRAGMENT with index 6.
    #[test]
    fn s412b_r1h_deny_a_lost_sealed_parity_member_without_a_verified_parity_template_is_not_offered()
     {
        let queue = Arc::new(RepairQueue::new());
        let s = sealed_stripe(&queue);
        assert!(
            s.sibling.lock().unwrap().is_some(),
            "harness: a data sibling is kept"
        );
        s.offer_repair(6, &PAYLOAD, None);
        assert!(
            queue.is_empty(),
            "no verified parity record: nothing is offered for the lost parity member"
        );
        // a data member's verified header is never a parity template
        s.keep_parity(1, &header(RecordKind::DataChunk));
        s.offer_repair(6, &PAYLOAD, None);
        assert!(queue.is_empty(), "a data header never frames parity");

        s.keep_parity(4, &parity_header(4, 0x42, 0xE5));
        s.offer_repair(6, &PAYLOAD, None);
        let got = queue.take_all();
        assert_eq!(got.len(), 1, "ALLOW: a verified parity template frames it");
        let i = &got[0];
        assert_eq!(i.member_index, 6);
        assert_eq!(i.record_id, RecordId::from_bytes([0x16; 16]).unwrap());
        assert_eq!(i.kind, RecordKind::EcFragment);
        assert_eq!(
            i.representation,
            Representation::of(&parity_header(4, 0x42, 0xE5)),
            "record 4's representation"
        );
        assert_eq!(
            i.staging_lease,
            StagingLeaseId::from_bytes([0x42; 16]).unwrap()
        );
        assert_eq!(i.payload, PAYLOAD);
        assert_eq!(
            i.tlvs,
            parity_header(6, 0x42, 0xE5).tlvs,
            "EC_FRAGMENT index 6, EC_ESCROW byte for byte"
        );
    }

    /// S4.12b R1h DENY (fail closed, pilot review MED on #2889): two parity records of a sealed stripe both check out but
    /// differ beyond their index (another staging lease; another EC_ESCROW): the template is `Conflict` and the lost
    /// parity member 6 is not offered, though a data sibling is kept; a later record agreeing with the first does not
    /// lift it. PRESERVE: two verified parity records that differ only in their index agree, and member 6 is offered.
    #[test]
    fn s412b_r1h_deny_two_verified_parity_records_that_disagree_offer_nothing_for_a_lost_parity_member()
     {
        for (what, second) in [
            ("another staging lease", parity_header(5, 0x43, 0xE5)),
            ("another escrow", parity_header(5, 0x42, 0xE6)),
        ] {
            let queue = Arc::new(RepairQueue::new());
            let s = sealed_stripe(&queue);
            s.keep_parity(4, &parity_header(4, 0x42, 0xE5));
            s.keep_parity(5, &second);
            assert!(
                matches!(*s.parity_template.lock().unwrap(), ParityTemplate::Conflict),
                "{what}: two verified parity records that disagree are a conflict"
            );
            s.offer_repair(6, &PAYLOAD, None);
            assert!(queue.is_empty(), "{what}: nothing is offered");
            s.keep_parity(4, &parity_header(4, 0x42, 0xE5));
            s.offer_repair(6, &PAYLOAD, None);
            assert!(queue.is_empty(), "{what}: the conflict stays");
        }

        let queue = Arc::new(RepairQueue::new());
        let s = sealed_stripe(&queue);
        s.keep_parity(4, &parity_header(4, 0x42, 0xE5));
        s.keep_parity(5, &parity_header(5, 0x42, 0xE5));
        assert!(matches!(
            *s.parity_template.lock().unwrap(),
            ParityTemplate::Kept(_)
        ));
        s.offer_repair(6, &PAYLOAD, None);
        assert_eq!(queue.len(), 1, "PRESERVE: only the index differs");
    }
}
