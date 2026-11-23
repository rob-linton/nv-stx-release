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

use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};

use nv_stx_encoded_store::store::{EncodedStore, ReadRequest, Representation, StoreScope};
use nv_stx_format::crc32c::crc32c;
use nv_stx_format::ec_fragment::{
    EcFragment, EscrowEntry, TLV_EC_ESCROW, decode_escrow, encode_escrow,
};
use nv_stx_format::locator::decode_locator;
use nv_stx_format::record::{
    RecordHeaderV1, RecordKind, TLV_CRITICAL, TLV_EC_FRAGMENT, TLV_PROFILE_CONTEXT,
    TLV_SEGMENT_BINDING, Tlv,
};
use nv_stx_types::id::{BucketId, StagingLeaseId};
use nv_stx_types::name::ObjectKey;

use super::super::repair::{RepairIntent, RepairQueue};
use nv_stx_format::stripe::{StripeDescriptorV1, decode_stripe_descriptor_authenticated};
use nv_stx_kernel::resources::buffers::HostPool;
use nv_stx_metadata::authority::{
    GuardedTxn, MdError, MetadataAuthority, MetadataScope, OP_SCRUB_OPEN, ReadSnapshot,
    RecordDirectoryKey, ScopedRange, StripeDescriptorKey, TxnOptions, Versioned,
};
use nv_stx_metadata::records::record_directory::{
    RecordDirectoryEntry, StripeDescriptorBody, StripeRef, SupersedingEnvelope,
};
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{EcGroupId, InternalGenerationId, RecordId, SecurityDomainId};

use super::super::ec::{CoderBufs, ParityCoder};
use super::super::ec_fetch::{FetchedMember, MemberFetch, MemberFetcher};
use super::super::engine::GetRequest;
use super::super::scrub_open::ScrubOpen;
use super::super::seal::OpenError;
use super::super::stripe_auth::{DescriptorAuth, DescriptorRefusal, check_descriptor};
use super::{
    CheckRange, GetError, Integrity, MAX_READ_WINDOW, PlannedRead, RecordCheck, Served,
    Unsupported, VerifyError, Window, expected_from_directory, fetch, md, record_check, reported,
    verify_now,
};
use nv_stx_format::locator::RecordLocatorV1;
use nv_stx_types::id::NodeId;

/// One member of a stripe: how to read it and what it must be.
struct Member {
    req: ReadRequest,
    /// The record's stored length (its descriptor span).
    span: usize,
    /// The descriptor's CRC32C of the fragment as written.
    crc: u32,
    allocation: [u8; 16],
    /// (S4.12b part (b)) What the member's record must be, from its directory entry (the scrub's open of a rebuilt
    /// sealed member checks its escrow-framed header and bytes against it, as a GET's window does).
    expected: super::ExpectedRecord,
    /// S4.32 S4f: every placement of the member's directory entry, in the entry's order (the first is `req.locator`'s):
    /// its node (`None` when the row's node is not a node ID) and locator. A stripe member has two after an S6e convert
    /// to copies (design §3.7 step 4(c)); before that, one.
    placements: Vec<(Option<NodeId>, RecordLocatorV1)>,
}

/// S4.32 S4f: how one GET reaches one member: the locator of the placement it reads through its own READ scope (the
/// first placement with one; else the first placement), and the member's placements on peer nodes it may fetch, in the
/// entry's order (none without the host's [`MemberFetcher`]).
struct Route {
    local: RecordLocatorV1,
    peers: Vec<MemberFetch>,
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
    /// S4.12b R1i: the stripe's EC_FRAGMENT as its authenticated descriptor states it (index `k`; [`stripe_fragment`]),
    /// the frame of a sealed stripe's parity derived from its data members when no parity record checked out.
    fragment: EcFragment,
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
    /// S4.32 S4f: each member's [`Route`] under the GET that bound the stripe (set at open with `scopes`; the scrub
    /// sets none, and then each member is read at `req.locator` and nothing is fetched).
    routes: OnceLock<Vec<Route>>,
    /// S4.32 S4f: the host's fetcher and the GET's pinned generation, set at open when a member has a peer route;
    /// (S5e, S4f review M2) with the GET's one [`Holders`] memory, shared by every stripe the GET bound.
    remote: OnceLock<(Arc<dyn MemberFetcher>, InternalGenerationId, Arc<Holders>)>,
    /// S4.32 S4f: each member's record as fetched and checked, once per stripe (shared by its windows and pieces).
    fetched: Mutex<Vec<Option<Arc<FetchedMember>>>>,
}

/// S4.32 S5e part 2 (#4028 review M1): whether a member fetch's refusal says its HOLDER is unreachable, so the GET asks
/// it nothing more: the session lost (`ERR_TRANSPORT_LOST`), the exchange's budget spent (`ERR_DEADLINE_EXCEEDED`), or no
/// session to it at all (`ERR_DEPENDENCY_UNAVAILABLE`), the codes the host's fetcher gives a dead or hung peer. Any other
/// code (the holder answered: `IO_NOT_FOUND` for a record not there, an integrity failure of that one record, a
/// malformed answer) is that member's refusal only.
fn holder_unreachable(code: nv_stx_errors::ErrorCode) -> bool {
    use nv_stx_errors::err::{
        ERR_DEADLINE_EXCEEDED, ERR_DEPENDENCY_UNAVAILABLE, ERR_TRANSPORT_LOST,
    };
    code == ERR_TRANSPORT_LOST
        || code == ERR_DEADLINE_EXCEEDED
        || code == ERR_DEPENDENCY_UNAVAILABLE
}

/// S4.32 S5e (S4f review M2): one GET's memory of its peer holders, shared by every stripe it bound. A holder whose
/// fetch found it unreachable ([`holder_unreachable`]) is not asked again for the rest of the GET (each later member it
/// holds is decoded from its stripe, or read from another placement; a refusal of one member only skips that member),
/// and fetches from one holder take turns, so a dead or hung holder costs the GET one
/// attempt and one exchange budget, never one per window. The turn is an async lock: no thread blocks on it, and no
/// `std::sync` lock is held across a fetch.
#[derive(Default)]
pub(super) struct Holders {
    failed: Mutex<Vec<NodeId>>,
    turns: Mutex<Vec<(NodeId, Arc<tokio::sync::Mutex<()>>)>>,
}

impl Holders {
    fn failed(&self, node: &NodeId) -> bool {
        self.failed.lock().map_or(true, |f| f.contains(node))
    }

    fn fail(&self, node: NodeId) {
        if let Ok(mut f) = self.failed.lock()
            && !f.contains(&node)
        {
            f.push(node);
        }
    }

    fn turn(&self, node: NodeId) -> Option<Arc<tokio::sync::Mutex<()>>> {
        let mut t = self.turns.lock().ok()?;
        if let Some((_, m)) = t.iter().find(|(n, _)| *n == node) {
            return Some(Arc::clone(m));
        }
        let m = Arc::new(tokio::sync::Mutex::new(()));
        t.push((node, Arc::clone(&m)));
        Some(m)
    }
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
/// physical field) left out ([`parity_tlvs`]). S4.12b R1i (XO MAJOR, 17 November 2026): when NO parity record checked
/// out and all `k` data members did, the same fields are derived from the data members' verified headers and the
/// authenticated descriptor ([`parity_from_data`]), which is what the PUT wrote them from.
enum ParityTemplate {
    /// No sealed parity record has checked out yet.
    Unseen,
    Kept(Sibling),
    /// Two verified parity records disagree beyond their index: no lost parity member is framed from either.
    Conflict,
    /// S4.12b R1i: no parity record checked out and the stripe's `k` verified data headers do not yield one frame
    /// ([`parity_from_data`]; logged once): no lost parity member is framed.
    Refused,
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

/// What [`SupersedingSource::newest`] answers.
pub(super) type SupersedingRead<'s> =
    Pin<Box<dyn Future<Output = Result<Option<Arc<super::Superseding>>, MdError>> + Send + 's>>;

/// S4.12b part (b) (LOW-1 of the review of df9c9d8a9): where the scrub reads one sealed data member's newest
/// SupersedingEnvelope `0x26` row (SEAM-15 §3.7: its open uses the envelope a GET of it would), only for a member it is
/// about to open; never for a healthy member, a parity member or a scrub with no opener.
pub(super) trait SupersedingSource: Send + Sync {
    /// The newest SupersedingEnvelope row of `record`, `None` when it was never rewrapped.
    fn newest<'s>(&'s self, record: &'s RecordId) -> SupersedingRead<'s>;
}

/// S4.12b part (b): the scrub's [`SupersedingSource`]: one read-only transaction under the scrub's own maintenance
/// `scope` per lookup (nothing locked or written; rolled back).
pub(super) struct ScrubSuperseding<'a, A> {
    pub(super) md: &'a A,
    pub(super) scope: &'a MetadataScope,
}

impl<A: MetadataAuthority> SupersedingSource for ScrubSuperseding<'_, A> {
    fn newest<'s>(&'s self, record: &'s RecordId) -> SupersedingRead<'s> {
        Box::pin(async move {
            let mut txn = self
                .md
                .begin(self.scope, TxnOptions::publication(self.scope.deadline()))
                .await?;
            let range = ScopedRange::<SupersedingEnvelope>::of_record(record);
            // the record's range sorts by key ID, then newest version first: its first row is its newest rewrap
            let rows = txn.scan::<SupersedingEnvelope>(&range, 1).await;
            // read-only: nothing was locked or written
            let _ = GuardedTxn::rollback(txn).await;
            Ok(rows?.into_iter().next().map(|(_, row)| {
                Arc::new(super::Superseding {
                    key_context: row.record.key_context,
                    wrapped_dek_value: row.record.wrapped_dek_value,
                })
            }))
        })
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
                .and_then(|v| super::expected_from_directory(&v.record, true, false).ok())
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
        let Ok(expected) = expected_from_directory(&e, data_sealed, false) else {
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
        let allocation = locator.allocation_id;
        // S4.32 S4f: every placement of the entry (design §3.7 step 4(c): a converted member has two), the first being
        // the one just checked; a later placement whose locator does not decode is not a source
        let node_of = |p: &nv_stx_metadata::records::record_directory::Placement| {
            <[u8; 16]>::try_from(p.node_id.as_slice())
                .ok()
                .and_then(|b| NodeId::from_bytes(b).ok())
        };
        let mut placements = vec![(placement.and_then(node_of), locator)];
        placements.extend(
            e.placements
                .iter()
                .skip(1)
                .filter_map(|p| Some((node_of(p), decode_locator(&p.locator).ok()?))),
        );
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
            expected,
            placements,
        });
    }
    let n = members.len();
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
        fragment: stripe_fragment(&d, d.k),
        scopes: OnceLock::new(),
        rebuilt: Mutex::new(None),
        bucket,
        key: key.clone(),
        repair: repair.cloned(),
        sibling: Mutex::new(None),
        parity_template: Mutex::new(ParityTemplate::Unseen),
        origin: OnceLock::new(),
        routes: OnceLock::new(),
        remote: OnceLock::new(),
        fetched: Mutex::new(vec![None; n]),
    })))
}

/// S4.32 S4f: each member's READ scope under this GET and its [`Route`]. A member is read here through the first of
/// its placements whose allocation the GET has a scope for, on a pool open here (S4.12's rule, unchanged for a member
/// with one placement); with `fetcher`, every other placement on a peer node (never this node's) is a fetch source,
/// in the entry's order.
fn bind_members(
    stripe: &EcStripe,
    scopes: &[Arc<StoreScope>],
    local_pools: &[[u8; 16]],
    fetcher: Option<&Arc<dyn MemberFetcher>>,
) -> (Vec<Option<Arc<StoreScope>>>, Vec<Route>) {
    let local = |l: &RecordLocatorV1| {
        scopes
            .iter()
            .find(|s| *s.allocation.as_bytes() == l.allocation_id)
            .filter(|_| local_pools.is_empty() || local_pools.contains(&l.pool_id))
            .map(Arc::clone)
    };
    stripe
        .members
        .iter()
        .map(|m| {
            let (scope, at) = m
                .placements
                .iter()
                .find_map(|(_, l)| local(l).map(|s| (Some(s), *l)))
                .unwrap_or((None, m.req.locator));
            let peers = match fetcher {
                Some(f) => m
                    .placements
                    .iter()
                    .filter_map(|(node, l)| {
                        let node = (*node)?;
                        // SEAM-11 INV-TOP-12: a placement on this node (or on one of its pools) is read through the
                        // GET's own scopes or not at all, never fetched from itself
                        (scope.is_none() || *l != at)
                            .then_some(())
                            .filter(|()| !f.is_self(&node) && !local_pools.contains(&l.pool_id))
                            .map(|()| MemberFetch {
                                node,
                                record_id: m.req.record_id,
                                security_domain: m.req.security_domain,
                                locator: *l,
                                span: u64::try_from(m.span).unwrap_or(u64::MAX),
                            })
                    })
                    .collect(),
                None => Vec::new(),
            };
            (scope, Route { local: at, peers })
        })
        .unzip()
}

/// At open: each stripe's members under this GET's own kernel READ scopes (a member with none, or on a pool not open
/// here, is unavailable), the descriptor's owner checked against the request, and a record whose pool is not open here
/// refused before any byte when fewer than `k` other members are available.
///
/// # Errors
/// `IO_INTEGRITY_FAILURE` ([`Integrity::Stripe`]) for a stripe of another tenant or namespace, or one that cannot
/// rebuild a record this GET must rebuild; [`GetError::NotLocal`] when a record this GET must rebuild belongs to a stripe
/// none of whose members is on this node (another node's stripe).
///
/// S4.32 S4f: with the host's `fetcher`, a member placement on a peer node is bound as a `FetchSource` source
/// ([`bind_members`]): such a member counts as available (its holder's liveness is learnt only by the fetch, so a dead
/// holder fails at its window, where the member is decoded from the rest of the stripe or the GET ends), and a record
/// with a peer placement of its own is not refused here for want of `k` others. A stripe none of whose members is on
/// this node stays another node's ([`GetError::NotLocal`]): only a holder serves a stripe's GET.
pub(super) fn bind_stripes(
    ctx: &Arc<RequestContext>,
    scopes: &[Arc<StoreScope>],
    local_pools: &[[u8; 16]],
    reads: &[PlannedRead],
    degraded: &[bool],
    generation: &InternalGenerationId,
    fetcher: Option<&Arc<dyn MemberFetcher>>,
) -> Result<(), GetError> {
    let own = ctx.scope();
    // S4.32 S5e (S4f review M2): one holder memory for the whole GET, across its stripes
    let holders = Arc::new(Holders::default());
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
        if stripe.scopes.get().is_none() {
            let (bound, routes) = bind_members(stripe, scopes, local_pools, fetcher);
            if let Some(f) = fetcher
                && routes.iter().any(|r| !r.peers.is_empty())
            {
                let _ = stripe
                    .remote
                    .set((Arc::clone(f), *generation, Arc::clone(&holders)));
            }
            let _ = stripe.routes.set(routes);
            let _ = stripe.scopes.set(bound);
        }
        let bound = stripe.scopes.get().ok_or(GetError::Internal)?;
        let fetchable = |i: usize| {
            stripe
                .routes
                .get()
                .and_then(|r| r.get(i))
                .is_some_and(|r| !r.peers.is_empty())
        };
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
                .filter(|(i, s)| *i != *index && (s.is_some() || fetchable(*i)))
                .count();
            if usable < usize::from(stripe.k) && !fetchable(*index) {
                let missing: Vec<usize> = bound
                    .iter()
                    .enumerate()
                    .filter(|(i, s)| *i == *index || (s.is_none() && !fetchable(*i)))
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
    match e {
        // an internal store error (the fd limit the store could not absorb, operator order of 19 November 2026) says
        // nothing about the record, and a rebuild would open k more files: the GET fails as the internal error it is,
        // nothing rebuilt or offered
        GetError::Store(s) => s.code() != nv_stx_errors::err::ERR_INTERNAL,
        GetError::Integrity(Integrity::Record(_) | Integrity::WindowMismatch) => true,
        _ => false,
    }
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
    // S4.32 S4f: a member this node does not hold, or whose own read failed, is first fetched whole from its peer
    // placements (the other copy of a converted member, design §3.7 step 4(c)); only when no fetch gives it is it
    // decoded from the stripe. Nothing is fetched without a peer route (a node-local stripe reads as before).
    // (S4.32 S5e, S4f review M2) A stripe this GET already rebuilt serves the member from its rebuild, before any fetch
    if let Some(d) = stripe.rebuilt_now()
        && let Some(bytes) = d.frags.get(index)
    {
        if own_read_failed {
            stripe.offer_repair(index, bytes, None);
        }
        return serve_rebuilt(pool, win, bytes);
    }
    if let Some(got) = stripe.fetch_member(index, &win.live).await {
        return serve_rebuilt(pool, win, &got.payload);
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
/// S4.12b R1i (XO MAJOR, 17 November 2026): a sealed stripe that lost ALL its parity, every data member reading, has
/// its parity frame derived from the data members' verified headers ([`parity_from_data`]), so its parity members are
/// offered too; a stripe with fewer than `k` usable members returns its unreadable members (counted, nothing offered).
///
/// S4.12b part (b) (XO MAJOR): with `open`, a sealed stripe's unreadable DATA member is verified by one open under the
/// kernel's scrub-open context and its ciphertext offered ([`scrub_open_sealed`]); a member that open leaves
/// unverifiable this pass (budget, hold, a KMS refusal) is not returned. Without `open` such a member is returned and
/// not offered, as before. `open`'s [`SupersedingSource`] is read only for a member about to be opened.
///
/// Arm main red (XO MAJOR, 19 November 2026): a member the store cannot read for a drive-class reason
/// ([`Unused::Device`]: an fd limit, a device error, a drive latched failed) is never returned and never offered: it is
/// unverifiable this pass (counted in `open`'s budget when there is one) and read again next pass.
///
/// # Errors
/// `IO_INTEGRITY_FAILURE` ([`Integrity::Stripe`]) for a stripe of another tenant or namespace than `ctx`'s.
pub(super) async fn scrub_read<S: EncodedStore>(
    stripe: &Arc<EcStripe>,
    store: &S,
    ctx: &Arc<RequestContext>,
    scopes: &[Arc<StoreScope>],
    open: Option<(&ScrubOpen<'_>, &dyn SupersedingSource)>,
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
        match read_member(store, scope, member, member.req, stripe, i).await {
            // S4.12b R1h: a sealed parity record that checked out frames a lost sibling parity member's repair
            Ok((_, h, Some(_))) => stripe.keep_parity(i, &h),
            Ok(_) => {}
            Err(Unused::Record) => bad.push(i),
            // arm main red (XO MAJOR, 19 November 2026): a drive-class read failure (an fd limit, a device error, a
            // drive latched failed) says nothing about the record: unverifiable this pass, never scrub_bad, never
            // offered, and read again next pass
            Err(Unused::Device) => {
                if let Some((open, _)) = open {
                    open.budget.note_unverifiable();
                }
            }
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
    let data = match stripe.data(store, first, None, &live).await {
        Ok(d) => d,
        // S4.12b R1i (XO, approved 17 November 2026): a stripe that cannot be rebuilt (fewer than k usable members,
        // logged by `data`) still reports its unreadable members, so the scrub counts it; nothing is offered
        Err(GetError::Integrity(Integrity::Stripe)) => return Ok(bad),
        Err(e) => return Err(e),
    };
    stripe.offer_unreadable(&data.frags, &bad);
    // S4.12b part (b): a sealed stripe's unreadable data members, each through its own verified open (offer_unreadable
    // never offers one); SEAM-05 INV-IO-10 (nv-stx's (a)): a plain stripe never reaches the opener
    if let Some((open, rows)) = open
        && stripe.sealed
    {
        let k = usize::from(stripe.k);
        let mut kept = Vec::with_capacity(bad.len());
        for i in bad {
            if i >= k {
                kept.push(i);
                continue;
            }
            match scrub_open_sealed(stripe, &data, i, open, rows).await {
                SealedScrub::Offered | SealedScrub::Integrity => kept.push(i),
                // nv-stx's (e), nv-stx7's condition 5: unverifiable this pass is never scrub_bad
                SealedScrub::Unverifiable => {}
            }
        }
        return Ok(kept);
    }
    Ok(bad)
}

/// What one sealed member's scrub open came to.
enum SealedScrub {
    /// Verified and its ciphertext offered for repair.
    Offered,
    /// An integrity finding: the open failed under a granted key, the facts or CRC did not check, or the context guard
    /// refused (nv-stx's (f)); nothing offered.
    Integrity,
    /// Unverifiable this pass: the budget, the hold, the mint, a KMS refusal or a moved revocation sequence; nothing
    /// offered, the next pass retries (nv-stx7's condition 5, nv-stx's (e)).
    Unverifiable,
}

/// S4.12b part (b) (XO MAJOR, durability; nv-stx's conditions a-f, nv-stx7's conditions 1-8 with R1'-R4): the scrub's
/// repair of sealed data member `index` of `stripe`, whose own read failed and whose ciphertext `data` rebuilt (checked
/// against the descriptor CRC32C). The same R1g open a GET's window runs: the member's escrowed header (from a parity
/// record that checked out), the directory's facts and `payload_crc32c`, then one open under the kernel's scrub-open
/// context minted for this stripe, into a private buffer zeroized on every exit, off the async executor. Only after the
/// AEAD verify, with the KMS session's revocation sequence unchanged since the unwrap and no private buffer alive, is
/// the CIPHERTEXT offered through `offer_repair` (R1g), whose repair rechecks at apply. Nothing of the key or the
/// plaintext reaches EC or repair. The member's newest SupersedingEnvelope row is read from `rows` only here, for the
/// member about to be opened; a failed read leaves this member unverifiable this pass, never its stripe.
async fn scrub_open_sealed(
    stripe: &EcStripe,
    data: &Rebuilt,
    index: usize,
    open: &ScrubOpen<'_>,
    rows: &dyn SupersedingSource,
) -> SealedScrub {
    let budget = open.budget;
    // nv-stx's (f): one warn per failure, with the stripe, the member and the code; never key material or plaintext
    let finding = |code: nv_stx_errors::ErrorCode, why: &'static str| {
        tracing::warn!(
            stripe = ?stripe.stripe_id,
            member = index,
            code = %code,
            why,
            "io.scrub: a sealed stripe member failed its verify; it is not offered for repair"
        );
        budget.note_integrity();
        SealedScrub::Integrity
    };
    let unverifiable = |why: &'static str| {
        tracing::warn!(
            stripe = ?stripe.stripe_id,
            member = index,
            why,
            "io.scrub: a sealed stripe member is unverifiable this pass; it stays under-protected and is retried next pass"
        );
        budget.note_unverifiable();
        SealedScrub::Unverifiable
    };
    let integrity = nv_stx_errors::io::IO_INTEGRITY_FAILURE;
    let (Some(member), Some(bytes)) = (stripe.members.get(index), data.frags.get(index)) else {
        return finding(integrity, "no rebuilt bytes for the member");
    };
    // SEAM-15 INV-KEY-28: the member's own escrowed header, from a parity record that checked out, never a sibling's
    let Some(escrow) = data
        .escrow
        .as_ref()
        .and_then(|e| e.get(index))
        .filter(|e| e.record_id == *member.req.record_id.as_bytes())
    else {
        return finding(integrity, "no escrow entry names the member");
    };
    // SEAM-05 INV-IO-10: (nv-stx's (a)) the opener runs only for a member whose escrowed header says it is encrypted
    if escrow.encryption_code == nv_stx_format::record::ENCRYPTION_NONE {
        return finding(
            integrity,
            "the escrowed header of a sealed member says encryption none",
        );
    }
    // nv-stx7's condition 6, nv-stx's (e): bounded per pass, one in flight; a refusal here is never scrub_bad
    let Some(_slot) = budget.take() else {
        return unverifiable("the namespace's scrub opens are spent, held or stopped this pass");
    };
    // SEAM-14 INV-AUZ-13: (nv-stx's (b), nv-stx7's condition 2) the kernel mints the open's context for this stripe now;
    // never the noted request context
    let Some(ctx) = open.mint.mint(stripe.bucket).await else {
        return unverifiable("no scrub-open context this pass");
    };
    // SEAM-14 INV-AUZ-13: (nv-stx7's condition 2) before any key call: a scrub-open context, of the stripe's bucket and
    // namespace; anything else (a noted request context, another bucket or namespace) is refused and opens nothing
    let own = ctx.scope();
    if ctx.operation() != OP_SCRUB_OPEN
        || ctx.bucket().map(|b| b.bucket) != Some(stripe.bucket)
        || *own.tenant.as_bytes() != stripe.tenant
        || *own.namespace.as_bytes() != stripe.namespace
    {
        return finding(
            nv_stx_errors::err::ERR_CONCEALED_DENIED,
            "the open's context is not the kernel's scrub-open context of the stripe's bucket",
        );
    }
    // the header the member's seal bound (the R1g frame), then the directory's facts and CRC (SEAM-05 INV-IO-12)
    let Ok(len) = u64::try_from(bytes.len()) else {
        return finding(integrity, "the member's length");
    };
    let mut header = super::super::put::data_header(
        stripe.tenant,
        stripe.namespace,
        member.expected.facts().security_domain,
        escrow.record_id,
        len,
        escrow.tlvs.clone(),
    );
    header.encryption_code = escrow.encryption_code;
    header.encryption_version = escrow.encryption_version;
    if super::sealed_facts(&header, &member.expected, bytes).is_err() {
        return finding(
            integrity,
            "the escrow-framed member disagrees with its directory entry",
        );
    }
    // S4.12b part (b) (SEAM-15 §3.7): the member's newest rewrap, so that its open uses the envelope a GET of it would;
    // read only now, for a member about to be opened, and a failed read is this member's alone (unverifiable, no hold)
    let Ok(superseding) = rows.newest(&member.req.record_id).await else {
        return unverifiable("its SupersedingEnvelope row could not be read this pass");
    };
    // SEAM-15 INV-KEY-12: (nv-stx7's condition 4, R1') the DEK is unwrapped for and used by this one open, inside the
    // blocking task, and dropped there with the plaintext buffer (zeroized by its drop on every exit, an unwind
    // included) before anything else happens; nothing of either is returned, logged or kept
    let mut plain = budget.private_copy(bytes);
    let (opener, octx) = (Arc::clone(&open.opener), Arc::clone(&ctx));
    budget.note_open();
    let opened = tokio::task::spawn_blocking(move || {
        let r = opener.open_for_scrub(&octx, &header, superseding.as_deref(), plain.as_mut());
        drop(plain);
        r
    })
    .await;
    let used = match opened {
        Ok(Ok(used)) => used,
        // nv-stx's (f): an AEAD failure under a granted key is an integrity finding
        Ok(Err(OpenError::Authentication)) => {
            return finding(
                integrity,
                "the open's AEAD verify failed under a granted key",
            );
        }
        // nv-stx7's condition 5 and R2: a KMS refusal is unverifiable, never a finding; a busy one stops the
        // namespace's opens for the pass, with no retry loop
        Ok(Err(OpenError::KeyUnavailable { busy })) => {
            if busy {
                budget.stop_busy();
            }
            return unverifiable("the KMS refused the member's key this pass");
        }
        // MED-1 of the review of df9c9d8a9: only an unreachable or busy key authority holds the namespace (R2)
        Ok(Err(OpenError::Key(e))) => {
            let code = e.code();
            // nv-stx's (f): the opener's own context guard refusing the scrub-open context is a guard trip, an
            // integrity finding (scrub_bad), never a hold
            if code == nv_stx_errors::err::ERR_CONCEALED_DENIED {
                return finding(
                    code,
                    "the opener's context guard refused the scrub-open context",
                );
            }
            // nv-stx7's R2: the key authority unreachable or refusing the session is an UNAVAILABLE answer
            if code == nv_stx_errors::err::ERR_DEPENDENCY_UNAVAILABLE {
                budget.stop_busy();
                return unverifiable("the key authority is unavailable this pass");
            }
            // any other key-path refusal (no such feature, an unsupported suite, an internal refusal) is this member's
            // alone: unverifiable this pass, no hold; the namespace's other members are still opened
            return unverifiable("the member's key path refused it this pass");
        }
        Err(_) => return unverifiable("the open's blocking task did not finish"),
    };
    // SEAM-15 INV-KEY-12: (R1' test (b)) no DEK or plaintext buffer of this namespace's scrub is alive at the offer
    if budget.live_plaintexts() != 0 {
        tracing::error!(
            stripe = ?stripe.stripe_id,
            member = index,
            "io.scrub: a private plaintext buffer is alive at the offer; nothing is offered"
        );
        return unverifiable("a private plaintext buffer is alive");
    }
    // SEAM-15 INV-KEY-28: GET-equal guard (AEAD verify) + revocation-seq check; deadline/KeyUseEpoch when kms-client consumes revocation notices
    if !open.opener.key_use_current(&ctx, used) {
        return unverifiable("the KMS session's revocation sequence moved since the unwrap");
    }
    // nv-stx's (d): the existing R1g sealed-repair path, the verified ciphertext with its escrowed header
    if stripe.offer_repair(index, bytes, Some(escrow)) {
        budget.note_offered();
    }
    SealedScrub::Offered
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
    /// data member's header, and nothing without such a record or when two disagree (logged). S4.12b R1i: with NO parity
    /// record verified, the frame derived from all `k` verified data headers ([`EcStripe::derive_parity`]), never one
    /// of those headers itself; nothing when that derivation refused. S4.12b part (b): a sealed data member is also
    /// offered by the scrub, after its own verified open ([`scrub_open_sealed`]). Returns whether the member was queued
    /// by this call.
    fn offer_repair(&self, index: usize, bytes: &[u8], escrow: Option<&EscrowEntry>) -> bool {
        let Some(queue) = &self.repair else {
            return false;
        };
        let (Some(member), Ok(member_index)) = (self.members.get(index), u32::try_from(index))
        else {
            return false;
        };
        // SEAM-04 INV-PF-20: S4.12b R1h, a sealed stripe's parity is rewritten under its own record ID with the
        // non-physical header fields the PUT wrote it with, taken from a parity record of the same stripe that checked
        // out (its escrow included, never rebuilt or invented); no key is needed, the payload being the ciphertext's parity
        let parity = self.sealed && index >= usize::from(self.k);
        let parity_frame = if parity {
            let Some(frame) = self.parity_frame(index) else {
                return false;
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
                return false;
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
            return false;
        };
        let Some(s) = parity_frame.or_else(|| self.sibling.lock().ok().and_then(|s| s.clone()))
        else {
            tracing::warn!(
                stripe = ?self.stripe_id,
                member = index,
                "io.get: a rebuilt stripe member has no verified sibling header; it is not offered for repair"
            );
            return false;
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
            group_width: u32::from(self.k) + u32::from(self.m),
        });
        if offered {
            tracing::warn!(
                stripe = ?self.stripe_id,
                member = index,
                "io.get: a lost erasure-coded stripe member is queued for repair"
            );
        }
        offered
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
            ParityTemplate::Kept(_) | ParityTemplate::Conflict | ParityTemplate::Refused => {}
        }
    }

    /// S4.12b R1i (XO MAJOR, 17 November 2026; SEAM-04 owner's ruling, option (c)): with NO parity record of this
    /// sealed stripe verified (the template still `Unseen`; a verified one keeps R1h's copy, [`Self::keep_parity`]),
    /// the template is derived from the stripe's `k` data headers `heads` (member order; each one [`read_member`]
    /// verified), each checked first against its descriptor member (record ID at its position, the stripe's tenant and
    /// namespace, the member's security domain), then [`parity_from_data`]. Any refusal leaves the template `Refused`
    /// with one warn (stripe and member IDs only), so no lost parity member is framed or queued.
    fn derive_parity(&self, heads: &[Option<RecordHeaderV1>]) {
        if !self.sealed {
            return;
        }
        let Ok(mut t) = self.parity_template.lock() else {
            return;
        };
        if !matches!(*t, ParityTemplate::Unseen) {
            return;
        }
        let k = usize::from(self.k);
        let mut checked = Vec::with_capacity(k);
        let mut refused = None;
        for i in 0..k {
            let (Some(Some(h)), Some(m)) = (heads.get(i), self.members.get(i)) else {
                refused = Some((Some(i), "a data header did not verify"));
                break;
            };
            // SEAM-04 INV-PF-09: an escrow entry is the descriptor's member at its position, of this stripe's owner
            if h.record_id != *m.req.record_id.as_bytes()
                || h.tenant != self.tenant
                || h.namespace != self.namespace
                || h.security_domain != *m.req.security_domain.as_bytes()
            {
                refused = Some((Some(i), "a data header is not its descriptor member's"));
                break;
            }
            checked.push(h);
        }
        let derived = match refused {
            Some(r) => Err(r),
            None => parity_from_data(&checked, &self.fragment),
        };
        match derived {
            Ok(s) => *t = ParityTemplate::Kept(s),
            Err((member, why)) => {
                tracing::warn!(
                    stripe = ?self.stripe_id,
                    member = ?member.and_then(|i| self.members.get(i)).map(|m| m.req.record_id),
                    why,
                    "io.scrub: integrity finding: a sealed stripe with no verified parity record has data headers no parity frame derives from; no lost parity member is repaired"
                );
                *t = ParityTemplate::Refused;
            }
        }
    }

    /// S4.12b R1h: sealed parity member `index`'s header fields, from the stripe's [`ParityTemplate`] with EC_FRAGMENT's
    /// index set to `index`; `None` (logged) without a verified parity record or when two disagree.
    fn parity_frame(&self, index: usize) -> Option<Sibling> {
        let kept = match self.parity_template.lock().ok().as_deref() {
            Some(ParityTemplate::Kept(s)) => Some(s.clone()),
            // S4.12b R1i: the refusal was logged once where it was found
            Some(ParityTemplate::Refused) => return None,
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

/// S4.12b R1i: the EC_FRAGMENT of member `index` of the stripe descriptor `d` states, every field but the index as the
/// PUT wrote both from one plan (`put_ec`: coding scheme and matrix, k, m, data length, fragment length = record size,
/// stripe and topology generations).
fn stripe_fragment(d: &StripeDescriptorV1, index: u8) -> EcFragment {
    EcFragment {
        stripe_id: d.stripe_id,
        coding_scheme: d.coding_scheme,
        coding_matrix_version: d.coding_matrix_version,
        k: d.k,
        m: d.m,
        fragment_index: index,
        stripe_data_length: d.stripe_data_length,
        fragment_length: d.fragment_length,
        stripe_generation: d.stripe_generation,
        topology_generation: d.topology_generation,
    }
}

/// S4.12b R1i (XO MAJOR, 17 November 2026; SEAM-04 owner's ruling, option (c)): a sealed stripe's parity header fields
/// derived from its `k` data headers `heads` (member order, each one a [`read_member`] verified: identity, kind, span,
/// descriptor CRC32C, then checked against the descriptor's member by the caller) and its EC_FRAGMENT `fragment` (the
/// authenticated descriptor's, [`stripe_fragment`]). The PUT wrote every parity record from exactly these inputs
/// (`put_ec`: kind 3, raw, the session's staging lease, then PROFILE_CONTEXT, EC_FRAGMENT and EC_ESCROW, where each
/// escrow entry is a data member's record ID, suite and header TLVs as sealed); CP-014 adds only SEGMENT_BINDING to a
/// stored header (physical, left out here). Fail closed: `Err` with the member at fault (`None`: the stripe) and why,
/// when the headers are not `k` sealed kind-1 records of one tenant, namespace, security domain, staging lease, suite and
/// PROFILE_CONTEXT, or the escrow does not encode and decode back to the same entries; nothing is then derived.
fn parity_from_data(
    heads: &[&RecordHeaderV1],
    fragment: &EcFragment,
) -> Result<Sibling, (Option<usize>, &'static str)> {
    let raw = super::super::put::RAW;
    let Some(first) = heads.first() else {
        return Err((None, "no data header"));
    };
    if heads.len() != usize::from(fragment.k) {
        return Err((None, "not the stripe's k data headers"));
    }
    // the PUT seals each data member under [PROFILE_CONTEXT] then the sealer's TLVs (`put::seal_record_with`)
    let profile = |h: &RecordHeaderV1| -> Option<Tlv> {
        let p = h.tlvs.first().filter(|t| t.typ == TLV_PROFILE_CONTEXT)?;
        (h.tlvs
            .iter()
            .filter(|t| t.typ == TLV_PROFILE_CONTEXT)
            .count()
            == 1)
            .then(|| p.clone())
    };
    let Some(profile_context) = profile(first) else {
        return Err((Some(0), "no single leading PROFILE_CONTEXT"));
    };
    let mut entries = Vec::with_capacity(heads.len());
    for (i, h) in heads.iter().enumerate() {
        let repr = Representation::of(h);
        // SEAM-04 INV-PF-20: one PUT wrote every member of the stripe: one owner, staging lease and PROFILE_CONTEXT
        if h.kind != RecordKind::DataChunk
            || h.tenant != first.tenant
            || h.namespace != first.namespace
            || h.security_domain != first.security_domain
            || h.staging_lease_id != first.staging_lease_id
            || profile(h).as_ref() != Some(&profile_context)
        {
            return Err((Some(i), "a data header disagrees with the stripe's"));
        }
        // SEAM-04 INV-PF-05: only a sealed member is escrowed (a raw one carries no key TLVs and is never derived from),
        // and one session's sealer applied one suite to every data member of the stripe
        if repr.encryption == raw.encryption
            || repr.encryption != Representation::of(first).encryption
            || repr
                != (Representation {
                    encryption: repr.encryption,
                    ..raw
                })
        {
            return Err((Some(i), "a data member is not sealed as its stripe's"));
        }
        entries.push(EscrowEntry {
            record_id: h.record_id,
            encryption_code: repr.encryption.code,
            encryption_version: repr.encryption.version,
            // SEAM-04 INV-PF-18: SEGMENT_BINDING is the segment's own, never escrowed
            tlvs: h
                .tlvs
                .iter()
                .filter(|t| t.typ != TLV_SEGMENT_BINDING)
                .cloned()
                .collect(),
        });
    }
    let Ok(staging_lease) = StagingLeaseId::from_bytes(first.staging_lease_id) else {
        return Err((Some(0), "no staging lease"));
    };
    // the codec's own rules (escrowable TLVs only, sealed suites, distinct IDs) hold, or nothing is derived
    let escrow = encode_escrow(&entries)
        .ok()
        .filter(|v| decode_escrow(v).is_ok_and(|d| d == entries))
        .ok_or((None, "the data headers do not form an escrow"))?;
    let fragment = fragment
        .encode()
        .map_err(|_| (None, "the descriptor's EC_FRAGMENT does not encode"))?;
    Ok(Sibling {
        kind: RecordKind::EcFragment,
        representation: raw,
        staging_lease,
        tlvs: vec![
            profile_context,
            Tlv {
                typ: TLV_EC_FRAGMENT,
                flags: TLV_CRITICAL,
                value: fragment,
            },
            Tlv {
                typ: TLV_EC_ESCROW,
                flags: TLV_CRITICAL,
                value: escrow,
            },
        ],
    })
}

/// S4.12b R1i: [`parity_from_data`] for parity member `index` of the stripe the decoded descriptor `d` describes, its
/// data headers `heads` first checked against `d`'s members as [`EcStripe::derive_parity`] checks them (the record ID at
/// its position, the stripe's tenant and namespace, its security domain); `None` on any refusal.
pub(super) fn parity_header_from_data(
    heads: &[RecordHeaderV1],
    d: &StripeDescriptorV1,
    index: u8,
) -> Option<super::DerivedParityHeader> {
    let k = usize::from(d.k);
    if heads.len() != k || d.members.len() < k {
        return None;
    }
    let ours = heads.iter().zip(&d.members).all(|(h, m)| {
        h.record_id == m.record_id
            && h.tenant == d.tenant_id
            && h.namespace == d.namespace_id
            && h.security_domain == d.security_domain_id
    });
    if !ours {
        return None;
    }
    let refs: Vec<&RecordHeaderV1> = heads.iter().collect();
    let s = parity_from_data(&refs, &stripe_fragment(d, index)).ok()?;
    Some(super::DerivedParityHeader {
        kind: s.kind,
        representation: s.representation,
        staging_lease: s.staging_lease,
        tlvs: s.tlvs,
    })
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
        // S4.12b R1i: a sealed stripe's data headers as read_member verified them, for a parity frame when no parity
        // record checks out ([`Self::derive_parity`]); never a header that failed its checks
        let mut heads: Vec<Option<RecordHeaderV1>> = Vec::new();
        if self.sealed {
            heads.resize(k, None);
        }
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
            // S4.32 S4f: a member with no READ scope here is fetched from a peer placement when it has one
            let Some(scope) = scope else {
                match self.fetch_member(i, live).await {
                    Some(got) => {
                        if !self.take_fetched(i, &got, &mut frags, &mut have, &mut escrow) {
                            missing.push(i);
                        }
                    }
                    None => missing.push(i),
                }
                continue;
            };
            // as `fetch` does for a window of a gone GET: no read, and the result is discarded at the emitter (R7)
            if !live.load(std::sync::atomic::Ordering::Acquire) {
                return Err(GetError::Backpressure);
            }
            match read_member(store, scope, member, self.routed(i, member), self, i).await {
                Ok((mut b, h, e)) => {
                    self.keep_sibling(i, &h);
                    if e.is_some() {
                        self.keep_parity(i, &h);
                    }
                    if escrow.is_none() {
                        escrow = e;
                    }
                    if let Some(slot) = heads.get_mut(i) {
                        *slot = Some(h);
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
                Err(why) => {
                    // S4.32 S4f: a converted member's other copy on a peer stands in for its unreadable local one
                    // (nothing is fetched without a peer route, so a node-local stripe goes on exactly as before)
                    let stood_in = match self.fetch_member(i, live).await {
                        Some(got) => self.take_fetched(i, &got, &mut frags, &mut have, &mut escrow),
                        None => false,
                    };
                    if !stood_in {
                        missing.push(i);
                        // arm main red (XO MAJOR, 19 November 2026): a drive-class failure is not used, and never
                        // offered for repair (it says nothing about the record)
                        if why == Unused::Record {
                            unreadable.push(i);
                        }
                    }
                }
            }
        }
        // a sealed stripe's member opens only with its escrow, which a rebuild of a data member always reads (k members
        // other than a lost data member hold at least one parity record); S4.12b R1i: a sealed stripe whose k data
        // members all read needs none (the scrub of a stripe that lost only parity), so it is not failed for the lack
        // of one, and its `Rebuilt::escrow` stays `None` (a window's open then refuses, never opens without one)
        if have < k || n > 64 {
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
        // SEAM-04 INV-PF-20: S4.12b R1i, no parity record of a sealed stripe checked out but its k data members did
        // (each against its descriptor CRC32C, as was every fragment above): a lost parity member's header is derived
        // from theirs, exactly as the PUT wrote it from them, or nothing is (fail closed)
        if self.sealed && escrow.is_none() {
            self.derive_parity(&heads);
        }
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

impl EcStripe {
    /// S4.32 S5e (S4f review M2): the stripe's data fragments when this GET already rebuilt it, else `None`.
    fn rebuilt_now(&self) -> Option<Arc<Rebuilt>> {
        self.rebuilt.lock().ok().and_then(|r| r.clone())
    }

    /// S4.32 S4f: member `i`'s read at the placement its route names (its first placement without a route: the
    /// scrub's binding, and S4.12's).
    fn routed(&self, i: usize, member: &Member) -> ReadRequest {
        let locator = self
            .routes
            .get()
            .and_then(|r| r.get(i))
            .map_or(member.req.locator, |r| r.local);
        ReadRequest {
            locator,
            ..member.req
        }
    }

    /// S4.32 S4f: member `index` fetched whole, as stored, from its peer placements in the entry's order (SEAM-08 C4
    /// `FetchSource`, purpose `Read`, through the host's fetcher under the GET's own context), checked exactly as a
    /// member read here is: its record ID, kind (kind 3 only as a sealed stripe's parity, S4.12b C0), span and
    /// descriptor CRC32C (SEAM-05 INV-IO-12). Fetched once per stripe. `None` without a peer route (nothing is
    /// fetched), once the GET is gone, or when no placement gave a record that checks out (each failure warned).
    async fn fetch_member(
        &self,
        index: usize,
        live: &std::sync::atomic::AtomicBool,
    ) -> Option<Arc<FetchedMember>> {
        if let Some(got) = self
            .fetched
            .lock()
            .ok()
            .and_then(|f| f.get(index).cloned().flatten())
        {
            return Some(got);
        }
        let (fetcher, generation, holders) = self.remote.get()?;
        let route = self.routes.get()?.get(index)?;
        let (ctx, member) = (self.origin.get()?, self.members.get(index)?);
        let kind = if self.sealed && index >= usize::from(self.k) {
            RecordKind::EcFragment
        } else {
            RecordKind::DataChunk
        };
        for p in &route.peers {
            if !live.load(std::sync::atomic::Ordering::Acquire) {
                return None;
            }
            // S4.32 S5e (S4f review M2): a holder that failed this GET is not asked again; fetches from one holder take
            // turns, and a turn taken after a failure finds it failed
            if holders.failed(&p.node) {
                continue;
            }
            let turn = holders.turn(p.node)?;
            let _turn = turn.lock().await;
            if holders.failed(&p.node) {
                continue;
            }
            if let Some(got) = self
                .fetched
                .lock()
                .ok()
                .and_then(|f| f.get(index).cloned().flatten())
            {
                return Some(got);
            }
            match fetcher.fetch(ctx, generation, p).await {
                Ok(got)
                    if got.record_id == *member.req.record_id.as_bytes()
                        && got.kind == kind.code()
                        && got.payload.len() == member.span
                        && crc32c(&got.payload) == member.crc =>
                {
                    tracing::debug!(
                        stripe = ?self.stripe_id,
                        member = index,
                        holder = ?p.node,
                        "io.get: an erasure-coded stripe member was fetched from its peer holder"
                    );
                    let got = Arc::new(got);
                    if let Ok(mut f) = self.fetched.lock()
                        && let Some(slot) = f.get_mut(index)
                    {
                        *slot = Some(Arc::clone(&got));
                    }
                    return Some(got);
                }
                // S4.32 S5e part 2 (#4028 review M1): one record that does not check out is that member's failure, not
                // its holder's: the member is skipped here, and the holder is still asked for its other members
                Ok(got) => {
                    tracing::warn!(
                        stripe = ?self.stripe_id,
                        member = index,
                        holder = ?p.node,
                        kind = got.kind,
                        "io.get: a fetched stripe member failed its descriptor check (identity, kind, span or CRC); it is not used"
                    );
                }
                Err(e) if holder_unreachable(e.0) => {
                    holders.fail(p.node);
                    tracing::warn!(
                        stripe = ?self.stripe_id,
                        member = index,
                        holder = ?p.node,
                        code = %e.0,
                        "io.get: a stripe member's peer holder is unreachable; the holder is not asked again by this GET"
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        stripe = ?self.stripe_id,
                        member = index,
                        holder = ?p.node,
                        code = %e.0,
                        "io.get: a stripe member's peer holder refused that member; it is skipped, and the holder is still asked for its others"
                    );
                }
            }
        }
        None
    }

    /// S4.32 S4f: a fetched member `i` (checked by [`Self::fetch_member`]) taken into a rebuild as [`Self::data`] takes
    /// a member read here: a sealed stripe's parity only with the escrow it carries ([`parity_escrow_of`]); read for its
    /// escrow only once `k` members are in. Its header is not kept as a sibling or parity frame (a repair frames from
    /// a member read here). Whether it was used.
    fn take_fetched(
        &self,
        i: usize,
        got: &FetchedMember,
        frags: &mut [Option<Vec<u8>>],
        have: &mut usize,
        escrow: &mut Option<Vec<EscrowEntry>>,
    ) -> bool {
        let k = usize::from(self.k);
        if self.sealed && i >= k {
            let Some(e) = parity_escrow_of(&got.tlvs, self, i) else {
                tracing::warn!(
                    stripe = ?self.stripe_id,
                    member = i,
                    "io.get: a fetched sealed parity record does not name its stripe or its data members; it is not used"
                );
                return false;
            };
            if escrow.is_none() {
                *escrow = Some(e);
            }
        }
        if *have == k {
            return true;
        }
        let mut b = got.payload.clone();
        // a data fragment is zero-padded to the fragment length for the computation (SEAM-04 §3.12)
        b.resize(self.fragment_length, 0);
        if let Some(slot) = frags.get_mut(i) {
            *slot = Some(b);
        }
        *have = have.saturating_add(1);
        true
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
    if h.tenant != stripe.tenant || h.namespace != stripe.namespace {
        return None;
    }
    parity_escrow_of(&h.tlvs, stripe, index)
}

/// [`parity_escrow`] over a record's TLVs alone (S4.32 S4f: a fetched parity record, whose tenant and namespace its
/// holder checked against the fetch's namespace, the GET's own).
fn parity_escrow_of(tlvs: &[Tlv], stripe: &EcStripe, index: usize) -> Option<Vec<EscrowEntry>> {
    let value = |typ| {
        tlvs.iter()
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

/// Why a stripe member was not used (logged by [`read_member`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unused {
    /// A finding about the record: it failed its descriptor check or its parity framing, or the store refused it for
    /// its bytes, identity or ownership.
    Record,
    /// The store could not read it for a drive-class or local reason, which says nothing about the record: `PF_IO` (a
    /// device error), `PF_POOL_UNAVAILABLE` (its drive latched failed, S6.27 R2) or `ERR_INTERNAL` (the store's own
    /// failure, such as the process's fd limit it could not absorb).
    Device,
}

/// One member read whole under its own scope, checked against its identity, kind, span and descriptor CRC32C, with a
/// sealed stripe's parity also checked against its stripe ([`parity_escrow`]); why not (logged) when it is unusable.
/// Returns its stored bytes and, for a sealed stripe's parity, the escrow it carries.
async fn read_member<S: EncodedStore>(
    store: &S,
    scope: &StoreScope,
    member: &Member,
    // S4.32 S4f: the member's read at the placement its route names (`member.req` but for the locator)
    req: ReadRequest,
    stripe: &EcStripe,
    index: usize,
) -> Result<(Vec<u8>, RecordHeaderV1, Option<Vec<EscrowEntry>>), Unused> {
    let mut buf = vec![0u8; member.span];
    // S4.12b C1: a sealed stripe's parity is kind 3 (StorageFormatVersion 2); every other member is kind 1
    let parity3 = stripe.sealed && index >= usize::from(stripe.k);
    let kind = if parity3 {
        RecordKind::EcFragment
    } else {
        RecordKind::DataChunk
    };
    match store.read_record(scope, req, &mut buf).await {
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
                return Err(Unused::Record);
            }
            let escrow = if parity3 {
                let Some(e) = parity_escrow(&rec.header, stripe, index) else {
                    tracing::warn!(
                        record = ?member.req.record_id,
                        "io.get: a sealed stripe's parity record does not name its stripe or its data members; it is not used"
                    );
                    return Err(Unused::Record);
                };
                Some(e)
            } else {
                None
            };
            Ok((rec.payload.to_vec(), rec.header, escrow))
        }
        Err(e) => {
            let code = e.code();
            let why = if code == nv_stx_errors::pf::PF_IO
                || code == nv_stx_errors::pf::PF_POOL_UNAVAILABLE
                || code == nv_stx_errors::err::ERR_INTERNAL
            {
                Unused::Device
            } else {
                Unused::Record
            };
            tracing::warn!(
                record = ?member.req.record_id,
                store.code = %code,
                why = ?why,
                "io.get: a stripe member could not be read; it is not used"
            );
            Err(why)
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
            // (S4.12b part (b)) the offer path never reads these: what the scrub's open checks a sealed member against
            expected: super::super::ExpectedRecord {
                facts: super::super::RecordFacts {
                    record_id: [0x10 + i; 16],
                    security_domain: [3; 16],
                    stored_length: u64::try_from(PAYLOAD.len()).unwrap(),
                    repr: super::super::RecordRepr::NONE,
                },
                payload_crc32c: crc32c(&PAYLOAD),
            },
            placements: Vec::new(),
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
            fragment: fragment(K),
            scopes: OnceLock::new(),
            rebuilt: Mutex::new(None),
            bucket: BucketId::from_bytes([0x0B; 16]).unwrap(),
            key: ObjectKey::from_wire_bytes(b"r1h-unit").unwrap(),
            repair: Some(Arc::clone(queue)),
            sibling: Mutex::new(None),
            parity_template: Mutex::new(ParityTemplate::Unseen),
            origin: OnceLock::new(),
            routes: OnceLock::new(),
            remote: OnceLock::new(),
            fetched: Mutex::new(vec![None; usize::from(K + M)]),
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

    /// The stripe's EC_FRAGMENT value for member `index`.
    fn fragment(index: u8) -> EcFragment {
        EcFragment {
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
    }

    fn ec_fragment(index: u8) -> Tlv {
        Tlv {
            typ: TLV_EC_FRAGMENT,
            flags: 0,
            value: fragment(index).encode().unwrap(),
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

    // ---- S4.12b R1i: no verified parity record, the frame derived from the k verified data headers (fail closed) ----

    /// Sealed data member `i`'s TLVs as its PUT sealed it: PROFILE_CONTEXT, then the sealer's KEY_CONTEXT, AEAD_PARAMS
    /// and WRAPPED_DEK (each member's own key material).
    fn sealed_tlvs(i: u8) -> Vec<Tlv> {
        use nv_stx_format::record::{
            TLV_AEAD_PARAMS, TLV_CRITICAL, TLV_IN_AAD, TLV_KEY_CONTEXT, TLV_PROFILE_CONTEXT,
            TLV_WRAPPED_DEK,
        };
        vec![
            Tlv {
                typ: TLV_PROFILE_CONTEXT,
                flags: TLV_CRITICAL | TLV_IN_AAD,
                // profile_id, profile_version, trust_class 1, reserved zero, then the rest (SEAM-04 §3.9)
                value: [vec![0xBC; 24], vec![1, 0], vec![0; 6], vec![0xBC; 8]].concat(),
            },
            Tlv {
                typ: TLV_KEY_CONTEXT,
                flags: TLV_CRITICAL | TLV_IN_AAD,
                value: vec![0x40 + i; 40],
            },
            Tlv {
                typ: TLV_AEAD_PARAMS,
                flags: TLV_CRITICAL,
                value: [vec![0x30 + i; 28], vec![0; 4]].concat(),
            },
            Tlv {
                typ: TLV_WRAPPED_DEK,
                flags: TLV_CRITICAL,
                value: vec![0x70 + i; 60],
            },
        ]
    }

    /// Sealed data member `i`'s header as a verified read returns it: kind 1, the stripe's member `i` record ID, owner
    /// and security domain, suite 0x0202 v1, staging lease `[6; 16]`, its sealed TLVs and the SEGMENT_BINDING CP-014
    /// stores on a recycled segment (physical: never escrowed).
    fn sealed_data_header(i: u8) -> RecordHeaderV1 {
        let mut h = header(RecordKind::DataChunk);
        h.record_id = [0x10 + i; 16];
        h.encryption_code = 0x0202;
        h.tlvs = sealed_tlvs(i);
        h.tlvs.push(Tlv {
            typ: nv_stx_format::record::TLV_SEGMENT_BINDING,
            flags: nv_stx_format::record::TLV_CRITICAL,
            value: vec![0x5B; 16],
        });
        h
    }

    fn sealed_heads() -> Vec<Option<RecordHeaderV1>> {
        (0..K).map(|i| Some(sealed_data_header(i))).collect()
    }

    /// S4.12b R1i ALLOW: a sealed 4+3 stripe with NO parity record verified and its 4 data headers verified frames lost
    /// parity member 6 from them: kind 3, raw, the data members' staging lease, and PROFILE_CONTEXT, EC_FRAGMENT (the
    /// descriptor's, index 6) and EC_ESCROW, whose entries are each member's record ID, suite and sealed TLVs in header
    /// order with SEGMENT_BINDING left out (the oracle: the escrow encoded from the test's own TLV lists, as `put_ec`
    /// encodes it). PRESERVE (R1h): a verified parity record's template is never replaced by a derivation, and a
    /// conflict between two verified parity records stays a conflict (nothing offered).
    #[test]
    fn s412b_r1i_no_verified_parity_frames_a_lost_parity_member_from_the_k_verified_data_headers() {
        use nv_stx_format::ec_fragment::{EscrowEntry, encode_escrow};
        use nv_stx_format::record::TLV_CRITICAL;

        let heads = sealed_heads();
        let refs: Vec<&RecordHeaderV1> = heads.iter().flatten().collect();
        assert_eq!(
            super::parity_from_data(&refs, &fragment(K)).err(),
            None,
            "the four headers derive a frame"
        );
        let queue = Arc::new(RepairQueue::new());
        let s = sealed_stripe(&queue);
        s.derive_parity(&heads);
        s.offer_repair(6, &PAYLOAD, None);
        let got = queue.take_all();
        assert_eq!(got.len(), 1, "the derived frame offers member 6");
        let i = &got[0];
        assert_eq!(i.member_index, 6);
        assert_eq!(i.record_id, RecordId::from_bytes([0x16; 16]).unwrap());
        assert_eq!(i.kind, RecordKind::EcFragment);
        assert_eq!(i.representation, super::super::super::put::RAW);
        assert_eq!(
            i.staging_lease,
            StagingLeaseId::from_bytes([6; 16]).unwrap()
        );
        assert_eq!(i.payload, PAYLOAD);
        let escrow = encode_escrow(
            &(0..K)
                .map(|m| EscrowEntry {
                    record_id: [0x10 + m; 16],
                    encryption_code: 0x0202,
                    encryption_version: 1,
                    tlvs: sealed_tlvs(m),
                })
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert_eq!(
            i.tlvs,
            vec![
                sealed_tlvs(0)[0].clone(),
                Tlv {
                    typ: TLV_EC_FRAGMENT,
                    flags: TLV_CRITICAL,
                    value: fragment(6).encode().unwrap(),
                },
                Tlv {
                    typ: TLV_EC_ESCROW,
                    flags: TLV_CRITICAL,
                    value: escrow,
                },
            ],
            "PROFILE_CONTEXT, EC_FRAGMENT index 6, EC_ESCROW of the four members"
        );

        // PRESERVE: a verified parity record's template stands (a surviving header is preferred)
        let queue = Arc::new(RepairQueue::new());
        let s = sealed_stripe(&queue);
        s.keep_parity(4, &parity_header(4, 0x42, 0xE5));
        s.derive_parity(&sealed_heads());
        s.offer_repair(6, &PAYLOAD, None);
        let got = queue.take_all();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].tlvs, parity_header(6, 0x42, 0xE5).tlvs);
        assert_eq!(
            got[0].staging_lease,
            StagingLeaseId::from_bytes([0x42; 16]).unwrap()
        );

        // PRESERVE: two verified parity records that disagree stay a conflict
        let queue = Arc::new(RepairQueue::new());
        let s = sealed_stripe(&queue);
        s.keep_parity(4, &parity_header(4, 0x42, 0xE5));
        s.keep_parity(5, &parity_header(5, 0x43, 0xE5));
        s.derive_parity(&sealed_heads());
        assert!(matches!(
            *s.parity_template.lock().unwrap(),
            ParityTemplate::Conflict
        ));
        s.offer_repair(6, &PAYLOAD, None);
        assert!(
            queue.is_empty(),
            "a conflict is never lifted by a derivation"
        );
    }

    /// S4.12b R1i DENY (fail closed; XO and SEAM-04 owner conditions): with NO parity record verified, any data header
    /// that did not verify, is not its descriptor member's (a swapped record ID, another namespace or security domain),
    /// or disagrees with the others on a stripe-wide field (suite, staging lease, PROFILE_CONTEXT), or is not a sealed
    /// kind-1 record, or carries a TLV the escrow codec refuses, derives nothing: the template is `Refused` and the lost
    /// parity member 6 is not offered. CONTROL: the unmodified headers offer it (the ALLOW test above).
    #[test]
    fn s412b_r1i_deny_a_data_header_that_fails_or_disagrees_derives_no_parity_frame() {
        type Mutate = fn(&mut Vec<Option<RecordHeaderV1>>);
        let cases: [(&str, Mutate); 10] = [
            ("a data header that did not verify", |h| h[2] = None),
            ("a swapped record ID", |h| {
                h[1].as_mut().unwrap().record_id = [0x12; 16];
            }),
            ("another suite", |h| {
                h[2].as_mut().unwrap().encryption_version = 2;
            }),
            ("another staging lease", |h| {
                h[3].as_mut().unwrap().staging_lease_id = [7; 16];
            }),
            ("another PROFILE_CONTEXT", |h| {
                h[1].as_mut().unwrap().tlvs[0].value[0] = 0xBD;
            }),
            ("another namespace", |h| {
                h[0].as_mut().unwrap().namespace = [9; 16];
            }),
            ("another security domain", |h| {
                h[3].as_mut().unwrap().security_domain = [8; 16];
            }),
            ("a raw data member", |h| {
                let r = h[0].as_mut().unwrap();
                r.encryption_code = 0x0201;
                r.tlvs.truncate(1);
            }),
            ("a kind-3 record", |h| {
                h[1].as_mut().unwrap().kind = RecordKind::EcFragment;
            }),
            ("a TLV the escrow codec refuses", |h| {
                h[2].as_mut().unwrap().tlvs.insert(
                    1,
                    Tlv {
                        typ: 0x7F00,
                        flags: nv_stx_format::record::TLV_CRITICAL,
                        value: vec![1; 8],
                    },
                );
            }),
        ];
        for (what, mutate) in cases {
            let queue = Arc::new(RepairQueue::new());
            let s = sealed_stripe(&queue);
            let mut heads = sealed_heads();
            mutate(&mut heads);
            s.derive_parity(&heads);
            assert!(
                matches!(*s.parity_template.lock().unwrap(), ParityTemplate::Refused),
                "{what}: nothing is derived"
            );
            s.offer_repair(6, &PAYLOAD, None);
            assert!(queue.is_empty(), "{what}: nothing is offered");
        }
        // CONTROL: the same harness with the headers unmodified derives and offers
        let queue = Arc::new(RepairQueue::new());
        let s = sealed_stripe(&queue);
        s.derive_parity(&sealed_heads());
        assert!(matches!(
            *s.parity_template.lock().unwrap(),
            ParityTemplate::Kept(_)
        ));
        s.offer_repair(6, &PAYLOAD, None);
        assert_eq!(queue.len(), 1, "CONTROL: offered");
    }

    /// S4.32 S5e part 2 (#4028 review M1): only an unreachable holder is dropped for the rest of a GET.
    /// - DENY (the holder is asked nothing more): a lost session, a spent exchange budget, no session at all.
    /// - ALLOW (the member is skipped, the holder kept): a record not there, an integrity failure of that record, a
    ///   malformed answer, an access refusal.
    #[test]
    fn s432_s5e2_only_an_unreachable_holder_is_dropped() {
        use nv_stx_errors::{err, io};

        use super::holder_unreachable;
        for c in [
            err::ERR_TRANSPORT_LOST,
            err::ERR_DEADLINE_EXCEEDED,
            err::ERR_DEPENDENCY_UNAVAILABLE,
        ] {
            assert!(holder_unreachable(c), "{c}: the holder is dropped");
        }
        for c in [
            io::IO_NOT_FOUND,
            io::IO_INTEGRITY_FAILURE,
            err::ERR_MALFORMED_MESSAGE,
            err::ERR_CONCEALED_DENIED,
        ] {
            assert!(!holder_unreachable(c), "{c}: only that member is skipped");
        }
    }
}
