//! S4.12 slice 1 (cargo feature `ec-provisional`): the PUT session's half of erasure coding
//! ([`super::super::ec`]). [`PutSession::set_ec`] takes the node's EC plan before any byte; the session then gathers
//! `k` records at a time, computes each stripe's `m` parity fragments with the injected coder over the data zero-padded
//! to the record size, and writes the stripe's `k + m` fragments at once, one record per pool, each on that pool's own
//! writer threads ([`DynDriveIo`]); the write that cuts a stripe's last record returns only once all `k + m` are durable
//! (SEAM-05 INV-IO-01: a stripe is acknowledged only with every fragment durable, SEAM-04 §3.12), so one stripe is in
//! flight per session. S4.12b A1: a body of `n` stripes ([`super::super::ec::ec_limits`]'s even cut; A2: over one page
//! too, the stream lane, whose members still go to each pool's shared lane) writes its stripes in object order and the
//! session keeps each written one; [`PutSession::finish`] then encodes one
//! SEAM-04 §3.12 descriptor per stripe with its `group_sha256`: for a one-stripe raw body the engine's own SHA-256 of
//! the body (reused, no second pass); for a sealed stripe the SHA-256 of its stored ciphertext; for a raw stripe of a
//! body of several, zero (R-F, operator q44: one SHA-256 per PUT byte; XO ruling of 17 November 2026, option (d)). A
//! stripe whose buffers find no gather budget within [`super::EC_BUDGET_WAIT`] is refused `IO_ADMISSION_REJECTED` (S3
//! `503 SlowDown`) before any byte, never written plain.

use std::sync::Arc;

use aws_lc_rs::digest::{Context, SHA256};
use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::Representation;
use nv_stx_encoded_store::store::{EncodedStore, StoreOps, StoreScope, WriteIo};
use nv_stx_errors::{NvStxError, err, io};
use nv_stx_format::crc32c::crc32c;
use nv_stx_format::desc::MediaClass;
use nv_stx_format::ec_fragment::{EcFragment, EscrowEntry, TLV_EC_ESCROW, encode_escrow};
use nv_stx_format::record::{RecordKind, TLV_CRITICAL, TLV_EC_FRAGMENT, Tlv};
use nv_stx_format::segment::LaneClass;
use nv_stx_format::stripe::{
    CODING_MATRIX_VERSION_1, CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, StripeDescriptorV1,
    StripeFragment, StripeMember,
};
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{EcGroupId, RecordId, SecurityDomainId};

use nv_stx_errors::Deadline;

use super::super::drive_io::DynDriveIo;
use super::super::ec::{
    CoderBufs, EcMember, EcPlain, EcPlan, EcRows, EcStripeRows, ParityCoder, PeerPiece, PeerPieces,
};
use super::super::stripe_auth::{DescriptorAuth, encode_descriptor};
use super::{
    EC_BUDGET_WAIT, GatherHold, InFlight, OwnedRecord, PutSession, RAW, RecordIds, WriteJob,
    bind_store_scope, oldest_deadline, refuse, seal_record_with,
};

/// An EC session's plan and the stripes written so far, in object order.
pub(super) struct EcState<'s> {
    k: u8,
    m: u8,
    coder: Arc<dyn ParityCoder>,
    drives: &'s dyn DynDriveIo,
    members: Vec<EcMember>,
    /// S4.32 S4e: the host's coordinator and the request's deadline, only when a member is a peer (`None`: every member
    /// is local, S4.12's path unchanged).
    peers: Option<(&'s dyn PeerPieces, Deadline)>,
    topology_generation: u64,
    /// The gather budget the stripe in flight's `k` records and `m` parity buffers hold beyond the session's own batch.
    _hold: Option<GatherHold>,
    /// S4.12b A1: the stripes this body cuts into (the planned records over `k`).
    stripes: usize,
    written: Vec<Written>,
    /// S4.12b C2: the host's manifest-auth authenticator, which a sealed stripe's descriptor is tagged with.
    auth: Option<Arc<dyn DescriptorAuth>>,
    /// S4.32 S5k (debug only): this PUT's number in the process ([`next_put`]), naming its members' durable lines.
    put: u64,
    /// S4.32 S5k (debug only): when [`PutSession::set_ec`] took the plan; each member's `ec.put_us` counts from it.
    started: std::time::Instant,
}

/// S4.32 S5k: the erasure-coded PUTs this process began, numbering each PUT's durable lines (`ec.put`; a process-local
/// sequence, no tenant or request data).
static PUT_SEQ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The next PUT's `ec.put` (1, 2, ...).
fn next_put() -> u64 {
    PUT_SEQ
        .fetch_add(1, core::sync::atomic::Ordering::Relaxed)
        .wrapping_add(1)
}

/// The microseconds since `since` (saturating).
fn elapsed_us(since: std::time::Instant) -> u64 {
    u64::try_from(since.elapsed().as_micros()).unwrap_or(u64::MAX)
}

/// A written stripe: its ID, its members and their CRCs in member order, the parity records' receipts, and its data
/// length and group digest (S4.12b A1: `None` for the one stripe of a one-stripe body, whose group is the body).
struct Written {
    stripe_id: EcGroupId,
    members: Vec<StripeMember>,
    fragments: Vec<StripeFragment>,
    parity: Vec<DurabilityReceipt>,
    data_length: u64,
    group_sha256: Option<[u8; 32]>,
}

/// A PUT not erasure-coded under the EC layout: logged at debug with its reason, never an error. Rob q125: its caller
/// then writes it as `m + 1` copies ([`PutSession::set_copies`]).
fn plain(reason: EcPlain) -> Result<bool, NvStxError> {
    tracing::debug!(
        ec.plain = ?reason,
        "io.put: not erasure-coded under the EC layout (not one whole stripe of this slice)"
    );
    Ok(false)
}

/// The PUTs this process refused for want of gather budget.
static NO_BUDGET: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Logs a PUT refused for want of gather budget: a warning for the first refusal and then every 1024th, each with the
/// count, so a saturated node does not log one line per request.
fn no_budget(bytes: u64, wait: std::time::Duration) {
    let n = NO_BUDGET
        .fetch_add(1, core::sync::atomic::Ordering::Relaxed)
        .wrapping_add(1);
    if n == 1 || n.is_multiple_of(1024) {
        tracing::warn!(
            ec.budget_bytes = bytes,
            ec.wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
            ec.refused_total = n,
            "io.put: an erasure-coded PUT found no gather budget within its wait; refused IO_ADMISSION_REJECTED (SlowDown), never written plain"
        );
    }
}

impl<'s, St: EncodedStore> PutSession<'s, St> {
    /// S4.12 slice 1: writes this PUT as erasure-coded stripes over `plan`: each stripe's `k` records (S4.12b A1: the
    /// session's planned count is `n × k` records; [`super::super::ec::ec_limits`] sizes them; A2: over one page too)
    /// on pools `0..k` and its `m` parity records on pools `k..k + m`, all through `plan.drives` on each pool's shared
    /// lane, one stripe at a time. Applies before any byte to a fresh whole body written as records, not held (one-sync
    /// or as a q79 chain), not striped and not sealed; a stream-lane body (over one page) then writes nothing on its
    /// stream ([`PutSession::stream`] is `None` after). Otherwise the session is unchanged and this returns `Ok(false)`
    /// (logged `ec.plain` at debug). Every scope must be bound to `ctx` for WRITE, the pools distinct and open, and the
    /// coder the one provisional scheme the descriptor codec knows.
    ///
    /// The stripe's buffers draw on the gather budget: when too little is left, the session waits for it up to
    /// [`super::EC_BUDGET_WAIT`] (or the request's deadline, if sooner), blocking its thread.
    ///
    /// # Errors
    /// `ERR_INTERNAL` for a plan that is not as above; `bind_store_scope`'s refusal of a scope; `IO_ADMISSION_REJECTED`
    /// (S3 `503 SlowDown`) when no gather budget came within the wait: nothing is written, and the session writes
    /// nothing more (the PUT is never written plain for want of budget).
    pub fn set_ec(&mut self, ctx: &RequestContext, plan: EcPlan<'s>) -> Result<bool, NvStxError> {
        // S4.32 S5k: the PUT's start for its members' durable lines (debug only)
        let started = std::time::Instant::now();
        // S4.8 task 3: compression under an EC layout is not served; refused, never written plain or as copies
        // S4.9 slice 1: nor is deduplication (slice 4's)
        if self.codec.is_some() || self.dedup.is_some() {
            return Err(refuse(err::ERR_UNSUPPORTED));
        }
        if self.ec.is_some()
            || self.stripe.is_some()
            || self.inline.is_some()
            || self.holds_record()
            || self.chained()
            // S4.12b C1 x A2 (merge): a sealed body over one page (the stream lane) stays m + 1 copies; only a
            // one-page sealed body is coded (C1), and A2's chunked publication is for raw bodies
            || (self.sealer.is_some() && self.stream.is_some())
            || self.cutter.received() > 0
        {
            return plain(EcPlain::Session);
        }
        // S4.12b C1 (the SEAM-04 owner's format-advance ruling): a sealed stripe writes kind-3 parity with its members'
        // escrow, StorageFormatVersion 2, so only for a namespace pinned at 2 or later (the kernel's per-request format,
        // no second switch); below that a sealed PUT stays m + 1 sealed copies
        if self.sealer.is_some()
            && ctx.storage_format().0 < nv_stx_format::ec_fragment::STORAGE_FORMAT_V2
        {
            return plain(EcPlain::Session);
        }
        // q79 slice 4 (review MED on #2182): an erasure-coded PUT is never held one-sync; a last-record hold taken before
        // the plan (storage holds at admit, before `set_ec`) is released here, before any byte, so the stripe keeps its
        // parity
        self.release_last();
        let (k, m) = (usize::from(plan.k), usize::from(plan.m));
        if k == 0
            || m == 0
            || plan.members.len() != k.saturating_add(m)
            || plan.topology_generation == 0
        {
            return Err(refuse(err::ERR_INTERNAL));
        }
        // SEAM-04 INV-PF-04: the descriptor records the coder's scheme, so only the one registered (provisional) scheme
        // is written, never another coder's bytes under its code
        if plan.coder.scheme()
            != (
                CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL,
                CODING_MATRIX_VERSION_1,
            )
        {
            return Err(refuse(err::ERR_INTERNAL));
        }
        let open = plan.drives.pool_ids();
        let mut any_peer = false;
        for (i, member) in plan.members.iter().enumerate() {
            let before = plan.members.get(..i).unwrap_or_default();
            match member {
                EcMember::Local { pool, scope } => {
                    // SEAM-05 INV-IO-14: every fragment's scope is this request's own namespace, under WRITE with its
                    // epoch
                    bind_store_scope(ctx, scope, StoreOps::WRITE)?;
                    // SEAM-05 INV-IO-16: the k + m fragments sit on k + m distinct pools
                    let again = before
                        .iter()
                        .any(|b| matches!(b, EcMember::Local { pool: p, .. } if p == pool));
                    if !open.contains(pool) || again {
                        return Err(refuse(err::ERR_INTERNAL));
                    }
                }
                EcMember::Peer { node, allocation } => {
                    // SEAM-05 INV-IO-16: two members never name one peer allocation (one pool, S4.32 S4e); the
                    // pools of the receipts are checked distinct again once the stripe is durable
                    let again = before.iter().any(|b| {
                        matches!(b, EcMember::Peer { node: n, allocation: a } if n == node && a == allocation)
                    });
                    if again || plan.peers.is_none() {
                        return Err(refuse(err::ERR_INTERNAL));
                    }
                    any_peer = true;
                }
            }
        }
        // S4.32 S4e: the coordinator is held only by a plan with a peer member, so a node-local stripe keeps S4.12's
        // path exactly
        let peers = match plan.peers {
            Some(p) if any_peer => Some((p, ctx.deadline())),
            _ => None,
        };
        // S4.12b A1: n whole stripes of k records each (A2: over one page too, published in chunks)
        if self.planned < k || !self.planned.is_multiple_of(k) {
            return plain(EcPlain::TooSmall);
        }
        let stripes = self.planned / k;
        // SEAM-05 INV-IO-40: the stripe is bounded by k records of the record size; its records beyond the session's
        // own batch and its m parity buffers draw on the gather budget. Without it the PUT waits a bounded time for
        // budget, then is refused before any byte: a PUT under the EC layout is never acknowledged without its parity
        let extra = u64::try_from(k.saturating_sub(self.batch).saturating_add(m))
            .ok()
            .and_then(|n| n.checked_mul(self.record_size))
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let hold = if extra == 0 {
            None
        } else {
            let wait = ctx
                .deadline()
                .remaining(std::time::Instant::now())
                .map_or(std::time::Duration::ZERO, |r| r.min(EC_BUDGET_WAIT));
            match self.budget.take_within(extra, wait) {
                Some(h) => Some(h),
                None => {
                    no_budget(extra, wait);
                    // nothing is written yet; the session writes nothing more, plain or coded
                    self.failed = true;
                    return Err(refuse(io::IO_ADMISSION_REJECTED));
                }
            }
        };
        self.batch = k;
        // S4.12b A2: a body over one page (the stream lane) writes nothing on its stream: every stripe's k + m members go
        // to their pools' shared lanes, as a one-page body's do, so no stream segment of this PUT exists for storage to
        // reclaim; an abandoned coded PUT's records are orphans for the reclaimer's sweep (PR-2)
        self.stream = None;
        self.ec = Some(EcState {
            k: plan.k,
            m: plan.m,
            coder: plan.coder,
            drives: plan.drives,
            members: plan.members,
            peers,
            topology_generation: plan.topology_generation,
            _hold: hold,
            stripes,
            written: Vec::with_capacity(stripes),
            auth: None,
            put: next_put(),
            started,
        });
        Ok(true)
    }

    /// Whether this session writes erasure-coded stripes (S4.12 slice 1).
    pub fn erasure_coded(&self) -> bool {
        self.ec.is_some()
    }

    /// S4.12b C2: injects the manifest-auth authenticator this session's stripe descriptors are tagged with (a sealed
    /// stripe's descriptor is v2 and refuses without one; a raw stripe's is v1 and never tagged). Whether it was set:
    /// only after [`Self::set_ec`] took the plan.
    pub fn set_descriptor_auth(&mut self, auth: Arc<dyn DescriptorAuth>) -> bool {
        match self.ec.as_mut() {
            Some(s) => {
                s.auth = Some(auth);
                true
            }
            None => false,
        }
    }

    /// Whether this session holds a chunked body as a q79 chain ([`PutSession::defer_chained`]): its link records are
    /// written alone, so it is never coded.
    fn chained(&self) -> bool {
        #[cfg(feature = "object-meta")]
        return self.chain.is_some();
        #[cfg(not(feature = "object-meta"))]
        false
    }

    /// Writes the next stripe: the `k` gathered records and their `m` parity fragments, one record per pool, all at
    /// once on their pools' own threads, each job's receipts checked on their own (SEAM-04 INV-PF-11). A failed job
    /// fails the PUT (and every stripe of it: the session writes nothing more and finishes nothing); the records
    /// already written are orphans for the reclaimer, as an abandoned PUT's are.
    pub(super) async fn write_ec(&mut self, ids: &mut impl RecordIds) -> Result<(), NvStxError> {
        // S6.27: a copy-cut PUT's records arrive as their windows' parts; the parity computation needs each fragment as
        // one buffer, so an erasure-coded PUT keeps the copy (a flat record is moved, never copied)
        let payloads: Vec<Vec<u8>> = core::mem::take(&mut self.pending)
            .into_iter()
            .map(super::Payload::into_flat)
            .collect();
        let rs = usize::try_from(self.record_size).map_err(|_| refuse(err::ERR_INTERNAL))?;
        let Self {
            ec,
            receipts,
            security_domain,
            profile_context,
            staging_lease,
            sealer,
            scope,
            key_refs,
            oldest_lease_deadline_ns,
            ..
        } = self;
        let Some(s) = ec.as_mut() else {
            return Err(refuse(err::ERR_INTERNAL));
        };
        let (k, m) = (usize::from(s.k), usize::from(s.m));
        let stripe_index = s.written.len();
        let last_stripe = stripe_index.saturating_add(1) == s.stripes;
        // every data fragment but the last is a whole record; the last is 1..=rs bytes (SEAM-04 §3.12 group cut). S4.12b
        // A1's even cut: only the object's last record, the last member of the last stripe, is short
        let shaped = payloads.len() == k
            && payloads.iter().enumerate().all(|(i, p)| {
                !p.is_empty()
                    && p.len() <= rs
                    && ((last_stripe && i.saturating_add(1) == k) || p.len() == rs)
            });
        if stripe_index >= s.stripes || !shaped || receipts.len() != stripe_index.saturating_mul(k)
        {
            return Err(refuse(err::ERR_INTERNAL));
        }
        // S4.12b C1: encrypt, then code (the SEAM-04 owner's q125 ruling). A sealed session seals each data record under
        // its own record ID, in its AAD; the parity is computed over the ciphertext, so a member rebuilt from the stripe
        // is exactly the ciphertext its tag covers (SEAM-05 INV-IO-09: no data byte is written unsealed)
        let mut sealed: Vec<SealedMember> = Vec::new();
        let payloads = match sealer.as_mut() {
            Some(sealer) => {
                let mut out = Vec::with_capacity(payloads.len());
                for p in payloads {
                    let record_id = ids.record_id()?;
                    let (representation, buf, tlvs) = seal_record_with(
                        sealer.as_mut(),
                        scope,
                        *security_domain,
                        profile_context,
                        record_id,
                        p,
                    )?;
                    // S4.3 PR-B (SEAM-03 §3.6.3 L809): a sealed data member's creation envelope key, for its directory
                    // entry, as a flat sealed PUT records it (`PutSession::seal_record`); parity members are raw
                    if let Some(k) = sealer.last_key_ref() {
                        key_refs.push((record_id, k));
                    }
                    // S4.3 C2 (R-S43C1-c): and its lease deadline, folded into the session's oldest
                    oldest_deadline(
                        oldest_lease_deadline_ns,
                        sealer.last_lease_deadline_boottime_ns(),
                    );
                    sealed.push(SealedMember {
                        record_id,
                        representation,
                        tlvs,
                    });
                    out.push(buf);
                }
                out
            }
            None => payloads,
        };
        // S4.12b A1 (SEAM-04 owner ruling 1(c)): a stripe of a body of several stripes takes the SHA-256 of its own data
        // bytes as its group digest, never the whole object's; a one-stripe body's group is the body, whose digest the
        // engine already takes. S4.12b C1 (SEAM-04 owner's ruling on #2514): a sealed stripe's group, at any N, is its k
        // data members' stored ciphertext in member order, unpadded (the bytes parity covers), so key-less repair can
        // check it and no plaintext digest reaches the descriptor row (§3.12).
        // R-F (operator q44, one SHA-256 per PUT byte; XO ruling of 17 November 2026, option (d)): a RAW stripe of a body
        // of several stripes takes no group digest (zero, absent): the object's payload_sha256 is the PUT's one SHA-256
        // pass, and the stripe's integrity rests on its fragments' fragment_crc32c. A sealed stripe keeps its ciphertext
        // SHA-256, the content its descriptor's manifest-auth tag binds ([ARCH] MVP §10 L633, MKT §6 L244)
        let group_sha256 = (!sealed.is_empty()).then(|| {
            let mut c = Context::new(&SHA256);
            for p in &payloads {
                c.update(p);
            }
            let mut d = [0u8; 32];
            d.copy_from_slice(c.finish().as_ref());
            d
        });
        let data_length = payloads
            .iter()
            .try_fold(0u64, |a, p| a.checked_add(u64::try_from(p.len()).ok()?))
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        // the data records are lent to the coder and come back (S4.12 slice 2: no staging copy, SEAM-16 §3.19.4); the
        // last data fragment is zero-padded to rs for the computation only (a copy of that one record when it is
        // short), and is written unpadded
        let mut payloads = payloads;
        let last = payloads.pop().ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let (last_in, last_kept) = if last.len() < rs {
            let mut v = vec![0u8; rs];
            if let Some(head) = v.get_mut(..last.len()) {
                head.copy_from_slice(&last);
            }
            (v.into_boxed_slice(), Some(last))
        } else {
            (last.into_boxed_slice(), None)
        };
        let mut inputs: Vec<Box<[u8]>> = Vec::with_capacity(k);
        inputs.extend(payloads.into_iter().map(Vec::into_boxed_slice));
        inputs.push(last_in);
        let outputs: Vec<Box<[u8]>> = (0..m).map(|_| vec![0u8; rs].into_boxed_slice()).collect();
        let back = s.coder.encode(s.k, s.m, CoderBufs { inputs, outputs })?;
        if back.inputs.len() != k || back.outputs.len() != m {
            return Err(refuse(err::ERR_INTERNAL));
        }
        let mut data: Vec<Vec<u8>> = back.inputs.into_iter().map(Vec::from).collect();
        if let (Some(kept), Some(slot)) = (last_kept, data.last_mut()) {
            *slot = kept;
        }
        let parity: Vec<Vec<u8>> = back.outputs.into_iter().map(Vec::from).collect();
        let payloads = data;
        let stripe_id = ids.ec_group_id()?;
        let rs64 = self_len(rs)?;
        // a sealed stripe's parity is kind 3 with EC_FRAGMENT and the data members' escrow (StorageFormatVersion 2)
        let escrow = if sealed.is_empty() {
            None
        } else {
            let (coding_scheme, coding_matrix_version) = s.coder.scheme();
            Some(ParityEscrow {
                fragment: EcFragment {
                    stripe_id: *stripe_id.as_bytes(),
                    coding_scheme,
                    coding_matrix_version,
                    k: s.k,
                    m: s.m,
                    fragment_index: s.k,
                    stripe_data_length: data_length,
                    fragment_length: rs64,
                    stripe_generation: 1,
                    topology_generation: s.topology_generation,
                },
                escrow: escrow_value(&sealed)?,
            })
        };
        let mut members = Vec::with_capacity(k.saturating_add(m));
        let mut fragments = Vec::with_capacity(k.saturating_add(m));
        let mut records = Vec::with_capacity(k.saturating_add(m));
        for (i, payload) in payloads.into_iter().chain(parity).enumerate() {
            let index = u8::try_from(i).map_err(|_| refuse(err::ERR_INTERNAL))?;
            let span = u32::try_from(payload.len()).map_err(|_| refuse(err::ERR_INTERNAL))?;
            let (record_id, kind, representation, tlvs) = match (sealed.get(i), &escrow) {
                // a sealed data member: its own ID, the suite the sealer applied and its sealing TLVs
                (Some(d), _) => (
                    d.record_id,
                    RecordKind::DataChunk,
                    d.representation,
                    d.tlvs.clone(),
                ),
                (None, Some(p)) => (
                    ids.record_id()?,
                    RecordKind::EcFragment,
                    RAW,
                    p.tlvs(profile_context, index)?,
                ),
                (None, None) => (
                    ids.record_id()?,
                    RecordKind::DataChunk,
                    RAW,
                    vec![profile_context.clone()],
                ),
            };
            members.push(StripeMember {
                record_id: *record_id.as_bytes(),
                group_offset: u64::from(index)
                    .checked_mul(rs64)
                    .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
                span,
            });
            // SEAM-04 INV-PF-29: each fragment's checksum, of its bytes as written, persists in the descriptor
            fragments.push(StripeFragment {
                fragment_index: index,
                fragment_crc32c: crc32c(&payload),
            });
            records.push(OwnedRecord {
                record_id,
                kind,
                security_domain: *security_domain,
                representation,
                logical_length: u64::from(span),
                payload,
                parts: Vec::new(),
                tlvs,
                staging_lease: *staging_lease,
            });
        }
        let mut all = match s.peers {
            // S4.12: every member is one of this node's pools (S4.32 S4e leaves this path as it was)
            None => {
                let mut jobs = Vec::with_capacity(records.len());
                for (r, member) in records.into_iter().zip(&s.members) {
                    let EcMember::Local { pool, scope } = member else {
                        return Err(refuse(err::ERR_INTERNAL));
                    };
                    jobs.push(InFlight::issue(s.drives, *pool, member_job(scope, r)));
                }
                // SEAM-05 INV-IO-01: the stripe is durable only with all k + m fragments durable (SEAM-04 §3.12). S4.32
                // S5k: the same wait as `answered_all`, timed, so each member's durable time is logged at debug
                let put_us = answered_all_timed(&mut jobs, s.started).await;
                let mut all = Vec::with_capacity(jobs.len());
                for (member, (j, us)) in jobs.into_iter().zip(put_us).enumerate() {
                    let rs = j.receipts()?;
                    for r in &rs {
                        tracing::debug!(
                            ec.put = s.put,
                            ec.stripe = %stripe_id,
                            ec.stripe_index = stripe_index,
                            ec.stripes = s.stripes,
                            ec.k = s.k,
                            ec.m = s.m,
                            ec.member = member,
                            ec.peer = false,
                            ec.node = ?r.node,
                            ec.put_us = us,
                            "io.put: an erasure-coded member is durable"
                        );
                    }
                    all.extend(rs);
                }
                all
            }
            // S4.32 S4e: some members are on peer servers
            Some((peers, deadline)) => {
                let timing = StripeTiming {
                    put: s.put,
                    stripe: &stripe_id,
                    index: stripe_index,
                    stripes: s.stripes,
                    k: s.k,
                    m: s.m,
                    started: s.started,
                };
                write_across(s.drives, &s.members, peers, deadline, records, timing).await?
            }
        };
        if all.len() != k.saturating_add(m) {
            return Err(refuse(err::ERR_INTERNAL));
        }
        let parity_receipts = all.split_off(k);
        receipts.extend(all);
        tracing::debug!(
            stripe = ?stripe_id,
            stripe_index,
            stripes = s.stripes,
            k,
            m,
            "io.put: one erasure-coded stripe written"
        );
        s.written.push(Written {
            stripe_id,
            members,
            fragments,
            parity: parity_receipts,
            data_length,
            group_sha256,
        });
        Ok(())
    }
}

/// One local member's write job: its record alone on its pool's shared lane.
fn member_job(scope: &StoreScope, r: OwnedRecord) -> WriteJob {
    WriteJob {
        scope: scope.clone(),
        lane: LaneClass::LargeSequential,
        media: MediaClass::Nvme,
        records: vec![r],
        stream: None,
        // EC data and parity fragments keep the pool's path (SEAM-04 owner's condition 3)
        io: WriteIo::Pool,
    }
}

/// Polls every job once, so each is enqueued on its pool's writer threads, and returns without waiting for any.
async fn enqueue(jobs: &mut [InFlight<'_>]) {
    core::future::poll_fn(|cx| {
        for j in jobs.iter_mut() {
            j.step(cx);
        }
        core::task::Poll::Ready(())
    })
    .await;
}

/// [`answered_all`], with the microseconds from `started` at which each job was first seen answered (an upper bound
/// for a job answered while the session was blocked on its peers).
async fn answered_all_timed(jobs: &mut [InFlight<'_>], started: std::time::Instant) -> Vec<u64> {
    let mut at: Vec<Option<u64>> = vec![None; jobs.len()];
    core::future::poll_fn(|cx| {
        let mut all = true;
        for (j, t) in jobs.iter_mut().zip(at.iter_mut()) {
            let ready = j.step(cx);
            if ready && t.is_none() {
                *t = Some(u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX));
            }
            all &= ready;
        }
        if all {
            core::task::Poll::Ready(())
        } else {
            core::task::Poll::Pending
        }
    })
    .await;
    at.into_iter().map(|t| t.unwrap_or(0)).collect()
}

/// S4.32 S5k: what each member's durable line names besides the member, so the lines group per PUT and per stripe: the
/// PUT's `ec.put`, the stripe's ID and index, the PUT's stripe count, the code, and the PUT's start (`ec.put_us`).
#[derive(Clone, Copy)]
struct StripeTiming<'a> {
    put: u64,
    stripe: &'a EcGroupId,
    index: usize,
    stripes: usize,
    k: u8,
    m: u8,
    started: std::time::Instant,
}

/// S4.32 S4e: writes one stripe's `records` (member `i` = `records[i]`) over `members`, some of them on peer servers.
/// The local members are enqueued on their pools first, then the peer members are staged through the host's `peers`
/// (blocking this thread within the request's `deadline`), then the local writes are awaited, so both run at once.
/// Each member's durable time is logged at debug (S4.32 S5k): `ec.durable_us` from this stripe's start (a peer's: from
/// its stage's send), and `ec.put_us` from the PUT's (`timing.started`; a peer's: the stage call's start plus its own
/// `durable_us`). The stripe is durable only when every one of its `k + m`
/// members is (SEAM-05 INV-IO-01): a peer member with no receipt fails the stripe with the host's error, after the
/// local writes ended (their records are orphans for the reclaimer, as any abandoned PUT's are).
///
/// # Errors
/// The first peer member's error (`IO_ADMISSION_REJECTED`, 503, when the host found no target within the caps;
/// `ERR_DEADLINE_EXCEEDED` with no time left); `ERR_INTERNAL` for a receipt that is not its member's record written
/// whole by the node that answered, or two members on one pool.
async fn write_across(
    drives: &dyn DynDriveIo,
    members: &[EcMember],
    peers: &dyn PeerPieces,
    deadline: Deadline,
    records: Vec<OwnedRecord>,
    timing: StripeTiming<'_>,
) -> Result<Vec<DurabilityReceipt>, NvStxError> {
    let stripe_index = timing.index;
    let n = members.len();
    if records.len() != n {
        return Err(refuse(err::ERR_INTERNAL));
    }
    let started = std::time::Instant::now();
    // S4.32 S5k: this stripe's start from the PUT's, for each local member's `ec.put_us`
    let stripe_at_us = u64::try_from(
        started
            .saturating_duration_since(timing.started)
            .as_micros(),
    )
    .unwrap_or(u64::MAX);
    let mut jobs = Vec::with_capacity(n);
    let mut local_at = Vec::with_capacity(n);
    let mut pieces = Vec::with_capacity(n);
    // what each peer member's receipt must name: its member index, record, length and the CRC-32C of the bytes sent
    let mut expect = Vec::with_capacity(n);
    for (i, (r, member)) in records.into_iter().zip(members).enumerate() {
        let index = u8::try_from(i).map_err(|_| refuse(err::ERR_INTERNAL))?;
        match member {
            EcMember::Local { pool, scope } => {
                jobs.push(InFlight::issue(drives, *pool, member_job(scope, r)));
                local_at.push(i);
            }
            EcMember::Peer { node, allocation } => {
                expect.push((i, r.record_id, r.logical_length, crc32c(&r.payload)));
                pieces.push(PeerPiece {
                    member: index,
                    node: *node,
                    allocation: *allocation,
                    record: r,
                });
            }
        }
    }
    // the local members are written on their pools' threads while the peers are staged
    enqueue(&mut jobs).await;
    let budget_ms = deadline
        .remaining(std::time::Instant::now())
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    // S4.32 S5k: the stage call's start from the PUT's, for each peer member's `ec.put_us`
    let stage_at_us = elapsed_us(timing.started);
    let staged: Vec<Result<super::super::ec::PeerDurable, NvStxError>> = if budget_ms == 0 {
        pieces
            .iter()
            .map(|_| Err(refuse(err::ERR_DEADLINE_EXCEEDED)))
            .collect()
    } else {
        peers.stage(pieces, budget_ms)
    };
    let local_us = answered_all_timed(&mut jobs, started).await;
    let mut slots: Vec<Option<DurabilityReceipt>> = vec![None; n];
    for ((j, i), us) in jobs.into_iter().zip(local_at).zip(local_us) {
        let mut rs = j.receipts()?;
        let (Some(r), true) = (rs.pop(), rs.is_empty()) else {
            return Err(refuse(err::ERR_INTERNAL));
        };
        tracing::debug!(
            ec.put = timing.put,
            ec.stripe = %timing.stripe,
            ec.stripe_index = stripe_index,
            ec.stripes = timing.stripes,
            ec.k = timing.k,
            ec.m = timing.m,
            ec.member = i,
            ec.peer = false,
            ec.node = ?r.node,
            ec.durable_us = us,
            ec.put_us = stripe_at_us.saturating_add(us),
            "io.put: an erasure-coded member is durable"
        );
        if let Some(s) = slots.get_mut(i) {
            *s = Some(r);
        }
    }
    if staged.len() != expect.len() {
        return Err(refuse(err::ERR_INTERNAL));
    }
    let mut failed: Option<NvStxError> = None;
    for (res, (i, record_id, len, crc)) in staged.into_iter().zip(expect) {
        match res {
            // SEAM-05 INV-IO-01: a peer receipt (S4.32 S4e) counts only as this member's record, written whole and
            // byte-equal (its stored CRC-32C is the CRC of the bytes sent) by the node that answered
            Ok(d)
                if d.receipt.record_id == record_id
                    && d.receipt.logical_length == len
                    && d.receipt.payload_crc32c == crc
                    && d.receipt.node == d.node =>
            {
                tracing::debug!(
                    ec.put = timing.put,
                    ec.stripe = %timing.stripe,
                    ec.stripe_index = stripe_index,
                    ec.stripes = timing.stripes,
                    ec.k = timing.k,
                    ec.m = timing.m,
                    ec.member = i,
                    ec.peer = true,
                    ec.node = ?d.node,
                    ec.durable_us = d.durable_us,
                    ec.put_us = stage_at_us.saturating_add(d.durable_us),
                    "io.put: an erasure-coded member is durable"
                );
                if let Some(s) = slots.get_mut(i) {
                    *s = Some(d.receipt);
                }
            }
            Ok(_) => {
                tracing::error!(
                    ec.stripe_index = stripe_index,
                    ec.member = i,
                    "io.put: a peer member's receipt is not its record written whole; the stripe fails, nothing is acknowledged"
                );
                failed.get_or_insert(refuse(err::ERR_INTERNAL));
            }
            Err(e) => {
                tracing::warn!(
                    ec.stripe_index = stripe_index,
                    ec.member = i,
                    err.code = %e.code(),
                    "io.put: a peer member is not durable; the stripe fails, nothing is acknowledged"
                );
                failed.get_or_insert(e);
            }
        }
    }
    if let Some(e) = failed {
        return Err(e);
    }
    let all = slots
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    // SEAM-05 INV-IO-16: the k + m members sit on k + m distinct pools, across servers too
    for (i, r) in all.iter().enumerate() {
        if all
            .get(..i)
            .unwrap_or_default()
            .iter()
            .any(|b| b.locator.pool_id == r.locator.pool_id)
        {
            return Err(refuse(err::ERR_INTERNAL));
        }
    }
    Ok(all)
}

/// A sealed stripe's data member, sealed before the parity is computed: its ID, the suite the sealer applied and its
/// header's TLVs (PROFILE_CONTEXT then the sealer's key TLVs, in header order).
struct SealedMember {
    record_id: RecordId,
    representation: Representation,
    tlvs: Vec<Tlv>,
}

/// What every parity record of a sealed stripe carries besides its PROFILE_CONTEXT: its `EC_FRAGMENT` (all but the
/// index are the stripe's) and the `EC_ESCROW` value of the stripe's `k` data members.
struct ParityEscrow {
    fragment: EcFragment,
    escrow: Vec<u8>,
}

impl ParityEscrow {
    /// Parity fragment `index`'s TLVs: PROFILE_CONTEXT, EC_FRAGMENT and EC_ESCROW, each CRITICAL and outside the AAD
    /// (SEAM-04 §3.9, §3.12; parity is raw, so it has no AAD of its own).
    fn tlvs(&self, profile_context: &Tlv, index: u8) -> Result<Vec<Tlv>, NvStxError> {
        let fragment = EcFragment {
            fragment_index: index,
            ..self.fragment
        }
        .encode()
        .map_err(|_| refuse(err::ERR_INTERNAL))?;
        Ok(vec![
            profile_context.clone(),
            Tlv {
                typ: TLV_EC_FRAGMENT,
                flags: TLV_CRITICAL,
                value: fragment,
            },
            Tlv {
                typ: TLV_EC_ESCROW,
                flags: TLV_CRITICAL,
                value: self.escrow.clone(),
            },
        ])
    }
}

/// The `EC_ESCROW` value of a sealed stripe's data members, in member order: each one's record ID, suite and header
/// TLVs exactly as sealed, so a rebuilt member is framed with the header its tag was computed over (the SEAM-04 owner's
/// q125 ruling 1(a)).
///
/// # Errors
/// `ERR_INTERNAL` when the codec refuses the escrow (a sealer's TLVs outside the escrowable set): nothing is written.
fn escrow_value(sealed: &[SealedMember]) -> Result<Vec<u8>, NvStxError> {
    let entries: Vec<EscrowEntry> = sealed
        .iter()
        .map(|d| EscrowEntry {
            record_id: *d.record_id.as_bytes(),
            encryption_code: d.representation.encryption.code,
            encryption_version: d.representation.encryption.version,
            tlvs: d.tlvs.clone(),
        })
        .collect();
    encode_escrow(&entries).map_err(|e| {
        tracing::error!(
            err.code = "ERR_INTERNAL",
            pf.code = e.code(),
            "io.put: a sealed stripe's escrow does not encode; nothing is written"
        );
        refuse(err::ERR_INTERNAL)
    })
}

/// `n` as a u64 (checked).
fn self_len(n: usize) -> Result<u64, NvStxError> {
    u64::try_from(n).map_err(|_| refuse(err::ERR_INTERNAL))
}

/// q143 = B: the data members of one stripe of `s` (its `k`), for the session's whole-digest bound
/// (`PutSession::keep_bound`).
pub(super) fn data_members(s: &EcState<'_>) -> u64 {
    u64::from(s.k)
}

/// The stripes' rows for [`PutSession::finish`]: `None` without an EC plan; with one, every planned stripe written,
/// each with its SEAM-04 §3.12 descriptor (its owner the session's scope and security domain; its group digest its own
/// data's SHA-256, or for a one-stripe body the engine's own SHA-256 of the body) and its parity receipts. q143 = B: a
/// one-stripe body is within the session's whole-digest bound, so it always has that digest; `None` there is a wiring
/// fault (`ERR_INTERNAL`), never a zero group digest.
pub(super) fn rows(
    ec: Option<&EcState<'_>>,
    sealed: bool,
    scope: &StoreScope,
    security_domain: SecurityDomainId,
    record_size: u64,
    sha256: Option<&[u8; 32]>,
    logical_length: u64,
) -> Result<Option<EcRows>, NvStxError> {
    let Some(s) = ec else {
        return Ok(None);
    };
    // SEAM-05 INV-IO-01: every planned stripe is written (durable) before the body has its rows
    if s.written.is_empty() || s.written.len() != s.stripes {
        return Err(refuse(err::ERR_INTERNAL));
    }
    let (coding_scheme, coding_matrix_version) = s.coder.scheme();
    let mut total = 0u64;
    let mut stripes = Vec::with_capacity(s.written.len());
    for w in &s.written {
        let group_sha256 = match (w.group_sha256, s.stripes) {
            (Some(g), _) => g,
            (None, 1) => *sha256.ok_or_else(|| refuse(err::ERR_INTERNAL))?,
            // R-F (XO ruling of 17 November 2026, option (d)): a raw stripe of several has no group digest
            (None, _) if !sealed => [0u8; 32],
            (None, _) => return Err(refuse(err::ERR_INTERNAL)),
        };
        total = total
            .checked_add(w.data_length)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let d = StripeDescriptorV1 {
            k: s.k,
            m: s.m,
            coding_scheme,
            coding_matrix_version,
            stripe_id: *w.stripe_id.as_bytes(),
            tenant_id: *scope.tenant.as_bytes(),
            namespace_id: *scope.namespace.as_bytes(),
            security_domain_id: *security_domain.as_bytes(),
            stripe_generation: 1,
            topology_generation: s.topology_generation,
            stripe_data_length: w.data_length,
            fragment_length: record_size,
            members: w.members.clone(),
            fragments: w.fragments.clone(),
            group_sha256,
        };
        // S4.12b C2 (SEAM-04 §3.12 [ARCH]): a sealed stripe's descriptor is v2 with its manifest-auth tag, a raw one's v1
        let descriptor = encode_descriptor(&d, sealed, s.auth.as_deref())?;
        stripes.push(EcStripeRows {
            stripe_id: w.stripe_id,
            descriptor,
            parity: w.parity.clone(),
        });
    }
    // the stripes protect exactly the body
    if total != logical_length {
        return Err(refuse(err::ERR_INTERNAL));
    }
    Ok(Some(EcRows {
        k: s.k,
        m: s.m,
        stripes,
    }))
}
