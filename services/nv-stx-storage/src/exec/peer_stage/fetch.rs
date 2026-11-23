//! S4.32 slice S2f: the HOLDER side of SEAM-08 §3.23 C4 `PEER` method 2 `FetchSource` (the coordinator, the client
//! side, is S4f's GET wiring and S6e's rebuild). A coordinator storage node names records this node holds, with a
//! SEAM-14 `PeerFetch` (kind 7) token its kernel minted; this holder:
//!
//! 1. serves PEER only on a session whose verified peer role is `Storage` (the shared gate in
//!    [`super::PeerTarget::serve_on`]); an lb session's fetch is `METHOD_UNSUPPORTED` before anything is parsed;
//! 2. checks the envelope's structure ([`nv_stx_rpc::peer::validate_peer_envelope`]);
//! 3. verifies the token at every step of SEAM-14 §3.15 against ITS OWN facts: the namespace of the envelope, this node,
//!    the read generation, the purpose and the records ([`nv_stx_auth::capability::verify_peer_fetch`]); step 6
//!    compares the read generation with this node's current placement generation, so a stale one fetches nothing;
//! 4. holds one fetch per C4 session, and reserves the records' spans (rounded up to [`PEER_WINDOW`]) from this
//!    node's fetch budget of the purpose's class ([`FetchBudgets`]: `Read` apart from `Reconstruct`/`Repair`, so a client
//!    GET never waits behind re-protection); over it the answer is `DECLINED_OVERLOAD` before any read;
//! 5. checks each record was written under the token's object generation, from this node's RecordOwner `0x2B` row of
//!    the record ([`RecordOwners`]; neither the record header nor its AAD carries the generation), then
//!    reads each record whole, AS STORED, from this node's own allocation of the namespace (the locator's pool and
//!    allocation must be this node's READ scope of that namespace; the store re-checks owner, record and domain,
//!    SEAM-04 INV-PF-09). Nothing is decoded: the bytes are the stored payload the store verified, with the
//!    representation and TLVs it was written with (SEAM-08 INV-RPC-31);
//! 6. answers the non-terminal `FetchAccepted` (response member 33) with one descriptor per record, which must fit the
//!    PEER stream's `response_max` of 64 KiB (INV-RPC-28, no new frame exception; otherwise `RESOURCE_EXHAUSTED`);
//! 7. posts the stored bytes as C1 `WindowPosted` EVENTs on the same C4 stream, one per window the coordinator grants
//!    ([`super::PeerTarget::on_fetch_event`]), each at most [`MAX_WINDOW_POST`] bytes and never spanning two records; and,
//!    once every byte is posted and every window released, ends the stream with `StreamEnd` (END_STREAM), freeing the
//!    bytes and the reservation. A refusal on the stream ends the fetch the same way, with no further byte.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use nv_stx_auth::capability::{
    CapHeader, FetchPurpose, HolderContext, PeerFetchBodyClaim, PeerFetchCurrencyCheck,
    PeerFetchRequestFacts, verify_peer_fetch,
};
use nv_stx_auth::error::AuthError;
use nv_stx_encoded_store::store::{EncodedStore, PfError, ReadRequest, StoreScope};
use nv_stx_errors::{ErrorCode, err, io};
use nv_stx_format::locator::{RecordLocatorV1, decode_locator};
use nv_stx_format::record::RecordHeaderV1;
use nv_stx_object_io::pipeline::drive_io::DriveId;
use nv_stx_rpc::exec::FRAME_BODY_MAX;
use nv_stx_rpc::peer::{
    self, FetchWindow, MAX_WINDOW_POST, MAX_WINDOWED_PAYLOAD, PEER_WINDOW, PEER_WINDOW_CREDITS,
};
use nv_stx_rpc::proto;
use nv_stx_rpc::proto::exec as px;
use nv_stx_rpc::proto::peer as pp;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::context::AdmissionRef;
use nv_stx_types::generation::PlacementGeneration;
use nv_stx_types::id::{
    AllocationId, InternalGenerationId, RecordId, ScopedCapabilityId, SecurityDomainId,
};
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};
use prost::Message;

use super::{
    PeerSession, PeerTarget, Refused, Reservation, StageBudget, StageHost, answer,
    capability_refusal, envelope_refusal, id16, ok, sha256,
};

/// S2f PILOT [PROPOSED]: the most stored bytes this node holds at once for `Read` fetches (each fetch's spans rounded
/// up to [`PEER_WINDOW`]): four 16 MiB records. A constant until SEAM-21 (the budget type) and SEAM-19 (the preset) own
/// it, as S2b's `NODE_STAGED_BYTES`; not a measured value.
pub(crate) const NODE_FETCH_READ_BYTES: u64 = 64 << 20;
/// S2f PILOT [PROPOSED]: the same for `Reconstruct` and `Repair` fetches, a class of its own so re-protection never
/// takes a client GET's budget (the SEAM-08 owner's v8 condition on purpose `Read`).
pub(crate) const NODE_FETCH_REPAIR_BYTES: u64 = 64 << 20;

/// One record read whole, as stored: its verified header and its stored payload bytes.
pub(crate) struct StoredRecord {
    pub(crate) header: RecordHeaderV1,
    pub(crate) payload: Vec<u8>,
}

/// A [`StoredReader::read_stored`] future.
pub(crate) type ReadFuture<'a> =
    Pin<Box<dyn Future<Output = Result<StoredRecord, PfError>> + Send + 'a>>;

/// What a fetch needs of this node's store: one whole record read as stored (SEAM-04 §3.17 `read_record`, never a
/// decode). Every `EncodedStore` is one (storage's `DriveSet` routes by the locator's pool).
pub(crate) trait StoredReader: Send + Sync {
    /// Reads `req`'s record whole under `scope` into a buffer of `span` bytes (its locator's span, which bounds the
    /// stored payload).
    fn read_stored(&self, scope: StoreScope, req: ReadRequest, span: usize) -> ReadFuture<'_>;
}

impl<T: EncodedStore + Send + Sync> StoredReader for T {
    fn read_stored(&self, scope: StoreScope, req: ReadRequest, span: usize) -> ReadFuture<'_> {
        Box::pin(async move {
            let mut buf = vec![0u8; span];
            let base = buf.as_ptr() as usize;
            let (header, len, prefix, copy) = {
                let rec = self.read_record(&scope, req, &mut buf).await?;
                let len = rec.payload.len();
                // a whole read returns a prefix of the caller's buffer; any other placement is copied
                let prefix = rec.payload.as_ptr() as usize == base;
                let copy = (!prefix).then(|| rec.payload.to_vec());
                (rec.header, len, prefix, copy)
            };
            let payload = match copy {
                Some(c) => c,
                None => {
                    debug_assert!(prefix);
                    buf.truncate(len);
                    buf
                }
            };
            Ok(StoredRecord { header, payload })
        })
    }
}

/// A [`RecordOwners::written_under`] future.
pub(crate) type OwnerFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Option<InternalGenerationId>, ErrorCode>> + Send + 'a>>;

/// What a fetch needs of this node's metadata: the object generation a record was written under. SEAM-04's record
/// header (`RecordHeaderV1`) and AAD carry no object generation, and the RecordDirectory `0x22` row's key and value
/// carry none either (`live_generation` is its reuse/retire counter); the record's RecordOwner `0x2B` intent row does
/// (field 4 `generation`, "InternalGenerationId of the attempt that wrote the record"; SEAM-03 D37 K-2).
pub(crate) trait RecordOwners: Send + Sync {
    /// The `InternalGenerationId` `record` of `scope` was written under, from its RecordOwner row; `Ok(None)` without
    /// one; `Err` for a failed read.
    fn written_under<'a>(&'a self, scope: &'a NamespaceScope, record: RecordId) -> OwnerFuture<'a>;
}

/// The node's fetch budgets, one per class.
pub(super) struct FetchBudgets {
    read: Arc<StageBudget>,
    repair: Arc<StageBudget>,
}

impl FetchBudgets {
    pub(super) fn new() -> Self {
        Self {
            read: Arc::new(StageBudget {
                cap: NODE_FETCH_READ_BYTES,
                used: Mutex::new(0),
            }),
            repair: Arc::new(StageBudget {
                cap: NODE_FETCH_REPAIR_BYTES,
                used: Mutex::new(0),
            }),
        }
    }

    fn of(&self, purpose: FetchPurpose) -> &Arc<StageBudget> {
        match purpose {
            FetchPurpose::Read => &self.read,
            FetchPurpose::Reconstruct | FetchPurpose::Repair => &self.repair,
        }
    }
}

/// What the holder answers one coordinator `StreamEvent` of a fetch.
#[derive(Debug)]
pub(crate) enum FetchStep {
    /// Send these EVENTs on the stream, in order; with `end` the last one carries END_STREAM and the fetch is over.
    Events {
        /// The EVENTs (posted windows, or the final `StreamEnd`); may be empty.
        events: Vec<px::StreamEvent>,
        /// The fetch is over.
        end: bool,
    },
    /// Send this terminal refusal RESPONSE; the fetch is over and no further byte is posted.
    Done(Box<proto::ResponseEnvelope>),
}

/// One fetch in flight on its C4 session and stream.
pub(crate) struct FetchInFlight {
    /// The stream whose REQUEST opened it: its windows ride only this stream of this session.
    stream: u64,
    /// The stored bytes, per record, in request order.
    payloads: Vec<Vec<u8>>,
    /// Their total.
    total: u64,
    /// The record being posted, and the next byte within it.
    record: usize,
    at: usize,
    /// The next byte of the fetch.
    offset: u64,
    /// The last window the coordinator granted (grants are new and increasing).
    last_grant: Option<u32>,
    /// Granted windows not yet posted.
    ready: VecDeque<u32>,
    /// Posted windows not yet released.
    outstanding: Vec<u32>,
    /// Freed with the fetch.
    _reserved: Reservation,
}

/// The fetch moves on, or is over (every byte posted and released).
enum Progress {
    More(Vec<px::StreamEvent>),
    Over(Vec<px::StreamEvent>),
}

impl FetchInFlight {
    /// The stream the fetch rides.
    pub(super) fn stream(&self) -> u64 {
        self.stream
    }

    /// Whether this fetch rides `stream` (the acceptor's EVENT routing).
    pub(super) fn is_on(&self, stream: u64) -> bool {
        self.stream == stream
    }

    fn malformed() -> Refused {
        (RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE)
    }

    fn step(&mut self, ev: &px::StreamEvent) -> Result<Progress, Refused> {
        match peer::fetch_window(ev).map_err(envelope_refusal)? {
            FetchWindow::Grant(grants) => {
                for g in grants {
                    // SEAM-09 INV-TR-15: a grant is new and increasing, and at most the C4 session's credits are
                    // granted and unreleased at once
                    if self.last_grant.is_some_and(|l| g.window_seq <= l)
                        || self.ready.len().saturating_add(self.outstanding.len())
                            >= usize::from(PEER_WINDOW_CREDITS)
                    {
                        return Err(Self::malformed());
                    }
                    self.last_grant = Some(g.window_seq);
                    self.ready.push_back(g.window_seq);
                }
                let mut out = Vec::new();
                while self.offset < self.total {
                    let Some(seq) = self.ready.pop_front() else {
                        break;
                    };
                    out.push(self.post(seq)?);
                    self.outstanding.push(seq);
                }
                Ok(Progress::More(out))
            }
            FetchWindow::Released { seq } => {
                // SEAM-09 INV-TR-15: only a posted window is released, once
                let i = self
                    .outstanding
                    .iter()
                    .position(|s| *s == seq)
                    .ok_or_else(Self::malformed)?;
                self.outstanding.remove(i);
                if self.offset == self.total && self.outstanding.is_empty() {
                    return Ok(Progress::Over(vec![px::StreamEvent {
                        event: Some(px::stream_event::Event::StreamEnd(px::StreamEnd {
                            total_len: self.total,
                        })),
                    }]));
                }
                Ok(Progress::More(Vec::new()))
            }
        }
    }

    /// The next window of stored bytes into granted window `seq`: at most [`MAX_WINDOW_POST`] bytes, never spanning
    /// two records.
    fn post(&mut self, seq: u32) -> Result<px::StreamEvent, Refused> {
        let internal = (RpcStatus::Failed, err::ERR_INTERNAL);
        let p = self.payloads.get(self.record).ok_or(internal)?;
        let max = usize::try_from(MAX_WINDOW_POST).map_err(|_| internal)?;
        let end = self.at.saturating_add(max).min(p.len());
        let bytes = p.get(self.at..end).ok_or(internal)?.to_vec();
        let len = u32::try_from(bytes.len()).map_err(|_| internal)?;
        let ev = px::StreamEvent {
            event: Some(px::stream_event::Event::WindowPosted(px::WindowPosted {
                seq,
                logical_offset: self.offset,
                len,
                crc32c: nv_stx_format::crc32c::crc32c(&bytes),
                window: bytes,
            })),
        };
        self.offset = self.offset.saturating_add(u64::from(len));
        self.at = end;
        if self.at == p.len() {
            // the record is posted whole: its buffer goes now, the reservation with the fetch
            if let Some(done) = self.payloads.get_mut(self.record) {
                drop(std::mem::take(done));
            }
            self.record = self.record.saturating_add(1);
            self.at = 0;
        }
        Ok(ev)
    }
}

/// Capability steps 6 and 7 at this holder: its own admission and placement generation; no per-capability revoke
/// crosses the wire yet (SEAM-08 owes `CapRevoke`), so the revocation list is empty and never fails.
struct FetchCurrency<'a> {
    admission: &'a AdmissionRef,
    placement: Option<PlacementGeneration>,
}

impl PeerFetchCurrencyCheck for FetchCurrency<'_> {
    fn is_current(&self, _: &CapHeader, body: &PeerFetchBodyClaim) -> Result<bool, AuthError> {
        // SEAM-14 INV-AUZ-31: the holder admission the token names is this node's current one, and the read generation
        // the coordinator resolved this holder under is this node's current placement generation; an unreadable
        // generation refuses (fail closed)
        let placement = self.placement.ok_or(AuthError::DependencyUnavailable)?;
        Ok(body.admission == *self.admission && body.binding.read_generation == placement)
    }

    fn is_revoked(&self, _: &ScopedCapabilityId) -> Result<bool, AuthError> {
        Ok(false)
    }
}

/// One requested record: its identity and this holder's locator.
struct Wanted {
    id: RecordId,
    domain: SecurityDomainId,
    locator: RecordLocatorV1,
}

fn representation_of_header(h: &RecordHeaderV1) -> pp::Representation {
    pp::Representation {
        representation_version: u32::from(h.representation_version),
        chunking_code: u32::from(h.chunking_code),
        chunking_version: u32::from(h.chunking_version),
        checksum_code: u32::from(h.checksum_code),
        compression_code: u32::from(h.compression_code),
        compression_version: u32::from(h.compression_version),
        encryption_code: u32::from(h.encryption_code),
        encryption_version: u32::from(h.encryption_version),
    }
}

impl<H: StageHost> PeerTarget<H> {
    /// PEER 2 `FetchSource` on `stream` of `session` (module doc steps 3-6). `Ok` is the non-terminal `FetchAccepted`,
    /// after which the fetch's EVENTs go to [`PeerTarget::on_fetch_event`].
    pub(super) async fn fetch(
        &self,
        session: &mut PeerSession,
        stream: u64,
        scope: &NamespaceScope,
        body: &pp::FetchSource,
    ) -> Result<proto::ResponseEnvelope, Refused> {
        let malformed = (RpcStatus::ProtocolViolation, err::ERR_MALFORMED_MESSAGE);
        let overload = (RpcStatus::DeclinedOverload, err::ERR_RESERVE_EXHAUSTED);
        let not_here = (RpcStatus::SourceMoved, io::IO_NOT_FOUND);
        let purpose = FetchPurpose::from_code(body.purpose).ok_or(malformed)?;
        let read_generation = PlacementGeneration::new(body.read_generation).ok_or(malformed)?;
        let generation = id16(&body.generation)
            .and_then(|b| InternalGenerationId::from_bytes(b).ok())
            .ok_or(malformed)?;
        let wanted = body
            .records
            .iter()
            .map(|r| {
                Some(Wanted {
                    id: RecordId::from_bytes(id16(&r.record_id)?).ok()?,
                    domain: SecurityDomainId::from_bytes(id16(&r.security_domain)?).ok()?,
                    locator: decode_locator(&r.locator).ok()?,
                })
            })
            .collect::<Option<Vec<_>>>()
            .ok_or(malformed)?;
        let record_ids: Vec<RecordId> = wanted.iter().map(|w| w.id).collect();
        let me = ServiceInstanceRef {
            node: self.node,
            role: ServiceRole::Storage,
        };
        // steps 1-7 of SEAM-14 §3.15, against this holder's own reading of the request and of itself
        let holder = HolderContext {
            key: &session.cap_key,
            instance: self.instance,
            device_context_digest: self.device_context_digest,
            now_ns: session.now_ns(),
            trusted_now_ms: None,
        };
        let facts = PeerFetchRequestFacts {
            scope,
            target: &me,
            read_generation,
            generation: &generation,
            purpose,
            record_ids: &record_ids,
        };
        let currency = FetchCurrency {
            admission: &self.admission,
            placement: self.host.placement_generation(),
        };
        // SEAM-14 INV-AUZ-32: verified at the holder, in the fixed step order, before any byte is read
        let cap = verify_peer_fetch(
            &body.capability,
            &holder,
            &facts,
            &currency,
            &mut session.seen,
        )
        .map_err(capability_refusal)?;
        let capability = cap.header().capability_id;
        // SEAM-09 INV-TR-15: one fetch per C4 session holds the session's fetch windows
        if session.fetching.is_some() {
            tracing::warn!(
                "C4 fetch declined: this session's fetch windows are held by a fetch in flight"
            );
            return Err(overload);
        }
        let (Some(reader), Some(owners)) = (self.host.reader(), self.host.owners()) else {
            tracing::warn!(
                "C4 fetch refused: this node has no record reader or record owner source"
            );
            return Err((RpcStatus::MethodUnsupported, err::ERR_UNSUPPORTED));
        };
        // SEAM-14 INV-AUZ-31: every record was written under the token's object generation, by this holder's own
        // record of it (its RecordOwner row), never the coordinator's word; checked before any budget or byte is held
        for w in &wanted {
            match owners.written_under(scope, w.id).await {
                Ok(Some(g)) if g == generation => {}
                Ok(found) => {
                    tracing::warn!(
                        owner_row = found.is_some(),
                        "C4 fetch refused: a record was not written under the token's object generation"
                    );
                    return Err(not_here);
                }
                Err(code) => {
                    tracing::warn!(
                        code = code.get(),
                        "C4 fetch refused: a record's owner row could not be read"
                    );
                    return Err((RpcStatus::AuthorityUnavailable, code));
                }
            }
        }
        // SEAM-08 INV-RPC-36: the fetch budget is its own class per purpose, never WorkerCredits' reserved Meta share;
        // over the node bound the fetch is declined BEFORE any read, so memory is bounded by the declared spans
        let window = u64::from(PEER_WINDOW);
        let spans = wanted
            .iter()
            .try_fold(0u64, |n, w| n.checked_add(u64::from(w.locator.span_len)))
            .ok_or(malformed)?;
        let charge = spans
            .div_ceil(window)
            .checked_mul(window)
            .ok_or(malformed)?;
        let budget = self.fetch_budgets.of(purpose);
        let Some(reserved) = budget.reserve(charge) else {
            tracing::warn!(
                charge,
                held = budget.used(),
                cap = budget.cap,
                purpose = ?purpose,
                "C4 fetch declined: over the node's fetch bytes for the purpose's class"
            );
            return Err(overload);
        };
        let mut records = Vec::with_capacity(wanted.len());
        let mut payloads = Vec::with_capacity(wanted.len());
        let mut total = 0u64;
        for w in wanted {
            let allocation =
                AllocationId::from_bytes(w.locator.allocation_id).map_err(|_| malformed)?;
            let pool: DriveId = w.locator.pool_id;
            // SEAM-11 INV-TOP-12: only this node's own allocation of the envelope's namespace is read; a locator of
            // another node, pool or namespace names no record held here
            let Some(store_scope) = self.host.read_scope(scope, pool, allocation, capability)
            else {
                tracing::warn!(
                    "C4 fetch refused: a locator names no allocation of the namespace on this node"
                );
                return Err(not_here);
            };
            let span = usize::try_from(w.locator.span_len).map_err(|_| malformed)?;
            let req = ReadRequest {
                record_id: w.id,
                security_domain: w.domain,
                locator: w.locator,
                range: None,
            };
            let got = match reader.read_stored(store_scope, req, span).await {
                Ok(g) => g,
                Err(e) => {
                    // SEAM-04 INV-PF-09: the store refused the record (another owner, domain or record, a torn or
                    // failed read): its own code, and nothing is posted
                    tracing::warn!(code = e.code().get(), "C4 fetch: a record read failed");
                    return Err((RpcStatus::Failed, e.code()));
                }
            };
            let h = &got.header;
            let len = u64::try_from(got.payload.len()).unwrap_or(u64::MAX);
            // SEAM-04 INV-PF-09: the bytes are the named record of this namespace, whole
            if h.record_id != *w.id.as_bytes()
                || h.security_domain != *w.domain.as_bytes()
                || h.tenant != *scope.tenant.as_bytes()
                || h.namespace != *scope.namespace.as_bytes()
                || len != h.stored_length
                || len == 0
                || len > MAX_WINDOWED_PAYLOAD
            {
                tracing::error!(
                    stored = h.stored_length,
                    read = len,
                    "C4 fetch: the store's answer is not the named record of this namespace; nothing is posted"
                );
                return Err((RpcStatus::Failed, err::ERR_INTERNAL));
            }
            total = total.checked_add(len).ok_or(malformed)?;
            // SEAM-08 INV-RPC-31: a peer holder returns the stored encoded bytes, never decoded: the representation and
            // TLVs are the ones the record was written with
            records.push(pp::FetchedRecord {
                record_id: w.id.as_bytes().to_vec(),
                kind: u32::from(h.kind.code()),
                representation: Some(representation_of_header(h)),
                logical_length: h.logical_length,
                stored_length: len,
                payload_sha256: sha256(&got.payload).to_vec(),
                tlvs: h
                    .tlvs
                    .iter()
                    .map(|t| pp::RecordTlv {
                        typ: u32::from(t.typ),
                        flags: u32::from(t.flags),
                        value: t.value.clone(),
                    })
                    .collect(),
            });
            payloads.push(got.payload);
        }
        let resp = ok(proto::response_envelope::Body::FetchAccepted(
            pp::FetchAccepted {
                records,
                payload_bind: None,
            },
        ));
        // SEAM-08 INV-RPC-28: the answer fits the PEER stream's response_max (64 KiB); no new frame exception
        if resp.encoded_len() > usize::try_from(FRAME_BODY_MAX).unwrap_or(usize::MAX) {
            tracing::warn!(
                encoded = resp.encoded_len(),
                "C4 fetch refused: its descriptors do not fit the PEER response bound"
            );
            return Err((RpcStatus::ResourceExhausted, err::ERR_LIMIT_EXCEEDED));
        }
        tracing::debug!(
            stream,
            records = payloads.len(),
            total,
            purpose = ?purpose,
            "C4 fetch accepted; the stored bytes follow in granted windows"
        );
        session.fetching = Some(FetchInFlight {
            stream,
            payloads,
            total,
            record: 0,
            at: 0,
            offset: 0,
            last_grant: None,
            ready: VecDeque::new(),
            outstanding: Vec::new(),
            _reserved: reserved,
        });
        // SEAM-09 INV-TR-15: (S4.32 S5, #3910 M2) the fetch holds the node budget only while the coordinator grants
        // and releases, and never past its REQUEST's budget
        session.stall.start_fetch(session.request_budget_ms);
        Ok(resp)
    }

    /// S2f: one `StreamEvent` the coordinator sent on `stream` of `session` for a fetch. A grant or release binds only
    /// to the fetch that stream of this session opened (SEAM-09 INV-TR-28): an event on any other stream is refused and
    /// touches no fetch. On the fetch's own stream a refusal ends the fetch and frees its bytes and reservation.
    pub(crate) fn on_fetch_event(
        &self,
        session: &mut PeerSession,
        stream: u64,
        ev: &px::StreamEvent,
    ) -> FetchStep {
        let malformed = FetchInFlight::malformed();
        // SEAM-09 INV-TR-28: the window's fetch is the one this session's stream opened, never one it names
        let Some(mut f) = session.fetching.take_if(|f| f.stream == stream) else {
            tracing::warn!(
                stream,
                holder = ?self.node,
                "C4 fetch window refused: no fetch of this session on this stream"
            );
            return FetchStep::Done(Box::new(answer(malformed.0, malformed.1)));
        };
        // SEAM-09 INV-TR-15: (S4.32 S5, #3910 M2) an event after the stall bound finds the fetch released
        if session.stall.fetch_due() {
            session.stall.disarm_fetch();
            tracing::warn!(
                stream,
                posted = f.offset,
                total = f.total,
                "C4 fetch stalled (no grant or release within the bound): released, answered DEADLINE_EXCEEDED"
            );
            return FetchStep::Done(Box::new(answer(
                RpcStatus::DeadlineExceeded,
                err::ERR_DEADLINE_EXCEEDED,
            )));
        }
        match f.step(ev) {
            Ok(Progress::More(events)) => {
                session.fetching = Some(f);
                // progress: a grant or a release was taken
                session.stall.arm_fetch();
                FetchStep::Events { events, end: false }
            }
            // every byte posted and released: the bytes and the reservation go with `f`
            Ok(Progress::Over(events)) => {
                session.stall.disarm_fetch();
                FetchStep::Events { events, end: true }
            }
            Err((status, code)) => {
                session.stall.disarm_fetch();
                tracing::warn!(
                    stream,
                    posted = f.offset,
                    total = f.total,
                    "C4 fetch refused on its own stream; no further byte is posted"
                );
                FetchStep::Done(Box::new(answer(status, code)))
            }
        }
    }
}
