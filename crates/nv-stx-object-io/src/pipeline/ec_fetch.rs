//! S4.32 slice S4f (cargo feature `ec-provisional`): the GET of an erasure-coded stripe whose members sit on PEER
//! storage servers. The GET engine's stripe binding (`get_ec::bind_stripes`) binds each member placement that is not on
//! this node as a source of a [`MemberFetcher`], the host's client of SEAM-08 §3.23 C4 `PEER` method 2 `FetchSource`
//! (S2f's holder side; purpose `Read`, design §3.6 item 2): the holder returns the member record whole, AS STORED, and
//! the GET checks it exactly as it checks a member it read itself (its record ID, kind, span and descriptor CRC32C, and
//! the directory's `payload_crc32c` through the sealed record verifier before any byte leaves; SEAM-05 INV-IO-12). A
//! member whose fetch fails, from every placement it has, is decoded from the stripe's other members (local reads and
//! fetches alike), and only before the GET's first byte does a failure fail over to another source; once a byte is out
//! a failure terminates the GET (SEAM-05 INV-IO-28: never a splice).
//!
//! The engine never mints anything: the host's fetcher mints the SEAM-14 `PeerFetch` token through its own kernel from
//! the GET's verified context (the namespace comes from that context, never from a placement), and the holder verifies
//! it against its own facts. Without a fetcher a GET reads as it did before S4f: a member on another node is unavailable.

use std::future::Future;
use std::pin::Pin;

use nv_stx_errors::ErrorCode;
use nv_stx_format::locator::RecordLocatorV1;
use nv_stx_format::record::Tlv;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{InternalGenerationId, NodeId, RecordId, SecurityDomainId};

/// One stripe member placement on a peer node, as the GET's snapshot names it (its RecordDirectory `0x22` row).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemberFetch {
    /// The node the placement names (the row's `node_id`).
    pub node: NodeId,
    /// The member record.
    pub record_id: RecordId,
    /// Its security domain.
    pub security_domain: SecurityDomainId,
    /// The holder's own locator of the record (the placement's).
    pub locator: RecordLocatorV1,
    /// Its stored length (the descriptor's span).
    pub span: u64,
}

/// A member record as its holder stored it: the header fields a stripe check needs, and the stored payload.
#[derive(Clone)]
pub struct FetchedMember {
    /// The record the holder answered with (the engine checks it is the member asked for).
    pub record_id: [u8; 16],
    /// The record's SEAM-04 kind code (1 DataChunk, 3 EcFragment).
    pub kind: u16,
    /// Its TLVs as written (a sealed stripe's parity carries its EC_FRAGMENT and EC_ESCROW here).
    pub tlvs: Vec<Tlv>,
    /// The stored payload bytes, whole.
    pub payload: Vec<u8>,
}

impl core::fmt::Debug for FetchedMember {
    // the payload and TLV values (EC_ESCROW carries wrapped DEKs) never reach a diagnostic, only their lengths
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let tlvs: Vec<(u16, usize)> = self.tlvs.iter().map(|t| (t.typ, t.value.len())).collect();
        f.debug_struct("FetchedMember")
            .field("record_id", &self.record_id)
            .field("kind", &self.kind)
            .field("tlvs_type_len", &tlvs)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

/// Why a fetch gave no member: the holder's or the transport's SEAM-20 code (logged, never released to a client).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FetchRefused(pub ErrorCode);

/// A [`MemberFetcher::fetch`] future.
pub type FetchFuture<'a> =
    Pin<Box<dyn Future<Output = Result<FetchedMember, FetchRefused>> + Send + 'a>>;

/// The host's C4 `FetchSource` client, injected into the GET engine (`GetEngine::set_member_fetcher`).
pub trait MemberFetcher: Send + Sync {
    /// Whether `node` is this node (its placements are read through the GET's own scopes, never fetched).
    fn is_self(&self, node: &NodeId) -> bool;

    /// Fetches `member` whole, as stored, from its holder, for the GET of `ctx` that pinned `generation` (the object
    /// generation the holder checks the record was written under).
    ///
    /// # Errors
    /// [`FetchRefused`] when the holder refused, the session failed, or the answer did not check out.
    fn fetch<'a>(
        &'a self,
        ctx: &'a RequestContext,
        generation: &'a InternalGenerationId,
        member: &'a MemberFetch,
    ) -> FetchFuture<'a>;
}
