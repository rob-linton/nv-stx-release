//! S4.20 P1b-1: storage's half of three GENERIC provider operations a provider forwards over host method `0x0101`
//! `metadata.dispatch` (SEAM-16 owner nv-stx6's conditions (2) and (3), SEAM-03 owner nv-stx5's A1-A3 and B1-B6 of 18
//! November 2026; bodies in `nv_stx_mgmt_api::provider_records`). The core names no provider's logic (the operator's
//! rule of 3 November 2026, XO ruling (b)): the only provider-specific facts here are the rows of two static tables,
//! [`CONSUMERS`] (consumer -> provider, classes) and [`FAMILIES`] (family -> provider, write kinds, `schema_id`, typed
//! decode). Every call's `target_chain` is exactly `[Tenant, Namespace]`.
//!
//! - `outbox.consumer_read`: the consumer must be a [`CONSUMERS`] row of the dispatch's origin provider, the asked
//!   classes a subset of the row's pin (empty = the pin), `limit` `1..=1000`, `max_bytes` 128 KiB..=4 MiB. The read runs
//!   under the namespace's read-only `OutboxScan` scope, from a kernel grant minted for this dispatch (A1): partition by
//!   partition, the events after the consumer row's `acked_order` (`GuardedTxn::outbox_consumer_after`; a partition
//!   with no row is skipped), until a bound stops it. A partition whose retained events start past the cursor with
//!   nothing retained at or below it (`MD_FEED_GAP`) is answered `feed_gap`, except for a class-held consumer of the
//!   retention trim (`exec::metering_consumer::HELD`), which resumes at its first retained event ([`held_resume`]).
//! - `outbox.consumer_ack` and `records.commit`: one transaction under the `ProviderOwnedRecords` scope (purpose 47)
//!   of a kernel grant minted for the origin provider and this dispatch, capped at 5 s (B1). A commit carries at most
//!   256 writes and 4 MiB of keys and values (B2); every write names a [`FAMILIES`] row of the origin provider, is
//!   `insert` (if absent) or `replace` (compare-and-set at `expected_revision`, required), never `put`; its key is that
//!   family's, under the dispatch's tenant and naming the dispatch's namespace (B3; a tenant- or system-scope family,
//!   below: its tenant or the system); its value is a whole SEAM-03 value
//!   whose header owner equals the key's (INV-MD-05), whose `schema_id`/`schema_version` are the row's (B4), and whose
//!   body the row's typed codec decodes. The ack names a [`CONSUMERS`] row of the origin provider (and, when it names
//!   a namespace, the dispatch's); in the transaction its partition's row is read for update and the partition head
//!   read: an equal order is a no-op, a lower one or one past the partition's last committed order is refused (A2).
//!   All of it commits, or nothing does.
//!
//! - (S4.20 P1b-2a; SEAM-03 owner nv-stx5's C1-C3 and SEAM-16 owner nv-stx6's (A) of 19 November 2026)
//!   `outbox.consumer_namespaces`: the consumer must be a [`CONSUMERS`] row of the dispatch's origin provider, `limit`
//!   `1..=256` (a larger one refused, never clamped), the `target_chain` empty. The answer is the [`ServedNamespaces`]
//!   page after the exclusive `after`, in the byte order of `(tenant_id, namespace_id)`: the namespaces this node
//!   serves now (its signed catalog assignment at start, "Active" for the pilot) in which its start registered the
//!   consumer. It reads no store, mints no grant and writes nothing; it answers the two IDs only.
//! - C1 (a hint only, the store stays the authority): `outbox.consumer_read` and `outbox.consumer_ack` refuse a namespace
//!   this node does not serve now, and the store refuses one where the consumer has no row (key and value naming it):
//!   the same concealed `ERR_CONCEALED_NOT_FOUND` either way.
//!
//! - (S4.20 P1b-3a; SEAM-03 owner nv-stx5's C1-C6 of 19 November 2026) `records.read`: point or range reads of one
//!   family of the provider's own administrative rows in the dispatch's namespace, under the read-only
//!   `ProviderOwnedRead` scope (purpose 50) of a kernel grant minted for this dispatch. Which families a call reaches is
//!   [`READS`], keyed by (provider, [`Caller`]): the TICK reads only its served namespaces (C5), a ROUTE call only a
//!   namespace of the tenant its chain names, and a tenant-homed caller only its own tenant's. Keys, prefix and cursor
//!   are family-relative suffixes checked through the family's key codec before any read (C2); at most 256 rows and
//!   1 MiB (C3), at one read timestamp, each row decoded by the family's typed codec (C4). Under a ROUTE call every
//!   scope refusal is the concealed not-found. (P1b-3b2, nv-stx5's C1 amendment) The TICK reads 0x14 in any shape and
//!   0x16 by key only (a prefix or `after` on it is refused before the read); a tick's absent key is answered as an
//!   explicit absent row (revision 0), never an error and never dropped.
//! - (S4.20 P2-2; SEAM-03 owner nv-stx5's Q1-Q3, SEAM-06 owner nv-stx8's Q5, SEAM-16 owner nv-stx6's Q7 of 19 November
//!   2026) `outbox.consumer_read` answers `read_time`: storage's own `TrustedTime::now()`, sampled before the read's
//!   snapshot opens, present only for `Qualified` time or the development test clock on a development node, absent
//!   otherwise ([`read_time_of`]). [`FAMILIES`] gains IntervalStatus 0x17 and LevelCarry 0x18 (insert and replace
//!   only), whose values name their key's namespace, checked on write and on read. The TICK reads 0x17, 0x18 and
//!   0x1A in any shape, and 0x16 by key or by exactly `interval_start_ms ‖ meter_ordinal ‖ namespace_id` (no other
//!   prefix, no `after`); the ROUTE reads 0x17 by key only, a key naming another namespace answered exactly as an
//!   absent one, unread.
//! - (S4.20 P2-5; SEAM-03 owner nv-stx5's Q4 of 19 November 2026) [`FAMILIES`] gains the ADMINISTRATIVE UsageCorrection
//!   0x1B (not the namespace-domain 0x1B NodeWindow), INSERT-ONLY: insert-if-absent, an existing key `MD_CONFLICT`, no
//!   replace and no delete. Its value names its whole key (namespace, interval, correction ID), checked on write and on
//!   read. The TICK and the ROUTE read it ONLY as a range under exactly `namespace_id ‖ interval_start_ms` (no point
//!   read, no `after`, no wider or narrower prefix); under the ROUTE a prefix naming another namespace is answered as
//!   no row, unread. Storage adds no other check for it: the interval being closed is CP-023's read (SEAM-25
//!   INV-BIL-32, production closures are monotonic).
//! - (P1b-3a, the lead's addendum) `outbox.consumer_read`, `outbox.consumer_ack`, `records.commit` and
//!   `outbox.consumer_namespaces` are TICK-origin only ([`caller_of`]); any other caller is the concealed not-found
//!   their wrong origin answers. (S4.20 P3 prerequisite) `records.commit` alone is also ROUTE-origin, for the route's
//!   own families only (below).
//! - (S4.20 P3; XO ruling 23 Nov; SEAM-03 co-owner read: nv-stx5) `records.commit` from the ROUTE origin, for CP-023
//!   only and for exactly two [`FAMILIES`] rows whose [`FamilyRow::writer`] is the route (the tick keeps its own rows
//!   and writes neither; the route writes none of the tick's; the store's grant scope lists only the caller's
//!   families): Invoice `0x1C` and BillingSystem `0x1F`, each insert-if-absent or compare-and-set at the revision read
//!   (a stale expectation `MD_CONFLICT`, nothing of the batch applied), never a put or a delete; a route commit carries
//!   no ack. Invoice is TENANT-scoped: its key `01 20 01 ‖ tenant ‖ 0x1C ‖ invoice_id` names no namespace, so its
//!   scoping key is the key header's tenant, which must be the dispatch chain's tenant, and the value names the same
//!   tenant and `invoice_id`, checked on write and on read. BillingSystem is SYSTEM-scoped (`01 20 00 ‖ 0x1F ‖ kind ‖
//!   key`; kind 1, the invoice number counter of one prefix, OD-BIL-10): the value names its key; the CAS is what makes
//!   two concurrent finalizations gap-free. (XO tenancy ruling of 23 November 2026) The counter is nonetheless bound to
//!   one tenant AT THE GATE: its prefix (the key's `esc` component, read through the key codec) begins with the 16 raw
//!   bytes of the dispatch chain's `tenant_id`, the same bytes an Invoice key's `01 20 01 ‖ tenant_id` header carries,
//!   checked on the key before any insert, compare-and-set or read by key ([`check_key_tenant`]); a prefix naming
//!   another tenant, or shorter than a tenant ID, is refused as a key not owned, the concealed not-found 0x1C's
//!   cross-tenant keys answer, and nothing is written or read. The value names the same tenant (`tenant_id`, field 4,
//!   which its codec checks is the prefix's first 16 bytes), checked against the chain's on write and on read. A
//!   finalization's Invoice CAS and counter CAS are one `records.commit`, one
//!   transaction: both or neither. A tenant-homed route principal acts only in its own tenant (the read's C5 check);
//!   every scope refusal of a route commit is the concealed not-found, as a route read's. The route reads Invoice by key
//!   or as the whole of its tenant's family (an empty prefix, paged by an own-key cursor) and BillingSystem by key only,
//!   (S4.20 P5a c4) but for one range, the tick's and the route's alike: exactly the dispatch namespace's correction
//!   index rows (`2 ‖ esc(tenant ‖ namespace)`, [`nv_stx_metadata::authority::correction_index_prefix`]), paged by an
//!   own index-row cursor.
//!   The chain stays `[Tenant, Namespace]` (the grant is minted for one Active namespace of the tenant).
//! - (S4.20 P3) A ROUTE `records.commit` is audited by storage, not by the provider ([`route_audit`]): it carries the
//!   route's principal and idempotency binding (fields 4 and 9, the agent's inner hop copies them), names exactly one
//!   Invoice write that is a draft's insert or a finalization's compare-and-set bound to that principal and key, and
//!   commits in one transaction with the actor's namespace Idempotency `0x0B` record and the T1 `bil.invoice.drafted`
//!   or `bil.invoice.finalized` event on outbox partition 0, under a route scope naming the actor; a same-key replay
//!   writes nothing and answers the stored invoice ID and `AuditRef`; a commit of no writes is the replay probe. Any
//!   other route commit is refused (concealed): nothing a route writes goes unaudited.
//!
//! Every refusal before the store answers one WARN naming its reason code and the origin, never a key or a value
//! (B6). A refused grant is concealed (`ERR_CONCEALED_NOT_FOUND`).

use std::collections::BTreeSet;
use std::io;

use nv_stx_errors::{ErrorCode, NvStxError, err, md};
use nv_stx_kernel::authority::{DispatchOriginRef, LiveAuthority, LocalService};
use nv_stx_locks::time::{QualifiedNow, ReadTime, TimeQuality, TimeUnavailable};
use nv_stx_metadata::authority::{
    GuardedTxn, MAX_OUTBOX_READ, MAX_SCAN_READ, MdError, MetadataAuthority, MetadataScope,
    OUTBOX_PARTITIONS, OutboxConsumerKey, OutboxPartitionHeadKey, OwnedKeyScope, ScopedRange,
    TxnOptions, owned_key_scope, owned_namespace_lead,
};
use nv_stx_metadata::families::{tuple_id, validate_key};
use nv_stx_metadata::key::{AdminScope, DomainClass, KeyBuf};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::outbox::{OutboxConsumer, OutboxPartitionHead};
use nv_stx_metadata::records::provider_owned::{
    PROVIDER_OWNED_SCHEMA_VERSION, ProviderOwnedBody, ProviderOwnedKey,
};
use nv_stx_metadata::value::{ValueProtection, decode_value};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::provider_records::{
    AckAnswer, CommitAnswer, ConsumerAck, ConsumerNamespaces, ConsumerRead, ConsumerReadAnswer,
    ConsumerReadTime, MAX_COMMIT_BYTES, MAX_COMMIT_WRITES, MAX_NAMESPACES_PAGE, MAX_READ_BYTES,
    MAX_READ_EVENTS, MAX_RECORDS_READ, MAX_RECORDS_READ_BYTES, MIN_READ_BYTES, NamespacePair,
    NamespacesAnswer, OPERATION_CONSUMER_ACK, OPERATION_CONSUMER_NAMESPACES,
    OPERATION_CONSUMER_READ, OPERATION_RECORDS_COMMIT, OPERATION_RECORDS_READ, PartitionPage,
    ReadEvent, RecordRow, RecordsCommit, RecordsRead, RecordsReadAnswer, WriteKind, hex, unhex,
};
use nv_stx_mgmt_api::scc::Origin;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::CommitId;

pub(crate) const OP_CONSUMER_READ: &str = OPERATION_CONSUMER_READ;
pub(crate) const OP_CONSUMER_ACK: &str = OPERATION_CONSUMER_ACK;
pub(crate) const OP_RECORDS_COMMIT: &str = OPERATION_RECORDS_COMMIT;
pub(crate) const OP_CONSUMER_NAMESPACES: &str = OPERATION_CONSUMER_NAMESPACES;
pub(crate) const OP_RECORDS_READ: &str = OPERATION_RECORDS_READ;

// ---- the two static tables: the only provider-specific facts in storage ---------------------------------------------

/// One registered outbox consumer: the provider that owns it and the classes it is pinned to (nv-stx6's (2)a).
#[derive(Debug)]
pub(crate) struct ConsumerRow {
    pub(crate) consumer: &'static str,
    pub(crate) provider: &'static str,
    pub(crate) classes: &'static [EventClass],
}

/// consumer -> (provider, classes). A new row is a reviewed PR.
pub(crate) const CONSUMERS: &[ConsumerRow] = &[ConsumerRow {
    consumer: crate::exec::metering_consumer::CONSUMER,
    provider: super::CP_023,
    classes: &crate::exec::metering_consumer::CLASSES,
}];

/// One provider-owned administrative family: its provider, the write kinds it admits, its registered body and that
/// body's typed decode (nv-stx5's B2, B4).
#[derive(Debug)]
pub(crate) struct FamilyRow {
    pub(crate) family: u8,
    pub(crate) provider: &'static str,
    pub(crate) kinds: &'static [WriteKind],
    pub(crate) schema_id: u16,
    pub(crate) decode: fn(&[u8]) -> Result<(), &'static str>,
    /// (S4.20 P2-2; nv-stx5's Q2: ownership in key and value) The `namespace_id` the decoded body carries, for a family
    /// whose value names it; `None` for one whose value names none (its key alone carries it).
    pub(crate) body_namespace: Option<BodyNamespace>,
    /// (S4.20 P2-5; nv-stx5's Q4 (2)) For a family whose value repeats its whole key: the check that the decoded body
    /// names exactly the key's tuple (the bytes after the family byte); `None` for any other.
    pub(crate) body_key: Option<BodyKey>,
    /// (S4.20 P3 prerequisite) The `tenant_id` the decoded body carries, for a tenant-scope family whose value names its
    /// tenant (its key's header carries it); `None` for any other.
    pub(crate) body_tenant: Option<BodyNamespace>,
    /// (S4.20 P3 prerequisite; XO ruling of 23 November 2026) The one [`Caller`] whose `records.commit` writes the
    /// family: the TICK the intake and closure families, a ROUTE the invoice families. The other never does; (S4.20
    /// P4b2) the one exception is UsageCorrection 0x1B, which a reconciliation accept's ROUTE commit also inserts
    /// (`route_audit` ties those inserts to the stored proposals).
    pub(crate) writers: &'static [Caller],
    /// (S4.20 P3; XO tenancy ruling of 23 November 2026) For a system-scope family whose key is nonetheless one
    /// tenant's: the tenant its whole key names, which must be the dispatch chain's on write and on read by key;
    /// `None` for any other (a tenant- or namespace-scope key's header already carries it).
    pub(crate) key_tenant: Option<KeyTenant>,
}

/// (S4.20 P2-2) A family body's `namespace_id`, after its typed decode.
pub(crate) type BodyNamespace = fn(&[u8]) -> Result<[u8; 16], &'static str>;
/// (S4.20 P3) The tenant a whole key names, through the key codec.
pub(crate) type KeyTenant = fn(&[u8]) -> Result<[u8; 16], &'static str>;
/// (S4.20 P2-5) `Ok` when a body (second) names the key tuple (first).
pub(crate) type BodyKey = fn(&[u8], &[u8]) -> Result<(), &'static str>;

/// The two kinds the intake families admit (nv-stx5's B2): insert-if-absent and compare-and-set.
const INSERT_OR_REPLACE: &[WriteKind] = &[WriteKind::Insert, WriteKind::Replace];
/// (S4.20 P2-5; nv-stx5's Q4 (1)) The one kind an append-only family admits: insert-if-absent (an existing key is
/// `MD_CONFLICT`, never replaced; there is no delete kind).
const INSERT_ONLY: &[WriteKind] = &[WriteKind::Insert];

use nv_stx_billing::records::{
    BILLING_DOCUMENT_SCHEMA_ID, BILLING_SYSTEM_SCHEMA_ID, BillingDocumentKey, GAP_RECORD_SCHEMA_ID,
    INTAKE_CURSOR_SCHEMA_ID, INTERVAL_STATUS_SCHEMA_ID, INTERVAL_USAGE_SCHEMA_ID,
    INVOICE_INPUT_PAGE_SCHEMA_ID, INVOICE_SCHEMA_ID, InvoiceInputPageKey, InvoiceKey,
    LEVEL_CARRY_SCHEMA_ID, USAGE_BATCH_SCHEMA_ID, USAGE_CORRECTION_SCHEMA_ID, UsageCorrectionKey,
};

/// family -> (provider, write kinds, schema_id, typed decode). A new row is a reviewed PR, with its arm in [`put_row`]
/// (written out by hand: storage's product code defines no declarative macro, as
/// `pools::tests::no_write_path_reaches_an_opened_pool` checks).
pub(crate) const FAMILIES: &[FamilyRow] = &[
    FamilyRow {
        family: 0x14,
        provider: super::CP_023,
        kinds: INSERT_OR_REPLACE,
        schema_id: INTAKE_CURSOR_SCHEMA_ID,
        decode: decode_intake_cursor,
        body_namespace: None,
        body_key: None,
        body_tenant: None,
        writers: &[Caller::Tick],
        key_tenant: None,
    },
    FamilyRow {
        family: 0x15,
        provider: super::CP_023,
        kinds: INSERT_OR_REPLACE,
        schema_id: USAGE_BATCH_SCHEMA_ID,
        decode: decode_usage_batch,
        body_namespace: None,
        body_key: None,
        body_tenant: None,
        writers: &[Caller::Tick],
        key_tenant: None,
    },
    FamilyRow {
        family: 0x16,
        provider: super::CP_023,
        kinds: INSERT_OR_REPLACE,
        schema_id: INTERVAL_USAGE_SCHEMA_ID,
        decode: decode_interval_usage,
        body_namespace: None,
        body_key: None,
        body_tenant: None,
        writers: &[Caller::Tick],
        key_tenant: None,
    },
    // (S4.20 P2-2; SEAM-03 owner nv-stx5's Q2) the interval closure rows: insert-if-absent and compare-and-set only, no
    // delete; the value names its key's namespace
    FamilyRow {
        family: 0x17,
        provider: super::CP_023,
        kinds: INSERT_OR_REPLACE,
        schema_id: INTERVAL_STATUS_SCHEMA_ID,
        decode: decode_interval_status,
        body_namespace: Some(interval_status_namespace),
        body_key: None,
        body_tenant: None,
        writers: &[Caller::Tick],
        key_tenant: None,
    },
    FamilyRow {
        family: 0x18,
        provider: super::CP_023,
        kinds: INSERT_OR_REPLACE,
        schema_id: LEVEL_CARRY_SCHEMA_ID,
        decode: decode_level_carry,
        body_namespace: Some(level_carry_namespace),
        body_key: None,
        body_tenant: None,
        writers: &[Caller::Tick],
        key_tenant: None,
    },
    FamilyRow {
        family: 0x1A,
        provider: super::CP_023,
        kinds: INSERT_OR_REPLACE,
        schema_id: GAP_RECORD_SCHEMA_ID,
        decode: decode_gap_record,
        body_namespace: None,
        body_key: None,
        body_tenant: None,
        writers: &[Caller::Tick],
        key_tenant: None,
    },
    // (S4.20 P2-5; SEAM-03 owner nv-stx5's Q4) the ADMINISTRATIVE UsageCorrection (not the namespace-domain 0x1B
    // NodeWindow): INSERT-ONLY (no replace, no delete); the value names its whole key, the namespace included
    FamilyRow {
        family: 0x1B,
        provider: super::CP_023,
        kinds: INSERT_ONLY,
        schema_id: USAGE_CORRECTION_SCHEMA_ID,
        decode: decode_usage_correction,
        body_namespace: Some(usage_correction_namespace),
        body_key: Some(usage_correction_names_key),
        body_tenant: None,
        // (S4.20 P4b2) and a reconciliation accept's ROUTE commit, only as `route_audit` ties it: exactly the stored
        // proposals' rows, one for one, with the accept marker
        writers: &[Caller::Tick, Caller::Route],
        key_tenant: None,
    },
    // (S4.20 P3 prerequisite; XO ruling of 23 November 2026; SEAM-03 co-owner read: nv-stx5) the invoice families,
    // written by CP-023's management ROUTE only. Invoice: TENANT scope (its key `01 20 01 ‖ tenant ‖ 0x1C ‖ invoice_id`
    // names no namespace), insert-if-absent (a draft) and compare-and-set (a finalization), no delete; the value names
    // its key's tenant and invoice_id
    FamilyRow {
        family: 0x1C,
        provider: super::CP_023,
        kinds: INSERT_OR_REPLACE,
        schema_id: INVOICE_SCHEMA_ID,
        decode: decode_invoice,
        body_namespace: None,
        body_key: Some(invoice_names_key),
        body_tenant: Some(invoice_tenant),
        writers: &[Caller::Route],
        key_tenant: None,
    },
    // (S4.20 P4b1) InvoiceInputPage: TENANT scope (its key `01 20 01 ‖ tenant ‖ 0x1D ‖ invoice_id ‖ page:u32`),
    // written by CP-023's management ROUTE only, INSERT-ONLY and only inside a finalization's commit (`route_audit`:
    // pages contiguous from 0, each of the finalized invoice, as many as its FinalizationRecord names, each at most
    // 60 KiB by its codec); the value names its key's tenant, invoice_id and page
    FamilyRow {
        family: 0x1D,
        provider: super::CP_023,
        kinds: INSERT_ONLY,
        schema_id: INVOICE_INPUT_PAGE_SCHEMA_ID,
        decode: decode_invoice_input_page,
        body_namespace: None,
        body_key: Some(invoice_input_page_names_key),
        body_tenant: Some(invoice_input_page_tenant),
        writers: &[Caller::Route],
        key_tenant: None,
    },
    // (S4.20 P4a) BillingDocument: TENANT scope (its key, (S4.20 P4b1) per invoice, `01 20 01 ‖ tenant ‖ 0x1E ‖
    // doc_kind ‖ invoice_id ‖ doc_id`, names no namespace), written by CP-023's management ROUTE only, INSERT-ONLY
    // (append-only credit notes and payment records, SEAM-25 INV-BIL-10; the gate also admits doc_kind 2 and 3 only);
    // the value names its key's tenant, doc_kind, invoice_id and doc_id, and its namespace is checked against the chain
    // by `route_audit`. (S4.20 P5a c3; XO ruling 24 Nov (0x009A tick lend, ≤4)) The TICK writes it too, but only an
    // intake-made reconciliation (doc_kind 4) of the chain's namespace with its ReconcileDelta source
    // (`tick_reconciliation`); its ID is one the agent's relay checked was lent to that tick
    FamilyRow {
        family: 0x1E,
        provider: super::CP_023,
        kinds: INSERT_ONLY,
        schema_id: BILLING_DOCUMENT_SCHEMA_ID,
        decode: decode_billing_document,
        body_namespace: None,
        body_key: Some(billing_document_names_key),
        body_tenant: Some(billing_document_tenant),
        writers: &[Caller::Tick, Caller::Route],
        key_tenant: None,
    },
    // BillingSystem kind 1 (the invoice number counter of one prefix): SYSTEM scope (`01 20 00 ‖ 0x1F ‖ kind ‖ key`),
    // insert-if-absent (the first number) and compare-and-set (the next); the CAS is what keeps two concurrent
    // finalizations gap-free (OD-BIL-10): one commits, the other is MD_CONFLICT and retries. The value names its key.
    // (XO tenancy ruling of 23 November 2026) The prefix begins with its tenant's 16-byte tenant_id, which must be the
    // dispatch chain's (checked on the key before any write or read), and the value names the same tenant. (S4.20 P5a,
    // XO G1/G2) The TICK writes it too, but only the correction sequence counter and index rows of its own namespace,
    // in a commit inserting their corrections (`correction_seq`); a namespaced key naming another namespace is refused
    FamilyRow {
        family: 0x1F,
        provider: super::CP_023,
        kinds: INSERT_OR_REPLACE,
        schema_id: BILLING_SYSTEM_SCHEMA_ID,
        decode: decode_billing_system,
        body_namespace: None,
        body_key: Some(billing_system_names_key),
        body_tenant: Some(billing_system_tenant),
        writers: &[Caller::Tick, Caller::Route],
        key_tenant: Some(billing_system_key_tenant),
    },
];

/// Queues `w` in `t` as the typed record of its [`FAMILIES`] row.
fn put_typed<T: GuardedTxn, const F: u8, const S: u16>(
    t: &mut T,
    w: &CheckedWrite,
) -> Result<(), MdError> {
    t.put_if_revision(
        &ProviderOwnedKey::<F>::new(w.key.clone()),
        &ProviderOwnedBody::<F, S>::new(w.body.clone()),
        w.expected,
    )
}

/// Queues `w` in `t` with its row's typed record; a family with no arm writes nothing.
fn put_row<T: GuardedTxn>(t: &mut T, w: &CheckedWrite) -> Result<(), MdError> {
    match w.family {
        0x14 => put_typed::<T, 0x14, INTAKE_CURSOR_SCHEMA_ID>(t, w),
        0x15 => put_typed::<T, 0x15, USAGE_BATCH_SCHEMA_ID>(t, w),
        0x16 => put_typed::<T, 0x16, INTERVAL_USAGE_SCHEMA_ID>(t, w),
        0x17 => put_typed::<T, 0x17, INTERVAL_STATUS_SCHEMA_ID>(t, w),
        0x18 => put_typed::<T, 0x18, LEVEL_CARRY_SCHEMA_ID>(t, w),
        0x1A => put_typed::<T, 0x1A, GAP_RECORD_SCHEMA_ID>(t, w),
        // SEAM-03 INV-MD-02: (S4.20 P2-5, nv-stx5's Q4 (1)) the row admits insert only (check_write), so this is
        // insert-if-absent: an existing key is MD_CONFLICT and nothing of the commit applies
        0x1B => put_typed::<T, 0x1B, USAGE_CORRECTION_SCHEMA_ID>(t, w),
        // SEAM-03 INV-MD-16: (S4.20 P3 prerequisite) insert-if-absent or compare-and-set at the revision read: a stale
        // expectation is MD_CONFLICT at commit and nothing of the batch applies
        0x1C => put_typed::<T, 0x1C, INVOICE_SCHEMA_ID>(t, w),
        // SEAM-03 INV-MD-02: (S4.20 P4b1) the row admits insert only (check_write) and the gate the same: written once,
        // in a finalization's commit (route_audit), an existing page is MD_CONFLICT and nothing of the commit applies
        0x1D => put_typed::<T, 0x1D, INVOICE_INPUT_PAGE_SCHEMA_ID>(t, w),
        // SEAM-03 INV-MD-02: (S4.20 P4a) the row admits insert only (check_write) and the gate the same: an existing
        // key is MD_CONFLICT and nothing of the commit applies (SEAM-25 INV-BIL-10, append-only)
        0x1E => put_typed::<T, 0x1E, BILLING_DOCUMENT_SCHEMA_ID>(t, w),
        0x1F => put_typed::<T, 0x1F, BILLING_SYSTEM_SCHEMA_ID>(t, w),
        _ => Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build()),
    }
}

fn decode_invoice(b: &[u8]) -> Result<(), &'static str> {
    nv_stx_billing::records::decode_invoice(b)
        .map(|_| ())
        .map_err(|e| e.0)
}
fn invoice_tenant(b: &[u8]) -> Result<[u8; 16], &'static str> {
    let v = nv_stx_billing::records::decode_invoice(b).map_err(|e| e.0)?;
    v.tenant().map_err(|e| e.0)
}
/// (S4.20 P3 prerequisite) An Invoice body names its key's `invoice_id`.
fn invoice_names_key(tuple: &[u8], b: &[u8]) -> Result<(), &'static str> {
    let v = nv_stx_billing::records::decode_invoice(b).map_err(|e| e.0)?;
    if v.key().map_err(|e| e.0)? == InvoiceKey::from_tuple(tuple).map_err(|e| e.0)? {
        Ok(())
    } else {
        Err("the value names another key")
    }
}
fn decode_invoice_input_page(b: &[u8]) -> Result<(), &'static str> {
    nv_stx_billing::records::decode_invoice_input_page(b)
        .map(|_| ())
        .map_err(|e| e.0)
}
fn invoice_input_page_tenant(b: &[u8]) -> Result<[u8; 16], &'static str> {
    let v = nv_stx_billing::records::decode_invoice_input_page(b).map_err(|e| e.0)?;
    v.tenant().map_err(|e| e.0)
}
/// (S4.20 P4b1) An InvoiceInputPage body names its key's `invoice_id ‖ page`.
fn invoice_input_page_names_key(tuple: &[u8], b: &[u8]) -> Result<(), &'static str> {
    let v = nv_stx_billing::records::decode_invoice_input_page(b).map_err(|e| e.0)?;
    if v.key().map_err(|e| e.0)? == InvoiceInputPageKey::from_tuple(tuple).map_err(|e| e.0)? {
        Ok(())
    } else {
        Err("the value names another key")
    }
}
fn decode_billing_document(b: &[u8]) -> Result<(), &'static str> {
    nv_stx_billing::records::decode_billing_document(b)
        .map(|_| ())
        .map_err(|e| e.0)
}
fn billing_document_tenant(b: &[u8]) -> Result<[u8; 16], &'static str> {
    let v = nv_stx_billing::records::decode_billing_document(b).map_err(|e| e.0)?;
    v.tenant().map_err(|e| e.0)
}
/// (S4.20 P4a) A BillingDocument body names its key's `doc_kind ‖ doc_id`; (S4.20 P4b1) and its `invoice_id`: the
/// key's invoice is the body's.
fn billing_document_names_key(tuple: &[u8], b: &[u8]) -> Result<(), &'static str> {
    let v = nv_stx_billing::records::decode_billing_document(b).map_err(|e| e.0)?;
    if v.key().map_err(|e| e.0)? == BillingDocumentKey::from_tuple(tuple).map_err(|e| e.0)? {
        Ok(())
    } else {
        Err("the value names another key")
    }
}
fn decode_billing_system(b: &[u8]) -> Result<(), &'static str> {
    nv_stx_billing::records::decode_billing_system(b)
        .map(|_| ())
        .map_err(|e| e.0)
}
/// (S4.20 P3 prerequisite) A BillingSystem body names its key's `kind ‖ key` (the tuple re-encoded through the key
/// codec, never parsed ad hoc).
fn billing_system_names_key(tuple: &[u8], b: &[u8]) -> Result<(), &'static str> {
    let v = nv_stx_billing::records::decode_billing_system(b).map_err(|e| e.0)?;
    let kind = u8::try_from(v.kind).map_err(|_| "kind above u8")?;
    let mut k = KeyBuf::administrative(AdminScope::System, 0x1F).map_err(|_| "key")?;
    let hl = k.as_bytes().len();
    k.u8(kind).esc(&v.key);
    let whole = k.finish().map_err(|_| "key")?;
    if whole.get(hl..) == Some(tuple) {
        Ok(())
    } else {
        Err("the value names another key")
    }
}
/// (S4.20 P3; XO tenancy ruling of 23 November 2026) A BillingSystem body's tenant (its codec checked that the key
/// prefix begins with it).
fn billing_system_tenant(b: &[u8]) -> Result<[u8; 16], &'static str> {
    let v = nv_stx_billing::records::decode_billing_system(b).map_err(|e| e.0)?;
    v.tenant().map_err(|e| e.0)
}
/// (S4.20 P3; XO tenancy ruling of 23 November 2026) The tenant a whole BillingSystem key names: the key codec reads
/// `kind ‖ key` after the system header (an escaped component, never compared as raw key bytes), and the unescaped
/// prefix's first 16 bytes are its tenant_id. A key of another shape, or a prefix shorter than a tenant ID, names none.
fn billing_system_key_tenant(key: &[u8]) -> Result<[u8; 16], &'static str> {
    let (h, mut r) = nv_stx_metadata::key::read_header(key).map_err(|_| "key")?;
    if h.family != 0x1F {
        return Err("not a BillingSystem key");
    }
    r.byte().map_err(|_| "key")?;
    let prefix = r.esc().map_err(|_| "key")?;
    r.finish().map_err(|_| "key")?;
    nv_stx_billing::records::billing_system_key_tenant(&prefix).map_err(|e| e.0)
}

/// (S4.20 P3; XO tenancy ruling of 23 November 2026) A whole `key` of `family` that names a tenant beyond its header
/// (a [`FamilyRow::key_tenant`] row) names `ns`'s: another tenant's, or none, is refused as a key not owned (concealed
/// for a ROUTE caller), before any write or read.
fn check_key_tenant(family: u8, key: &[u8], ns: &NamespaceScope) -> Result<(), Refusal> {
    let Some(of) = FAMILIES
        .iter()
        .find(|r| r.family == family)
        .and_then(|r| r.key_tenant)
    else {
        return Ok(());
    };
    // SEAM-03 INV-MD-02: (XO tenancy ruling of 23 November 2026) a system-scope counter is bound to the dispatch
    // chain's tenant at the gate: a route acting in tenant A never inserts, compare-and-sets or reads tenant B's
    match of(key) {
        Ok(t) if &t == ns.tenant.as_bytes() => {}
        _ => return Err(Refusal::KeyNotOwned),
    }
    // SEAM-03 INV-MD-02: (S4.20 P5a) a namespaced BillingSystem key (a correction sequence counter or index row) names
    // the dispatch chain's namespace: another namespace's is never written or read
    match billing_system_key_namespace_of(key) {
        Some(n) if &n != ns.namespace.as_bytes() => Err(Refusal::OtherNamespace),
        _ => Ok(()),
    }
}

/// (S4.20 P5a) The namespace a whole BillingSystem `0x1F` key names, for its two namespaced shapes
/// ([`nv_stx_billing::records::billing_system_key_namespace`]); `None` for any other key or family.
pub(crate) fn billing_system_key_namespace_of(key: &[u8]) -> Option<[u8; 16]> {
    let (h, mut r) = nv_stx_metadata::key::read_header(key).ok()?;
    if h.family != 0x1F {
        return None;
    }
    let kind = r.byte().ok()?;
    let prefix = r.esc().ok()?;
    r.finish().ok()?;
    nv_stx_billing::records::billing_system_key_namespace(u32::from(kind), &prefix)
}

/// (S4.20 P3 prerequisite) `body`, of `row`'s family, names `tenant` in its value too, when the family's value names
/// one.
fn check_body_tenant(row: &FamilyRow, body: &[u8], tenant: &[u8; 16]) -> Result<(), Refusal> {
    let Some(of) = row.body_tenant else {
        return Ok(());
    };
    // SEAM-03 INV-MD-05: (S4.20 P3 prerequisite) the value's tenant is its key's; a value naming another is refused on
    // write and never released on read
    match of(body) {
        Ok(t) if &t == tenant => Ok(()),
        Ok(_) => Err(Refusal::Ownership),
        Err(_) => Err(Refusal::Undecodable),
    }
}

/// (S4.20 P3 prerequisite) The administrative header a provider-owned row of `family` sits under in `ns`: the
/// system's for a system-scope family, `ns`'s tenant's for any other; `None` for a family no provider row is scoped.
fn owned_header(family: u8, ns: &NamespaceScope) -> Option<(OwnedKeyScope, Vec<u8>)> {
    let scope = owned_key_scope(family)?;
    let admin = match scope {
        OwnedKeyScope::System => AdminScope::System,
        OwnedKeyScope::Namespace(_) | OwnedKeyScope::Tenant => {
            AdminScope::Tenant(*ns.tenant.as_bytes())
        }
    };
    let header = KeyBuf::administrative(admin, family)
        .ok()?
        .as_bytes()
        .to_vec();
    Some((scope, header))
}

fn decode_usage_correction(b: &[u8]) -> Result<(), &'static str> {
    nv_stx_billing::records::decode_usage_correction(b)
        .map(|_| ())
        .map_err(|e| e.0)
}
fn usage_correction_namespace(b: &[u8]) -> Result<[u8; 16], &'static str> {
    let c = nv_stx_billing::records::decode_usage_correction(b).map_err(|e| e.0)?;
    body_ns(&c.namespace_id)
}
/// (S4.20 P2-5; nv-stx5's Q4 (2)) A UsageCorrection body names its key's namespace, interval and correction ID.
fn usage_correction_names_key(tuple: &[u8], b: &[u8]) -> Result<(), &'static str> {
    let c = nv_stx_billing::records::decode_usage_correction(b).map_err(|e| e.0)?;
    let key = UsageCorrectionKey::from_tuple(tuple).map_err(|e| e.0)?;
    if c.key().map_err(|e| e.0)? == key {
        Ok(())
    } else {
        Err("the value names another key")
    }
}

fn decode_interval_status(b: &[u8]) -> Result<(), &'static str> {
    nv_stx_billing::records::decode_interval_status(b)
        .map(|_| ())
        .map_err(|e| e.0)
}
fn decode_level_carry(b: &[u8]) -> Result<(), &'static str> {
    nv_stx_billing::records::decode_level_carry(b)
        .map(|_| ())
        .map_err(|e| e.0)
}
/// The 16 bytes of a decoded body's `namespace_id` (its codec checked the length and refused zero).
fn body_ns(b: &[u8]) -> Result<[u8; 16], &'static str> {
    <[u8; 16]>::try_from(b).map_err(|_| "namespace_id is not 16 bytes")
}
fn interval_status_namespace(b: &[u8]) -> Result<[u8; 16], &'static str> {
    let s = nv_stx_billing::records::decode_interval_status(b).map_err(|e| e.0)?;
    body_ns(&s.namespace_id)
}
fn level_carry_namespace(b: &[u8]) -> Result<[u8; 16], &'static str> {
    let c = nv_stx_billing::records::decode_level_carry(b).map_err(|e| e.0)?;
    body_ns(&c.namespace_id)
}

/// (S4.20 P2-2; nv-stx5's Q2) `body`, of `row`'s family, names `namespace` in its value too, when the family's value
/// names one.
fn check_body_namespace(row: &FamilyRow, body: &[u8], namespace: &[u8; 16]) -> Result<(), Refusal> {
    let Some(of) = row.body_namespace else {
        return Ok(());
    };
    // SEAM-03 INV-MD-05: (nv-stx5's Q2) the value's namespace is its key's; a value naming another is refused
    match of(body) {
        Ok(n) if &n == namespace => Ok(()),
        Ok(_) => Err(Refusal::Ownership),
        Err(_) => Err(Refusal::Undecodable),
    }
}

/// (S4.20 P2-5; nv-stx5's Q4 (2)) `body`, of `row`'s family, names its key `tuple` (the bytes after the family byte),
/// when the family's value repeats its key.
fn check_body_key(row: &FamilyRow, tuple: &[u8], body: &[u8]) -> Result<(), Refusal> {
    let Some(names) = row.body_key else {
        return Ok(());
    };
    // SEAM-03 INV-MD-05: (nv-stx5's Q4 (2)) the same correction_id, interval and namespace in key and value; a value
    // naming another key is refused on write and never released on read
    names(tuple, body).map_err(|_| Refusal::Ownership)
}

fn decode_intake_cursor(b: &[u8]) -> Result<(), &'static str> {
    nv_stx_billing::records::decode_intake_cursor(b)
        .map(|_| ())
        .map_err(|e| e.0)
}
fn decode_usage_batch(b: &[u8]) -> Result<(), &'static str> {
    nv_stx_billing::records::decode_usage_batch(b)
        .map(|_| ())
        .map_err(|e| e.0)
}
fn decode_interval_usage(b: &[u8]) -> Result<(), &'static str> {
    nv_stx_billing::records::decode_interval_usage(b)
        .map(|_| ())
        .map_err(|e| e.0)
}
fn decode_gap_record(b: &[u8]) -> Result<(), &'static str> {
    nv_stx_billing::records::decode_gap_record(b)
        .map(|_| ())
        .map_err(|e| e.0)
}

/// The administrative families of `provider`'s [`FAMILIES`] rows `caller` writes (its scope's table row): the store's
/// gate admits no write of any other (S4.20 P3 prerequisite: the tick's and the route's sets are disjoint).
fn families_of(provider: &str, caller: Caller) -> Vec<u8> {
    FAMILIES
        .iter()
        .filter(|r| r.provider == provider && r.writers.contains(&caller))
        .map(|r| r.family)
        .collect()
}

// ---- the caller: TICK or ROUTE (P1b-3a) ------------------------------------------------------------------------------

/// (S4.20 P1b-3a; SEAM-03 owner nv-stx5's C1, C5) Who caused a forwarded provider dispatch, from the nested request
/// storage receives. The agent's relays compare the nested request's principal (field 4) and principal state
/// generation (field 14) with the open dispatch's byte for byte, so a provider can name neither: the tick's is the
/// instance's own `ServiceIdentity` principal with no tenant home and no generation (P1b-2b's `tick_principal`), a
/// route's the verified session's user principal at a nonzero generation. The outer operation (`provider.tick` or the
/// route's) is not on the nested request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Caller {
    /// The host's provider tick.
    Tick,
    /// A management route's dispatch.
    Route,
}

/// The dispatch's [`Caller`]; `None` for a request that is neither (no principal, or a mix of the two shapes).
pub(crate) fn caller_of(request: &DispatchRequest) -> Option<Caller> {
    let p = request.principal.as_ref()?;
    let service = p.kind == dispatch::PrincipalKind::ServiceIdentity as i32;
    let unspecified = p.kind == dispatch::PrincipalKind::Unspecified as i32;
    match (service, request.principal_state_generation) {
        (true, 0) if p.home_tenant_id.is_empty() => Some(Caller::Tick),
        (false, g) if g != 0 && !unspecified => Some(Caller::Route),
        _ => None,
    }
}

/// One `records.read` row: the families a (provider, caller) reads (nv-stx5's C1), those of them it reads by key only
/// (the C1 amendment: no prefix, no `after`), and (S4.20 P2-2, nv-stx5's Q3) those it reads by key or by exactly the
/// family's prefix through its `namespace_id` (no shorter or longer prefix, no `after`).
#[derive(Debug)]
pub(crate) struct ReadRow {
    pub(crate) provider: &'static str,
    pub(crate) caller: Caller,
    pub(crate) families: &'static [u8],
    pub(crate) keys_only: &'static [u8],
    pub(crate) exact_prefix: &'static [u8],
    /// (S4.20 P2-5, nv-stx5's Q4 (4)) Families read ONLY as a range under a prefix of exactly this many tuple bytes
    /// (through the namespace and what follows it): no point read, no `after`, no shorter or longer prefix.
    pub(crate) prefix_only: &'static [(u8, usize)],
}

/// (provider, caller) -> families. Every family is a [`FAMILIES`] row of the same provider (its typed decode). A new
/// row is a reviewed PR.
pub(crate) const READS: &[ReadRow] = &[
    // the tick's intake reads its IntakeCursor rows in any shape, and (S4.20 P1b-3b2, nv-stx5's C1 amendment) the
    // IntervalUsage rows its plan names by key (the 0x15 batches are written, never read back). (S4.20 P2-2,
    // nv-stx5's Q3) The closer reads IntervalStatus, LevelCarry and GapRecord in any shape, and an interval's
    // IntervalUsage level series by exactly `interval_start_ms ‖ meter_ordinal ‖ namespace_id`
    // (S4.20 P2-5, nv-stx5's Q4 (4)) and one interval's UsageCorrections by exactly `namespace_id ‖ interval_start_ms`;
    // (S4.20 P5a) and its own namespace's correction sequence counter by key, (c4) and its index rows by key or as
    // exactly their range (the closer's fold; `check_records_read`)
    ReadRow {
        provider: super::CP_023,
        caller: Caller::Tick,
        families: &[0x14, 0x16, 0x17, 0x18, 0x1A, 0x1B, 0x1F],
        keys_only: &[0x1F],
        exact_prefix: &[0x16],
        prefix_only: &[(0x1B, UsageCorrectionKey::PREFIX_LEN)],
    },
    // `tenants.billing.usage.get`: IntervalUsage and GapRecord, and (S4.20 P2-2, nv-stx5's Q3) the window's
    // IntervalStatus rows by key only; (S4.20 P2-5, nv-stx5's Q4 (4)) an interval's UsageCorrections by exactly
    // `namespace_id ‖ interval_start_ms`; (S4.20 P3 prerequisite) the invoice routes' Invoice rows by key or as the
    // whole of the route tenant's family (an empty prefix), and the BillingSystem counter by key only, a key whose
    // prefix begins with the chain tenant's id (XO tenancy ruling of 23 November 2026; `check_key_tenant`); (S4.20 P4a)
    // the credit-note and payment routes' BillingDocument rows by key or as the whole of the route tenant's family,
    // (S4.20 P4b1) or as one invoice's documents of one kind (exactly `doc_kind ‖ invoice_id`), and the invoice get's
    // InvoiceInputPage rows by key only; (S4.20 P4b2) the reconciliation create's LevelCarry rows (its namespace's
    // closing ledger levels) in any shape
    ReadRow {
        provider: super::CP_023,
        caller: Caller::Route,
        families: &[0x16, 0x17, 0x18, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F],
        keys_only: &[0x17, 0x1D, 0x1F],
        exact_prefix: &[],
        prefix_only: &[(0x1B, UsageCorrectionKey::PREFIX_LEN)],
    },
];

/// The row of `provider` as `caller`, if any.
fn read_row(provider: &str, caller: Caller) -> Option<&'static ReadRow> {
    READS
        .iter()
        .find(|r| r.provider == provider && r.caller == caller)
}

/// The families `provider` reads as `caller` (empty: none).
fn read_families(provider: &str, caller: Caller) -> &'static [u8] {
    read_row(provider, caller).map_or(&[], |r| r.families)
}

// ---- the served set --------------------------------------------------------------------------------------------------

/// A served namespace's `(tenant_id, namespace_id)` bytes.
type Pair = ([u8; 16], [u8; 16]);

/// (S4.20 P1b-2a) The namespaces this node serves now in which its start registered `consumer` (SEAM-03 owner nv-stx5's
/// R1 and C2; SEAM-19 owner nv-stx's condition (5)): built once at the product start from the namespaces whose
/// registration succeeded, never changed after. A namespace assigned after the start is served only after a restart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ServedNamespaces {
    consumer: &'static str,
    /// `(tenant_id, namespace_id)` bytes: a `BTreeSet` of byte arrays is in their byte order.
    set: BTreeSet<Pair>,
}

impl ServedNamespaces {
    /// None served (no assignment, or a handler built before any registration).
    pub(crate) fn none(consumer: &'static str) -> Self {
        Self {
            consumer,
            set: BTreeSet::new(),
        }
    }

    /// `consumer` registered in each of `namespaces`.
    pub(crate) fn of(consumer: &'static str, namespaces: &[NamespaceScope]) -> Self {
        Self {
            consumer,
            set: namespaces
                .iter()
                .map(|n| (*n.tenant.as_bytes(), *n.namespace.as_bytes()))
                .collect(),
        }
    }

    /// The consumer the set registered.
    pub(crate) fn consumer(&self) -> &'static str {
        self.consumer
    }

    /// How many namespaces are served.
    pub(crate) fn len(&self) -> usize {
        self.set.len()
    }

    /// Whether `consumer` is served in `ns` on this node now.
    pub(crate) fn serves(&self, consumer: &str, ns: &NamespaceScope) -> bool {
        consumer == self.consumer
            && self
                .set
                .contains(&(*ns.tenant.as_bytes(), *ns.namespace.as_bytes()))
    }

    /// At most `limit` pairs after the exclusive `after`, in byte order, and the next page's cursor when `limit` cut
    /// this one.
    fn page(&self, after: Option<Pair>, limit: usize) -> (Vec<Pair>, Option<Pair>) {
        use std::ops::Bound;
        let from = after.map_or(Bound::Unbounded, Bound::Excluded);
        let mut it = self.set.range((from, Bound::Unbounded)).copied();
        let page: Vec<_> = it.by_ref().take(limit).collect();
        let next = it.next().and(page.last().copied());
        (page, next)
    }
}

// ---- refusals -------------------------------------------------------------------------------------------------------

/// Why a call is refused before the store answers (nv-stx5's B6: the WARN names this, never a key or a value).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The chain, the body or a field breaks its shape.
    Shape,
    /// A count or byte bound is exceeded.
    Bounds,
    /// The consumer is no [`CONSUMERS`] row, or another provider's.
    OtherConsumer,
    /// A class outside the consumer's pin.
    ClassOutsidePin,
    /// The family is no [`FAMILIES`] row, or another provider's.
    FamilyNotOwned,
    /// A `put` write (B2).
    PlainPut,
    /// A `replace` with no `expected_revision`, or an `insert` with one.
    Revision,
    /// A write kind the family's row does not admit.
    KindNotAdmitted,
    /// The key is not the family's, or not under the dispatch's tenant.
    KeyNotOwned,
    /// The key or the ack names another namespace than the dispatch's (B3).
    OtherNamespace,
    /// The value's owner differs from its key's (INV-MD-05).
    Ownership,
    /// The value's `schema_id` or `schema_version` is not the family's registered body (B4).
    Schema,
    /// The value or its body does not decode.
    Undecodable,
    /// The ack's partition has no row of the consumer in this namespace.
    AckUnregistered,
    /// The ack is below the stored `acked_order` (A2).
    AckBackward,
    /// The ack is past the partition's last committed order (A2).
    AckBeyond,
    /// The kernel refused the grant (concealed, B1).
    Grant,
    /// (P1b-2a C1) This node does not serve the namespace now, or did not register the consumer there (concealed).
    NotServed,
    /// (P1b-2a C1) The read met no row of the consumer (key and value naming it) in the namespace (concealed).
    NotRegistered,
    /// (P1b-3a) The dispatch's caller is not one the operation admits (concealed, as a wrong origin).
    Caller,
    /// (P1b-3a C5) A tenant-homed route caller named another tenant's namespace (concealed).
    OtherTenant,
    /// (P1b-3b2, the C1 amendment) A prefix or a cursor on a family the caller reads by key only.
    KeysOnly,
    /// (S4.20 P2-2, nv-stx5's Q3) A prefix other than exactly the family's prefix through its `namespace_id`, or a
    /// cursor, on a family the caller reads by that prefix only.
    PrefixNotExact,
    /// (S4.20 P3) A ROUTE commit storage cannot audit: no principal or idempotency binding, not exactly one Invoice
    /// write, or a transition other than a draft's insert or a finalization bound to this dispatch
    /// ([`route_audit::check_route_commit`]). (S4.20 P4a) Also a transition the outer route operation does not make.
    Unaudited,
    /// (S4.20 P4a, P3's storage MED) A ROUTE commit whose transition the stored rows it read in its own transaction
    /// do not admit: a write over a Finalized invoice, a finalization of a row not Draft, a counter not moving by one,
    /// or a document against an invoice that is not this namespace's Finalized one ([`route_audit`]).
    StoredState,
    /// (S4.20 P5a, XO G1/G2) A commit whose UsageCorrection `0x1B` inserts, correction sequence move and index rows
    /// disagree, an index row that does not match its correction, a sequence moved from another value than the stored
    /// one, or a carry whose `corrections_seq` goes backwards or past the sequence ([`correction_seq`]).
    CorrectionSequence,
    /// (S4.20 P5a c3) A tick commit's BillingDocument `0x1E` write that is not an intake-made reconciliation: another
    /// doc_kind, no ReconcileDelta source, or a body whose proposals are not its source's drift ([`tick_reconciliation`]).
    TickReconciliation,
}

impl Refusal {
    /// The reason code the WARN names.
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::Shape => "shape",
            Self::Bounds => "bounds",
            Self::OtherConsumer => "consumer_not_owned",
            Self::ClassOutsidePin => "class_outside_pin",
            Self::FamilyNotOwned => "family_not_owned",
            Self::PlainPut => "plain_put",
            Self::Revision => "revision",
            Self::KindNotAdmitted => "kind_not_admitted",
            Self::KeyNotOwned => "key_not_owned",
            Self::OtherNamespace => "other_namespace",
            Self::Ownership => "value_owner_differs",
            Self::Schema => "schema_id",
            Self::Undecodable => "undecodable",
            Self::AckUnregistered => "ack_unregistered",
            Self::AckBackward => "ack_backward",
            Self::AckBeyond => "ack_beyond_last_order",
            Self::Grant => "grant_refused",
            Self::NotServed => "namespace_not_served",
            Self::NotRegistered => "consumer_not_registered",
            Self::Caller => "caller_not_admitted",
            Self::OtherTenant => "other_tenant",
            Self::KeysOnly => "keys_only_family",
            Self::PrefixNotExact => "prefix_not_exact",
            Self::Unaudited => "route_commit_unaudited",
            Self::StoredState => "route_stored_state",
            Self::CorrectionSequence => "correction_sequence",
            Self::TickReconciliation => "tick_reconciliation",
        }
    }

    /// The code answered.
    pub(crate) const fn code(self) -> ErrorCode {
        match self {
            Self::Shape | Self::Revision => err::ERR_MALFORMED_MESSAGE,
            Self::Bounds => err::ERR_LIMIT_EXCEEDED,
            Self::Ownership => md::MD_OWNERSHIP_MISMATCH,
            Self::Schema | Self::Undecodable => md::MD_VALUE_MALFORMED,
            Self::AckBackward => md::MD_CONFLICT,
            // SEAM-03 INV-MD-02: (nv-stx5's C1) not served and not registered answer alike, concealed
            Self::Grant
            | Self::NotServed
            | Self::NotRegistered
            | Self::AckUnregistered
            | Self::Caller
            | Self::OtherTenant => err::ERR_CONCEALED_NOT_FOUND,
            Self::OtherConsumer
            | Self::ClassOutsidePin
            | Self::FamilyNotOwned
            | Self::PlainPut
            | Self::KindNotAdmitted
            | Self::KeyNotOwned
            | Self::OtherNamespace
            | Self::AckBeyond
            | Self::KeysOnly
            | Self::PrefixNotExact
            | Self::Unaudited
            | Self::StoredState
            | Self::CorrectionSequence
            | Self::TickReconciliation => md::MD_SCOPE_VIOLATION,
        }
    }
}

/// A call's failure: refused before or by the checks, or the store's own error.
#[derive(Debug)]
pub(crate) enum Failure {
    Refused(Refusal),
    Store(MdError),
}

impl From<Refusal> for Failure {
    fn from(r: Refusal) -> Self {
        Self::Refused(r)
    }
}

impl From<MdError> for Failure {
    fn from(e: MdError) -> Self {
        Self::Store(e)
    }
}

// ---- the checks ahead of any grant ----------------------------------------------------------------------------------

/// The origin's provider name, when the origin is a provider under `0x0101`.
fn provider_of(origin: &Origin) -> Option<&str> {
    match origin {
        Origin::Provider { code, provider, .. }
            if *code == nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH =>
        {
            Some(provider.as_str())
        }
        _ => None,
    }
}

/// `consumer`'s row, when it is `provider`'s.
fn consumer_of(provider: &str, consumer: &str) -> Result<&'static ConsumerRow, Refusal> {
    CONSUMERS
        .iter()
        .find(|r| r.consumer == consumer && r.provider == provider)
        .ok_or(Refusal::OtherConsumer)
}

/// A checked read: the consumer row and the classes served.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CheckedRead {
    pub(crate) consumer: &'static str,
    pub(crate) classes: Vec<EventClass>,
    pub(crate) limit: u32,
    pub(crate) max_bytes: u64,
    pub(crate) start: u16,
}

/// `outbox.consumer_read`'s checks (module docs).
pub(crate) fn check_read(provider: &str, body: &[u8]) -> Result<CheckedRead, Refusal> {
    let r: ConsumerRead = serde_json::from_slice(body).map_err(|_| Refusal::Shape)?;
    let row = consumer_of(provider, &r.consumer)?;
    if !(1..=MAX_READ_EVENTS).contains(&r.limit)
        || !(MIN_READ_BYTES..=MAX_READ_BYTES).contains(&r.max_bytes)
        || r.start_partition >= OUTBOX_PARTITIONS
    {
        return Err(Refusal::Bounds);
    }
    let mut classes = Vec::with_capacity(r.classes.len());
    for c in &r.classes {
        let c = EventClass::parse(c).ok_or(Refusal::Shape)?;
        // SEAM-16 INV-EXT-14: (nv-stx6's (2)a) the request's classes are a subset of the consumer's pin
        if !row.classes.contains(&c) {
            return Err(Refusal::ClassOutsidePin);
        }
        if !classes.contains(&c) {
            classes.push(c);
        }
    }
    if classes.is_empty() {
        classes = row.classes.to_vec();
    }
    Ok(CheckedRead {
        consumer: row.consumer,
        classes,
        limit: r.limit,
        max_bytes: r.max_bytes,
        start: r.start_partition,
    })
}

/// One checked write: the key, the decoded body, and the compare-and-set expectation (`None`: absent).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CheckedWrite {
    pub(crate) family: u8,
    pub(crate) key: Vec<u8>,
    pub(crate) body: Vec<u8>,
    pub(crate) expected: Option<u64>,
}

/// One checked ack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CheckedAck {
    pub(crate) consumer: &'static str,
    pub(crate) partition: u16,
    pub(crate) order: u64,
}

/// A checked commit: its writes, its ack and the consumer its scope names.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CheckedCommit {
    pub(crate) writes: Vec<CheckedWrite>,
    pub(crate) ack: Option<CheckedAck>,
    pub(crate) consumer: &'static str,
    /// (S4.20 P5a) The dispatch chain's namespace the writes were checked against (the correction sequence's, judged
    /// again inside the transaction: [`correction_seq::check_stored`]).
    pub(crate) ns: NamespaceScope,
}

/// An ack's checks: the consumer is `provider`'s, the partition exists and a named namespace is `ns`'s.
fn check_ack(provider: &str, ns: &NamespaceScope, a: &ConsumerAck) -> Result<CheckedAck, Refusal> {
    let row = consumer_of(provider, &a.consumer)?;
    if a.partition >= OUTBOX_PARTITIONS {
        return Err(Refusal::Shape);
    }
    // SEAM-03 INV-MD-02: (nv-stx5's A3) the namespace is the dispatch's; a named one must be that one
    if let Some(n) = &a.namespace_id
        && unhex(n).as_deref() != Some(ns.namespace.as_bytes().as_slice())
    {
        return Err(Refusal::OtherNamespace);
    }
    Ok(CheckedAck {
        consumer: row.consumer,
        partition: a.partition,
        order: a.order,
    })
}

/// One write's checks (module docs).
fn check_write(
    provider: &str,
    caller: Caller,
    ns: &NamespaceScope,
    w: &nv_stx_mgmt_api::provider_records::RecordWrite,
) -> Result<CheckedWrite, Refusal> {
    // SEAM-03 INV-MD-02: (nv-stx5's B2) the family is a row of the origin provider's, or nothing is written; (S4.20 P3
    // prerequisite) and a row the caller writes: the tick never an invoice family, a route only those
    let row = FAMILIES
        .iter()
        .find(|r| r.family == w.family && r.provider == provider && r.writers.contains(&caller))
        .ok_or(Refusal::FamilyNotOwned)?;
    let expected = match (w.kind, w.expected_revision) {
        (WriteKind::Put, _) => return Err(Refusal::PlainPut),
        (WriteKind::Insert, None) => None,
        (WriteKind::Replace, Some(r)) => Some(r),
        _ => return Err(Refusal::Revision),
    };
    if !row.kinds.contains(&w.kind) {
        return Err(Refusal::KindNotAdmitted);
    }
    let key = unhex(&w.key).ok_or(Refusal::Shape)?;
    let value = unhex(&w.value).ok_or(Refusal::Shape)?;
    // SEAM-03 INV-MD-06: the key is parsed against the registry, under the dispatch's tenant (S4.20 P3 prerequisite:
    // or the system header, for a system-scope family), as the row's family
    let (h, _) = validate_key(&key).map_err(|_| Refusal::KeyNotOwned)?;
    let (scope, header) = owned_header(w.family, ns).ok_or(Refusal::KeyNotOwned)?;
    if h.domain != DomainClass::Administrative || h.family != w.family || !key.starts_with(&header)
    {
        return Err(Refusal::KeyNotOwned);
    }
    // SEAM-03 INV-MD-02: (XO tenancy ruling of 23 November 2026) a system-scope key bound to a tenant names the
    // dispatch chain's (BillingSystem's prefix), on insert and compare-and-set alike, before the value is looked at
    check_key_tenant(w.family, &key, ns)?;
    // SEAM-03 INV-MD-02: (nv-stx5's B3) one commit, one namespace: the dispatch's (a family whose key names one)
    if matches!(scope, OwnedKeyScope::Namespace(_))
        && tuple_id(&key, "namespace_id").ok() != Some(Some(*ns.namespace.as_bytes()))
    {
        return Err(Refusal::OtherNamespace);
    }
    // SEAM-03 INV-MD-05: (nv-stx6's (3)a) the value's owner is its key's: the tenant, no namespace
    let v = decode_value(&h, &value, &[]).map_err(|e| match e {
        nv_stx_metadata::error::MdCodecError::OwnershipMismatch => Refusal::Ownership,
        nv_stx_metadata::error::MdCodecError::ValueMalformed(why) if why.starts_with("owner") => {
            Refusal::Ownership
        }
        _ => Refusal::Undecodable,
    })?;
    // SEAM-03 INV-MD-38: (nv-stx5's B4) exactly the family's registered body, plain, with nothing the store would not
    // write itself
    if v.header.schema_id != row.schema_id
        || v.header.schema_version != PROVIDER_OWNED_SCHEMA_VERSION
    {
        return Err(Refusal::Schema);
    }
    if v.header.protection != ValueProtection::None
        || v.header.flags != 0
        || !v.header.required_caps.is_empty()
        || !v.header.ext.is_empty()
    {
        return Err(Refusal::Undecodable);
    }
    // SEAM-03 INV-MD-38: (nv-stx6's (3)a) the typed codec decodes the body; raw or undecodable bytes are refused
    (row.decode)(&v.body).map_err(|_| Refusal::Undecodable)?;
    // SEAM-03 INV-MD-05: (S4.20 P2-2, nv-stx5's Q2) a family whose value names its namespace names the key's, the
    // dispatch's (checked above): ownership in key and value
    check_body_namespace(row, &v.body, ns.namespace.as_bytes())?;
    // SEAM-03 INV-MD-05: (S4.20 P3 prerequisite) a family whose value names its tenant names the key's, the dispatch's
    check_body_tenant(row, &v.body, ns.tenant.as_bytes())?;
    if row.body_key.is_some() {
        check_body_key(
            row,
            key.get(header.len()..).ok_or(Refusal::KeyNotOwned)?,
            &v.body,
        )?;
    }
    Ok(CheckedWrite {
        family: w.family,
        key,
        body: v.body,
        expected,
    })
}

/// `records.commit`'s checks (module docs), every one before any grant.
pub(crate) fn check_commit(
    provider: &str,
    caller: Caller,
    ns: &NamespaceScope,
    body: &[u8],
) -> Result<CheckedCommit, Refusal> {
    let c: RecordsCommit = serde_json::from_slice(body).map_err(|_| Refusal::Shape)?;
    // (S4.20 P3) a ROUTE commit of no writes is the finalize replay probe ([`route_audit`]): it writes nothing
    if c.writes.is_empty() && c.ack.is_none() && caller != Caller::Route {
        return Err(Refusal::Shape);
    }
    // SEAM-16 INV-EXT-15: (S4.20 P3 prerequisite) a ROUTE commit writes its invoice rows only: it moves no outbox
    // cursor, which stays the tick's
    if caller == Caller::Route && c.ack.is_some() {
        return Err(Refusal::Caller);
    }
    // SEAM-03 INV-MD-08: (nv-stx6's (3)b) at most 256 writes and 4 MiB of keys and values per call
    let bytes = c.writes.iter().fold(0usize, |n, w| {
        n.saturating_add(w.key.len().div_ceil(2))
            .saturating_add(w.value.len().div_ceil(2))
    });
    if c.writes.len() > MAX_COMMIT_WRITES || bytes > MAX_COMMIT_BYTES {
        return Err(Refusal::Bounds);
    }
    let writes = c
        .writes
        .iter()
        .map(|w| check_write(provider, caller, ns, w))
        .collect::<Result<Vec<_>, _>>()?;
    // SEAM-25 INV-BIL-32: (S4.20 P5a, XO G1/G2) the commit's UsageCorrection inserts, its correction sequence move and
    // its index rows agree, before any grant; the move's base is judged again in the transaction
    correction_seq::check_shape(caller, ns, &writes)?;
    // SEAM-25 INV-BIL-12: (S4.20 P5a c3) a tick commit's 0x1E writes are intake-made reconciliations of this namespace
    if caller == Caller::Tick {
        tick_reconciliation::check(ns, &writes)?;
    }
    let ack = c
        .ack
        .as_ref()
        .map(|a| check_ack(provider, ns, a))
        .transpose()?;
    // the scope names the ack's consumer, else the provider's own (a provider with none writes nothing)
    let consumer = match &ack {
        Some(a) => a.consumer,
        None => {
            CONSUMERS
                .iter()
                .find(|r| r.provider == provider)
                .ok_or(Refusal::OtherConsumer)?
                .consumer
        }
    };
    Ok(CheckedCommit {
        writes,
        ack,
        consumer,
        ns: *ns,
    })
}

/// `outbox.consumer_ack`'s checks: a commit of no writes and this one ack.
pub(crate) fn check_ack_only(
    provider: &str,
    ns: &NamespaceScope,
    body: &[u8],
) -> Result<CheckedCommit, Refusal> {
    let a: ConsumerAck = serde_json::from_slice(body).map_err(|_| Refusal::Shape)?;
    let ack = check_ack(provider, ns, &a)?;
    Ok(CheckedCommit {
        writes: Vec::new(),
        consumer: ack.consumer,
        ack: Some(ack),
        ns: *ns,
    })
}

// ---- the store work -------------------------------------------------------------------------------------------------

/// What one event costs of a read's `max_bytes`: its hex payload and ID and a fixed allowance for the rest.
fn event_cost(e: &nv_stx_metadata::records::outbox::OutboxEvent) -> u64 {
    let raw = u64::try_from(e.data.len().saturating_add(e.id.len())).unwrap_or(u64::MAX);
    raw.saturating_mul(2).saturating_add(256)
}

/// The read under `scope` (`OutboxScan`, the consumer's namespace): module docs.
///
/// # Errors
/// [`Refusal::NotRegistered`] when the read met no row of the consumer (C1), or a row whose value names another
/// consumer; the store's.
pub(crate) async fn read_pages<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    r: &CheckedRead,
    read_time: Option<ConsumerReadTime>,
) -> Result<ConsumerReadAnswer, Failure> {
    // (S4.20 P2-2) `read_time` was sampled by the caller before this transaction, the read's snapshot, opens
    let mut t = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let read = read_in(&mut t, r).await;
    // read only: nothing to commit
    let _ = t.rollback().await;
    read.map(|a| ConsumerReadAnswer { read_time, ..a })
}

/// (S4.20 P2-2; SEAM-06 owner nv-stx8's Q5 (a), (e); SEAM-16 owner nv-stx6's Q7 (1)-(3); SEAM-03 owner nv-stx5's Q1)
/// A consumer read's `read_time` from storage's own `TrustedTime::now()` sample `now` and the node's development flag:
/// present for `Qualified`, and for the development test clock only while `development`; absent for unqualified or
/// unavailable time, never the wall clock. It carries the time only: no snapshot handle, MD revision or lease.
pub(crate) fn read_time_of(
    now: Result<(QualifiedNow, TimeQuality), TimeUnavailable>,
    development: bool,
) -> Option<ConsumerReadTime> {
    let (q, quality) = now.ok()?;
    let rt = ReadTime::sampled(q, quality, development)?;
    // SEAM-06 INV-LK-51: the DM-CBE QualifiedNow, the TimeQuality code and the flag, as ReadTime encodes them
    let (bytes, quality, development) = rt.to_wire();
    Some(ConsumerReadTime {
        qualified_now: hex(&bytes),
        quality,
        development,
    })
}

/// The class `consumer` holds the retention trim for (`exec::metering_consumer::HELD`), when this read serves it that
/// one class only (`served`, the row's registration narrowed by the request); `None` for every other consumer, and for
/// a held one served any other class, so only a read the trim's class hold covers takes [`held_resume`].
fn held_class(consumer: &str, served: &[EventClass]) -> Option<EventClass> {
    let (_, class) = crate::exec::metering_consumer::HELD
        .iter()
        .find(|(id, _)| *id == consumer)?;
    (!served.is_empty() && served.iter().all(|c| c == class)).then_some(*class)
}

/// A class-held consumer's read past a trimmed prefix (`MD_FEED_GAP`, S4.20 review H1): the partition's retained run
/// from its first event past `acked` (CP-019's `outbox_from`, `from = acked + 1`, the same partition range under the
/// same scope), answered as an ordinary page with no `feed_gap`.
///
/// SEAM-25 INV-BIL-04 SEAM-03 INV-MD-31: no evidence is missing from the skipped orders. Object-io `trim_outbox`, the
/// only deleter of OutboxEvent `0x70` rows, takes this consumer in its class-held set (storage `exec::reclaim`'s
/// `trim`, every build) and stops at the first event of the held class past the consumer's cursor (no row: cursor 0),
/// so every event it deleted past `acked` was of another class: events this read would have passed over unserved
/// anyway. Answering `feed_gap` instead would leave the cursor, the ack and the trim's hold where they are, and the
/// outbox would grow without bound. One WARN per skip names the consumer, the partition and the skipped orders.
async fn held_resume<T: GuardedTxn>(
    t: &mut T,
    consumer: &str,
    partition: u16,
    acked: u64,
    limit: u32,
) -> Result<
    Vec<(
        nv_stx_metadata::authority::OutboxEventKey,
        nv_stx_metadata::records::outbox::OutboxEvent,
    )>,
    Failure,
> {
    let from = acked.saturating_add(1);
    let run = t.outbox_from(partition, from, limit).await?;
    if let Some((k, _)) = run.first() {
        tracing::warn!(
            consumer,
            partition,
            skipped_from = from,
            skipped_through = k.commit_order.saturating_sub(1),
            first_retained = k.commit_order,
            "provider consumer read: a class-held consumer resumes at the first retained event past a trimmed prefix \
             of other classes"
        );
    }
    Ok(run)
}

async fn read_in<T: GuardedTxn>(t: &mut T, r: &CheckedRead) -> Result<ConsumerReadAnswer, Failure> {
    let (mut events_left, mut bytes_left) = (r.limit, r.max_bytes);
    let mut partitions = Vec::new();
    let mut next_partition = None;
    // SEAM-03 INV-MD-02: (nv-stx5's C1) whether the read met a row of the consumer at all
    let mut registered = false;
    for partition in r.start..OUTBOX_PARTITIONS {
        if events_left == 0 {
            next_partition = Some(partition);
            break;
        }
        let ck = OutboxConsumerKey {
            consumer_id: r.consumer.into(),
            partition,
        };
        let Some(row) = t.get::<OutboxConsumer>(&ck).await? else {
            // no registration in this partition: nothing to read there
            continue;
        };
        // SEAM-03 INV-MD-05: (C1) the row's key and value both name the consumer
        if row.record.consumer_id != r.consumer {
            return Err(Refusal::NotRegistered.into());
        }
        registered = true;
        let acked = row.record.acked_order;
        let served = nv_stx_metadata::authority::consumer_read_classes(
            &row.record.class_filter,
            &r.classes,
        )?;
        let limit = events_left.min(MAX_OUTBOX_READ);
        let run = match t.outbox_after(partition, acked, limit).await {
            Ok(run) => run,
            Err(e) if e.code() == md::MD_FEED_GAP && held_class(r.consumer, &served).is_some() => {
                held_resume(t, r.consumer, partition, acked, limit).await?
            }
            Err(e) if e.code() == md::MD_FEED_GAP => {
                tracing::warn!(
                    partition,
                    "provider consumer read: a feed gap in a partition"
                );
                partitions.push(PartitionPage {
                    partition,
                    acked_order: acked,
                    through: acked,
                    more: true,
                    feed_gap: true,
                    events: Vec::new(),
                });
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let page = nv_stx_metadata::authority::OutboxConsumerPage {
            acked,
            page: nv_stx_metadata::authority::outbox_classes_page(run, acked, limit, &served),
        };
        let (mut through, mut more) = (page.page.through, page.page.more);
        let mut events = Vec::with_capacity(page.page.events.len());
        let mut last = page.acked;
        for (k, e) in page.page.events {
            let cost = event_cost(&e);
            if cost > bytes_left || events_left == 0 {
                // stopped by a bound: the page covers up to the last event answered
                through = last;
                more = true;
                break;
            }
            bytes_left = bytes_left.saturating_sub(cost);
            events_left = events_left.saturating_sub(1);
            last = k.commit_order;
            events.push(ReadEvent {
                commit_order: k.commit_order,
                event_id: hex(&e.id),
                // the SEAM-03 §3.6.6 class name (`ReadEvent::class`), the request's `classes` vocabulary and the one
                // CP-023's intake checks; the stored `type` is `nvstx.<class>.v1`, and a type outside it stays as stored
                class: nv_stx_metadata::records::outbox::class_of(&e.r#type)
                    .map_or_else(|| e.r#type.clone(), |c| c.as_str().to_owned()),
                time_ns: e.time_ns,
                data: hex(&e.data),
            });
        }
        partitions.push(PartitionPage {
            partition,
            acked_order: page.acked,
            through,
            more,
            feed_gap: false,
            events,
        });
        if more {
            next_partition = Some(partition);
            break;
        }
    }
    if !registered && next_partition.is_none() {
        return Err(Refusal::NotRegistered.into());
    }
    Ok(ConsumerReadAnswer {
        partitions,
        next_partition,
        // set by `read_pages` from the sample taken before this transaction began
        read_time: None,
    })
}

/// The ack in `t` (A2): `None` when the stored order already equals `a.order` (a no-op), else the order written.
async fn ack_in<T: GuardedTxn>(
    t: &mut T,
    a: &CheckedAck,
    now_ns: i64,
) -> Result<(u64, bool), Failure> {
    let ck = OutboxConsumerKey {
        consumer_id: a.consumer.into(),
        partition: a.partition,
    };
    // SEAM-03 INV-MD-02: (nv-stx5's A3) the partition is this scope's namespace's: its row must exist there
    let Some(row) = t.get_for_update::<OutboxConsumer>(&ck).await? else {
        return Err(Refusal::AckUnregistered.into());
    };
    if row.record.consumer_id != a.consumer {
        return Err(Refusal::AckUnregistered.into());
    }
    // SEAM-03 INV-MD-30: (nv-stx5's A2) the partition's last committed order, read in this transaction
    let head = t
        .get::<OutboxPartitionHead>(&OutboxPartitionHeadKey {
            partition: a.partition,
        })
        .await?;
    let last = head.map_or(0, |h| h.record.next_order.saturating_sub(1));
    let acked = row.record.acked_order;
    if a.order < acked {
        return Err(Refusal::AckBackward.into());
    }
    if a.order > last {
        return Err(Refusal::AckBeyond.into());
    }
    if a.order == acked {
        return Ok((acked, false));
    }
    t.put_if_revision(
        &ck,
        &OutboxConsumer {
            acked_order: a.order,
            // the byte count of the event at the new order is not read here: unknown, as the record allows
            bytes_acked: None,
            updated_ns: now_ns,
            ..row.record
        },
        Some(row.revision),
    )?;
    Ok((a.order, true))
}

/// The commit under `scope` (`ProviderOwnedRecords`): every write, then the ack, in one transaction; all or nothing.
///
/// # Errors
/// An ack refusal ([`Failure::Refused`]), or the store's ([`Failure::Store`]), the transaction rolled back.
pub(crate) async fn commit_records<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    c: &CheckedCommit,
    now_ns: i64,
) -> Result<CommitAnswer, Failure> {
    let mut t = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let queued = async {
        // SEAM-25 INV-BIL-32: (S4.20 P5a, XO G1/G2) the sequence moves from its stored value by exactly the commit's
        // corrections, and no carry's fold goes backwards, read in this same transaction
        correction_seq::check_stored(&mut t, &c.writes, &c.ns).await?;
        for w in &c.writes {
            put_row(&mut t, w)?;
        }
        match &c.ack {
            Some(a) => ack_in(&mut t, a, now_ns).await.map(Some),
            None => Ok(None),
        }
    }
    .await;
    let acked = match queued {
        Ok(a) => a,
        Err(e) => {
            let _ = t.rollback().await;
            return Err(e);
        }
    };
    let moved = acked.is_some_and(|(_, m)| m);
    if c.writes.is_empty() && !moved {
        // an equal-order ack alone writes nothing: no commit
        let _ = t.rollback().await;
    } else {
        t.commit(None).await?;
    }
    Ok(CommitAnswer {
        written: u32::try_from(c.writes.len().saturating_add(usize::from(moved)))
            .unwrap_or(u32::MAX),
        acked_order: acked.map(|(o, _)| o),
        audit_ref: None,
        replayed_resource: None,
    })
}

// ---- the dispatch arms ----------------------------------------------------------------------------------------------

/// What the three arms need beside the request.
pub(crate) trait ProviderOpsDeps {
    type Authority: MetadataAuthority;
    type Live: LiveAuthority;
    /// The metadata store.
    fn authority(&self) -> &Self::Authority;
    /// This storage instance.
    fn local(&self) -> &LocalService;
    /// The live view a grant for `scope` is minted under.
    ///
    /// # Errors
    /// `ERR_DEPENDENCY_UNAVAILABLE` when the view cannot be read.
    fn live(&self, scope: NamespaceScope) -> Result<Self::Live, ErrorCode>;
    /// A fresh CommitId, the commit's reconcile identity.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the entropy source fails.
    fn commit_id(&self) -> Result<CommitId, ErrorCode>;
    /// Runs `f` to completion on the process's runtime.
    fn block_on<F: core::future::Future>(&self, f: F) -> F::Output;
    /// (S4.20 P1b-2a) The namespaces this node serves now with the consumer registered at its start.
    fn served(&self) -> &ServedNamespaces;
    /// (S4.20 P2-2) Storage's own `TrustedTime::now()` at this instant, with the reading's quality (SEAM-06 owner
    /// nv-stx8's Q5 (e): never another source).
    ///
    /// # Errors
    /// [`TimeUnavailable`] in every state but `Qualified`.
    fn trusted_now(&self) -> Result<(QualifiedNow, TimeQuality), TimeUnavailable>;
    /// (S4.20 P2-2) Whether the node's development epoch is active (the test clock's read time needs it).
    fn development(&self) -> bool;
    /// (S4.20 P3) This process's audit `boot_epoch` (the S1 spool's boot, at least 1): a ROUTE commit's T1 event names
    /// it; `None` writes nothing (a live audit source names its real boot).
    fn boot_epoch(&self) -> Option<u32>;
}

fn problem(code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    dispatch::problem_response(code, id)
        .or_else(|| dispatch::problem_response(err::ERR_INTERNAL, id))
        .unwrap_or(DispatchResponse {
            status: 500,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        })
}

/// One WARN per refused call, naming the reason code and the origin, never a key or a value (B6).
fn refuse(op: &str, provider: &str, r: Refusal, id: &[u8; 16]) -> DispatchResponse {
    tracing::warn!(
        operation = op,
        provider,
        reason = r.reason(),
        code = %r.code(),
        "provider records: refused"
    );
    problem(r.code(), id)
}

fn ok_json<T: serde::Serialize>(v: &T, id: &[u8; 16]) -> DispatchResponse {
    match serde_json::to_vec(v) {
        Ok(body) => DispatchResponse {
            status: 200,
            body,
            etag_revision: None,
            audit_ref: Vec::new(),
        },
        Err(_) => problem(err::ERR_INTERNAL, id),
    }
}

/// The origin as the kernel's mint takes it.
fn origin_ref(origin: &Origin) -> DispatchOriginRef<'_> {
    match origin {
        Origin::Host => DispatchOriginRef::Host,
        Origin::Provider { code, provider, .. } => DispatchOriginRef::Provider {
            code: *code,
            provider,
        },
    }
}

/// The checks every arm shares: a provider origin and a `[Tenant, Namespace]` chain.
fn target<'o>(
    origin: &'o Origin,
    request: &DispatchRequest,
) -> Result<(&'o str, NamespaceScope), Refusal> {
    let provider = provider_of(origin).ok_or(Refusal::Grant)?;
    let ns = super::chain_scope(&request.target_chain).ok_or(Refusal::Shape)?;
    Ok((provider, ns))
}

/// (P1b-3a, the lead's addendum) [`target`] for an operation of the tick only: any other caller is refused as a
/// wrong origin is (concealed).
// SEAM-16 INV-EXT-15: the intake's reads, acks and commits are the provider tick's, never a route caller's
fn tick_only(request: &DispatchRequest) -> Result<(), Refusal> {
    if caller_of(request) == Some(Caller::Tick) {
        Ok(())
    } else {
        Err(Refusal::Caller)
    }
}

fn tick_target<'o>(
    origin: &'o Origin,
    request: &DispatchRequest,
) -> Result<(&'o str, NamespaceScope), Refusal> {
    let t = target(origin, request)?;
    tick_only(request)?;
    Ok(t)
}

/// (C5; S4.20 P3 prerequisite, shared by `records.read` and `records.commit`) A tenant-homed ROUTE caller acts in its
/// own tenant's namespaces only; the kernel's live view then re-checks the namespace is the chain's tenant's and Active.
fn route_tenant_ok(request: &DispatchRequest, ns: &NamespaceScope) -> Result<(), Refusal> {
    let home = request
        .principal
        .as_ref()
        .map_or(&[][..], |p| p.home_tenant_id.as_slice());
    if !home.is_empty() && home != ns.tenant.as_bytes().as_slice() {
        Err(Refusal::OtherTenant)
    } else {
        Ok(())
    }
}

/// A refused mint: concealed, with one WARN (nv-stx5's B1).
fn mint_refused(
    op: &str,
    provider: &str,
    e: &nv_stx_types::DomainError,
    id: &[u8; 16],
) -> DispatchResponse {
    tracing::warn!(operation = op, provider, refusal = ?e, "provider records: grant refused; concealed");
    problem(Refusal::Grant.code(), id)
}

/// `outbox.consumer_read` (module docs), over `deps` and the kernel clock reading `clock`.
pub(crate) fn answer_read<D: ProviderOpsDeps>(
    deps: &D,
    origin: &Origin,
    id: &[u8; 16],
    request: &DispatchRequest,
    clock: io::Result<nv_stx_kernel_clock::KernelClockReading>,
) -> DispatchResponse {
    let op = OP_CONSUMER_READ;
    let (provider, ns) = match tick_target(origin, request) {
        Ok(t) => t,
        Err(r) => return refuse(op, "", r, id),
    };
    let checked = match check_read(provider, &request.body) {
        Ok(c) => c,
        Err(r) => return refuse(op, provider, r, id),
    };
    // SEAM-03 INV-MD-02: (nv-stx5's C1) a namespace this node serves now, with the consumer registered at its start
    if !deps.served().serves(checked.consumer, &ns) {
        return refuse(op, provider, Refusal::NotServed, id);
    }
    let deadline = match super::deadline_of(request.deadline_unix_ms, clock) {
        Ok(d) => d,
        Err(code) => return problem(code, id),
    };
    let live = match deps.live(ns) {
        Ok(l) => l,
        Err(code) => return problem(code, id),
    };
    // SEAM-03 INV-MD-02: (nv-stx5's A1) a per-namespace, read-only scope from a kernel grant minted for this dispatch
    let grant = match nv_stx_kernel::authority::mint_provider_outbox_read_grant(
        &live,
        deps.local(),
        origin_ref(origin),
        ns,
        deadline,
    ) {
        Ok(g) => g,
        Err(e) => return mint_refused(op, provider, &e, id),
    };
    let scope = MetadataScope::for_outbox_scan(&grant, deadline);
    // SEAM-06 INV-LK-51: (nv-stx6's Q7 (1), nv-stx8's Q5 (e)) storage's own trusted time, sampled BEFORE the read's
    // snapshot opens, so every event committed before the sample is in the snapshot; the provider never supplies it
    let read_time = read_time_of(deps.trusted_now(), deps.development());
    match deps.block_on(read_pages(deps.authority(), &scope, &checked, read_time)) {
        Ok(a) => ok_json(&a, id),
        Err(Failure::Refused(r)) => refuse(op, provider, r, id),
        Err(Failure::Store(e)) => {
            tracing::warn!(operation = op, provider, code = %e.code(), "provider records: the store refused");
            problem(e.code(), id)
        }
    }
}

/// `outbox.consumer_ack` and `records.commit` (module docs), over `deps` and the kernel clock reading `clock`.
/// (S4.20 P4a) `route_op` is the outer route operation the agent's relay named in the origin (`None` outside a route
/// dispatch): a ROUTE commit's transition is tied to it ([`route_audit::check_route_commit`]).
pub(crate) fn answer_commit<D: ProviderOpsDeps>(
    deps: &D,
    origin: &Origin,
    route_op: Option<&str>,
    id: &[u8; 16],
    request: &DispatchRequest,
    clock: io::Result<nv_stx_kernel_clock::KernelClockReading>,
) -> DispatchResponse {
    let op = request.operation.as_str();
    let ack_only = op == OP_CONSUMER_ACK;
    let (provider, ns) = match target(origin, request) {
        Ok(t) => t,
        Err(r) => return refuse(op, "", r, id),
    };
    // SEAM-16 INV-EXT-15: the ack is the tick's only; (S4.20 P3 prerequisite, XO ruling of 23 November 2026)
    // `records.commit` is the tick's or a ROUTE's, each writing only its own families ([`FamilyRow::writer`])
    let caller = match caller_of(request) {
        Some(Caller::Tick) => Caller::Tick,
        Some(Caller::Route) if !ack_only => Caller::Route,
        _ => return refuse(op, "", Refusal::Caller, id),
    };
    // SEAM-03 INV-MD-02: (C5, as `records.read`) a tenant-homed route writes in its own tenant only (concealed)
    if caller == Caller::Route
        && let Err(r) = route_tenant_ok(request, &ns)
    {
        return refuse_caller(op, provider, caller, r, id);
    }
    let checked = if ack_only {
        check_ack_only(provider, &ns, &request.body)
    } else {
        check_commit(provider, caller, &ns, &request.body)
    };
    let checked = match checked {
        Ok(c) => c,
        Err(r) => return refuse_caller(op, provider, caller, r, id),
    };
    // SEAM-18 INV-TEL-02: (S4.20 P3) a ROUTE commit is one audited invoice transition (or the replay probe), else
    // nothing is granted
    let route = if caller == Caller::Route {
        match route_audit::check_route_commit(request, route_op, &ns, &checked) {
            Ok(rc) => Some(rc),
            Err(r) => return refuse_caller(op, provider, caller, r, id),
        }
    } else {
        None
    };
    // SEAM-03 INV-MD-02: (nv-stx5's C1) an ack in a namespace this node serves now, with the consumer registered
    if ack_only && !deps.served().serves(checked.consumer, &ns) {
        return refuse(op, provider, Refusal::NotServed, id);
    }
    let now_ns = clock
        .as_ref()
        .ok()
        .and_then(|r| i64::try_from(r.realtime_ns).ok())
        .unwrap_or(0);
    let deadline = match super::deadline_of(request.deadline_unix_ms, clock) {
        Ok(d) => d,
        Err(code) => return problem(code, id),
    };
    let live = match deps.live(ns) {
        Ok(l) => l,
        Err(code) => return problem(code, id),
    };
    // SEAM-03 INV-MD-02: (nv-stx5's B1) purpose 47 from a kernel grant minted for the origin provider and this
    // dispatch, capped at 5 s, never cached
    let grant = match nv_stx_kernel::authority::mint_provider_owned_records_grant(
        &live,
        deps.local(),
        origin_ref(origin),
        ns,
        deadline,
    ) {
        Ok(g) => g,
        Err(e) => return mint_refused(op, provider, &e, id),
    };
    let commit = match deps.commit_id() {
        Ok(c) => c,
        Err(code) => return problem(code, id),
    };
    // SEAM-03 INV-MD-02: (S4.20 P3 prerequisite) the store's gate admits only the caller's own families; (S4.20 P3) a
    // ROUTE scope names the dispatch's principal, whose own 0x0B rows and T1 row on partition 0 it may also write
    let families = families_of(provider, caller);
    let scope = match &route {
        Some(rc) => MetadataScope::for_provider_owned_route_records(
            grant,
            commit,
            checked.consumer,
            &families,
            rc.caller.principal,
        ),
        None => {
            MetadataScope::for_provider_owned_records(grant, commit, checked.consumer, &families)
        }
    };
    let scope = match scope {
        Ok(s) => s,
        Err(e) => return problem(conceal(caller, e.code()), id),
    };
    let done = match &route {
        Some(rc) => {
            let ids = match route_ids(deps, &live, ns, commit, id) {
                Ok(i) => i,
                Err(code) => return problem(code, id),
            };
            deps.block_on(route_audit::commit_route(
                deps.authority(),
                &scope,
                &checked,
                rc,
                &ids,
            ))
        }
        None => deps.block_on(commit_records(deps.authority(), &scope, &checked, now_ns)),
    };
    match done {
        Ok(a) => {
            // SEAM-18 INV-TEL-07: (nv-stx's SEAM-17 condition 2, SEAM-25 ruling B6) the nested write's actor and its
            // request, no key or value
            tracing::info!(
                operation = op,
                provider,
                request_id = %hex(id),
                written = a.written,
                audited = a.audit_ref.is_some(),
                replayed = a.replayed_resource.is_some(),
                "provider records: committed"
            );
            if ack_only {
                ok_json(
                    &AckAnswer {
                        acked_order: a.acked_order.unwrap_or(0),
                        moved: a.written > 0,
                    },
                    id,
                )
            } else {
                ok_json(&a, id)
            }
        }
        Err(Failure::Refused(r)) => refuse_caller(op, provider, caller, r, id),
        Err(Failure::Store(e)) => {
            // a ROUTE learns no scope refusal; MD_CONFLICT (a stale compare-and-set) stays itself, the retry signal
            let code = conceal(caller, e.code());
            tracing::warn!(operation = op, provider, code = %code, "provider records: the store refused");
            problem(code, id)
        }
    }
}

/// (S4.20 P3) A ROUTE commit's T1 event identity: the kernel-minted AuditEventId (0x00A3) and OutboxEventId (0x0022),
/// this node and boot, the namespace's policy generation from the live view the grant was minted under, the dispatch's
/// request ID and the time.
///
/// # Errors
/// `ERR_DEPENDENCY_UNAVAILABLE` with no live audit boot or no live namespace; `ERR_INTERNAL` when entropy fails.
fn route_ids<D: ProviderOpsDeps>(
    deps: &D,
    live: &D::Live,
    ns: NamespaceScope,
    commit: CommitId,
    id: &[u8; 16],
) -> Result<route_audit::EventIds, ErrorCode> {
    let boot_epoch = deps.boot_epoch().ok_or(err::ERR_DEPENDENCY_UNAVAILABLE)?;
    let policy_generation = live
        .namespace(&ns)
        .map(|n| n.policy_generation.get())
        .ok_or(err::ERR_DEPENDENCY_UNAVAILABLE)?;
    // SEAM-02 INV-DM-24: the storage kernel's to mint, random; an entropy failure is an error, never a substitute
    let mut entropy = crate::exec::entropy::OsEntropy::new();
    let event = nv_stx_kernel::ids::mint::<
        nv_stx_kernel::ids::Storage,
        nv_stx_types::id::AuditEventKind,
    >(&mut entropy);
    let outbox = nv_stx_kernel::ids::mint::<
        nv_stx_kernel::ids::Storage,
        nv_stx_types::id::OutboxEventKind,
    >(&mut entropy);
    let (Ok(event), Ok(outbox_event_id)) = (event, outbox) else {
        tracing::error!(
            "provider records: no AuditEventId or OutboxEventId drawn; nothing commits"
        );
        return Err(err::ERR_INTERNAL);
    };
    Ok(route_audit::EventIds {
        event_id: *event.as_bytes(),
        outbox_event_id,
        commit,
        policy_generation,
        node: *deps.local().issuer.node.as_bytes(),
        boot_epoch,
        scope: ns,
        request_id: *id,
        occurred_unix_ns: crate::exec::audit_s1::wall_ns(),
    })
}

/// The checked `outbox.consumer_namespaces` body: the consumer row, the exclusive cursor and the limit.
fn check_namespaces(
    provider: &str,
    body: &[u8],
) -> Result<(&'static str, Option<Pair>, usize), Refusal> {
    let b: ConsumerNamespaces = serde_json::from_slice(body).map_err(|_| Refusal::Shape)?;
    let row = consumer_of(provider, &b.consumer)?;
    // SEAM-03 INV-MD-08: (nv-stx5's C2, nv-stx6's (A)3) 1..=256; a larger limit is refused, never clamped
    if !(1..=MAX_NAMESPACES_PAGE).contains(&b.limit) {
        return Err(Refusal::Bounds);
    }
    let id = |h: &str| {
        unhex(h)
            .and_then(|v| <[u8; 16]>::try_from(v).ok())
            .ok_or(Refusal::Shape)
    };
    let after = match &b.after {
        None => None,
        Some(a) => Some((id(&a.tenant_id)?, id(&a.namespace_id)?)),
    };
    Ok((
        row.consumer,
        after,
        usize::try_from(b.limit).map_err(|_| Refusal::Bounds)?,
    ))
}

fn pair((t, n): Pair) -> NamespacePair {
    NamespacePair {
        tenant_id: hex(&t),
        namespace_id: hex(&n),
    }
}

/// `outbox.consumer_namespaces` (module docs) over `served`: no store read, no grant, no write; an empty `target_chain`.
pub(crate) fn answer_namespaces(
    served: &ServedNamespaces,
    origin: &Origin,
    id: &[u8; 16],
    request: &DispatchRequest,
) -> DispatchResponse {
    let op = OP_CONSUMER_NAMESPACES;
    // SEAM-16 INV-EXT-14: (nv-stx6's (A)2) the cp-023 origin under 0x0101 and its own pinned consumer only
    let Some(provider) = provider_of(origin) else {
        return refuse(op, "", Refusal::Grant, id);
    };
    if let Err(r) = tick_only(request) {
        return refuse(op, provider, r, id);
    }
    if !request.target_chain.is_empty() {
        return refuse(op, provider, Refusal::Shape, id);
    }
    let (consumer, after, limit) = match check_namespaces(provider, &request.body) {
        Ok(c) => c,
        Err(r) => return refuse(op, provider, r, id),
    };
    // SEAM-03 INV-MD-02: (nv-stx5's C2, C3) only the pairs this node serves now with the consumer registered, ids only
    let (page, next) = if consumer == served.consumer() {
        served.page(after, limit)
    } else {
        (Vec::new(), None)
    };
    ok_json(
        &NamespacesAnswer {
            namespaces: page.into_iter().map(pair).collect(),
            next: next.map(pair),
        },
        id,
    )
}

// ---- records.read (P1b-3a) ------------------------------------------------------------------------------------------

/// One named key of a point read: its family-relative suffix, and (S4.20 P2-2, nv-stx5's Q3) whether it names another
/// namespace than the dispatch's under a ROUTE call of a keys-only family, so it is answered as an absent row is and
/// never read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PointKey {
    pub(crate) suffix: Vec<u8>,
    pub(crate) foreign: bool,
}

/// What a checked `records.read` reads: key suffixes in order, or one range under a suffix prefix.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReadMode {
    Keys(Vec<PointKey>),
    Range {
        prefix: Vec<u8>,
        after: Option<Vec<u8>>,
    },
    /// (S4.20 P2-5, nv-stx5's Q4 (4)) A ROUTE call's prefix-only range naming another namespace: answered exactly as a
    /// range with no row, unread.
    Absent,
}

/// A checked `records.read`: the family, its `header ‖ family` under the dispatch's tenant, the dispatch's namespace,
/// what to read, the limit, and whether an absent key is answered as an explicit absent row (the tick's point reads,
/// nv-stx5's C1 amendment).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CheckedRecordsRead {
    pub(crate) family: u8,
    pub(crate) header: Vec<u8>,
    pub(crate) namespace: [u8; 16],
    /// (S4.20 P3 prerequisite) The dispatch's tenant, the one a tenant-scope family's value must name.
    pub(crate) tenant: [u8; 16],
    pub(crate) mode: ReadMode,
    pub(crate) limit: u32,
    pub(crate) absent_rows: bool,
}

/// `key` is one whole row of administrative `family` under `ns`'s tenant header naming `ns`'s namespace, through the
/// family's key codec (nv-stx5's C2); (S4.20 P3 prerequisite) of a tenant-scope family, one row under `ns`'s tenant
/// header; of a system-scope family, one row under the system header.
fn check_owned_key(key: &[u8], ns: &NamespaceScope, family: u8) -> Result<(), Refusal> {
    // SEAM-03 INV-MD-06: the key is parsed against the registry, never ad hoc
    let (h, _) = validate_key(key).map_err(|_| Refusal::KeyNotOwned)?;
    let (scope, header) = owned_header(family, ns).ok_or(Refusal::KeyNotOwned)?;
    if h.domain != DomainClass::Administrative || h.family != family || !key.starts_with(&header) {
        return Err(Refusal::KeyNotOwned);
    }
    // SEAM-03 INV-MD-02: (XO tenancy ruling of 23 November 2026) a system-scope key bound to a tenant (BillingSystem's
    // prefix) names the dispatch chain's, or it is never read
    check_key_tenant(family, key, ns)?;
    if matches!(scope, OwnedKeyScope::Namespace(_))
        && tuple_id(key, "namespace_id").ok() != Some(Some(*ns.namespace.as_bytes()))
    {
        return Err(Refusal::OtherNamespace);
    }
    Ok(())
}

/// `records.read`'s checks (module docs), every one before any grant or read.
pub(crate) fn check_records_read(
    provider: &str,
    caller: Caller,
    ns: &NamespaceScope,
    body: &[u8],
) -> Result<CheckedRecordsRead, Refusal> {
    let r: RecordsRead = serde_json::from_slice(body).map_err(|_| Refusal::Shape)?;
    // SEAM-03 INV-MD-02: (nv-stx5's C1) a family of the (provider, origin) row, with its typed decode, or no read
    if !read_families(provider, caller).contains(&r.family)
        || !FAMILIES
            .iter()
            .any(|f| f.family == r.family && f.provider == provider)
    {
        return Err(Refusal::FamilyNotOwned);
    }
    // SEAM-03 INV-MD-02: (nv-stx5's C1 amendment) a keys-only family of the row takes point reads by key, never a
    // prefix or a cursor, refused before any read
    let keys_only = read_row(provider, caller).is_some_and(|row| row.keys_only.contains(&r.family));
    // SEAM-03 INV-MD-07: (S4.20 P5a c4, review MED-1) the one range of the keys-only BillingSystem 0x1F: exactly the
    // dispatch namespace's correction index rows (`2 ‖ esc(tenant ‖ namespace)`), the sparse index the closer's fold
    // and the reconciliation's ledger levels scan past a seq; its cursor is checked as one own row below
    let index_prefix = nv_stx_metadata::authority::correction_index_prefix(
        ns.tenant.as_bytes(),
        ns.namespace.as_bytes(),
    );
    let index_range = r.family == 0x1F
        && r.keys.is_none()
        && r.prefix.as_deref().and_then(unhex).as_deref() == Some(index_prefix.as_slice());
    if keys_only && !index_range && (r.prefix.is_some() || r.after.is_some()) {
        return Err(Refusal::KeysOnly);
    }
    // SEAM-03 INV-MD-02: (S4.20 P2-2, nv-stx5's Q3) an exact-prefix family of the row takes point reads, or a range
    // under exactly its prefix through `namespace_id` (checked below), never a cursor, refused before any read
    let exact_prefix =
        read_row(provider, caller).is_some_and(|row| row.exact_prefix.contains(&r.family));
    if exact_prefix && r.after.is_some() {
        return Err(Refusal::PrefixNotExact);
    }
    // SEAM-03 INV-MD-02: (S4.20 P2-5, nv-stx5's Q4 (4)) a prefix-only family of the row is read only as a range under
    // exactly its prefix (checked below): a point read or a cursor is refused before any read
    let prefix_only = read_row(provider, caller)
        .and_then(|row| row.prefix_only.iter().find(|(f, _)| *f == r.family))
        .map(|(_, len)| *len);
    if prefix_only.is_some() && (r.keys.is_some() || r.after.is_some()) {
        return Err(Refusal::PrefixNotExact);
    }
    // SEAM-03 INV-MD-08: (nv-stx5's C3) 1..=256 rows, refused past it, never clamped
    if !(1..=MAX_RECORDS_READ).contains(&r.limit) {
        return Err(Refusal::Bounds);
    }
    if unhex(&r.namespace_id).as_deref() != Some(ns.namespace.as_bytes().as_slice()) {
        return Err(Refusal::OtherNamespace);
    }
    // (S4.20 P3 prerequisite) the dispatch's tenant header, or the system's for a system-scope family
    let (key_scope, header) = owned_header(r.family, ns).ok_or(Refusal::FamilyNotOwned)?;
    let whole = |suffix: &[u8]| {
        let mut k = header.clone();
        k.extend_from_slice(suffix);
        k
    };
    let mode = match (r.keys, r.prefix, r.after) {
        (Some(keys), None, None) => {
            if keys.is_empty() || keys.len() > MAX_RECORDS_READ as usize {
                return Err(Refusal::Bounds);
            }
            let mut out = Vec::with_capacity(keys.len());
            for k in &keys {
                let s = unhex(k).ok_or(Refusal::Shape)?;
                // SEAM-03 INV-MD-02: (S4.20 P5a) the tick reads a BillingSystem row only as its namespace's correction
                // sequence counter or index row (the closer's fold), never a number counter or a marker
                if caller == Caller::Tick
                    && r.family == 0x1F
                    && billing_system_key_namespace_of(&whole(&s)).is_none()
                {
                    return Err(Refusal::KeyNotOwned);
                }
                // SEAM-03 INV-MD-02: (C2) a suffix that does not decode as one own row is refused before any read
                let foreign = match check_owned_key(&whole(&s), ns, r.family) {
                    Ok(()) => false,
                    // SEAM-03 INV-MD-02: (S4.20 P2-2, nv-stx5's Q3) under a ROUTE call of a keys-only family, a key
                    // naming another namespace than the dispatch's (the caller's tenant's, re-checked below and by the
                    // kernel's live view) answers exactly as an absent row, unread: the foreign row stays concealed
                    Err(Refusal::OtherNamespace) if caller == Caller::Route && keys_only => true,
                    Err(e) => return Err(e),
                };
                out.push(PointKey { suffix: s, foreign });
            }
            ReadMode::Keys(out)
        }
        // SEAM-03 INV-MD-07: (S4.20 P3 prerequisite) a tenant-scope family is listed under exactly the dispatch tenant's
        // `header ‖ family` (an empty prefix: one tenant's rows, paged by an own-key cursor), never a narrower or other
        // prefix; a system-scope family is read by key only (its READS row)
        (None, Some(prefix), after) if key_scope == OwnedKeyScope::Tenant => {
            let prefix = unhex(&prefix).ok_or(Refusal::Shape)?;
            // SEAM-03 INV-MD-07: (S4.20 P4b1) a BillingDocument range may also be exactly one invoice's documents of one
            // kind, `doc_kind ‖ invoice_id` (17 bytes, a v1 kind, a non-zero invoice): the per-invoice scan, never a
            // narrower or other prefix; (S4.20 P4b2) kind 1, an invoice's adjustments, too (kind 4, a namespace's
            // reconciliation, is read by key only)
            let invoice_prefix = r.family == 0x1E
                && prefix.len() == BillingDocumentKey::PREFIX_LEN
                && prefix.first().is_some_and(|k| matches!(k, 1..=3))
                && prefix.get(1..).is_some_and(|i| i.iter().any(|b| *b != 0));
            if !prefix.is_empty() && !invoice_prefix {
                return Err(Refusal::PrefixNotExact);
            }
            let after = match after {
                None => None,
                Some(a) => {
                    let a = unhex(&a).ok_or(Refusal::Shape)?;
                    check_owned_key(&whole(&a), ns, r.family)?;
                    // SEAM-03 INV-MD-07: a cursor leaving the prefix is refused, never clamped
                    if !a.starts_with(&prefix) {
                        return Err(Refusal::KeyNotOwned);
                    }
                    Some(a)
                }
            };
            ReadMode::Range { prefix, after }
        }
        // SEAM-03 INV-MD-07: (S4.20 P5a c4) a system-scope family's one range, the namespace's correction index (above),
        // its cursor one index row of that namespace under that prefix, never another
        (None, Some(_), after) if index_range => {
            let after = match after {
                None => None,
                Some(a) => {
                    let a = unhex(&a).ok_or(Refusal::Shape)?;
                    check_owned_key(&whole(&a), ns, r.family)?;
                    // SEAM-03 INV-MD-07: a cursor leaving the prefix is refused, never clamped
                    if !a.starts_with(&index_prefix) {
                        return Err(Refusal::KeyNotOwned);
                    }
                    Some(a)
                }
            };
            ReadMode::Range {
                prefix: index_prefix,
                after,
            }
        }
        (None, Some(prefix), after) => {
            let prefix = unhex(&prefix).ok_or(Refusal::Shape)?;
            // SEAM-03 INV-MD-07: (C2) the prefix runs through the family's namespace_id, the dispatch's own
            let lead = owned_namespace_lead(r.family).ok_or(Refusal::FamilyNotOwned)?;
            // SEAM-03 INV-MD-07: (S4.20 P2-2, nv-stx5's Q3) an exact-prefix family's prefix ends at its namespace_id:
            // never shorter (wider) nor longer
            if exact_prefix && prefix.len() != lead.end {
                return Err(Refusal::PrefixNotExact);
            }
            // SEAM-03 INV-MD-07: (S4.20 P2-5, nv-stx5's Q4 (4)) a prefix-only family's prefix is exactly its length
            // (`namespace_id ‖ interval_start_ms` for 0x1B): a wider (shorter) or narrower one is refused
            if prefix_only.is_some_and(|len| prefix.len() != len || len < lead.end) {
                return Err(Refusal::PrefixNotExact);
            }
            if prefix.get(lead) != Some(ns.namespace.as_bytes().as_slice()) {
                // SEAM-03 INV-MD-02: (S4.20 P2-5, nv-stx5's Q4 (4)) under a ROUTE call a prefix-only family's prefix
                // naming another namespace is answered exactly as one with no row, unread: the foreign rows stay
                // concealed
                if caller == Caller::Route && prefix_only.is_some() {
                    return Ok(CheckedRecordsRead {
                        family: r.family,
                        header,
                        namespace: *ns.namespace.as_bytes(),
                        tenant: *ns.tenant.as_bytes(),
                        mode: ReadMode::Absent,
                        limit: r.limit,
                        absent_rows: false,
                    });
                }
                return Err(Refusal::OtherNamespace);
            }
            let after = match after {
                None => None,
                Some(a) => {
                    let a = unhex(&a).ok_or(Refusal::Shape)?;
                    check_owned_key(&whole(&a), ns, r.family)?;
                    // SEAM-03 INV-MD-07: (C2) a cursor leaving the prefix is refused, never clamped
                    if !a.starts_with(&prefix) {
                        return Err(Refusal::KeyNotOwned);
                    }
                    Some(a)
                }
            };
            ReadMode::Range { prefix, after }
        }
        _ => return Err(Refusal::Shape),
    };
    Ok(CheckedRecordsRead {
        family: r.family,
        header,
        namespace: *ns.namespace.as_bytes(),
        tenant: *ns.tenant.as_bytes(),
        mode,
        limit: r.limit,
        absent_rows: caller == Caller::Tick,
    })
}

/// What one row costs of the answer's budget: its hex key suffix and value and a fixed allowance for the rest.
fn row_cost(suffix: &[u8], body: &[u8]) -> usize {
    suffix
        .len()
        .saturating_add(body.len())
        .saturating_mul(2)
        .saturating_add(64)
}

/// The answer being built under C3's two bounds.
struct ReadPage {
    rows: Vec<RecordRow>,
    budget: usize,
    limit: usize,
}

impl ReadPage {
    /// Adds a row of `row`'s family in `namespace` after its typed decode (C4) and (S4.20 P2-2) its value's namespace
    /// check; `false` when the byte budget cannot take it.
    fn push(
        &mut self,
        row: &FamilyRow,
        c: &CheckedRecordsRead,
        suffix: &[u8],
        body: &[u8],
        revision: u64,
    ) -> Result<bool, Refusal> {
        // SEAM-03 INV-MD-38: (nv-stx5's C4) one undecodable row fails the whole call
        (row.decode)(body).map_err(|_| Refusal::Undecodable)?;
        // SEAM-03 INV-MD-05: (S4.20 P2-2, nv-stx5's Q2) no row is released whose value names another namespace
        check_body_namespace(row, body, &c.namespace)?;
        // SEAM-03 INV-MD-05: (S4.20 P3 prerequisite) nor one whose value names another tenant
        check_body_tenant(row, body, &c.tenant)?;
        // SEAM-03 INV-MD-05: (S4.20 P2-5, nv-stx5's Q4 (2)) nor one whose value names another key
        check_body_key(row, suffix, body)?;
        let cost = row_cost(suffix, body);
        if cost > self.budget {
            return Ok(false);
        }
        self.budget = self.budget.saturating_sub(cost);
        self.rows.push(RecordRow {
            key: hex(suffix),
            value: hex(body),
            revision,
            absent: false,
        });
        Ok(true)
    }

    /// Adds the explicit absent row of a named key (nv-stx5's C1 amendment); `false` when the byte budget cannot take
    /// it.
    fn push_absent(&mut self, suffix: &[u8]) -> bool {
        let cost = row_cost(suffix, &[]);
        if cost > self.budget {
            return false;
        }
        self.budget = self.budget.saturating_sub(cost);
        self.rows.push(RecordRow {
            key: hex(suffix),
            value: String::new(),
            revision: 0,
            absent: true,
        });
        true
    }

    fn full(&self) -> bool {
        self.rows.len() >= self.limit
    }
}

/// The read of family `F` (body `S`) in `t`: module docs.
async fn read_family<T: GuardedTxn, const F: u8, const S: u16>(
    t: &mut T,
    c: &CheckedRecordsRead,
) -> Result<RecordsReadAnswer, Failure> {
    let row = FAMILIES
        .iter()
        .find(|r| r.family == F)
        .ok_or(Refusal::FamilyNotOwned)?;
    let limit = usize::try_from(c.limit).map_err(|_| Refusal::Bounds)?;
    let mut page = ReadPage {
        rows: Vec::new(),
        budget: MAX_RECORDS_READ_BYTES,
        limit,
    };
    let whole = |suffix: &[u8]| {
        let mut k = c.header.clone();
        k.extend_from_slice(suffix);
        k
    };
    let hl = c.header.len();
    let mut next = None;
    match &c.mode {
        // SEAM-03 INV-MD-02: (S4.20 P2-5) a concealed foreign range is never read
        ReadMode::Absent => {}
        ReadMode::Keys(keys) => {
            for (i, k) in keys.iter().enumerate() {
                let s = &k.suffix;
                let last = i
                    .checked_sub(1)
                    .and_then(|p| keys.get(p))
                    .map(|l| &l.suffix);
                if page.full() {
                    next = last.map(|l| hex(l));
                    break;
                }
                // SEAM-03 INV-MD-02: (S4.20 P2-2, nv-stx5's Q3) a foreign key is never read: it takes the absent path
                let got = if k.foreign {
                    None
                } else {
                    t.get::<ProviderOwnedBody<F, S>>(&ProviderOwnedKey::<F>::new(whole(s)))
                        .await?
                };
                let Some(v) = got else {
                    // SEAM-03 INV-MD-38: (nv-stx5's C1 amendment) under the tick an absent key is an explicit absent
                    // row, never an error and never dropped; elsewhere it is skipped
                    if c.absent_rows && !page.push_absent(s) {
                        next = Some(hex(last.ok_or(Refusal::Bounds)?));
                        break;
                    }
                    continue;
                };
                if !page.push(row, c, s, v.record.as_bytes(), v.revision)? {
                    next = Some(hex(last.ok_or(Refusal::Bounds)?));
                    break;
                }
            }
        }
        ReadMode::Range { prefix, after } => {
            let mut range = ScopedRange::<ProviderOwnedBody<F, S>>::provider_owned(prefix.clone());
            if let Some(a) = after {
                range = range.after(ProviderOwnedKey::new(whole(a)));
            }
            // one row past the limit says whether more follow; at the scan's own bound a probe of one says it
            let want = c.limit.saturating_add(1).min(MAX_SCAN_READ);
            let got = t.scan(&range, want).await?;
            let mut more = got.len() > limit;
            let mut last_key = None;
            for (k, v) in got.iter().take(limit) {
                let suffix = k.as_bytes().get(hl..).ok_or(Refusal::KeyNotOwned)?;
                if !page.push(row, c, suffix, v.record.as_bytes(), v.revision)? {
                    more = true;
                    break;
                }
                last_key = Some(k.clone());
            }
            if !more
                && page.rows.len() == limit
                && got.len() == limit
                && let Some(k) = &last_key
            {
                let probe = ScopedRange::<ProviderOwnedBody<F, S>>::provider_owned(prefix.clone())
                    .after(k.clone());
                more = !t.scan(&probe, 1).await?.is_empty();
            }
            if more {
                let k = last_key.ok_or(Refusal::Bounds)?;
                next = Some(hex(k.as_bytes().get(hl..).ok_or(Refusal::KeyNotOwned)?));
            }
        }
    }
    Ok(RecordsReadAnswer {
        rows: page.rows,
        next,
        // set by the dispatch arm for a ROUTE read, from the sample it took before this read opened
        read_time: None,
    })
}

/// The read under `scope` (`ProviderOwnedRead`): gets and the range at the ONE read timestamp of one read-only
/// transaction, as `read_pages` reads (nv-stx5's C3).
///
/// # Errors
/// [`Refusal::Undecodable`] for a row the typed codec refuses (C4); the store's.
pub(crate) async fn read_records<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    c: &CheckedRecordsRead,
) -> Result<RecordsReadAnswer, Failure> {
    let mut t = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    // a row arm per FAMILIES row, written out by hand (no declarative macro in storage's product code)
    let read = match c.family {
        0x14 => read_family::<_, 0x14, INTAKE_CURSOR_SCHEMA_ID>(&mut t, c).await,
        0x15 => read_family::<_, 0x15, USAGE_BATCH_SCHEMA_ID>(&mut t, c).await,
        0x16 => read_family::<_, 0x16, INTERVAL_USAGE_SCHEMA_ID>(&mut t, c).await,
        0x17 => read_family::<_, 0x17, INTERVAL_STATUS_SCHEMA_ID>(&mut t, c).await,
        0x18 => read_family::<_, 0x18, LEVEL_CARRY_SCHEMA_ID>(&mut t, c).await,
        0x1A => read_family::<_, 0x1A, GAP_RECORD_SCHEMA_ID>(&mut t, c).await,
        0x1B => read_family::<_, 0x1B, USAGE_CORRECTION_SCHEMA_ID>(&mut t, c).await,
        0x1C => read_family::<_, 0x1C, INVOICE_SCHEMA_ID>(&mut t, c).await,
        0x1D => read_family::<_, 0x1D, INVOICE_INPUT_PAGE_SCHEMA_ID>(&mut t, c).await,
        0x1E => read_family::<_, 0x1E, BILLING_DOCUMENT_SCHEMA_ID>(&mut t, c).await,
        0x1F => read_family::<_, 0x1F, BILLING_SYSTEM_SCHEMA_ID>(&mut t, c).await,
        _ => Err(Refusal::FamilyNotOwned.into()),
    };
    // read only: nothing to commit
    let _ = t.rollback().await;
    read
}

/// A `records.read` refusal: one WARN naming the reason; under a ROUTE call a scope refusal is the concealed not-found
/// (nv-stx5's C2, C5).
fn refuse_read(provider: &str, caller: Caller, r: Refusal, id: &[u8; 16]) -> DispatchResponse {
    refuse_caller(OP_RECORDS_READ, provider, caller, r, id)
}

/// A refusal of `op` for `caller`: one WARN naming the reason; under a ROUTE call a scope refusal is the concealed
/// not-found (C2, C5; S4.20 P3 prerequisite: `records.commit` from a route alike).
fn refuse_caller(
    op: &str,
    provider: &str,
    caller: Caller,
    r: Refusal,
    id: &[u8; 16],
) -> DispatchResponse {
    let code = conceal(caller, r.code());
    tracing::warn!(
        operation = op,
        provider,
        reason = r.reason(),
        code = %code,
        "provider records: refused"
    );
    problem(code, id)
}

/// `code` as a `caller` is answered it: a ROUTE call learns no scope refusal.
fn conceal(caller: Caller, code: ErrorCode) -> ErrorCode {
    if caller == Caller::Route && code == md::MD_SCOPE_VIOLATION {
        err::ERR_CONCEALED_NOT_FOUND
    } else {
        code
    }
}

/// `records.read` (module docs), over `deps` and the kernel clock reading `clock`.
pub(crate) fn answer_records_read<D: ProviderOpsDeps>(
    deps: &D,
    origin: &Origin,
    id: &[u8; 16],
    request: &DispatchRequest,
    clock: io::Result<nv_stx_kernel_clock::KernelClockReading>,
) -> DispatchResponse {
    let op = OP_RECORDS_READ;
    let (provider, ns) = match target(origin, request) {
        Ok(t) => t,
        Err(r) => return refuse(op, "", r, id),
    };
    let Some(caller) = caller_of(request) else {
        return refuse(op, provider, Refusal::Caller, id);
    };
    let checked = match check_records_read(provider, caller, &ns, &request.body) {
        Ok(c) => c,
        Err(r) => return refuse_read(provider, caller, r, id),
    };
    match caller {
        // SEAM-03 INV-MD-02: (nv-stx5's C5) the tick reads only the namespaces its consumer is served in here
        Caller::Tick => {
            let served = CONSUMERS
                .iter()
                .find(|r| r.provider == provider)
                .is_some_and(|r| deps.served().serves(r.consumer, &ns));
            if !served {
                return refuse_read(provider, caller, Refusal::NotServed, id);
            }
        }
        // SEAM-03 INV-MD-02: (C5) a tenant-homed caller reads its own tenant's namespaces only; the kernel's live view
        // then re-checks the namespace is the chain's tenant's and Active
        Caller::Route => {
            if let Err(r) = route_tenant_ok(request, &ns) {
                return refuse_read(provider, caller, r, id);
            }
        }
    }
    let deadline = match super::deadline_of(request.deadline_unix_ms, clock) {
        Ok(d) => d,
        Err(code) => return problem(code, id),
    };
    let live = match deps.live(ns) {
        Ok(l) => l,
        Err(code) => return problem(code, id),
    };
    // SEAM-03 INV-MD-02: purpose 50 from a kernel grant minted for the origin provider and this dispatch, capped at
    // 5 s, never cached; an unknown or foreign namespace is concealed before any family read
    let grant = match nv_stx_kernel::authority::mint_provider_owned_read_grant(
        &live,
        deps.local(),
        origin_ref(origin),
        ns,
        deadline,
    ) {
        Ok(g) => g,
        Err(e) => return mint_refused(op, provider, &e, id),
    };
    let scope = match MetadataScope::for_provider_owned_read(grant, read_families(provider, caller))
    {
        Ok(s) => s,
        Err(e) => return problem(conceal(caller, e.code()), id),
    };
    // SEAM-06 INV-LK-51: (S4.20 P3) a ROUTE read carries storage's own trusted time, sampled BEFORE the read's snapshot
    // opens, as a consumer read does (the invoice finalization's time); never the wall clock, never on a tick read
    let read_time = (caller == Caller::Route)
        .then(|| read_time_of(deps.trusted_now(), deps.development()))
        .flatten();
    match deps.block_on(read_records(deps.authority(), &scope, &checked)) {
        Ok(mut a) => {
            a.read_time = read_time;
            ok_json(&a, id)
        }
        Err(Failure::Refused(r)) => refuse_read(provider, caller, r, id),
        Err(Failure::Store(e)) => {
            let code = conceal(caller, e.code());
            tracing::warn!(operation = op, provider, code = %code, "provider records: the store refused");
            problem(code, id)
        }
    }
}

// (S4.20 P3) a ROUTE commit's audit and idempotency rows
mod route_audit;

// (S4.20 P5a) the namespace's UsageCorrection sequence, its index rows and the carries' fold
mod correction_seq;

// (S4.20 P5a c3) the tick's intake-made reconciliations (BillingDocument 0x1E doc_kind 4)
mod tick_reconciliation;

// (S4.20 P4b2) the reconciliation create's mapped ADM levels (purpose 9)
pub(crate) mod metering_levels;
pub(crate) use metering_levels::{OP_METERING_LEVELS, answer_metering_levels};

#[cfg(test)]
mod tests;

// S4.20 P1b-3c2: these operations and the purpose-49 registration over the storage tests' in-memory store
#[cfg(test)]
pub(crate) mod mem_ops;
