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
//!   with no row is skipped), until a bound stops it.
//! - `outbox.consumer_ack` and `records.commit`: one transaction under the `ProviderOwnedRecords` scope (purpose 47)
//!   of a kernel grant minted for the origin provider and this dispatch, capped at 5 s (B1). A commit carries at most
//!   256 writes and 4 MiB of keys and values (B2); every write names a [`FAMILIES`] row of the origin provider, is
//!   `insert` (if absent) or `replace` (compare-and-set at `expected_revision`, required), never `put`; its key is that
//!   family's, under the dispatch's tenant and naming the dispatch's namespace (B3); its value is a whole SEAM-03 value
//!   whose header owner equals the key's (INV-MD-05), whose `schema_id`/`schema_version` are the row's (B4), and whose
//!   body the row's typed codec decodes. The ack names a [`CONSUMERS`] row of the origin provider (and, when it names
//!   a namespace, the dispatch's); in the transaction its partition's row is read for update and the partition head
//!   read: an equal order is a no-op, a lower one or one past the partition's last committed order is refused (A2).
//!   All of it commits, or nothing does.
//!
//! Every refusal before the store answers one WARN naming its reason code and the origin, never a key or a value
//! (B6). A refused grant is concealed (`ERR_CONCEALED_NOT_FOUND`).

use std::io;

use nv_stx_errors::{ErrorCode, NvStxError, err, md};
use nv_stx_kernel::authority::{DispatchOriginRef, LiveAuthority, LocalService};
use nv_stx_metadata::authority::{
    GuardedTxn, MAX_OUTBOX_READ, MdError, MetadataAuthority, MetadataScope, OUTBOX_PARTITIONS,
    OutboxConsumerKey, OutboxPartitionHeadKey, TxnOptions,
};
use nv_stx_metadata::families::{tuple_id, validate_key};
use nv_stx_metadata::key::{AdminScope, DomainClass};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::outbox::{OutboxConsumer, OutboxPartitionHead};
use nv_stx_metadata::records::provider_owned::{
    PROVIDER_OWNED_SCHEMA_VERSION, ProviderOwnedBody, ProviderOwnedKey,
};
use nv_stx_metadata::value::{ValueProtection, decode_value};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::provider_records::{
    AckAnswer, CommitAnswer, ConsumerAck, ConsumerRead, ConsumerReadAnswer, MAX_COMMIT_BYTES,
    MAX_COMMIT_WRITES, MAX_READ_BYTES, MAX_READ_EVENTS, MIN_READ_BYTES, OPERATION_CONSUMER_ACK,
    OPERATION_CONSUMER_READ, OPERATION_RECORDS_COMMIT, PartitionPage, ReadEvent, RecordsCommit,
    WriteKind, hex, unhex,
};
use nv_stx_mgmt_api::scc::Origin;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::CommitId;

pub(crate) const OP_CONSUMER_READ: &str = OPERATION_CONSUMER_READ;
pub(crate) const OP_CONSUMER_ACK: &str = OPERATION_CONSUMER_ACK;
pub(crate) const OP_RECORDS_COMMIT: &str = OPERATION_RECORDS_COMMIT;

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
}

/// The two kinds the intake families admit (nv-stx5's B2): insert-if-absent and compare-and-set.
const INSERT_OR_REPLACE: &[WriteKind] = &[WriteKind::Insert, WriteKind::Replace];

use nv_stx_billing::records::{
    GAP_RECORD_SCHEMA_ID, INTAKE_CURSOR_SCHEMA_ID, INTERVAL_USAGE_SCHEMA_ID, USAGE_BATCH_SCHEMA_ID,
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
    },
    FamilyRow {
        family: 0x15,
        provider: super::CP_023,
        kinds: INSERT_OR_REPLACE,
        schema_id: USAGE_BATCH_SCHEMA_ID,
        decode: decode_usage_batch,
    },
    FamilyRow {
        family: 0x16,
        provider: super::CP_023,
        kinds: INSERT_OR_REPLACE,
        schema_id: INTERVAL_USAGE_SCHEMA_ID,
        decode: decode_interval_usage,
    },
    FamilyRow {
        family: 0x1A,
        provider: super::CP_023,
        kinds: INSERT_OR_REPLACE,
        schema_id: GAP_RECORD_SCHEMA_ID,
        decode: decode_gap_record,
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
        0x1A => put_typed::<T, 0x1A, GAP_RECORD_SCHEMA_ID>(t, w),
        _ => Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build()),
    }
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

/// The administrative families of `provider`'s [`FAMILIES`] rows (its scope's table row).
fn families_of(provider: &str) -> Vec<u8> {
    FAMILIES
        .iter()
        .filter(|r| r.provider == provider)
        .map(|r| r.family)
        .collect()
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
            Self::Grant => err::ERR_CONCEALED_NOT_FOUND,
            Self::OtherConsumer
            | Self::ClassOutsidePin
            | Self::FamilyNotOwned
            | Self::PlainPut
            | Self::KindNotAdmitted
            | Self::KeyNotOwned
            | Self::OtherNamespace
            | Self::AckUnregistered
            | Self::AckBeyond => md::MD_SCOPE_VIOLATION,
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
    ns: &NamespaceScope,
    w: &nv_stx_mgmt_api::provider_records::RecordWrite,
) -> Result<CheckedWrite, Refusal> {
    // SEAM-03 INV-MD-02: (nv-stx5's B2) the family is a row of the origin provider's, or nothing is written
    let row = FAMILIES
        .iter()
        .find(|r| r.family == w.family && r.provider == provider)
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
    // SEAM-03 INV-MD-06: the key is parsed against the registry, under the dispatch's tenant, as the row's family
    let (h, _) = validate_key(&key).map_err(|_| Refusal::KeyNotOwned)?;
    if h.domain != DomainClass::Administrative
        || h.family != w.family
        || h.admin_scope != Some(AdminScope::Tenant(*ns.tenant.as_bytes()))
    {
        return Err(Refusal::KeyNotOwned);
    }
    // SEAM-03 INV-MD-02: (nv-stx5's B3) one commit, one namespace: the dispatch's
    if tuple_id(&key, "namespace_id").ok() != Some(Some(*ns.namespace.as_bytes())) {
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
    ns: &NamespaceScope,
    body: &[u8],
) -> Result<CheckedCommit, Refusal> {
    let c: RecordsCommit = serde_json::from_slice(body).map_err(|_| Refusal::Shape)?;
    if c.writes.is_empty() && c.ack.is_none() {
        return Err(Refusal::Shape);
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
        .map(|w| check_write(provider, ns, w))
        .collect::<Result<Vec<_>, _>>()?;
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
/// The store's.
pub(crate) async fn read_pages<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    r: &CheckedRead,
) -> Result<ConsumerReadAnswer, MdError> {
    let mut t = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let read = read_in(&mut t, r).await;
    // read only: nothing to commit
    let _ = t.rollback().await;
    read
}

async fn read_in<T: GuardedTxn>(t: &mut T, r: &CheckedRead) -> Result<ConsumerReadAnswer, MdError> {
    let (mut events_left, mut bytes_left) = (r.limit, r.max_bytes);
    let mut partitions = Vec::new();
    let mut next_partition = None;
    for partition in r.start..OUTBOX_PARTITIONS {
        if events_left == 0 {
            next_partition = Some(partition);
            break;
        }
        let ck = OutboxConsumerKey {
            consumer_id: r.consumer.into(),
            partition,
        };
        let page = match t
            .outbox_consumer_after(&ck, &r.classes, events_left.min(MAX_OUTBOX_READ))
            .await
        {
            Ok(Some(p)) => p,
            // no registration in this partition: nothing to read there
            Ok(None) => continue,
            Err(e) if e.code() == md::MD_FEED_GAP => {
                let acked = t
                    .get::<OutboxConsumer>(&ck)
                    .await?
                    .map_or(0, |c| c.record.acked_order);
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
            Err(e) => return Err(e),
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
                class: e.r#type.clone(),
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
    Ok(ConsumerReadAnswer {
        partitions,
        next_partition,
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
    let (provider, ns) = match target(origin, request) {
        Ok(t) => t,
        Err(r) => return refuse(op, "", r, id),
    };
    let checked = match check_read(provider, &request.body) {
        Ok(c) => c,
        Err(r) => return refuse(op, provider, r, id),
    };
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
    match deps.block_on(read_pages(deps.authority(), &scope, &checked)) {
        Ok(a) => ok_json(&a, id),
        Err(e) => {
            tracing::warn!(operation = op, provider, code = %e.code(), "provider records: the store refused");
            problem(e.code(), id)
        }
    }
}

/// `outbox.consumer_ack` and `records.commit` (module docs), over `deps` and the kernel clock reading `clock`.
pub(crate) fn answer_commit<D: ProviderOpsDeps>(
    deps: &D,
    origin: &Origin,
    id: &[u8; 16],
    request: &DispatchRequest,
    clock: io::Result<nv_stx_kernel_clock::KernelClockReading>,
) -> DispatchResponse {
    let op = request.operation.as_str();
    let (provider, ns) = match target(origin, request) {
        Ok(t) => t,
        Err(r) => return refuse(op, "", r, id),
    };
    let ack_only = op == OP_CONSUMER_ACK;
    let checked = if ack_only {
        check_ack_only(provider, &ns, &request.body)
    } else {
        check_commit(provider, &ns, &request.body)
    };
    let checked = match checked {
        Ok(c) => c,
        Err(r) => return refuse(op, provider, r, id),
    };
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
    let scope = match MetadataScope::for_provider_owned_records(
        grant,
        commit,
        checked.consumer,
        &families_of(provider),
    ) {
        Ok(s) => s,
        Err(e) => return problem(e.code(), id),
    };
    match deps.block_on(commit_records(deps.authority(), &scope, &checked, now_ns)) {
        Ok(a) => {
            // SEAM-18 INV-TEL-07: (nv-stx's SEAM-17 condition 2, SEAM-25 ruling B6) the nested write's actor and its
            // request, no key or value
            tracing::info!(
                operation = op,
                provider,
                request_id = %hex(id),
                written = a.written,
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
        Err(Failure::Refused(r)) => refuse(op, provider, r, id),
        Err(Failure::Store(e)) => {
            tracing::warn!(operation = op, provider, code = %e.code(), "provider records: the store refused");
            problem(e.code(), id)
        }
    }
}

#[cfg(test)]
mod tests;
