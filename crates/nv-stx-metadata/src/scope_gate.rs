//! S6.25 (F) D3 (SEAM-14 ruling of 9 November 2026; SEAM-03 INV-MD-02): the family gate of the two outbox-grant
//! purposes, [`ScopePurpose::OutboxScan`] and [`ScopePurpose::FeedDelivery`]. Every `GuardedTxn` implementor (CP-019's
//! `TikvTxn` and the in-memory doubles) builds one [`ScopeGate`] at `begin` and asks it before every typed get, range
//! read, put and delete, with the record's family and the encoded key. For every other purpose the gate admits
//! everything, so their behaviour is unchanged; under the two grant purposes it admits exactly the ruled set and
//! answers everything else `MD_SCOPE_VIOLATION`, before the store is asked.
//!
//! The ruled set, all in the grant's own namespace (the scope builds every key under it, so another namespace's rows
//! cannot be named: they answer as absent, INV-MD-02):
//! - `OutboxScan` (read-only): get and range-read OutboxEvent `0x70`; get OutboxConsumer `0x72`. No write of any
//!   family, the cursor included.
//! - `FeedDelivery` (one page, built after that page's revalidation): get and range-read `0x70`; get and
//!   compare-and-set `0x72` of the scope's OWN consumer ID only, forward only from the value this transaction read; get
//!   and put Job `0x82` and JobIdempotencyIndex `0x86`; get, range-read, put and delete JobQueueIndex `0x83` (a job's
//!   queue row moves with its state); get (read only) BucketRecord `0x03` and ObjectVersion `0x11`, which the event
//!   delivery reads for the bucket's name and the version's user metadata; get and range-read (read only)
//!   PluginBinding `0x80`, the event's bucket's binding head and rows, which decide whether the bucket's bindings
//!   observe the event (WP-D1-07 task 3 part 2). Any outbox write or delete (`0x70`, `0x71`), any write or delete of
//!   `0x03`, `0x11` or `0x80`, and every other family is refused.
//!   PublicationMarker `0x16` is write-only and only as the commit's own standalone marker, in a transaction that also
//!   wrote an admitted row ([`ScopeGate::marker`]): no typed get, put or delete of `0x16`, no marker-only commit.
//!
//! Locking ahead, guards, fenced reads, `resolve` and read snapshots are refused under both purposes: neither feed uses
//! them, and none names a family the gate could check.
//!
//! (P9 9b-1; nv-stx5's SEAM-03 ruling Q1) [`ScopePurpose::ClusterBootstrap`] is restricted the same way: get and put
//! of the system-scope administrative ClusterBootstrap `0x2B` latch only, its key under the system administrative header
//! `01 20 00`; no scan, no delete, no other family or domain, no marker (its commit is self-marked: the latch records the
//! scope's CommitId), and the unchecked operations are refused.
//!
//! (R-CRED; nv-stx5's and nv-stx's SEAM-03 rulings of 10 November 2026, points 3-5) The owner-mint form of that scope
//! (a grant carrying the funnel's drawn pair, `MetadataScope::for_cluster_bootstrap`) also reaches the pair's own
//! namespace, for the first owner's rows written in the latch's transaction, and only: get and put of the
//! PolicyStripe `0x05` principal mirror (stripe kind `0x03`, value `LocalUser` homed in the scope's tenant), the
//! S3Credential `0x08` and the S3CredentialById `0x45`. Each of those puts is insert-only (expected absent: an
//! existing row is a conflict, never an overwrite); one transaction writes at most one row of each of `0x2B`, `0x05`,
//! `0x08` and `0x45`; and the `0x08` body, the `0x45` key and the latch body name one credential ID.

use nv_stx_errors::{NvStxError, md};

use crate::authority::{
    BootstrapView, FAMILY_BUCKET_RECORD, FAMILY_CLUSTER_BOOTSTRAP, FAMILY_JOB,
    FAMILY_JOB_IDEMPOTENCY_INDEX, FAMILY_JOB_QUEUE_INDEX, FAMILY_OBJECT_VERSION,
    FAMILY_OUTBOX_CONSUMER, FAMILY_OUTBOX_EVENT, FAMILY_PLUGIN_BINDING, FAMILY_POLICY_STRIPE,
    FAMILY_S3_CREDENTIAL, FAMILY_S3_CREDENTIAL_BY_ID, MarkerPut, MdError, MetadataScope,
    OutboxConsumerKey, PublicationMarkerKey, Record, RecordKey, STRIPE_SCOPE_PRINCIPAL,
    ScopePurpose, Versioned,
};
use crate::key::{DomainClass, ScopeHeader, read_header};
use crate::records::outbox::OutboxConsumer;
use crate::records::principal_mirror::{HomeCode, PrincipalKindCode};

/// What a typed operation does to a family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FamilyOp {
    /// A point read (`get`, `get_for_update`, `get_many`).
    Get,
    /// A range read (`scan`, `outbox_after`, `heads_after`, `index_definitions_after`, `job_queue_after`,
    /// `last_audit_batch`).
    Scan,
    /// A write (`put`, `put_if_revision`, `emit`).
    Put,
    /// A delete.
    Delete,
}

/// Whether `purpose` restricts families at all: only the two outbox-grant purposes do.
pub fn restricts(purpose: ScopePurpose) -> bool {
    matches!(
        purpose,
        ScopePurpose::OutboxScan | ScopePurpose::FeedDelivery | ScopePurpose::ClusterBootstrap
    )
}

/// The purpose-level family table: whether `op` on (`domain`, `family`) is admitted under `purpose` before the cursor
/// rules ([`ScopeGate::put`]). Every purpose that does not [`restricts`] admits everything (unchanged behaviour).
pub fn family_admitted(
    purpose: ScopePurpose,
    domain: DomainClass,
    family: u8,
    op: FamilyOp,
) -> bool {
    use FamilyOp::{Delete, Get, Put, Scan};
    if !restricts(purpose) {
        return true;
    }
    if purpose == ScopePurpose::ClusterBootstrap {
        // SEAM-03 INV-MD-02: the bootstrap scope reaches its one latch (nv-stx5, Q1) and, in its owner-mint form, the
        // drawn pair's owner rows (R-CRED, point 4); the key check confines both to their own headers
        return matches!(op, Get | Put)
            && match domain {
                DomainClass::Administrative => family == FAMILY_CLUSTER_BOOTSTRAP,
                DomainClass::Namespace => matches!(
                    family,
                    FAMILY_POLICY_STRIPE | FAMILY_S3_CREDENTIAL | FAMILY_S3_CREDENTIAL_BY_ID
                ),
                _ => false,
            };
    }
    // SEAM-03 INV-MD-02: a grant scope reaches its own namespace's domain only
    if domain != DomainClass::Namespace {
        return false;
    }
    match purpose {
        // SEAM-03 INV-MD-02: S6.25 (F) ruling 3 (SEAM-14), outbox partition reads and cursor reads; no write at all
        ScopePurpose::OutboxScan => matches!(
            (family, op),
            (FAMILY_OUTBOX_EVENT, Get | Scan) | (FAMILY_OUTBOX_CONSUMER, Get)
        ),
        // SEAM-03 INV-MD-02: S6.25 (F) ruling 2 (SEAM-14), the scan's reads, the job rows, the own cursor, and the
        // event's bucket and version read-only
        ScopePurpose::FeedDelivery => matches!(
            (family, op),
            (FAMILY_OUTBOX_EVENT, Get | Scan)
                | (FAMILY_OUTBOX_CONSUMER, Get | Put)
                | (FAMILY_JOB, Get | Put)
                | (FAMILY_JOB_QUEUE_INDEX, Get | Scan | Put | Delete)
                | (FAMILY_JOB_IDEMPOTENCY_INDEX, Get | Put)
                | (FAMILY_BUCKET_RECORD | FAMILY_OBJECT_VERSION, Get)
                // SEAM-03 INV-MD-02: WP-D1-07 task 3 part 2 (rulings of 10 November 2026), the event's bucket's
                // binding head and rows read only, so a delivery under the grant follows the same binding plan as one
                // under a live context (SEAM-16 INV-EXT-18)
                | (FAMILY_PLUGIN_BINDING, Get | Scan)
        ),
        _ => true,
    }
}

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

/// One transaction's gate (module doc). Built at `begin` from the transaction's scope.
#[derive(Debug)]
pub struct ScopeGate {
    purpose: ScopePurpose,
    /// The scope's own namespace key header (`key_format, 0x30, tenant, namespace`): under a grant purpose every key
    /// must be `header ‖ R::FAMILY ‖ …`, whatever its `RecordKey` impl claims.
    header: Vec<u8>,
    /// `FeedDelivery`: the encoded key bytes of the scope's own consumer's cursor rows, up to the partition (2 bytes).
    own_cursor: Option<Vec<u8>>,
    /// `FeedDelivery`: each own cursor row this transaction read, with its `acked_order` and revision (`None`: absent).
    cursors: Vec<(Vec<u8>, CursorSeen)>,
    /// Whether this transaction wrote (put or deleted) a row the gate admitted: a `FeedDelivery` commit writes its
    /// marker only then.
    wrote: bool,
    /// `ClusterBootstrap`: the system administrative header `01 20 00` the latch key starts with (the namespace
    /// `header` is the owner-mint scope's pair, or empty for the system-only scope).
    admin_header: Vec<u8>,
    /// `ClusterBootstrap` (R-CRED): the families this transaction has written, at most one row of each.
    bootstrap_wrote: Vec<u8>,
    /// `ClusterBootstrap` (R-CRED): the credential ID the first of `0x08`, `0x45` and the latch named; the others must
    /// name the same.
    bootstrap_credential: Option<Vec<u8>>,
    /// `ClusterBootstrap` (R-CRED): the scope's tenant bytes, the mirror's only admitted home.
    bootstrap_tenant: Option<[u8; 16]>,
}

/// A cursor row as this transaction read it: its `acked_order` and revision, `None` when absent.
type CursorSeen = Option<(u64, u64)>;

impl ScopeGate {
    /// The gate of a transaction under `scope`.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a `FeedDelivery` scope without a consumer (no product constructor builds one); the
    /// key codec's errors.
    pub fn new(scope: &MetadataScope) -> Result<Self, MdError> {
        let own_cursor = match scope.purpose() {
            ScopePurpose::FeedDelivery => {
                let consumer = scope.delivery_consumer().ok_or_else(violation)?;
                let mut k = OutboxConsumerKey {
                    consumer_id: consumer.to_owned(),
                    partition: 0,
                }
                .encode(scope)?;
                // the partition is the key's last two bytes (u16): what is left names the consumer
                k.truncate(k.len().saturating_sub(2));
                Some(k)
            }
            _ => None,
        };
        let (t, n) = (scope.tenant_id(), scope.namespace_id());
        let header = match (t, n) {
            (Some(t), Some(n)) => ScopeHeader::namespace(t.as_bytes(), n.as_bytes())?
                .as_bytes()
                .to_vec(),
            _ => Vec::new(),
        };
        let bootstrap = scope.purpose() == ScopePurpose::ClusterBootstrap;
        let admin_header = if bootstrap {
            // (P9 9b-1) the system administrative header `01 20 00`: the latch key less its family byte
            let mut k = crate::key::KeyBuf::administrative(
                crate::key::AdminScope::System,
                FAMILY_CLUSTER_BOOTSTRAP,
            )?
            .finish()?;
            k.pop();
            k
        } else {
            Vec::new()
        };
        Ok(Self {
            purpose: scope.purpose(),
            header,
            own_cursor,
            cursors: Vec::new(),
            wrote: false,
            admin_header,
            bootstrap_wrote: Vec::new(),
            bootstrap_credential: None,
            bootstrap_tenant: t.filter(|_| bootstrap).map(|t| *t.as_bytes()),
        })
    }

    /// Under a grant purpose: `key` is a key of this scope's own namespace and names a record of family `family` (the
    /// logical family under an ObjectGroup `0xE7` key, so an object's `0x11` version qualifies) (INV-MD-02). A forged
    /// key of another namespace or family is refused before the store sees it.
    fn own_key(&self, family: u8, key: &[u8]) -> Result<(), MdError> {
        if !self.restricted() {
            return Ok(());
        }
        // SEAM-03 INV-MD-02: a grant scope reaches only its own namespace, and only the family it names; the bootstrap
        // scope's latch key only under the system administrative header
        let named = read_header(key).is_ok_and(|(h, _)| h.record_family == family);
        let prefix = if self.purpose == ScopePurpose::ClusterBootstrap
            && family == FAMILY_CLUSTER_BOOTSTRAP
        {
            &self.admin_header
        } else {
            &self.header
        };
        if prefix.is_empty() || !key.starts_with(prefix.as_slice()) || !named {
            return Err(violation());
        }
        // SEAM-03 INV-MD-02: (R-CRED, point 4) under the bootstrap scope a PolicyStripe key is the principal mirror's
        if self.purpose == ScopePurpose::ClusterBootstrap
            && family == FAMILY_POLICY_STRIPE
            && key.get(prefix.len().saturating_add(1)) != Some(&STRIPE_SCOPE_PRINCIPAL)
        {
            return Err(violation());
        }
        Ok(())
    }

    /// (R-CRED; nv-stx5's and nv-stx's SEAM-03 rulings, points 3-5) The bootstrap scope's write rules (module doc):
    /// owner rows insert-only, one row per family, the mirror homed `LocalUser` in the scope's tenant, one credential
    /// ID across `0x08`, `0x45` and the latch.
    fn bootstrap_put<R: Record>(
        &mut self,
        key: &[u8],
        v: &R,
        expected: Option<Option<u64>>,
    ) -> Result<(), MdError> {
        // SEAM-03 INV-MD-16: the owner rows are created on a fresh namespace, never overwritten (nv-stx, point 4)
        if R::FAMILY != FAMILY_CLUSTER_BOOTSTRAP && expected != Some(None) {
            return Err(violation());
        }
        // SEAM-03 INV-MD-02: one latch and one owner, at most four rows (nv-stx5, point 4)
        if self.bootstrap_wrote.contains(&R::FAMILY) {
            return Err(violation());
        }
        let credential: Option<&[u8]> = match (R::FAMILY, v.bootstrap_view()) {
            (
                FAMILY_POLICY_STRIPE,
                BootstrapView::Mirror {
                    kind,
                    home,
                    home_tenant,
                },
            ) => {
                // SEAM-02 INV-DM-30: a LocalUser homed in the scope's own tenant, checked on the value
                let own = self.bootstrap_tenant.as_ref().map(<[u8; 16]>::as_slice);
                if kind != PrincipalKindCode::LocalUser as i32
                    || home != HomeCode::Tenant as i32
                    || own != Some(home_tenant)
                {
                    return Err(violation());
                }
                None
            }
            (FAMILY_S3_CREDENTIAL, BootstrapView::Credential { credential_id }) => {
                Some(credential_id)
            }
            // the 0x45 key's tail is the credential ID (§3.4.4)
            (FAMILY_S3_CREDENTIAL_BY_ID, _) => key.len().checked_sub(16).and_then(|i| key.get(i..)),
            (FAMILY_CLUSTER_BOOTSTRAP, BootstrapView::Latch { credential_id }) => {
                (!credential_id.is_empty()).then_some(credential_id)
            }
            _ => return Err(violation()),
        };
        if let Some(c) = credential {
            // SEAM-03 INV-MD-38: the 0x08 body, the 0x45 key and the latch name one credential (nv-stx5, point 4)
            match &self.bootstrap_credential {
                Some(seen) if seen.as_slice() != c => return Err(violation()),
                Some(_) => {}
                None => self.bootstrap_credential = Some(c.to_vec()),
            }
        }
        self.bootstrap_wrote.push(R::FAMILY);
        Ok(())
    }

    /// Whether this gate restricts anything (module doc).
    pub fn restricted(&self) -> bool {
        restricts(self.purpose)
    }

    /// Whether `key` is a cursor row of this scope's own consumer.
    fn own_cursor(&self, key: &[u8]) -> bool {
        self.own_cursor.as_ref().is_some_and(|p| {
            key.len() == p.len().saturating_add(2) && key.starts_with(p.as_slice())
        })
    }

    fn admit(&self, domain: DomainClass, family: u8, op: FamilyOp) -> Result<(), MdError> {
        if family_admitted(self.purpose, domain, family, op) {
            Ok(())
        } else {
            Err(violation())
        }
    }

    /// Before a point read of `R` at `key` (`get`, `get_for_update`, each key of `get_many`).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` outside the purpose's set (module doc), or another consumer's cursor under `FeedDelivery`.
    // SEAM-03 INV-MD-02: a grant scope reads only the ruled families
    pub fn get<R: Record>(&self, key: &[u8]) -> Result<(), MdError> {
        self.admit(R::DOMAIN, R::FAMILY, FamilyOp::Get)?;
        self.own_key(R::FAMILY, key)?;
        if self.purpose == ScopePurpose::FeedDelivery
            && R::FAMILY == FAMILY_OUTBOX_CONSUMER
            && !self.own_cursor(key)
        {
            return Err(violation());
        }
        Ok(())
    }

    /// After a point read of `R` at `key` answered `got`: a `FeedDelivery` gate remembers each own cursor row's value,
    /// the base its compare-and-set must move forward from.
    pub fn read<R: Record>(&mut self, key: &[u8], got: Option<&Versioned<R>>) {
        if self.purpose != ScopePurpose::FeedDelivery || R::FAMILY != FAMILY_OUTBOX_CONSUMER {
            return;
        }
        let seen = got.and_then(|v| cursor_of(&v.record).map(|c| (c.acked_order, v.revision)));
        self.cursors.retain(|(k, _)| k.as_slice() != key);
        self.cursors.push((key.to_vec(), seen));
    }

    /// Before a range read of namespace-domain `family`.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` outside the purpose's set.
    pub fn scan(&self, family: u8) -> Result<(), MdError> {
        self.admit(DomainClass::Namespace, family, FamilyOp::Scan)
    }

    /// Before a typed range read of `R` (`GuardedTxn::scan`), by the record's own domain and family. Its bounds are
    /// built by the codec under the transaction's own scope (INV-MD-07), so the namespace needs no key check here.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` outside the purpose's set.
    // SEAM-03 INV-MD-02: a grant scope range-reads only the ruled families, through `scan` as through the named reads
    pub fn scan_of<R: Record>(&self) -> Result<(), MdError> {
        self.admit(R::DOMAIN, R::FAMILY, FamilyOp::Scan)
    }

    /// Before a write of `v` (`R`) at `key`. `expected` is the compare-and-set revision of `put_if_revision`
    /// (`Some(None)`: expected absent) and `None` for a plain `put`.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` outside the purpose's set; under `FeedDelivery`, a cursor write that is not this scope's own
    /// consumer's, not a compare-and-set at the revision this transaction read, or not forward of the value it read.
    // SEAM-03 INV-MD-02: S6.25 (F) condition 2 (SEAM-14), the cursor moves forward only, by compare-and-set
    pub fn put<R: Record>(
        &mut self,
        key: &[u8],
        v: &R,
        expected: Option<Option<u64>>,
    ) -> Result<(), MdError> {
        self.admit(R::DOMAIN, R::FAMILY, FamilyOp::Put)?;
        self.own_key(R::FAMILY, key)?;
        if self.purpose == ScopePurpose::ClusterBootstrap {
            self.bootstrap_put(key, v, expected)?;
        }
        if self.purpose != ScopePurpose::FeedDelivery || R::FAMILY != FAMILY_OUTBOX_CONSUMER {
            self.wrote = true;
            return Ok(());
        }
        if !self.own_cursor(key) {
            return Err(violation());
        }
        let Some(expected) = expected else {
            return Err(violation());
        };
        let Some((_, seen)) = self.cursors.iter().find(|(k, _)| k.as_slice() == key) else {
            return Err(violation());
        };
        let (base, revision) = match seen {
            Some((acked, rev)) => (*acked, Some(*rev)),
            None => (0, None),
        };
        let next = cursor_of(v).map(|c| c.acked_order);
        if revision != expected || next.is_none_or(|n| n <= base) {
            return Err(violation());
        }
        self.wrote = true;
        Ok(())
    }

    /// Before a delete of `R` at `key`.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` outside the purpose's set.
    pub fn delete<R: Record>(&mut self, key: &[u8]) -> Result<(), MdError> {
        self.admit(R::DOMAIN, R::FAMILY, FamilyOp::Delete)?;
        self.own_key(R::FAMILY, key)?;
        self.wrote = true;
        Ok(())
    }

    /// Before an operation that names no family the gate can check (`lock_ahead`, `guard`, a fenced read).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` under either grant purpose.
    pub fn unchecked(&self) -> Result<(), MdError> {
        if self.restricted() {
            return Err(violation());
        }
        Ok(())
    }

    /// Before `commit` writes `m`, the transaction's own PublicationMarker (`0x16`, SEAM-20 INV-ERR-13).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` under `OutboxScan`, which writes nothing; under `FeedDelivery`, an object-grouped marker or
    /// a commit that wrote no admitted row (no standalone marker write).
    // SEAM-03 INV-MD-02: S6.25 (F) ruling 2 Q3(a) (SEAM-14), 0x16 is write-only, the commit's own marker beside a write
    pub fn marker(&self, m: &MarkerPut) -> Result<(), MdError> {
        match self.purpose {
            // (P9 9b-1) the bootstrap scope's commit is self-marked: it never writes a marker row
            ScopePurpose::OutboxScan | ScopePurpose::ClusterBootstrap => Err(violation()),
            ScopePurpose::FeedDelivery
                if !self.wrote || !matches!(m.key(), PublicationMarkerKey::Standalone { .. }) =>
            {
                Err(violation())
            }
            _ => Ok(()),
        }
    }
}

/// Refuses a scope-level call no gate can follow (`resolve`, `read_snapshot`, every CP-019 path outside
/// `GuardedTxn`) under either grant purpose.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` under `OutboxScan` or `FeedDelivery`.
pub fn refuse_grant_scope(scope: &MetadataScope) -> Result<(), MdError> {
    if restricts(scope.purpose()) {
        return Err(violation());
    }
    Ok(())
}

/// The cursor body of a `0x72` record, through its own codec (`None` for any other record or a body that fails it).
fn cursor_of<R: Record>(v: &R) -> Option<OutboxConsumer> {
    if R::FAMILY != FAMILY_OUTBOX_CONSUMER {
        return None;
    }
    let mut body = Vec::new();
    v.encode_body(&mut body).ok()?;
    <OutboxConsumer as Record>::decode_body(&body, <OutboxConsumer as Record>::SCHEMA_VERSION).ok()
}

// the hand-written allow-list over every family code (ruling D3), and the cursor rules
#[cfg(test)]
mod tests;
