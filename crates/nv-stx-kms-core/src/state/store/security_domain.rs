//! Security domains and their registered default suites (family 0x11, `SecurityDomainRecord` 0x2211), and the BEP a
//! pool batch creates at its first lease (WP-M0-20 task 4c slice 2c; XO rulings of 13 Nov 2026, option (B)).
//!
//! **Registration** ([`Store::register_security_domain_admitted`], `KmsAdmin` op 0x0201, SEAM-22 §3.19 row 0x0201):
//! one transaction that (i) ensures the namespace's key domain, (ii) adds the security domain to it if absent,
//! (iii) records the security domain's default suite (equal = no change; another suite = `Conflict`), and (iv) with a
//! BEP ID, writes the BEP projection (equal = no change; another profile under that ID, in this namespace or any other,
//! = `Conflict`). Any refusal writes nothing of the op.
//!
//! **First use** ([`StoreView::first_use_bep`], [`WithFirstUseBep`], [`Store::record_pool_lease`]): an `IssueDekBatch`
//! naming a BEP the store does not hold creates it only when the batch's security domain is registered to the
//! session's own namespace and the batch's suite is that security domain's registered default. The decision sees the
//! pending BEP through [`WithFirstUseBep`] (`decide_lease` itself is unchanged), and the BEP is written in the same
//! transaction as the pool lease record that the grant commits, after every rule is checked again inside it. A BEP is
//! never changed once written (SEAM-02 INV-DM-13); `UnwrapDeks` never creates one.
//!
//! **Run-time key domains**: a namespace with no key domain gets one here only from the caller's `new_domain` (a
//! decision-only record with no root material). A `local-software` domain needs ARR for its roots, which only genesis
//! holds (`roots` module docs; XO ruling of 10 November 2026), so `serve` passes none and such a request is refused
//! [`RUNTIME_ROOTS_REFUSAL`] with nothing written.
//!
//! **Backups**: family 0x11 is not in `BACKUP_NAMESPACE_FAMILIES` (the bundle's family set is `backup-bundle.v1.md`'s).
//! After a restore a security domain has no registered default until op 0x0201 records it again; until then no BEP is
//! created at first use (fail closed). Existing BEPs (family 0x18) travel with the bundle.

use nv_stx_kms_proto::keyref::KeyDomain;
use nv_stx_types::id::{BucketEncryptionProfileId, SecurityDomainId};
use nv_stx_types::scope::NamespaceScope;
use redb::{ReadTransaction, ReadableDatabase, ReadableTable, WriteTransaction};

use super::{
    AdmittedNonce, NonceWriteFailed, RUNTIME_ROOTS_REFUSAL, Store, StoreError, StoreView, io, table,
};
use crate::policy::{
    AuditIndex, AuditReserveTier, BepView, DomainState, DomainView, LeaseRecord, PolicyView,
    Recipient, RevocationSeq, StateView, VersionView,
};
use crate::state::codec::Record;
use crate::state::families::{
    Family, authority_key, bep_family_prefix, bep_key, bep_of_key, domain_key, security_domain_key,
};
use crate::state::records::{
    BepRecord, MAX_SECURITY_DOMAINS, NamespaceKeyDomainRecord, SecurityDomainRecord,
};

/// What op 0x0201 registers: a security domain of the request's namespace, its default suite, and optionally one BEP
/// at that suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityDomainRegistration {
    /// The security domain.
    pub security_domain: SecurityDomainId,
    /// The BEP to write now, if any.
    pub bep: Option<BucketEncryptionProfileId>,
    /// The default record encryption suite code (`ReprTag.code`).
    pub suite_code: u16,
    /// Its version.
    pub suite_version: u16,
}

/// What one registration changed. All false: an idempotent replay, nothing written but the admitted nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Registered {
    /// The namespace's key domain was created.
    pub domain_created: bool,
    /// The security domain was not in the namespace before and is now.
    pub security_domain_added: bool,
    /// The BEP projection was written.
    pub bep_created: bool,
    /// The security domain's default suite was recorded.
    pub default_recorded: bool,
}

/// A BEP the next pool lease may create (made only by [`StoreView::first_use_bep`]; its fields are private, and
/// [`Store::record_pool_lease`] checks every rule again before writing it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirstUseBep {
    scope: NamespaceScope,
    bep: BucketEncryptionProfileId,
    record: BepRecord,
}

impl FirstUseBep {
    /// The namespace it would be created in (the session's).
    pub fn scope(&self) -> &NamespaceScope {
        &self.scope
    }

    /// The BEP ID.
    pub fn bep(&self) -> BucketEncryptionProfileId {
        self.bep
    }

    /// The projection it would hold: the registered security domain and its default suite.
    pub fn record(&self) -> &BepRecord {
        &self.record
    }

    fn view(&self) -> BepView {
        BepView {
            security_domain: self.record.security_domain,
            suite_code: self.record.suite_code,
            suite_version: self.record.suite_version,
        }
    }
}

/// A [`StateView`] that answers one BEP the store does not hold yet as the pending first-use projection, and every
/// other read as the wrapped view (so `decide_lease` decides a first-use batch exactly as it would with the BEP
/// stored). With `None` it is the wrapped view.
pub struct WithFirstUseBep<'a, V: StateView + ?Sized> {
    view: &'a V,
    first: Option<&'a FirstUseBep>,
}

impl<'a, V: StateView + ?Sized> WithFirstUseBep<'a, V> {
    /// `view`, plus `first` when a batch may create its BEP.
    pub fn new(view: &'a V, first: Option<&'a FirstUseBep>) -> Self {
        WithFirstUseBep { view, first }
    }
}

impl<V: StateView + ?Sized> StateView for WithFirstUseBep<'_, V> {
    fn authority_id(&self) -> nv_stx_types::id::KeyAuthorityId {
        self.view.authority_id()
    }
    fn applying(&self) -> (nv_stx_kms_proto::lease_types::AuthorityStamp, AuditIndex) {
        self.view.applying()
    }
    fn revocation_seq(&self) -> RevocationSeq {
        self.view.revocation_seq()
    }
    fn audit_tier(&self) -> AuditReserveTier {
        self.view.audit_tier()
    }
    fn admission_floored(&self, admission: nv_stx_types::id::AdmissionId) -> bool {
        self.view.admission_floored(admission)
    }
    fn admission_feed_valid_until(&self) -> Option<nv_stx_locks::UnixMillis> {
        self.view.admission_feed_valid_until()
    }
    fn domain(&self, scope: &NamespaceScope) -> Option<DomainView> {
        self.view.domain(scope)
    }
    fn policy(&self, domain: &KeyDomain) -> Option<PolicyView> {
        self.view.policy(domain)
    }
    fn current_version(&self, domain: &KeyDomain) -> Option<VersionView> {
        self.view.current_version(domain)
    }
    fn version(
        &self,
        scope: &NamespaceScope,
        key_id: nv_stx_types::id::KeyId,
        version: nv_stx_kms_proto::keyref::KeyVersion,
    ) -> Option<VersionView> {
        self.view.version(scope, key_id, version)
    }
    fn lease(
        &self,
        scope: &NamespaceScope,
        lease_id: nv_stx_types::id::LeaseId,
    ) -> Option<LeaseRecord> {
        self.view.lease(scope, lease_id)
    }
    fn instance_assigned(&self, scope: &NamespaceScope, recipient: &Recipient) -> bool {
        self.view.instance_assigned(scope, recipient)
    }
    fn lb_configured(&self, scope: &NamespaceScope) -> Vec<nv_stx_kms_proto::registry::KeyPurpose> {
        self.view.lb_configured(scope)
    }
    fn is_restore_target(&self, scope: &NamespaceScope, recipient: &Recipient) -> bool {
        self.view.is_restore_target(scope, recipient)
    }
    fn bep(&self, scope: &NamespaceScope, bep: BucketEncryptionProfileId) -> Option<BepView> {
        // the stored projection wins; the pending one answers only its own (namespace, BEP) and only while absent
        self.view.bep(scope, bep).or_else(|| {
            self.first
                .filter(|f| f.scope == *scope && f.bep == bep)
                .map(FirstUseBep::view)
        })
    }
    fn read_fault(&self) -> bool {
        self.view.read_fault()
    }
}

/// Whether a BEP projection with ID `bep` exists under any namespace but `scope`'s (a scan of family 0x18's keys; no
/// value is opened). BEP IDs are drawn at random (SEAM-02), so one ID names one profile everywhere: a second namespace
/// claiming an existing ID is refused rather than given a projection of its own.
fn bep_held_elsewhere(
    t: &impl ReadableTable<&'static [u8], &'static [u8]>,
    scope: &NamespaceScope,
    bep: &BucketEncryptionProfileId,
) -> Result<bool, StoreError> {
    let own = bep_key(scope, bep);
    let prefix = bep_family_prefix();
    for item in t.range(prefix.as_slice()..).map_err(io)? {
        let (k, _) = item.map_err(io)?;
        let k = k.value();
        if !k.starts_with(&prefix) {
            break;
        }
        if k != own.as_slice() && bep_of_key(k) == Some(bep.as_bytes().as_slice()) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The registered default of `(scope, sd)` from an open table, refusing a value that names another security domain.
fn sd_record_in(
    store: &Store,
    t: &impl ReadableTable<&'static [u8], &'static [u8]>,
    scope: &NamespaceScope,
    sd: &SecurityDomainId,
) -> Result<Option<SecurityDomainRecord>, StoreError> {
    match store.get_in::<SecurityDomainRecord>(t, &security_domain_key(scope, sd))? {
        Some(r) if r.security_domain != *sd => Err(StoreError::Corrupt {
            family: Family::SecurityDomain.code(),
        }),
        r => Ok(r),
    }
}

impl Store {
    /// `KmsAdmin` op 0x0201 in one write transaction (module docs, steps (i)-(iv)), with the admitted nonce
    /// (SEAM-14 OD-AUZ-27: the nonce commits with the op, never after it).
    ///
    /// `new_domain` is the key domain this member creates for a namespace without one (a decision-only record, written
    /// with the registered security domain added); `None` refuses such a namespace with [`RUNTIME_ROOTS_REFUSAL`].
    ///
    /// # Errors
    /// `Unsupported(RUNTIME_ROOTS_REFUSAL)` for a namespace without a key domain and no `new_domain`; `Invalid` for a
    /// `new_domain` of another namespace or authority; `Conflict` for a key domain that is not `Active`, a namespace at
    /// its security-domain limit, a security domain registered at another suite, or a BEP ID held by another profile
    /// in this or any other namespace; `NotFound("authority")`; [`NonceWriteFailed`] when the nonce cannot be written.
    /// On any `Err` nothing is written (the caller writes the nonce alone, [`Store::record_admin_nonce`]).
    pub(crate) fn register_security_domain_admitted<
        E: From<StoreError> + From<NonceWriteFailed>,
    >(
        &self,
        e: &super::EntryContext,
        scope: &NamespaceScope,
        reg: &SecurityDomainRegistration,
        new_domain: Option<&NamespaceKeyDomainRecord>,
        nonce: &AdmittedNonce,
    ) -> Result<Registered, E> {
        let sd = reg.security_domain;
        let default = SecurityDomainRecord {
            security_domain: sd,
            suite_code: reg.suite_code,
            suite_version: reg.suite_version,
        };
        // the record's own rules (no 0x0000, no `none`) before any transaction opens
        default.to_record_bytes().map_err(StoreError::Record)?;
        if let Some(d) = new_domain {
            if d.scope != *scope {
                return Err(StoreError::Invalid("domain scope").into());
            }
            self.check_new_domain(d)?;
        }
        self.write_or(e, |txn: &WriteTransaction| {
            // (i) EnsureKeyDomain
            let mut dt = Self::open_table(txn, Family::Domain)?;
            let dkey = domain_key(scope);
            let (mut domain, domain_created) =
                match self.get_in::<NamespaceKeyDomainRecord>(&dt, &dkey)? {
                    Some(d) => (d, false),
                    None => {
                        // SEAM-22 INV-KMS-03: never a local-software domain without root material (roots module)
                        let d = new_domain.ok_or(StoreError::Unsupported(RUNTIME_ROOTS_REFUSAL))?;
                        let a = Self::open_table(txn, Family::Authority)?;
                        if a.get(authority_key().as_slice()).map_err(io)?.is_none() {
                            return Err(StoreError::NotFound("authority").into());
                        }
                        (d.clone(), true)
                    }
                };
            if domain.state != DomainState::Active || domain.restore.is_some() {
                return Err(StoreError::Conflict("key domain not Active").into());
            }
            // (ii) the security domain joins the namespace if absent (a domain created now held none before)
            let inserted = domain.security_domains.insert(sd);
            let security_domain_added = domain_created || inserted;
            if domain.security_domains.len() > MAX_SECURITY_DOMAINS {
                return Err(StoreError::Conflict("security domain limit").into());
            }
            if domain_created || security_domain_added {
                self.put_in(&mut dt, &dkey, &domain)?;
            }
            // (iii) the registered default: written once, never changed
            let mut st = Self::open_table(txn, Family::SecurityDomain)?;
            let default_recorded = match sd_record_in(self, &st, scope, &sd)? {
                Some(old) if old == default => false,
                Some(_) => {
                    return Err(StoreError::Conflict("security domain default").into());
                }
                None => {
                    self.put_in(&mut st, &security_domain_key(scope, &sd), &default)?;
                    true
                }
            };
            // (iv) the BEP projection at the default (SEAM-02 INV-DM-13: never changed once written)
            let bep_created = match reg.bep {
                None => false,
                Some(bep) => {
                    let rec = BepRecord {
                        security_domain: sd,
                        suite_code: reg.suite_code,
                        suite_version: reg.suite_version,
                    };
                    let mut bt = Self::open_table(txn, Family::BucketProfile)?;
                    let key = bep_key(scope, &bep);
                    match self.get_in::<BepRecord>(&bt, &key)? {
                        Some(old) if old == rec => false,
                        Some(_) => return Err(StoreError::Conflict("bep").into()),
                        None if bep_held_elsewhere(&bt, scope, &bep)? => {
                            return Err(StoreError::Conflict("bep").into());
                        }
                        None => {
                            self.put_in(&mut bt, &key, &rec)?;
                            true
                        }
                    }
                }
            };
            // SEAM-14 OD-AUZ-27: the nonce the op was admitted with commits with the op
            self.put_admin_nonce(txn, nonce)
                .map_err(|_| NonceWriteFailed)?;
            Ok(Registered {
                domain_created,
                security_domain_added,
                bep_created,
                default_recorded,
            })
        })
    }

    /// Records a granted pool lease ([`Store::record_lease`]) and, with `first_use`, creates its BEP in the same
    /// transaction. Returns whether the BEP was written.
    ///
    /// Inside the transaction every first-use rule is checked again: the lease is in `first_use`'s namespace and
    /// security domain; the key domain is `Active` and holds the security domain; the security domain's registered
    /// default is exactly the BEP's suite; the BEP ID is held by no profile in any namespace (an equal one already in
    /// this namespace is not written again).
    ///
    /// # Errors
    /// `Invalid` for another authority's key or a lease outside `first_use`'s namespace or security domain;
    /// `Conflict` when a first-use rule no longer holds; [`Store::record_lease`]'s. On any `Err` nothing is written.
    pub fn record_pool_lease(
        &self,
        e: &super::EntryContext,
        rec: &LeaseRecord,
        first_use: Option<&FirstUseBep>,
    ) -> Result<bool, StoreError> {
        if *rec.key.authority() != self.authority {
            return Err(StoreError::Invalid("lease.key.authority"));
        }
        self.write(e, |txn| {
            let created = match first_use {
                None => false,
                Some(f) => {
                    let sd = f.record.security_domain;
                    if *rec.key.domain().scope() != f.scope
                        || rec.key.domain().security_domain() != Some(sd)
                    {
                        return Err(StoreError::Invalid("first-use bep scope"));
                    }
                    let domain = self
                        .get_in::<NamespaceKeyDomainRecord>(
                            &Self::open_table(txn, Family::Domain)?,
                            &domain_key(&f.scope),
                        )?
                        .ok_or(StoreError::Conflict("first-use bep: no key domain"))?;
                    if domain.state != DomainState::Active || !domain.security_domains.contains(&sd)
                    {
                        return Err(StoreError::Conflict(
                            "first-use bep: security domain not in the namespace",
                        ));
                    }
                    let st = Self::open_table(txn, Family::SecurityDomain)?;
                    let registered = sd_record_in(self, &st, &f.scope, &sd)?;
                    if registered.map(|r| (r.suite_code, r.suite_version))
                        != Some((f.record.suite_code, f.record.suite_version))
                    {
                        return Err(StoreError::Conflict(
                            "first-use bep: not the registered default",
                        ));
                    }
                    let mut bt = Self::open_table(txn, Family::BucketProfile)?;
                    let key = bep_key(&f.scope, &f.bep);
                    match self.get_in::<BepRecord>(&bt, &key)? {
                        Some(old) if old == f.record => false,
                        Some(_) => return Err(StoreError::Conflict("bep")),
                        None if bep_held_elsewhere(&bt, &f.scope, &f.bep)? => {
                            return Err(StoreError::Conflict("bep"));
                        }
                        None => {
                            self.put_in(&mut bt, &key, &f.record)?;
                            true
                        }
                    }
                }
            };
            self.record_lease_in(txn, e, rec)?;
            Ok(created)
        })
    }

    /// The registered default suite of `(scope, sd)`, read in its own snapshot (tests and the admin path's oracle).
    ///
    /// # Errors
    /// `Io`, `Corrupt` or `Quarantine`.
    pub fn security_domain_record(
        &self,
        scope: &NamespaceScope,
        sd: &SecurityDomainId,
    ) -> Result<Option<SecurityDomainRecord>, StoreError> {
        let rtx = self.db.begin_read().map_err(io)?;
        match rtx.open_table(table(Family::SecurityDomain)) {
            // a store created before family 0x11 has no table: no security domain has a registered default
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
            t => sd_record_in(self, &t.map_err(io)?, scope, sd),
        }
    }

    /// [`Store::verify_records`]' check of family 0x11: every value opens, decodes and names its key's security
    /// domain. A store created before the family has none.
    pub(super) fn verify_security_domains(&self, rtx: &ReadTransaction) -> Result<u64, StoreError> {
        let t = match rtx.open_table(table(Family::SecurityDomain)) {
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(0),
            t => t.map_err(io)?,
        };
        let mut n = 0u64;
        for item in t.iter().map_err(io)? {
            let (k, v) = item.map_err(io)?;
            let rec: SecurityDomainRecord = self.open_value(k.value(), v.value())?;
            if k.value().get(33..) != Some(rec.security_domain.as_bytes().as_slice()) {
                return Err(StoreError::Quarantine(
                    super::FormatRefusal::RecordRefused {
                        family: Family::SecurityDomain.code(),
                    },
                ));
            }
            n = n.saturating_add(1);
        }
        Ok(n)
    }
}

impl StoreView<'_> {
    /// The registered default of `(scope, sd)` in this snapshot; a store created before family 0x11 has none.
    fn security_domain_default(
        &self,
        scope: &NamespaceScope,
        sd: &SecurityDomainId,
    ) -> Result<Option<SecurityDomainRecord>, StoreError> {
        #[cfg(test)]
        if self.inject == Some(Family::SecurityDomain) {
            return Err(StoreError::Io(
                "injected read fault, family 0x11".to_owned(),
            ));
        }
        match self.rtx.open_table(table(Family::SecurityDomain)) {
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
            t => sd_record_in(self.store, &t.map_err(io)?, scope, sd),
        }
    }

    /// The BEP a pool batch of the session in `session_scope` for `domain`, `bep` and `suite_code` may create at its
    /// first lease, or `None` (the batch is then decided as before: a BEP the store does not hold is refused).
    ///
    /// `Some` only when all hold: the BEP is in no namespace of the store; `domain` is the session's own namespace and
    /// names a security domain; the namespace's key domain is `Active` and holds that security domain; the security
    /// domain has a registered default (op 0x0201) and `suite_code` is its code. The pending projection takes the
    /// default's version. A read that fails marks the view faulted (so the batch is refused `KMS_STATE_CORRUPT`) and
    /// answers `None`.
    pub fn first_use_bep(
        &self,
        session_scope: &NamespaceScope,
        domain: &KeyDomain,
        bep: BucketEncryptionProfileId,
        suite_code: u16,
    ) -> Option<FirstUseBep> {
        // SEAM-14 INV-AUZ-15: only the session's own namespace, and only a BEP-bound purpose (SEAM-22 INV-KMS-05)
        let sd = domain.security_domain()?;
        if domain.scope() != session_scope || self.bep(session_scope, bep).is_some() {
            return None;
        }
        let d = self.domain(session_scope)?;
        if d.state != DomainState::Active || !d.security_domains.contains(&sd) {
            return None;
        }
        let default = self.note(self.security_domain_default(session_scope, &sd), None)?;
        if default.suite_code != suite_code {
            return None;
        }
        // one BEP ID names one profile in the whole store: an ID another namespace holds is never created again here
        let elsewhere = self
            .read_table(Family::BucketProfile)
            .and_then(|t| bep_held_elsewhere(&t, session_scope, &bep));
        if self.note(elsewhere, true) {
            return None;
        }
        Some(FirstUseBep {
            scope: *session_scope,
            bep,
            record: BepRecord {
                security_domain: sd,
                suite_code: default.suite_code,
                suite_version: default.suite_version,
            },
        })
    }
}
