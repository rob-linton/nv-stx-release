//! Security domains and their registered default suites (family 0x11, `SecurityDomainRecord` 0x2211), and the BEP a
//! pool batch creates at its first lease (WP-M0-20 task 4c slice 2c; XO rulings of 13 Nov 2026, option (B)).
//!
//! **Registration** ([`Store::register_security_domain_admitted`], `KmsAdmin` op 0x0201, SEAM-22 §3.19 row 0x0201):
//! one transaction that (i) requires the namespace's key domain (it is never created here, below), (ii) adds the
//! security domain to it if absent and then provisions it: the `object-record` key policy of that security domain
//! ([`registered_pool_policy`]) and its first key lineage with version 1 `Active` (material from the caller's
//! [`FirstKeyMaterial`] rule), (iii) records the security domain's default suite (equal = no change; another suite =
//! `Conflict`), and (iv) with a BEP ID, writes the BEP projection (equal = no change; another profile under that ID, in
//! this namespace or any other, = `Conflict`). Any refusal writes nothing of the op: no security domain, policy,
//! lineage, version, default or BEP (XO rulings of 13 Nov 2026, 2c extension).
//!
//! **Idempotent per (namespace, security domain, suite)** (SEAM-17/SEAM-03 owner condition: CP-023 retries after a
//! failed metadata write with the same values): a replay finds the security domain already in the namespace, so it
//! writes no second policy or lineage and moves no version or generation; it answers all-false. The same (namespace,
//! security domain) with another suite is `Conflict` with nothing written.
//!
//! **First use** ([`StoreView::first_use_bep`], [`WithFirstUseBep`], [`Store::record_pool_lease`]): an `IssueDekBatch`
//! naming a BEP the store does not hold creates it only when the batch's security domain is registered to the
//! session's own namespace and the batch's suite is that security domain's registered default. The decision sees the
//! pending BEP through [`WithFirstUseBep`] (`decide_lease` itself is unchanged), and the BEP is written in the same
//! transaction as the pool lease record that the grant commits, after every rule is checked again inside it. A BEP is
//! never changed once written (SEAM-02 INV-DM-13); `UnwrapDeks` never creates one.
//!
//! **Run-time key domains**: none. A `local-software` domain needs ARR for its roots, which only genesis holds (`roots`
//! module docs; XO rulings of 10 and 13 November 2026), so a namespace with no key domain is refused
//! [`RUNTIME_ROOTS_REFUSAL`] (`ERR_UNSUPPORTED`) with nothing written.
//!
//! **Backups**: family 0x11 is in `BACKUP_NAMESPACE_FAMILIES` (layout 2 of `backup-bundle.v1.md`, beside the BEPs of
//! family 0x18): a restore brings every registered default back, so a restored security domain keeps its one suite and
//! another suite is still `Conflict` (XO, 13 Nov 2026, the 2c review's M2).

use aws_lc_rs::rand::SecureRandom as _;
use nv_stx_kms_proto::keyref::{KeyDomain, KeyRef, KeyVersion};
use nv_stx_kms_proto::registry::{KeyOps, KeyPurpose, KmsClientRole, ReleaseMode};
use nv_stx_locks::{QualifiedNow, UnixMillis};
use nv_stx_types::generation::KeyPolicyGeneration;
use nv_stx_types::id::{BucketEncryptionProfileId, KeyId, SecurityDomainId};
use nv_stx_types::scope::NamespaceScope;
use redb::{
    ReadTransaction, ReadableDatabase, ReadableTable, ReadableTableMetadata, WriteTransaction,
};

use super::{
    AdmittedNonce, LineageCreate, NonceWriteFailed, RUNTIME_ROOTS_REFUSAL, Store, StoreError,
    StoreView, VersionCreate, io, table,
};
use crate::policy::{
    AuditIndex, AuditReserveTier, BepView, DomainState, DomainView, LeaseRecord, PolicyView,
    Recipient, RevocationSeq, StateView, VersionView,
};
use crate::state::codec::Record;
use crate::state::families::{
    Family, bep_family_prefix, bep_key, bep_of_key, domain_key, policy_key, security_domain_key,
};
use crate::state::records::{
    BepRecord, KeyClass, KeyPolicyRecord, MAX_SECURITY_DOMAINS, NamespaceKeyDomainRecord,
    PolicyPool, PolicyRate, RevocationClass, SecurityDomainRecord, WRAP_ALG_KMS_KWP_CTX_V1,
};

/// The key-material rule for a new security domain's first key version: given the namespace's key domain record and
/// the new version's reference (the reference its material's wrap context binds), the [`VersionCreate`], or `None`
/// when this member cannot make one (the registration is then refused [`NO_FIRST_KEY`], nothing written).
pub type FirstKeyMaterial<'a> =
    &'a dyn Fn(&NamespaceKeyDomainRecord, &KeyRef) -> Option<VersionCreate>;

/// The refusal (`ERR_UNSUPPORTED`) of a new security domain whose first key version this member cannot make.
pub const NO_FIRST_KEY: &str = "no first key version for this namespace's custody";

/// The refusal (`ERR_UNSUPPORTED`) of a new security domain in a `strict` revocation-class namespace: its policy needs
/// a confirmation window this op does not carry.
pub const STRICT_NAMESPACE_REFUSAL: &str =
    "a strict revocation-class namespace's security domain policy is not made here";

/// The key policy op 0x0201 writes for a security domain it adds ([PROPOSED], WP-M0-20 task 4c slice 2c extension,
/// for the SEAM-22 §3.9/§3.19 docs PR): `object-record`, storage only with `WRAP` and `UNWRAP`, `prewrapped-pool` only
/// (no working key leaves custody, so `export_permitted` is false), the development genesis's lease, rate and pool
/// parameters, the namespace's transport and revocation class, `aes256-kwp-ctx-v1`, two destroy approvals, generation
/// 1, valid from `now` with no end (the policy validity window is not read by `decide_lease`; a later policy op
/// supersedes this one by generation). The suite itself is pinned by the registered default and each BEP, not here.
#[must_use]
pub fn registered_pool_policy(
    domain: &NamespaceKeyDomainRecord,
    key_domain: KeyDomain,
    now: &QualifiedNow,
) -> KeyPolicyRecord {
    KeyPolicyRecord {
        domain: key_domain,
        policy_generation: KeyPolicyGeneration::FIRST,
        allowed_roles: vec![(KmsClientRole::Storage, KeyOps::WRAP.union(KeyOps::UNWRAP))],
        modes: vec![ReleaseMode::PrewrappedPool],
        export_permitted: false,
        all_secrets_in_hsm: false,
        max_ttl_ms: 900_000,
        revocation_class: domain.revocation_class,
        confirm_within_ms: 0,
        rate: PolicyRate {
            leases_per_s: 200,
            unwraps_per_s: 2000,
            burst: 800,
        },
        pool: PolicyPool {
            target: 64,
            refill_at: 16,
            max_batch: 256,
        },
        required_transport: domain.required_transport.clone(),
        wrap_algs: [WRAP_ALG_KMS_KWP_CTX_V1].into_iter().collect(),
        destroy_approvals: 2,
        not_before: now.lower(),
        not_after: UnixMillis::from_millis(i64::MAX),
        signatures: Vec::new(),
    }
}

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
    fn current_version(&self, domain: &KeyDomain, class: KeyClass) -> Option<VersionView> {
        self.view.current_version(domain, class)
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
    /// `first_key` makes the material of a new security domain's first key version (module docs, step (ii)); it is
    /// asked only when the security domain is new, inside the transaction.
    ///
    /// # Errors
    /// `Unsupported(RUNTIME_ROOTS_REFUSAL)` for a namespace without a key domain; `Unsupported(NO_FIRST_KEY)` when
    /// `first_key` makes no version for a new security domain; `Unsupported(STRICT_NAMESPACE_REFUSAL)` for a new security
    /// domain of a `strict` namespace; `Conflict` for a key domain that is not `Active`, a namespace at its
    /// security-domain limit, a new security domain that already has a policy or a lineage, a security domain registered
    /// at another suite, or a BEP ID held by another profile in this or any other namespace; [`NonceWriteFailed`] when
    /// the nonce cannot be written. On any `Err` nothing is written (the caller writes the nonce alone,
    /// [`Store::record_admin_nonce`]).
    pub(crate) fn register_security_domain_admitted<
        E: From<StoreError> + From<NonceWriteFailed>,
    >(
        &self,
        e: &super::EntryContext,
        scope: &NamespaceScope,
        reg: &SecurityDomainRegistration,
        first_key: FirstKeyMaterial<'_>,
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
        let key_domain = KeyDomain::new(*scope, Some(sd), KeyPurpose::ObjectRecord)
            .map_err(|_| StoreError::Invalid("key domain"))?;
        self.write_or(e, |txn: &WriteTransaction| {
            // (i) the key domain exists (never created at run time) and is Active
            let dkey = domain_key(scope);
            let (domain, inserted) = {
                let mut dt = Self::open_table(txn, Family::Domain)?;
                // SEAM-22 INV-KMS-03: never a local-software domain without root material (roots module)
                let mut domain = self
                    .get_in::<NamespaceKeyDomainRecord>(&dt, &dkey)?
                    .ok_or(StoreError::Unsupported(RUNTIME_ROOTS_REFUSAL))?;
                if domain.state != DomainState::Active || domain.restore.is_some() {
                    return Err(StoreError::Conflict("key domain not Active").into());
                }
                // (ii) the security domain joins the namespace if absent
                let inserted = domain.security_domains.insert(sd);
                if domain.security_domains.len() > MAX_SECURITY_DOMAINS {
                    return Err(StoreError::Conflict("security domain limit").into());
                }
                if inserted {
                    self.put_in(&mut dt, &dkey, &domain)?;
                }
                (domain, inserted)
            };
            if inserted {
                self.provision_security_domain(txn, e, &domain, key_domain, first_key)?;
            }
            let security_domain_added = inserted;
            let domain_created = false;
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

    /// Step (ii)'s provisioning of a security domain added now, inside `txn`: its `object-record` key policy
    /// ([`registered_pool_policy`]) and its first key lineage (a fresh `KeyId`, class KEK, the namespace's custody
    /// provider) with version 1 `Active` from `first_key`.
    fn provision_security_domain(
        &self,
        txn: &WriteTransaction,
        e: &super::EntryContext,
        domain: &NamespaceKeyDomainRecord,
        key_domain: KeyDomain,
        first_key: FirstKeyMaterial<'_>,
    ) -> Result<(), StoreError> {
        if domain.revocation_class == RevocationClass::Strict {
            return Err(StoreError::Unsupported(STRICT_NAMESPACE_REFUSAL));
        }
        {
            let mut pt = Self::open_table(txn, Family::Policy)?;
            let pkey = policy_key(&key_domain);
            if pt.get(pkey.as_slice()).map_err(io)?.is_some() {
                return Err(StoreError::Conflict("security domain policy"));
            }
            self.put_in(
                &mut pt,
                &pkey,
                &registered_pool_policy(domain, key_domain, &e.now),
            )?;
        }
        let mut id = [0u8; 16];
        self.rng
            .fill(&mut id)
            .map_err(|_| StoreError::Io("key id draw".to_owned()))?;
        let key_id = KeyId::from_bytes(id).map_err(|_| StoreError::Invalid("key_id"))?;
        // one lineage per key domain: a lineage left for this security domain is a conflict (create_lineage's rule)
        self.create_lineage_in(
            txn,
            e,
            &LineageCreate {
                key_id,
                domain: key_domain,
                class: KeyClass::Kek,
                parent: None,
                provider: domain.provider,
                rotation: None,
            },
        )?;
        let first = KeyRef::new(
            self.authority,
            key_domain,
            key_id,
            KeyVersion::new(1).map_err(|_| StoreError::Invalid("version"))?,
        );
        let c = first_key(domain, &first).ok_or(StoreError::Unsupported(NO_FIRST_KEY))?;
        if self.add_version_in(txn, e, &domain.scope, &key_id, &c)? != first {
            return Err(StoreError::Invalid("first key reference"));
        }
        Ok(())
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
    /// The key policy of `domain` in this snapshot.
    ///
    /// # Errors
    /// `Io`, `Corrupt` or `Quarantine`.
    pub fn policy_record(&self, domain: &KeyDomain) -> Result<Option<KeyPolicyRecord>, StoreError> {
        self.get(&policy_key(domain))
    }

    /// How many records family `family` holds in this snapshot (an oracle of "nothing else was written"; a family
    /// whose table does not exist yet holds none).
    ///
    /// # Errors
    /// `Io`.
    pub fn row_count(&self, family: Family) -> Result<u64, StoreError> {
        match self.rtx.open_table(table(family)) {
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(0),
            t => t.map_err(io)?.len().map_err(io),
        }
    }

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
