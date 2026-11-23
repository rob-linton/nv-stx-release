//! First use of a namespace's `fingerprint` key (SEAM-22 FirstUse-Fingerprint; S4.9 slice 1, nv-stx7 ruling (ii) of
//! 22 Nov 2026). q134: no operator step creates this key; the first lease that needs it does, under the rules below.
//!
//! **Trigger** ([`StoreView::first_use_fingerprint`]): an `AcquireLease` asking `FINGERPRINT` with selector
//! `CurrentForWrite` for the namespace-wide key domain `(scope, None, fingerprint)` of the session's own namespace,
//! when the store holds no lineage of that key domain (so no version of it ever existed). Nothing else creates one: not
//! an `Exact` (by-version) selector, not `UnwrapDeks` or any read, never another purpose.
//!
//! **Preconditions**, read in the view and checked again inside the write transaction: the namespace's key domain
//! record exists (without one, [`RUNTIME_ROOTS_REFUSAL`], `ERR_UNSUPPORTED`: none is made at run time) and is `Active`
//! with no restore (`Restoring`/`Staging`: no first use, nothing written); the namespace is not `strict` (as op 0x0201
//! refuses one). No security domain is involved, and none is registered.
//!
//! **What it writes**, in the same transaction as the lease record the grant commits
//! ([`Store::record_first_use_fingerprint_lease`]): the key domain's policy when none is stored
//! ([`first_use_fingerprint_policy`]), then a KEK lineage with version 1 and a working-key lineage under it with
//! version 1 (SEAM-22 §3.4: a fingerprint key is a 32-byte working key wrapped under its purpose KEK). The material
//! comes from the caller's [`FirstFingerprintMaterial`] rule, asked inside the transaction like op 0x0201's
//! `FirstKeyMaterial` (the KEK by the same rule: a fresh KEK under the namespace's NRK, never exported); when it makes
//! none the lease is refused [`NO_FIRST_KEY`] (`ERR_UNSUPPORTED`) and nothing is written. The lineages and versions
//! carry the entry's stamp and K1 audit index, exactly as op 0x0201's version creation does.
//!
//! **Decision**: [`WithFirstUseFingerprint`] answers the pending policy and working-key version 1 (`Active`, export
//! permitted), so `decide_lease` (unchanged) decides as if they were stored; the lease is on working-key version 1.
//!
//! **Race**: a second first use decided on the same snapshot finds the lineage inside its transaction and is refused
//! `Conflict` with nothing written; the caller decides it again as an ordinary lease, which finds version 1. Never a
//! second version 1, never a version 2 from first use.
//!
//! **Backups**: the policy, lineage and version families are in `BACKUP_NAMESPACE_FAMILIES`, so a restore brings the
//! fingerprint key back with its namespace.

use aws_lc_rs::rand::SecureRandom as _;
use nv_stx_kms_proto::keyref::{KeyDomain, KeyRef, KeyVersion};
use nv_stx_kms_proto::lease_types::KeySelector;
use nv_stx_kms_proto::registry::{KeyOps, KeyPurpose, KmsClientRole, ReleaseMode};
use nv_stx_locks::QualifiedNow;
use nv_stx_types::id::KeyId;
use nv_stx_types::scope::NamespaceScope;
use redb::ReadableTable;

use super::{
    LineageCreate, NO_FIRST_KEY, RUNTIME_ROOTS_REFUSAL, STRICT_NAMESPACE_REFUSAL, Store,
    StoreError, StoreView, VersionCreate, io, policy_view, registered_pool_policy,
};
use crate::policy::{
    DomainState, KeyVersionState, LeaseRecord, PolicyView, StateView, VersionView,
};
use crate::state::families::{Family, domain_key, lineage_prefix, policy_key};
use crate::state::records::{
    KeyClass, KeyLineageRecord, KeyPolicyRecord, NamespaceKeyDomainRecord, RevocationClass,
};

/// The two versions a first use writes: the purpose KEK's version 1 (never exported) and the working key's version 1
/// wrapped under it (export permitted: it is what the `leased-working-key` grant releases).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstFingerprintKeys {
    /// The KEK lineage's version 1.
    pub kek: VersionCreate,
    /// The working-key lineage's version 1.
    pub working: VersionCreate,
}

/// The key-material rule of a first use: given the namespace's key domain record, the KEK's version-1 reference and
/// the working key's version-1 reference (the references their wrap contexts bind), the two versions, or `None` when
/// this member cannot make them (the lease is then refused [`NO_FIRST_KEY`], nothing written).
pub type FirstFingerprintMaterial<'a> =
    &'a dyn Fn(&NamespaceKeyDomainRecord, &KeyRef, &KeyRef) -> Option<FirstFingerprintKeys>;

/// The key policy a first use writes when the fingerprint key domain has none ([PROPOSED], S4.9 slice 1, for the
/// SEAM-22 docs PR): storage only with `FINGERPRINT`, `leased-working-key` only with export permitted (storage computes
/// the HMAC itself, SEAM-15 INV-KEY-41), and otherwise op 0x0201's parameters ([`registered_pool_policy`]: the
/// namespace's transport and revocation class, the same TTL, rate, generation 1 and destroy approvals).
#[must_use]
pub fn first_use_fingerprint_policy(
    domain: &NamespaceKeyDomainRecord,
    key_domain: KeyDomain,
    now: &QualifiedNow,
) -> KeyPolicyRecord {
    KeyPolicyRecord {
        allowed_roles: vec![(KmsClientRole::Storage, KeyOps::FINGERPRINT)],
        modes: vec![ReleaseMode::LeasedWorkingKey],
        export_permitted: true,
        ..registered_pool_policy(domain, key_domain, now)
    }
}

/// A fingerprint key the next lease may create (made only by [`StoreView::first_use_fingerprint`]; its fields are
/// private, and [`Store::record_first_use_fingerprint_lease`] checks every rule again before writing it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstUseFingerprint {
    domain: KeyDomain,
    policy: Option<KeyPolicyRecord>,
    kek: KeyRef,
    working: KeyRef,
}

impl FirstUseFingerprint {
    /// The key domain `(session namespace, None, fingerprint)`.
    pub fn domain(&self) -> &KeyDomain {
        &self.domain
    }

    /// The KEK lineage's version 1.
    pub fn kek(&self) -> &KeyRef {
        &self.kek
    }

    /// The working key's version 1: the version the lease is on.
    pub fn working(&self) -> &KeyRef {
        &self.working
    }

    /// Whether the key policy is written too (none is stored).
    pub fn creates_policy(&self) -> bool {
        self.policy.is_some()
    }

    fn version_view(&self) -> VersionView {
        VersionView {
            key: self.working,
            state: KeyVersionState::Active,
            export_permitted: true,
        }
    }
}

/// A [`StateView`] that answers the pending first-use policy and working-key version 1 of one fingerprint key domain the
/// store holds no lineage of, and every other read as the wrapped view (so `decide_lease` decides a first use exactly
/// as it would with them stored). With `None` it is the wrapped view.
pub struct WithFirstUseFingerprint<'a, V: StateView + ?Sized> {
    view: &'a V,
    first: Option<&'a FirstUseFingerprint>,
}

impl<'a, V: StateView + ?Sized> WithFirstUseFingerprint<'a, V> {
    /// `view`, plus `first` when a lease may create the fingerprint key.
    pub fn new(view: &'a V, first: Option<&'a FirstUseFingerprint>) -> Self {
        WithFirstUseFingerprint { view, first }
    }
}

impl<V: StateView + ?Sized> StateView for WithFirstUseFingerprint<'_, V> {
    fn authority_id(&self) -> nv_stx_types::id::KeyAuthorityId {
        self.view.authority_id()
    }
    fn applying(
        &self,
    ) -> (
        nv_stx_kms_proto::lease_types::AuthorityStamp,
        crate::policy::AuditIndex,
    ) {
        self.view.applying()
    }
    fn revocation_seq(&self) -> crate::policy::RevocationSeq {
        self.view.revocation_seq()
    }
    fn audit_tier(&self) -> crate::policy::AuditReserveTier {
        self.view.audit_tier()
    }
    fn admission_floored(&self, admission: nv_stx_types::id::AdmissionId) -> bool {
        self.view.admission_floored(admission)
    }
    fn admission_feed_valid_until(&self) -> Option<nv_stx_locks::UnixMillis> {
        self.view.admission_feed_valid_until()
    }
    fn domain(&self, scope: &NamespaceScope) -> Option<crate::policy::DomainView> {
        self.view.domain(scope)
    }
    fn policy(&self, domain: &KeyDomain) -> Option<PolicyView> {
        // the stored policy wins; the pending one answers only its own key domain
        self.view.policy(domain).or_else(|| {
            self.first
                .filter(|f| f.domain == *domain)
                .and_then(|f| f.policy.clone())
                .map(policy_view)
        })
    }
    fn current_version(&self, domain: &KeyDomain) -> Option<VersionView> {
        self.view.current_version(domain).or_else(|| {
            self.first
                .filter(|f| f.domain == *domain)
                .map(FirstUseFingerprint::version_view)
        })
    }
    fn version(
        &self,
        scope: &NamespaceScope,
        key_id: KeyId,
        version: KeyVersion,
    ) -> Option<VersionView> {
        // SEAM-15 INV-KEY-10: the pending version answers only in its own namespace, for its own key and version
        self.view.version(scope, key_id, version).or_else(|| {
            self.first
                .filter(|f| {
                    f.domain.scope() == scope
                        && *f.working.key_id() == key_id
                        && f.working.version() == version
                })
                .map(FirstUseFingerprint::version_view)
        })
    }
    fn lease(
        &self,
        scope: &NamespaceScope,
        lease_id: nv_stx_types::id::LeaseId,
    ) -> Option<LeaseRecord> {
        self.view.lease(scope, lease_id)
    }
    fn instance_assigned(
        &self,
        scope: &NamespaceScope,
        recipient: &crate::policy::Recipient,
    ) -> bool {
        self.view.instance_assigned(scope, recipient)
    }
    fn lb_configured(&self, scope: &NamespaceScope) -> Vec<KeyPurpose> {
        self.view.lb_configured(scope)
    }
    fn is_restore_target(
        &self,
        scope: &NamespaceScope,
        recipient: &crate::policy::Recipient,
    ) -> bool {
        self.view.is_restore_target(scope, recipient)
    }
    fn bep(
        &self,
        scope: &NamespaceScope,
        bep: nv_stx_types::id::BucketEncryptionProfileId,
    ) -> Option<crate::policy::BepView> {
        self.view.bep(scope, bep)
    }
    fn read_fault(&self) -> bool {
        self.view.read_fault()
    }
}

/// Why the namespace's key domain admits no first use, if it does not: not `Active` (a restore in any phase), or a
/// `strict` namespace (its policy needs a confirmation window a first use does not carry).
fn domain_refusal(d: &NamespaceKeyDomainRecord) -> Option<&'static str> {
    if d.state != DomainState::Active || d.restore.is_some() {
        return Some("first-use fingerprint: key domain not Active");
    }
    if d.revocation_class == RevocationClass::Strict {
        return Some(STRICT_NAMESPACE_REFUSAL);
    }
    None
}

/// Whether any lineage of `domain` is stored (a scan of its namespace's lineage prefix).
fn has_lineage(
    store: &Store,
    t: &impl ReadableTable<&'static [u8], &'static [u8]>,
    domain: &KeyDomain,
) -> Result<bool, StoreError> {
    let prefix = lineage_prefix(domain.scope());
    for item in t.range(prefix.as_slice()..).map_err(io)? {
        let (k, v) = item.map_err(io)?;
        if !k.value().starts_with(&prefix) {
            break;
        }
        let lineage: KeyLineageRecord = store.open_value(k.value(), v.value())?;
        if lineage.domain == *domain {
            return Ok(true);
        }
    }
    Ok(false)
}

impl Store {
    /// Records a granted fingerprint lease and, in the same transaction, the first-use key it is on (module docs): the
    /// key domain's policy when `first` carries one, the KEK and working-key lineages and their versions 1 from
    /// `material`, then the lease record.
    ///
    /// Inside the transaction every first-use rule is checked again: the key domain record exists, is `Active`, and is
    /// not `strict`; no lineage of the fingerprint key domain exists (a concurrent first use committed first: the
    /// caller decides the request again as an ordinary lease); the policy is still as the decision saw it.
    ///
    /// # Errors
    /// `Invalid` for another authority's key, a lease on another version than `first`'s working key or material whose
    /// export flags break the rule; `Unsupported(RUNTIME_ROOTS_REFUSAL)` without a key domain; `Unsupported(NO_FIRST_KEY)`
    /// when `material` makes none; `Conflict` when a first-use rule no longer holds; [`Store::record_lease`]'s. On any
    /// `Err` nothing is written.
    pub fn record_first_use_fingerprint_lease(
        &self,
        e: &super::EntryContext,
        rec: &LeaseRecord,
        first: &FirstUseFingerprint,
        material: FirstFingerprintMaterial<'_>,
    ) -> Result<(), StoreError> {
        if *rec.key.authority() != self.authority {
            return Err(StoreError::Invalid("lease.key.authority"));
        }
        // SEAM-22 INV-KMS-05: the record commits the grant the decision made on the pending version, and no other
        if rec.key != first.working {
            return Err(StoreError::Invalid("first-use fingerprint lease key"));
        }
        let scope = *first.domain.scope();
        self.write(e, |txn| {
            let domain = {
                let dt = Self::open_table(txn, Family::Domain)?;
                // SEAM-22 INV-KMS-03: never a key domain made at run time without root material (roots module)
                self.get_in::<NamespaceKeyDomainRecord>(&dt, &domain_key(&scope))?
                    .ok_or(StoreError::Unsupported(RUNTIME_ROOTS_REFUSAL))?
            };
            // Intended: this Conflict takes the caller's race path (decided again as an ordinary lease); with no first use
            // offered and no version to grant, that ends refused (KEY_UNAVAILABLE, or row 3/4 for the changed domain)
            if let Some(why) = domain_refusal(&domain) {
                return Err(StoreError::Conflict(why));
            }
            let exists = {
                let lt = Self::open_table(txn, Family::Lineage)?;
                has_lineage(self, &lt, &first.domain)?
            };
            // SEAM-22 INV-KMS-07: one version 1 per key domain, made only here and only once
            if exists {
                return Err(StoreError::Conflict(
                    "first-use fingerprint: a version exists",
                ));
            }
            {
                let mut pt = Self::open_table(txn, Family::Policy)?;
                let pkey = policy_key(&first.domain);
                let stored = pt.get(pkey.as_slice()).map_err(io)?.is_some();
                match (&first.policy, stored) {
                    (Some(p), false) => self.put_in(&mut pt, &pkey, p)?,
                    (None, true) => {}
                    _ => {
                        return Err(StoreError::Conflict(
                            "first-use fingerprint: the key policy changed",
                        ));
                    }
                }
            }
            for (key, class, parent) in [
                (first.kek, KeyClass::Kek, None),
                (
                    first.working,
                    KeyClass::WorkingKey,
                    Some(*first.kek.key_id()),
                ),
            ] {
                self.create_lineage_in(
                    txn,
                    e,
                    &LineageCreate {
                        key_id: *key.key_id(),
                        domain: first.domain,
                        class,
                        parent,
                        provider: domain.provider,
                        rotation: None,
                    },
                )?;
            }
            let keys = material(&domain, &first.kek, &first.working)
                .ok_or(StoreError::Unsupported(NO_FIRST_KEY))?;
            // SEAM-22 INV-KMS-03: the KEK never leaves custody; only the working key may be leased
            if keys.kek.export_permitted || !keys.working.export_permitted {
                return Err(StoreError::Invalid("first-use fingerprint material"));
            }
            // SEAM-22 INV-KMS-08: both versions carry this entry's stamp and K1 audit index, the grant's own
            for (key, c) in [(first.kek, &keys.kek), (first.working, &keys.working)] {
                if self.add_version_in(txn, e, &scope, key.key_id(), c)? != key {
                    return Err(StoreError::Invalid(
                        "first-use fingerprint version reference",
                    ));
                }
            }
            self.record_lease_in(txn, e, rec)
        })
    }
}

impl StoreView<'_> {
    /// The fingerprint key an `AcquireLease` of the session in `session_scope` for `domain`, `selector` and `ops` may
    /// create at its first lease, or `None` (the lease is then decided as before: no version is `KEY_UNAVAILABLE`).
    ///
    /// `Some` only when all hold (module docs): `domain` is the `fingerprint` key domain of the session's own namespace;
    /// `ops` asks `FINGERPRINT` and `selector` is `CurrentForWrite`; the namespace's key domain is `Active`, not
    /// restoring and not `strict`; the store holds no lineage of `domain`. The pending policy is
    /// [`first_use_fingerprint_policy`] unless one is stored; the two key IDs are drawn fresh. A read that fails marks
    /// the view faulted (so the lease is refused `KMS_STATE_CORRUPT`) and answers `None`.
    pub fn first_use_fingerprint(
        &self,
        session_scope: &NamespaceScope,
        domain: &KeyDomain,
        selector: KeySelector,
        ops: KeyOps,
    ) -> Option<FirstUseFingerprint> {
        // SEAM-14 INV-AUZ-15: only the session's own namespace; only the write selector of the fingerprint purpose
        if domain.purpose() != KeyPurpose::Fingerprint
            || domain.security_domain().is_some()
            || domain.scope() != session_scope
            || !matches!(selector, KeySelector::CurrentForWrite)
            || !ops.contains(KeyOps::FINGERPRINT)
        {
            return None;
        }
        let d = self.note(self.domain_record(session_scope), None)?;
        if domain_refusal(&d).is_some() {
            return None;
        }
        let exists = self
            .read_table(Family::Lineage)
            .and_then(|t| has_lineage(self.store, &t, domain));
        if self.note(exists, true) {
            return None;
        }
        let stored = self.note(self.policy_record(domain).map(Some), None)?;
        let policy = match stored {
            Some(_) => None,
            None => Some(first_use_fingerprint_policy(
                &d,
                *domain,
                &self.ctx.entry.now,
            )),
        };
        let draw = || -> Option<KeyId> {
            let mut id = [0u8; 16];
            self.store.rng.fill(&mut id).ok()?;
            KeyId::from_bytes(id).ok()
        };
        let (kek_id, working_id) = (draw()?, draw()?);
        let v1 = KeyVersion::new(1).ok()?;
        Some(FirstUseFingerprint {
            domain: *domain,
            policy,
            kek: KeyRef::new(self.store.authority, *domain, kek_id, v1),
            working: KeyRef::new(self.store.authority, *domain, working_id, v1),
        })
    }
}
