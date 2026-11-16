//! Namespace roots in `local-software` custody (SEAM-22 §3.4 hierarchy table; S4.14 CP-022 slice 1): each
//! namespace's NSK, escrowed under ARR, and its NRK, sealed under the NSK, both in family 0x15
//! ([`NamespaceRootsRecord`]).
//!
//! When roots are made and opened (XO ruling, 10 November 2026): ARR lives only at genesis and inside unseal; kms-core
//! drops it before [`open_store`](crate::seal::unseal::open_store) returns (INV-KMS-31), which is stricter than the
//! §3.15 Unsealed row that lists ARR as held. So:
//!
//! * the roots of a namespace are created with its key domain at genesis, by [`Store::ensure_key_domain`] with
//!   [`DomainCustody::LocalSoftware`] and the genesis ARR;
//! * unseal opens every namespace's NRK into a locked slot while ARR is alive ([`Store::open_namespace_roots`]), and
//!   the unsealed member keeps only the NRKs ([`NamespaceRoots`]); each NSK is dropped as soon as its NRK is open;
//! * a run-time `EnsureKeyDomain` for `local-software` (no ARR) is refused ([`RUNTIME_ROOTS_REFUSAL`]), never
//!   answered with a domain that has no root material. Run-time creation is owed: it needs a SEAM-22 decision on
//!   holding ARR for the whole Unsealed lifetime, which weakens the property above.
//!
//! The NSK's escrow binds the authority, its epoch, the namespace and ARR's recovery generation (`EscrowContext`,
//! `NXK1` 0x0101); the NRK's seal binds the authority, the namespace, the hierarchy, `key_class` NamespaceRoot, the
//! NRK's key ID and version and the namespace's recovery generation (`SealContext` 0x0201). Neither opens under
//! another namespace's context, and the store plus its SEK open neither (INV-KMS-36).

use core::fmt;

use aws_lc_rs::rand::SecureRandom;
use nv_stx_kms_proto::keyref::KeyRef;
use nv_stx_types::scope::NamespaceScope;
use redb::{ReadableDatabase, ReadableTable};

use super::{FormatRefusal, Store, StoreError, io, table};
use crate::hierarchy::{
    EscrowContext, EscrowSecret, Id16, KEY_LEN, SealContext, commitment, kwp_ctx_v1_unwrap_into,
    kwp_ctx_v1_wrap, verify_commitment,
};
use crate::seal::manifest::{EscrowRecord, EscrowScope, SecretKind, WRAPPED_LEN};
use crate::secret_memory::{SecretArena, SecretSlot};
use crate::state::codec::Record;
use crate::state::families::{Family, NAMESPACE_ESCROW_KEY_LEN, namespace_escrow_key};
use crate::state::records::{
    AuthorityRecord, KeyClass, NamespaceKeyDomainRecord, NamespaceRootsRecord,
};

/// The refusal of a run-time `EnsureKeyDomain` for `local-software` custody ([`StoreError::Unsupported`]).
pub const RUNTIME_ROOTS_REFUSAL: &str = "local-software EnsureKeyDomain needs ARR for the namespace roots, which \
     only genesis holds: run-time creation awaits a SEAM-22 decision";

/// How [`Store::ensure_key_domain`] gives a new domain its root material.
#[derive(Clone, Copy)]
pub enum DomainCustody<'a> {
    /// No root material: the decision-only development KMS, whose versions carry a provider handle and whose leases
    /// release no key ([`Store::ensure_domain`]).
    DecisionOnly,
    /// `local-software`: the NSK escrowed under ARR and the NRK sealed under it, in the domain's own transaction.
    /// `arr` is the authority's verified ARR at genesis; `None` (run time) is refused with [`RUNTIME_ROOTS_REFUSAL`].
    LocalSoftware {
        /// The genesis ARR, if this caller holds it.
        arr: Option<&'a [u8; KEY_LEN]>,
    },
}

impl fmt::Debug for DomainCustody<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-22 INV-KMS-30: no ARR byte is ever printed
        match self {
            DomainCustody::DecisionOnly => f.write_str("DecisionOnly"),
            DomainCustody::LocalSoftware { arr } => f
                .debug_struct("LocalSoftware")
                .field("arr", &arr.map(|_| "<held>"))
                .finish(),
        }
    }
}

/// The NRKs an unsealed member holds, one per namespace with roots, each in a slot of one locked, non-dumpable
/// arena (SEAM-22 INV-KMS-31), lent only to closures.
#[derive(Default)]
pub struct NamespaceRoots {
    nrks: Vec<(KeyRef, SecretSlot)>,
}

impl fmt::Debug for NamespaceRoots {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-22 INV-KMS-30: key references only, never a key byte
        f.debug_struct("NamespaceRoots")
            .field("nrks", &self.nrks.len())
            .finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: the NRK slots are S5; Debug shows a count only
impl nv_stx_telemetry::scope::NeverEmit for NamespaceRoots {}

impl NamespaceRoots {
    /// How many namespaces' NRKs are held.
    pub fn len(&self) -> usize {
        self.nrks.len()
    }

    /// Whether none is held.
    pub fn is_empty(&self) -> bool {
        self.nrks.is_empty()
    }

    /// `scope`'s NRK version and its locked slot, for a custody call that reads it in place
    /// (`ProviderOperation::GenerateKekUnderRoot`); `None` when the namespace has no roots here.
    pub fn nrk_slot(&self, scope: &NamespaceScope) -> Option<(&KeyRef, &SecretSlot)> {
        self.nrks
            .iter()
            .find(|(k, _)| k.domain().scope() == scope)
            .map(|(k, s)| (k, s))
    }

    /// Lends `scope`'s NRK version and its key to `f`; `None` when the namespace has no roots here.
    pub fn with_nrk<R>(
        &self,
        scope: &NamespaceScope,
        f: impl FnOnce(&KeyRef, &[u8; KEY_LEN]) -> R,
    ) -> Option<R> {
        let (nrk, slot) = self
            .nrks
            .iter()
            .find(|(k, _)| k.domain().scope() == scope)?;
        slot.expose(|b| <&[u8; KEY_LEN]>::try_from(b).ok().map(|k| f(nrk, k)))
            .flatten()
    }
}

fn id16(b: &[u8; 16]) -> Id16 {
    Id16(*b)
}

/// The NSK's escrow context.
fn escrow_context(
    authority: Id16,
    epoch: u32,
    scope: &NamespaceScope,
    arr_generation: u64,
) -> EscrowContext {
    EscrowContext {
        authority_id: authority,
        authority_epoch: epoch,
        secret: EscrowSecret::Nsk {
            tenant_id: id16(scope.tenant.as_bytes()),
            namespace_id: id16(scope.namespace.as_bytes()),
        },
        recovery_generation: arr_generation,
    }
}

/// The NRK's seal context under the NSK.
fn nrk_seal_context(authority: Id16, d: &NamespaceKeyDomainRecord) -> SealContext {
    SealContext {
        authority_id: authority,
        tenant_id: id16(d.scope.tenant.as_bytes()),
        namespace_id: id16(d.scope.namespace.as_bytes()),
        hierarchy_id: id16(d.hierarchy_id.as_bytes()),
        key_class: KeyClass::NamespaceRoot as u16,
        key_id: id16(d.nrk.key_id().as_bytes()),
        key_version: d.nrk.version().get(),
        recovery_generation: d.recovery_generation.get(),
    }
}

fn arena(slots: usize) -> Result<SecretArena, StoreError> {
    // SEAM-22 INV-KMS-31: no locked arena, no root; nothing falls back to pageable memory
    SecretArena::new(slots.max(1).saturating_mul(KEY_LEN), KEY_LEN)
        .map_err(|e| StoreError::Io(format!("namespace roots arena: {e}")))
}

/// Unwraps `wrapped` under `key` and `ctx` straight into `slot` and checks it against `commit`.
fn open_into<C: crate::hierarchy::NxkContext>(
    key: &[u8],
    ctx: &C,
    wrapped: &[u8],
    commit: &[u8; 32],
    slot: &mut SecretSlot,
) -> Result<(), StoreError> {
    let key: &[u8; KEY_LEN] = key.try_into().map_err(|_| StoreError::Crypto)?;
    // SEAM-22 INV-KMS-31: unwrapped straight into the locked slot; a refused unwrap's bytes are wiped with the slot
    let n = slot
        .fill(|out| kwp_ctx_v1_unwrap_into(key, ctx, wrapped, out).ok())
        .flatten()
        .ok_or(StoreError::Crypto)?;
    let ok = slot
        .expose(|s| {
            n == KEY_LEN
                && s.get(..n)
                    .is_some_and(|k| verify_commitment(k, ctx, commit))
        })
        .unwrap_or(false);
    if ok { Ok(()) } else { Err(StoreError::Crypto) }
}

impl Store {
    /// `EnsureKeyDomain` with its custody (module docs): [`DomainCustody::DecisionOnly`] is
    /// [`Store::ensure_domain`]; [`DomainCustody::LocalSoftware`] with the genesis ARR also creates the namespace's
    /// roots in the same transaction, and is idempotent the same way (an equal domain with its roots is
    /// `Ok(false)`).
    ///
    /// # Errors
    /// [`StoreError::Unsupported`] with [`RUNTIME_ROOTS_REFUSAL`] for `local-software` without ARR, before anything
    /// is read or written; `Invalid("state")` for a `local-software` domain that is not `Active` (a restored domain's
    /// roots come from its bundle); `Conflict("domain without namespace roots")` when the domain exists without
    /// them; `AlreadyExists("namespace roots")` for roots of another NRK; [`Store::ensure_domain`]'s refusals.
    pub fn ensure_key_domain(
        &self,
        e: &super::EntryContext,
        rec: &NamespaceKeyDomainRecord,
        custody: DomainCustody<'_>,
    ) -> Result<bool, StoreError> {
        let arr = match custody {
            DomainCustody::DecisionOnly => return self.ensure_domain(e, rec),
            // SEAM-22 INV-KMS-03: fail closed, never a local-software domain without root material
            DomainCustody::LocalSoftware { arr: None } => {
                return Err(StoreError::Unsupported(RUNTIME_ROOTS_REFUSAL));
            }
            DomainCustody::LocalSoftware { arr: Some(arr) } => arr,
        };
        if rec.state != crate::policy::DomainState::Active {
            return Err(StoreError::Invalid("state"));
        }
        self.check_new_domain(rec)?;
        self.write(e, |txn| {
            let authority: AuthorityRecord = self
                .get_in(
                    &Self::open_table(txn, Family::Authority)?,
                    &super::authority_key(),
                )?
                .ok_or(StoreError::NotFound("authority"))?;
            let created = self.ensure_domain_in(txn, rec)?;
            let arr_generation = authority.officers.recovery_generation.get();
            let mut t = Self::open_table(txn, Family::NamespaceEscrow)?;
            let key = namespace_escrow_key(&rec.scope, arr_generation);
            match (self.get_in::<NamespaceRootsRecord>(&t, &key)?, created) {
                (Some(r), false) if r.nrk == rec.nrk => Ok(false),
                (Some(_), _) => Err(StoreError::AlreadyExists("namespace roots")),
                (None, false) => Err(StoreError::Conflict("domain without namespace roots")),
                (None, true) => {
                    let roots = self.seal_roots(&authority, rec, arr, arr_generation)?;
                    self.put_in(&mut t, &key, &roots)?;
                    Ok(true)
                }
            }
        })
    }

    /// Draws a fresh NSK and NRK into locked slots (SEAM-22 INV-KMS-04: `SystemRandom`, independent per namespace),
    /// escrows the NSK under `arr` and seals the NRK under the NSK. Both slots are wiped on return.
    fn seal_roots(
        &self,
        authority: &AuthorityRecord,
        d: &NamespaceKeyDomainRecord,
        arr: &[u8; KEY_LEN],
        arr_generation: u64,
    ) -> Result<NamespaceRootsRecord, StoreError> {
        let arena = arena(2)?;
        let (mut nsk, mut nrk) = (arena.alloc(), arena.alloc());
        let (nsk, nrk) = match (nsk.as_mut(), nrk.as_mut()) {
            (Ok(a), Ok(b)) => (a, b),
            _ => return Err(StoreError::Io("namespace roots arena".to_owned())),
        };
        for slot in [&mut *nsk, &mut *nrk] {
            slot.fill(|b| self.rng.fill(b).ok())
                .flatten()
                .ok_or(StoreError::Crypto)?;
        }
        let me = id16(self.authority.as_bytes());
        let ectx = escrow_context(me, authority.epoch, &d.scope, arr_generation);
        let sctx = nrk_seal_context(me, d);
        // SEAM-22 INV-KMS-41: ARR wraps only EscrowContext material, here the NSK
        let (escrowed, nsk_commitment) = nsk
            .expose(|k| Some((kwp_ctx_v1_wrap(arr, &ectx, k).ok()?, commitment(k, &ectx))))
            .flatten()
            .ok_or(StoreError::Crypto)?;
        // SEAM-22 INV-KMS-36: the NRK is sealed under the NSK, never under ARR or the SEK (§3.4)
        let (sealed, nrk_commitment) = nsk
            .expose(|n| {
                let n: &[u8; KEY_LEN] = n.try_into().ok()?;
                nrk.expose(|k| Some((kwp_ctx_v1_wrap(n, &sctx, k).ok()?, commitment(k, &sctx))))
                    .flatten()
            })
            .flatten()
            .ok_or(StoreError::Crypto)?;
        let fixed = |v: Vec<u8>| -> Result<[u8; WRAPPED_LEN], StoreError> {
            v.try_into().map_err(|_| StoreError::Crypto)
        };
        Ok(NamespaceRootsRecord {
            nsk: EscrowRecord {
                scope: EscrowScope::Namespace(d.scope),
                secret_kind: SecretKind::Nsk,
                recovery_generation: arr_generation,
                secret_generation: None,
                wrapped: fixed(escrowed)?,
                commitment: nsk_commitment,
            },
            nrk: d.nrk,
            nrk_sealed: fixed(sealed)?,
            nrk_commitment,
        })
    }

    /// Opens every namespace's NRK under ARR generation `arr_generation` into a locked slot (unseal, while ARR is
    /// alive; module docs), from the store in `dir`, read-only, after the pre-unseal guard
    /// ([`Store::verify_sealed`]) and before the AuSK's arena exists, so ARR's page and the AuSK's are never held
    /// together. Each NSK is unwrapped under `arr` into a spare slot of ARR's own arena `arr_arena`, checked against its
    /// commitment, used to open its NRK (checked the same way) and wiped. The NRKs' arena is created only when a
    /// namespace has roots. A record whose key, namespace or NRK disagrees with its domain is refused, and so is any
    /// record that does not open: unseal fails closed rather than come up with a namespace missing its root.
    ///
    /// # Errors
    /// `Crypto` for an escrow or seal that does not open or match its commitment; `Quarantine` for a record that
    /// names another key, a namespace without a domain or another NRK; `Corrupt`; `Io`.
    pub(crate) fn open_namespace_roots(
        dir: &std::path::Path,
        authority: &nv_stx_types::id::KeyAuthorityId,
        keys: &dyn super::SekSource,
        (arr, arr_arena): (&SecretSlot, &SecretArena),
        authority_epoch: u32,
        arr_generation: u64,
    ) -> Result<NamespaceRoots, StoreError> {
        let refused = || {
            StoreError::Quarantine(FormatRefusal::RecordRefused {
                family: Family::NamespaceEscrow.code(),
            })
        };
        let db = super::open_read_only(dir)?;
        let rtx = db.begin_read().map_err(io)?;
        let t = match rtx.open_table(table(Family::NamespaceEscrow)) {
            // a store created before family 0x15 has no table: no namespace has roots
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(NamespaceRoots::default()),
            r => r.map_err(io)?,
        };
        let mut records = Vec::new();
        for item in t.iter().map_err(io)? {
            let (k, v) = item.map_err(io)?;
            let rec: NamespaceRootsRecord =
                super::open_value_with(authority, keys, k.value(), v.value())?;
            let scope = *rec.nrk.domain().scope();
            if k.value().len() != NAMESPACE_ESCROW_KEY_LEN
                || namespace_escrow_key(&scope, rec.nsk.recovery_generation) != k.value()
            {
                return Err(refused());
            }
            if rec.nsk.recovery_generation == arr_generation {
                let dkey = super::domain_key(&scope);
                let dv = super::read_raw(&rtx, Family::Domain, &dkey)?.ok_or_else(refused)?;
                let d: NamespaceKeyDomainRecord =
                    super::open_value_with(authority, keys, &dkey, &dv)?;
                if d.nrk != rec.nrk {
                    return Err(refused());
                }
                records.push((rec, d));
            }
        }
        let mut roots = NamespaceRoots::default();
        if records.is_empty() {
            return Ok(roots);
        }
        let me = id16(authority.as_bytes());
        let nrk_arena = arena(records.len())?;
        for (rec, d) in records {
            // SEAM-22 INV-KMS-31: the NSK lives only in a locked slot beside ARR's, for one NRK's opening
            let mut nsk = arr_arena
                .alloc()
                .map_err(|e| StoreError::Io(e.to_string()))?;
            // SEAM-22 INV-KMS-41: ARR opens only EscrowContext material, here the NSK
            let ectx = escrow_context(me, authority_epoch, &d.scope, arr_generation);
            arr.expose(|a| open_into(a, &ectx, &rec.nsk.wrapped, &rec.nsk.commitment, &mut nsk))
                .ok_or(StoreError::Crypto)??;
            let mut nrk = nrk_arena
                .alloc()
                .map_err(|e| StoreError::Io(e.to_string()))?;
            let sctx = nrk_seal_context(me, &d);
            nsk.expose(|n| open_into(n, &sctx, &rec.nrk_sealed, &rec.nrk_commitment, &mut nrk))
                .ok_or(StoreError::Crypto)??;
            drop(nsk);
            roots.nrks.push((rec.nrk, nrk));
        }
        Ok(roots)
    }

    /// Genesis only (module docs: ARR exists there): the next version of lineage `key_id` under `scope`, holding a fresh
    /// KEK (`SystemRandom`, a locked slot; SEAM-22 INV-KMS-04) wrapped under the namespace's NRK, which is opened for
    /// this call from family 0x15 with `arr` (NSK under ARR, NRK under the NSK, both checked against their
    /// commitments, both wiped on return). The version is `Active` (the previous one becomes `DecryptOnly`), with
    /// `Software` material, `kms-kwp-ctx-v1` and `wrapped_under` the NRK: the material serve's rotation rule continues
    /// with CP-022 at run time. `kms-feasibility genesis` (the colocated development profile) is the caller.
    ///
    /// # Errors
    /// `NotFound("authority" | "domain" | "lineage" | "namespace roots")`; `Crypto` when the roots do not open under
    /// `arr`; [`Store::add_version`]'s.
    pub fn add_genesis_kek_version(
        &self,
        e: &super::EntryContext,
        scope: &NamespaceScope,
        key_id: &nv_stx_types::id::KeyId,
        arr: &[u8; KEY_LEN],
        export_permitted: bool,
    ) -> Result<KeyRef, StoreError> {
        let rtx = self.db.begin_read().map_err(io)?;
        let get_raw = |f: Family, k: &[u8]| super::read_raw(&rtx, f, k);
        let open =
            |f: Family, k: Vec<u8>| -> Result<Option<Vec<u8>>, StoreError> { get_raw(f, &k) };
        let authority: AuthorityRecord = match open(Family::Authority, super::authority_key())? {
            Some(v) => self.open_value(&super::authority_key(), &v)?,
            None => return Err(StoreError::NotFound("authority")),
        };
        let dkey = super::domain_key(scope);
        let d: NamespaceKeyDomainRecord = match open(Family::Domain, dkey.clone())? {
            Some(v) => self.open_value(&dkey, &v)?,
            None => return Err(StoreError::NotFound("domain")),
        };
        let arr_generation = authority.officers.recovery_generation.get();
        let rkey = namespace_escrow_key(scope, arr_generation);
        let roots: NamespaceRootsRecord = match open(Family::NamespaceEscrow, rkey.clone())? {
            Some(v) => self.open_value(&rkey, &v)?,
            None => return Err(StoreError::NotFound("namespace roots")),
        };
        let lkey = super::lineage_key(scope, key_id);
        let lineage: crate::state::records::KeyLineageRecord =
            match open(Family::Lineage, lkey.clone())? {
                Some(v) => self.open_value(&lkey, &v)?,
                None => return Err(StoreError::NotFound("lineage")),
            };
        drop(rtx);
        if roots.nrk != d.nrk {
            return Err(StoreError::Crypto);
        }
        let next = KeyRef::new(
            self.authority,
            lineage.domain,
            *key_id,
            lineage.next_version,
        );
        let me = id16(self.authority.as_bytes());
        let slots = arena(3)?;
        let alloc = || slots.alloc().map_err(|e| StoreError::Io(e.to_string()));
        let (mut nsk, mut nrk, mut kek) = (alloc()?, alloc()?, alloc()?);
        let ectx = escrow_context(me, authority.epoch, scope, arr_generation);
        open_into(
            arr,
            &ectx,
            &roots.nsk.wrapped,
            &roots.nsk.commitment,
            &mut nsk,
        )?;
        let sctx = nrk_seal_context(me, &d);
        nsk.expose(|n| open_into(n, &sctx, &roots.nrk_sealed, &roots.nrk_commitment, &mut nrk))
            .ok_or(StoreError::Crypto)??;
        drop(nsk);
        kek.fill(|b| self.rng.fill(b).ok())
            .flatten()
            .ok_or(StoreError::Crypto)?;
        let kctx = crate::custody::kek_wrap_context(&next, &d.nrk);
        let blob = nrk
            .expose(|r| {
                let r: &[u8; KEY_LEN] = r.try_into().ok()?;
                kek.expose(|k| kwp_ctx_v1_wrap(r, &kctx, k).ok()).flatten()
            })
            .flatten()
            .ok_or(StoreError::Crypto)?;
        drop((nrk, kek));
        let made = self.add_version(
            e,
            scope,
            key_id,
            &super::VersionCreate {
                material: crate::state::records::KeyMaterialRef::Software { blob },
                wrap_alg: crate::custody::KMS_KWP_CTX_V1,
                wrapped_under: Some(d.nrk),
                export_permitted,
            },
        )?;
        if made != next {
            return Err(StoreError::Invalid("genesis version reference"));
        }
        Ok(made)
    }

    /// Genesis only (S4.15 MV-a): the next version of working-key lineage `key_id` under `scope`, holding a fresh
    /// 32-byte working key (`SystemRandom`, a locked slot; SEAM-22 INV-KMS-04) wrapped with `kms-kwp-ctx-v1` and its
    /// `NXK1` 0x0302 context under the current `Active` version of the lineage's parent KEK, which is opened for this
    /// call from its `Software` form under the namespace's NRK (opened as [`Store::add_genesis_kek_version`] opens it;
    /// every slot is wiped on return). The version is `Active`, with `Software` material and `wrapped_under` the KEK
    /// version, the form `nv-stx-kms` opens through CP-022 (`ProviderOperation::UnwrapWorkingKey`) for a
    /// `leased-working-key` grant.
    ///
    /// # Errors
    /// As [`Store::add_genesis_kek_version`]; `Invalid("class")` when `key_id` is not a working-key lineage;
    /// `Invalid("purpose")` when its purpose's working key is not 32 bytes; `NotFound("parent")` when its KEK has no `Active` software version wrapped under the NRK.
    pub fn add_genesis_working_key_version(
        &self,
        e: &super::EntryContext,
        scope: &NamespaceScope,
        key_id: &nv_stx_types::id::KeyId,
        arr: &[u8; KEY_LEN],
        export_permitted: bool,
    ) -> Result<KeyRef, StoreError> {
        let rtx = self.db.begin_read().map_err(io)?;
        let get_raw = |f: Family, k: &[u8]| super::read_raw(&rtx, f, k);
        let open =
            |f: Family, k: Vec<u8>| -> Result<Option<Vec<u8>>, StoreError> { get_raw(f, &k) };
        let authority: AuthorityRecord = match open(Family::Authority, super::authority_key())? {
            Some(v) => self.open_value(&super::authority_key(), &v)?,
            None => return Err(StoreError::NotFound("authority")),
        };
        let dkey = super::domain_key(scope);
        let d: NamespaceKeyDomainRecord = match open(Family::Domain, dkey.clone())? {
            Some(v) => self.open_value(&dkey, &v)?,
            None => return Err(StoreError::NotFound("domain")),
        };
        let arr_generation = authority.officers.recovery_generation.get();
        let rkey = namespace_escrow_key(scope, arr_generation);
        let roots: NamespaceRootsRecord = match open(Family::NamespaceEscrow, rkey.clone())? {
            Some(v) => self.open_value(&rkey, &v)?,
            None => return Err(StoreError::NotFound("namespace roots")),
        };
        let lkey = super::lineage_key(scope, key_id);
        let lineage: crate::state::records::KeyLineageRecord =
            match open(Family::Lineage, lkey.clone())? {
                Some(v) => self.open_value(&lkey, &v)?,
                None => return Err(StoreError::NotFound("lineage")),
            };
        let (KeyClass::WorkingKey, Some(parent)) = (lineage.class, lineage.parent) else {
            return Err(StoreError::Invalid("class"));
        };
        // the working key is exactly its purpose's length (SEAM-15 §3.4 Size column), the length the serve path unwraps
        // it into; this genesis helper makes 32-byte keys only (a 48-byte manifest-auth key is not made here)
        if crate::custody::working_key_len(lineage.domain.purpose()) != Some(KEY_LEN) {
            return Err(StoreError::Invalid("purpose"));
        }
        let pkey = super::lineage_key(scope, &parent);
        let parent_lineage: crate::state::records::KeyLineageRecord =
            match open(Family::Lineage, pkey.clone())? {
                Some(v) => self.open_value(&pkey, &v)?,
                None => return Err(StoreError::NotFound("parent")),
            };
        let kek_version = parent_lineage
            .current_active
            .ok_or(StoreError::NotFound("parent"))?;
        let vkey = super::version_key(scope, &parent, kek_version.get());
        let kek_rec: crate::state::records::KeyVersionRecord =
            match open(Family::Version, vkey.clone())? {
                Some(v) => self.open_value(&vkey, &v)?,
                None => return Err(StoreError::NotFound("parent")),
            };
        drop(rtx);
        if roots.nrk != d.nrk {
            return Err(StoreError::Crypto);
        }
        let crate::state::records::KeyMaterialRef::Software { blob: kek_blob } = &kek_rec.material
        else {
            return Err(StoreError::NotFound("parent"));
        };
        if kek_rec.wrapped_under != Some(d.nrk) || kek_rec.key.domain() != &lineage.domain {
            return Err(StoreError::NotFound("parent"));
        }
        let kek_ref = kek_rec.key;
        let next = KeyRef::new(
            self.authority,
            lineage.domain,
            *key_id,
            lineage.next_version,
        );
        let me = id16(self.authority.as_bytes());
        let slots = arena(4)?;
        let alloc = || slots.alloc().map_err(|e| StoreError::Io(e.to_string()));
        let (mut nsk, mut nrk, mut kek, mut wk) = (alloc()?, alloc()?, alloc()?, alloc()?);
        let ectx = escrow_context(me, authority.epoch, scope, arr_generation);
        open_into(
            arr,
            &ectx,
            &roots.nsk.wrapped,
            &roots.nsk.commitment,
            &mut nsk,
        )?;
        let sctx = nrk_seal_context(me, &d);
        nsk.expose(|n| open_into(n, &sctx, &roots.nrk_sealed, &roots.nrk_commitment, &mut nrk))
            .ok_or(StoreError::Crypto)??;
        drop(nsk);
        let kctx = crate::custody::kek_wrap_context(&kek_ref, &d.nrk);
        let opened = nrk
            .expose(|r| {
                let r: &[u8; KEY_LEN] = r.try_into().ok()?;
                kek.fill(|out| kwp_ctx_v1_unwrap_into(r, &kctx, kek_blob, out).ok())
                    .flatten()
            })
            .flatten()
            .ok_or(StoreError::Crypto)?;
        drop(nrk);
        if opened != KEY_LEN {
            return Err(StoreError::Crypto);
        }
        // SEAM-22 INV-KMS-04: the working key is generated independently from the OS-backed generator
        wk.fill(|b| self.rng.fill(b).ok())
            .flatten()
            .ok_or(StoreError::Crypto)?;
        let wctx = crate::custody::working_key_wrap_context(&next, &kek_ref);
        // SEAM-15 OD-KEY-23: the KWP key schedule derived from the KEK lives in aws-lc's memory for the call
        let blob = kek
            .expose(|k| {
                let k: &[u8; KEY_LEN] = k.try_into().ok()?;
                wk.expose(|w| kwp_ctx_v1_wrap(k, &wctx, w).ok()).flatten()
            })
            .flatten()
            .ok_or(StoreError::Crypto)?;
        drop((kek, wk));
        let made = self.add_version(
            e,
            scope,
            key_id,
            &super::VersionCreate {
                material: crate::state::records::KeyMaterialRef::Software { blob },
                wrap_alg: crate::custody::KMS_KWP_CTX_V1,
                wrapped_under: Some(kek_ref),
                export_permitted,
            },
        )?;
        if made != next {
            return Err(StoreError::Invalid("genesis version reference"));
        }
        Ok(made)
    }

    /// The family-0x15 record of `scope` under ARR generation `arr_generation` (tests and the backup path read it;
    /// it holds no plain secret).
    ///
    /// # Errors
    /// `Io`, `Corrupt` or `Quarantine`.
    pub fn namespace_roots_record(
        &self,
        scope: &NamespaceScope,
        arr_generation: u64,
    ) -> Result<Option<NamespaceRootsRecord>, StoreError> {
        let rtx = self.db.begin_read().map_err(io)?;
        match rtx.open_table(table(Family::NamespaceEscrow)) {
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
            r => self.get_in(
                &r.map_err(io)?,
                &namespace_escrow_key(scope, arr_generation),
            ),
        }
    }

    /// Writes `rec` at `key` in family 0x15 as it is (crate tests: a moved or altered record).
    #[cfg(test)]
    pub(crate) fn put_roots_record_raw(
        &self,
        e: &super::EntryContext,
        key: &[u8],
        rec: &NamespaceRootsRecord,
    ) -> Result<(), StoreError> {
        self.write(e, |txn: &redb::WriteTransaction| {
            let mut t = Self::open_table(txn, Family::NamespaceEscrow)?;
            self.put_in(&mut t, key, rec)
        })
    }
}

const _: () = assert!(NamespaceRootsRecord::STRUCT_CODE == 0x2215);
