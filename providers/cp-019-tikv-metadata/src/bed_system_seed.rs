//! S5.8 slice 1 part J (WP-D4-08 task 1): the bed's system-scope seeds, so a bed can call `GET S/ingress-groups/{ig}`
//! and `.../frontend-config` end to end. Bed only (`bed-config-source`), written through the bed seed path over the
//! raw TiKV client (nv-stx5's SEAM-03 ruling (e)), never through a product scope purpose: the `IngressGroups` (32)
//! and `RoleBindingRead` (25) purposes stay read-only, and the product write gets its own purpose later (ruling (d)).
//!
//! - **IngressGroup `0x0B`.** One infrastructure row, keyed by `group_id`, body schema `0x0340`, written at
//!   `record_revision` 1 with MD's own encoder (`encode_ingress_group_record`, the body checked against the key) and
//!   read back through CP-019's own decoder before anything is sent.
//! - **System RoleBinding `0x06`.** One Active System-scope binding of a named principal to the built-in
//!   `system.infrastructure-admin` (SEAM-14 §3.9; `nv_stx_auth::catalogue::ROLE_SYSTEM_INFRASTRUCTURE_ADMIN`), under the
//!   System administrative header, owner stamp all-zero. The system root's implicit grant has no product source (part
//!   I), so this binding is a bed's only ALLOW. Storage's System evaluate answers CONCEALED for a principal with no
//!   system-home Principal `0x04`, so the same transaction writes that row too when it is absent (Active, state
//!   generation 1), and requires an existing one to be the principal's own, at the system home, Active.
//! - **Twice.** As the TimePolicy seed (`time_state::seed_time_policy`): the same input again writes nothing and
//!   answers [`SystemSeedOutcome::Unchanged`]. Unlike it, a different body under the same key is never replaced: it
//!   answers [`SystemSeedOutcome::Differs`] with nothing written, so a seeded row stays at `record_revision` 1 (no
//!   product write purpose exists to advance it).
//!
//! Every write is insert-if-absent ([`SeedTxn::insert`]); every decision is taken from the rows read in the same
//! transaction, before any insert. Nothing here logs a key or a body.

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::authority::{FAMILY_PRINCIPAL, MdError, Record};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::{AdminScope, KeyBuf};
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PrincipalRecord};
use nv_stx_metadata::records::ingress_group::{
    IngressGroup, encode_ingress_group_record, ingress_group_key,
};
use nv_stx_metadata::records::role_binding::{
    BindingScope, BindingScopeKind, FAMILY_ROLE_BINDING, RoleBinding, RoleBindingState,
    admin_scope_of, binding_subject::Subject, decode_stored,
};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::id::{PrincipalId, RoleBindingId};

use crate::bed_source::SeedTxn;
use crate::record_value::Row;

/// The `record_revision` of every row a seed writes.
pub const SEED_RECORD_REVISION: u64 = 1;

/// SEAM-02 `PrincipalKind::LocalUser`'s code, the kind of the system-home principal the binding seed writes.
const PRINCIPAL_KIND_LOCAL_USER: u32 = 1;

/// What one seed did. Only `Written` wrote anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemSeedOutcome {
    /// The row (or rows) were inserted.
    Written,
    /// The same rows are already stored; nothing was written.
    Unchanged,
    /// Another body is stored under a key the seed would write; nothing was written.
    Differs,
}

fn malformed() -> MdError {
    NvStxError::builder(md::MD_VALUE_MALFORMED).build()
}

/// The IngressGroup `0x0B` row of `group` at [`SEED_RECORD_REVISION`], `(key, value)`.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a `group_id` that is not 16 bytes, or a body that breaks its rules (MD's encoder); a value
/// CP-019's own decoder refuses.
pub fn ingress_group_row(group: &IngressGroup) -> Result<Row, MdError> {
    let id: [u8; 16] = group
        .group_id
        .as_slice()
        .try_into()
        .map_err(|_| malformed())?;
    let key = ingress_group_key(&id)?;
    let value = encode_ingress_group_record(&key, group, SEED_RECORD_REVISION)?;
    // SEAM-03 INV-MD-05: the value round-trips through CP-019's own reader before it is written
    crate::authority::decode_record::<IngressGroup>(&key, &value)?;
    Ok((key, value))
}

/// [`seed_ingress_group`]'s decision and insert in `txn`, which the caller commits or rolls back.
///
/// # Errors
/// As [`ingress_group_row`]; a stored value that does not decode; the store's failure class.
pub async fn seed_ingress_group_in<T: SeedTxn>(
    txn: &mut T,
    group: &IngressGroup,
) -> Result<SystemSeedOutcome, MdError> {
    let (key, value) = ingress_group_row(group)?;
    match txn.get(&key).await? {
        None => {
            txn.insert(key, value).await?;
            Ok(SystemSeedOutcome::Written)
        }
        Some(stored) => {
            let v = crate::authority::decode_record::<IngressGroup>(&key, &stored)?;
            Ok(if v.record == *group {
                SystemSeedOutcome::Unchanged
            } else {
                SystemSeedOutcome::Differs
            })
        }
    }
}

/// One system binding to seed (every ID chosen by the caller; the bed tool draws a missing binding ID from the OS
/// random source).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemBindingSeed {
    /// The binding's ID (the `0x06` key).
    pub binding: RoleBindingId,
    /// The principal it binds (its subject), homed at the system scope.
    pub principal: PrincipalId,
    /// The binding's `granted_by`.
    pub granted_by: PrincipalId,
}

/// The Active System-scope binding of `seed.principal` to `system.infrastructure-admin`.
#[must_use]
pub fn system_binding(seed: &SystemBindingSeed) -> RoleBinding {
    RoleBinding {
        binding_id: seed.binding.as_bytes().to_vec(),
        subject: Some(Subject::PrincipalId(seed.principal.as_bytes().to_vec())),
        role_id: nv_stx_auth::catalogue::ROLE_SYSTEM_INFRASTRUCTURE_ADMIN.to_vec(),
        scope: Some(BindingScope {
            kind: BindingScopeKind::System as i32,
            tenant_id: Vec::new(),
            namespace_id: Vec::new(),
            bucket_id: Vec::new(),
            prefix: Vec::new(),
        }),
        conditions: Vec::new(),
        delegable: false,
        granted_by: seed.granted_by.as_bytes().to_vec(),
        generation: 1,
        state: RoleBindingState::Active as i32,
        not_after_ns: None,
    }
}

/// The system-home Principal `0x04` of `principal`: Active, state generation 1.
#[must_use]
pub fn system_principal(principal: PrincipalId) -> PrincipalRecord {
    PrincipalRecord {
        principal_id: principal.as_bytes().to_vec(),
        kind: PRINCIPAL_KIND_LOCAL_USER,
        home_tenant_id: Vec::new(),
        state: PRINCIPAL_ACTIVE,
        state_generation: 1,
    }
}

/// The System administrative key `01 20 00 ‖ family ‖ id`.
fn system_key(family: u8, id: &[u8; 16]) -> Result<Vec<u8>, MdError> {
    let mut k = KeyBuf::administrative(AdminScope::System, family)?;
    k.id(id)?;
    Ok(k.finish()?)
}

/// The stored value of the System administrative `body` at `key`: the §3.5 header with an all-zero owner stamp, at
/// [`SEED_RECORD_REVISION`], read back through CP-019's own decoder.
fn encode_system<R: Record>(key: &[u8], body: &R) -> Result<Vec<u8>, MdError> {
    let (kh, _) = validate_key(key)?;
    let mut b = Vec::new();
    body.encode_body(&mut b)?;
    let h = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: SEED_RECORD_REVISION,
        required_caps: body.required_caps(),
        ext: Vec::new(),
    };
    let v = encode_value(&kh, &h, &b)?;
    // SEAM-03 INV-MD-05: the value round-trips through CP-019's own reader (owner check included) before it is used
    crate::authority::decode_record::<R>(key, &v)?;
    Ok(v)
}

/// The binding seed's two rows: the System `0x06` binding, then the principal's system-home `0x04`.
///
/// # Errors
/// The codecs' refusals.
pub fn system_binding_rows(seed: &SystemBindingSeed) -> Result<[Row; 2], MdError> {
    let binding = system_binding(seed);
    let kb = system_key(FAMILY_ROLE_BINDING, seed.binding.as_bytes())?;
    let vb = encode_system(&kb, &binding)?;
    // SEAM-03 INV-MD-05: the 0x06 reader's own checks (owner stamp, R9) and the System scope it must name
    let (back, _) = decode_stored::<RoleBinding>(&kb, &vb)?;
    if admin_scope_of(&back)? != AdminScope::System {
        return Err(malformed());
    }
    let kp = system_key(FAMILY_PRINCIPAL, seed.principal.as_bytes())?;
    let vp = encode_system(&kp, &system_principal(seed.principal))?;
    Ok([(kb, vb), (kp, vp)])
}

/// [`seed_system_binding`]'s decisions and inserts in `txn`, which the caller commits or rolls back: both rows are read
/// and judged before either is inserted.
///
/// # Errors
/// As [`system_binding_rows`]; a stored value that does not decode; the store's failure class.
pub async fn seed_system_binding_in<T: SeedTxn>(
    txn: &mut T,
    seed: &SystemBindingSeed,
) -> Result<SystemSeedOutcome, MdError> {
    let [(kb, vb), (kp, vp)] = system_binding_rows(seed)?;
    let stored_b = txn.get(&kb).await?;
    let stored_p = txn.get(&kp).await?;
    let binding_needed = match &stored_b {
        None => true,
        Some(bytes) => {
            let v = crate::authority::decode_record::<RoleBinding>(&kb, bytes)?;
            if v.record != system_binding(seed) {
                return Ok(SystemSeedOutcome::Differs);
            }
            false
        }
    };
    let principal_needed = match &stored_p {
        None => true,
        Some(bytes) => {
            let v = crate::authority::decode_record::<PrincipalRecord>(&kp, bytes)?;
            // the principal's own row, at the system home, Active: kind and state generation are its own
            if v.record.principal_id.as_slice() != seed.principal.as_bytes().as_slice()
                || !v.record.home_tenant_id.is_empty()
                || v.record.state != PRINCIPAL_ACTIVE
            {
                return Ok(SystemSeedOutcome::Differs);
            }
            false
        }
    };
    if binding_needed {
        txn.insert(kb, vb).await?;
    }
    if principal_needed {
        txn.insert(kp, vp).await?;
    }
    Ok(if binding_needed || principal_needed {
        SystemSeedOutcome::Written
    } else {
        SystemSeedOutcome::Unchanged
    })
}

/// Runs `seed` in one optimistic TiKV transaction over `client`, committing only after it decided `Written`.
async fn in_one_txn<F>(
    client: &tikv_client::TransactionClient,
    seed: F,
) -> Result<SystemSeedOutcome, MdError>
where
    F: AsyncFnOnce(&mut tikv_client::Transaction) -> Result<SystemSeedOutcome, MdError>,
{
    use crate::authority::map_client_error;
    let mut txn = client
        .begin_optimistic()
        .await
        .map_err(|e| map_client_error(&e, None))?;
    match seed(&mut txn).await {
        Ok(SystemSeedOutcome::Written) => match txn.commit().await {
            Ok(_) => Ok(SystemSeedOutcome::Written),
            Err(e) => {
                let _ = txn.rollback().await;
                Err(map_client_error(&e, None))
            }
        },
        other => {
            let _ = txn.rollback().await;
            other
        }
    }
}

/// The bed's IngressGroup seed: one TiKV transaction over `client` (the bed seed tools' raw client), deciding with
/// [`seed_ingress_group_in`]. Bed only: the product write gets its own scope purpose later.
///
/// # Errors
/// As [`seed_ingress_group_in`], or the store's failure class (a lost race is `MD_CONFLICT`; a re-run decides again).
pub async fn seed_ingress_group(
    client: &tikv_client::TransactionClient,
    group: &IngressGroup,
) -> Result<SystemSeedOutcome, MdError> {
    in_one_txn(client, async |txn| seed_ingress_group_in(txn, group).await).await
}

/// The bed's System binding seed: one TiKV transaction over `client`, deciding with [`seed_system_binding_in`].
///
/// # Errors
/// As [`seed_system_binding_in`], or the store's failure class.
pub async fn seed_system_binding(
    client: &tikv_client::TransactionClient,
    seed: &SystemBindingSeed,
) -> Result<SystemSeedOutcome, MdError> {
    in_one_txn(client, async |txn| seed_system_binding_in(txn, seed).await).await
}

#[cfg(test)]
#[path = "bed_system_seed_tests.rs"]
mod tests;
