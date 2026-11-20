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
//!   System administrative header, owner stamp all-zero. The system root holds no implicit read (S4.2-D: its closed
//!   implicit set is the single-use first grant only), so this binding is a bed's only ALLOW. Storage's System evaluate answers CONCEALED for a principal with no
//!   system-home Principal `0x04`, so the same transaction writes that row too when it is absent (Active, state
//!   generation 1), and requires an existing one to be the principal's own, at the system home, Active.
//! - **The principal is fresh** (nv-stx7's SEAM-14 condition 3). Before anything else the transaction lists the keys of
//!   the tenant administrative domain and refuses ([`SeedRefusal::PrincipalNotFresh`]) when any is a tenant-home
//!   Principal `0x04` of the same ID (the #2402 tenant root's included), or when the listing reaches
//!   [`TENANT_SCAN_LIMIT`] and so cannot show there is none. Its only authority stays the one seeded binding.
//! - **The login rows** (nv-stx5's SEAM-03 ruling of 15 November 2026, with nv-stx7's SEAM-14 conditions), when the
//!   binding seed is given a [`SystemLoginSeed`], in the same transaction: the system principal's PrincipalByLoginName
//!   `0x05` (System, `realm ‖ login`, naming the principal, the credential and the system home, empty) and its
//!   LocalCredential `0x25` (System home, `principal ‖ credential`), with #2402 T1's encoders (`LoginNameEntry`,
//!   `LocalCredentialBody`) and the product's verifier (`PasswordPolicy::DEFAULT`'s Argon2id PHC, the parameters
//!   `LocalAccountAuthenticator` and T1's `root_password_phc` use; the password must meet the product's new-password
//!   rule, 15-256 bytes of UTF-8). Never a `0x03`: the realm is the one cluster login resolves (one realm per cluster,
//!   nv-stx7's Q5), and its `0x03` row must already be Active ([`SeedRefusal::RealmNotActive`]).
//!   - `0x05` absent: written, with a `0x25` at the seed's fresh credential ID (a `0x25` already there refuses).
//!   - `0x05` present, naming this principal at the system home: no-op, provided its `0x25` stands, Active, of this
//!     realm and principal, and the password verifies against it ([`SeedRefusal::CredentialStands`] otherwise: an
//!     existing `0x25` is never replaced).
//!   - `0x05` naming any other principal or home: [`SeedRefusal::LoginTaken`]. Every refusal writes nothing at all:
//!     the binding and principal rows of the same transaction are not written either.
//! - **A second tenant's root** (S2.9, XO ruling: a bed needs a second tenant whose root logs in on the agent's cluster
//!   listener, for the cross-tenant concealment negatives). [`seed_tenant_root`] writes, in one transaction, the five
//!   rows storage's first-tenant start (T1) writes for its tenant: `nv_stx_metadata::records::tenant_create`'s
//!   TenantRecord `0x01` (`Tenant(t)`), TenantNameIndex `0x02` (System) and root Principal `0x04` (`Tenant(t)`), keyed
//!   by the same key types `tenant_create::insert_tenant` uses, then the root's PrincipalByLoginName `0x05` (System,
//!   naming the root, its credential and home `t`) and LocalCredential `0x25` (`Tenant(t)`), as T1's
//!   `root_account_rows`. Owner stamps as CP-019's `header_of` under the tenant-rows bootstrap scope: `(t, 0)` for the
//!   `Tenant(t)` rows, all-zero for the System ones. The realm must already be Active; its `0x03` is never written.
//!   - The root ID is fresh: no System `0x04` of it and no `0x04` of it under another tenant
//!     ([`SeedRefusal::PrincipalNotFresh`], with the tenant listing's bound as above).
//!   - The three tenant rows: all absent, written; all present and equal, a no-op; the name held by another tenant,
//!     [`SeedRefusal::TenantNameTaken`]; any other row content, or only some of the three, [`SystemSeedOutcome::Differs`].
//!   - The login rows: the rules of the binding seed's login rows, at the tenant home (the credential the stored `0x05`
//!     names is reused, so a re-run is a no-op).
//! - **Twice.** As the TimePolicy seed (`time_state::seed_time_policy`): the same input again writes nothing and
//!   answers [`SystemSeedOutcome::Unchanged`]. Unlike it, a different body under the same key is never replaced: it
//!   answers [`SystemSeedOutcome::Differs`] with nothing written, so a seeded row stays at `record_revision` 1 (no
//!   product write purpose exists to advance it).
//!
//! Every write is insert-if-absent ([`SeedTxn::insert`]); every decision is taken from the rows read in the same
//! transaction, before any insert. Nothing here logs a key, a body, a login name or a password.

use core::fmt;

use nv_stx_auth::local::{LoginName, PasswordPolicy, PhcString, SecretBytes, Verified};
use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::authority::{
    FAMILY_PRINCIPAL, LocalCredentialKey, LoginNameKey, MdError, PrincipalKey, ProductRealmKey,
    Record, TenantNameIndexKey, TenantRecordKey,
};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::{AdminScope, DomainClass, KeyBuf, read_header};
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PrincipalRecord};
use nv_stx_metadata::records::ingress_group::{
    IngressGroup, encode_ingress_group_record, ingress_group_key,
};
use nv_stx_metadata::records::local_account::{
    CREDENTIAL_ACTIVE, LocalCredentialBody, LoginNameEntry, MAX_VERIFIER_LEN, ProductRealmBody,
    REALM_ACTIVE,
};
use nv_stx_metadata::records::role_binding::{
    BindingScope, BindingScopeKind, FAMILY_ROLE_BINDING, RoleBinding, RoleBindingState,
    admin_scope_of, binding_subject::Subject, decode_stored,
};
use nv_stx_metadata::records::tenant_create::{TenantCreate, TenantRows, tenant_create_rows};
use nv_stx_metadata::records::tenant_name_index::TenantNameIndex;
use nv_stx_metadata::records::tenant_record::TenantRecord;
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::id::{CredentialId, PrincipalId, RealmId, RoleBindingId, TenantId};
use nv_stx_types::name::TenantName;

use crate::bed_source::SeedTxn;
use crate::record_value::Row;

/// The `record_revision` of every row a seed writes.
pub const SEED_RECORD_REVISION: u64 = 1;

/// The most tenant administrative keys the principal's freshness check lists. Reaching it refuses the seed: the check
/// could not see every tenant-home Principal `0x04` (a bed holds a handful).
pub const TENANT_SCAN_LIMIT: u32 = 65_536;

/// SEAM-02 `PrincipalKind::LocalUser`'s code, the kind of the system-home principal the binding seed writes.
const PRINCIPAL_KIND_LOCAL_USER: u32 = 1;

/// Why a seed refused, with nothing written. The reasons name a rule, never a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedRefusal {
    /// The principal ID is a tenant-home principal's (for a tenant root: another tenant's, or a system principal's),
    /// or the tenant listing reached [`TENANT_SCAN_LIMIT`].
    PrincipalNotFresh,
    /// The tenant name's TenantNameIndex `0x02` names another tenant.
    TenantNameTaken,
    /// No Active ProductRealm `0x03` row under the login's realm.
    RealmNotActive,
    /// The login name is held in the realm by another principal, or by this ID at another home.
    LoginTaken,
    /// A LocalCredential `0x25` already stands where the seed would write one, and it is not this principal's Active
    /// credential in this realm with this password (an existing `0x25` is never replaced).
    CredentialStands,
    /// The `0x05` names this principal, but its `0x25` is absent.
    AccountIncomplete,
}

impl SeedRefusal {
    /// The rule, for the tool's message.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::PrincipalNotFresh => {
                "the principal ID is a tenant principal's (for a tenant root: another tenant's or a system principal's), \
                 or the tenant listing is over its bound; draw a fresh one"
            }
            Self::TenantNameTaken => "the tenant name is held by another tenant",
            Self::RealmNotActive => "the realm has no Active ProductRealm 0x03 row",
            Self::LoginTaken => "the login name is held in the realm by another principal",
            Self::CredentialStands => {
                "a local credential already stands for this login and is not replaced (another password, state or realm)"
            }
            Self::AccountIncomplete => {
                "the login name names this principal but its local credential is absent"
            }
        }
    }
}

/// What one seed did. Only `Written` wrote anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemSeedOutcome {
    /// The row (or rows) were inserted.
    Written,
    /// The same rows are already stored; nothing was written.
    Unchanged,
    /// Another body is stored under a key the seed would write; nothing was written.
    Differs,
    /// A rule refused the seed; nothing was written.
    Refused(SeedRefusal),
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

/// Why a [`SystemLoginSeed`] could not be built. Neither variant carries the login or the password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginSeedError {
    /// The login name is outside SEAM-14 §3.3's grammar (it is never folded or trimmed).
    Login,
    /// The password breaks the product's new-password rule (15-256 bytes of UTF-8, SEAM-14 §3.4).
    Password,
}

impl fmt::Display for LoginSeedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Login => "the login name is outside the SEAM-14 login grammar",
            Self::Password => "the password is not 15-256 bytes of UTF-8",
        })
    }
}

/// A seeded principal's local account (the system principal's with its binding, or a tenant root's with its tenant):
/// the realm cluster login resolves, the canonical login name, the credential ID a first seed writes, and the password
/// (zeroized on drop, never printed).
pub struct SystemLoginSeed {
    realm: RealmId,
    login: LoginName,
    credential: CredentialId,
    password: SecretBytes,
}

impl fmt::Debug for SystemLoginSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: never the password; INV-AUZ-41: the login's length only
        f.debug_struct("SystemLoginSeed")
            .field("realm", &self.realm)
            .field("login", &self.login)
            .finish_non_exhaustive()
    }
}

impl SystemLoginSeed {
    /// The account of `login` (canonical bytes only, SEAM-14's one normaliser) in `realm`, at `credential` when first
    /// written, with `password`.
    ///
    /// # Errors
    /// [`LoginSeedError`].
    pub fn new(
        realm: RealmId,
        login: &str,
        credential: CredentialId,
        password: &[u8],
    ) -> Result<Self, LoginSeedError> {
        let login =
            nv_stx_auth::local::canonical_login(login).map_err(|_| LoginSeedError::Login)?;
        // SEAM-14 INV-AUZ-44: the product's new-password rule, never a weaker one for a bed
        let password = SecretBytes::new_password(password).map_err(|_| LoginSeedError::Password)?;
        Ok(Self {
            realm,
            login,
            credential,
            password,
        })
    }
    /// The realm.
    #[must_use]
    pub fn realm(&self) -> RealmId {
        self.realm
    }
    /// The canonical login name.
    #[must_use]
    pub fn login(&self) -> &LoginName {
        &self.login
    }
    /// The credential ID a first seed writes.
    #[must_use]
    pub fn credential(&self) -> CredentialId {
        self.credential
    }
    fn login_key(&self) -> Result<Vec<u8>, MdError> {
        LoginNameKey {
            realm_id: *self.realm.as_bytes(),
            login: self.login.as_str().as_bytes().to_vec(),
        }
        .key_bytes()
    }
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
    encode_owned(key, body, None)
}

/// The stored value of the administrative `body` at `key`, owner-stamped `(tenant, 0)` for a `Tenant(t)` row or
/// all-zero for a System one (`owner`), at [`SEED_RECORD_REVISION`], read back through CP-019's own decoder (which
/// checks the stamp against the key header).
fn encode_owned<R: Record>(
    key: &[u8],
    body: &R,
    owner: Option<TenantId>,
) -> Result<Vec<u8>, MdError> {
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
        owner_tenant: owner.map_or([0; 16], |t| *t.as_bytes()),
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

/// The login rows of `principal`'s account `login` at `credential` with `verifier`: the System PrincipalByLoginName
/// `0x05`, then the system-home LocalCredential `0x25` (generation 1, Active), #2402 T1's bodies under the System
/// header.
///
/// # Errors
/// The codecs' refusals.
pub fn system_login_rows(
    principal: PrincipalId,
    login: &SystemLoginSeed,
    credential: CredentialId,
    verifier: &PhcString,
) -> Result<[Row; 2], MdError> {
    // SEAM-14 INV-AUZ-13: (nv-stx7's condition 3) the system home; never a tenant's
    login_rows(principal, None, login, credential, verifier)
}

/// The login rows of `principal`'s account at `home` (`None` the system home): the System PrincipalByLoginName `0x05`
/// naming the principal, the credential and the home, then the LocalCredential `0x25` under the home, stamped as its
/// key (T1's `root_account_rows` for a tenant root).
fn login_rows(
    principal: PrincipalId,
    home: Option<TenantId>,
    login: &SystemLoginSeed,
    credential: CredentialId,
    verifier: &PhcString,
) -> Result<[Row; 2], MdError> {
    let kn = login.login_key()?;
    let entry = LoginNameEntry {
        principal_id: principal.as_bytes().to_vec(),
        credential_id: credential.as_bytes().to_vec(),
        home_tenant_id: home.map_or_else(Vec::new, |t| t.as_bytes().to_vec()),
    };
    let vn = encode_system(&kn, &entry)?;
    let kc = LocalCredentialKey {
        home,
        principal,
        credential,
    }
    .key_bytes()?;
    let body = LocalCredentialBody {
        credential_id: credential.as_bytes().to_vec(),
        principal_id: principal.as_bytes().to_vec(),
        realm_id: login.realm.as_bytes().to_vec(),
        verifier: verifier.as_str().to_owned(),
        generation: 1,
        must_change: false,
        state: CREDENTIAL_ACTIVE,
    };
    let vc = encode_owned(&kc, &body, home)?;
    Ok([(kn, vn), (kc, vc)])
}

/// The product's verifier of `password`: an Argon2id v1.3 PHC at SEAM-14 §3.4's default parameters (m 65,536 KiB,
/// t 3, p 1), the policy the cluster login verifies under, with a fresh salt.
fn product_verifier(password: &SecretBytes) -> Result<PhcString, MdError> {
    // SEAM-14 INV-AUZ-44: (nv-stx7's condition 2) the product's policy and hasher, never a weaker or test-only one
    let phc = PasswordPolicy::DEFAULT
        .hash(password)
        .map_err(|_| malformed())?;
    if !phc.is_policy_verifier() || phc.as_str().len() > MAX_VERIFIER_LEN {
        return Err(malformed());
    }
    Ok(phc)
}

/// The listing a seed needs beyond [`SeedTxn`]: the keys of one range, in order. TiKV's transaction in the tool, an
/// in-memory double in the tests. Bed tooling only (OD-MD-29).
pub trait SeedScan: SeedTxn {
    /// Up to `limit` keys in `[start, end)`, read in this transaction.
    ///
    /// # Errors
    /// The store's failure class.
    fn keys_in(
        &mut self,
        start: &[u8],
        end: &[u8],
        limit: u32,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, MdError>>;
}

impl SeedScan for tikv_client::Transaction {
    async fn keys_in(
        &mut self,
        start: &[u8],
        end: &[u8],
        limit: u32,
    ) -> Result<Vec<Vec<u8>>, MdError> {
        let keys = tikv_client::Transaction::scan_keys(self, start.to_vec()..end.to_vec(), limit)
            .await
            .map_err(|e| crate::authority::map_client_error(&e, None))?;
        Ok(keys.map(Vec::<u8>::from).collect())
    }
}

/// The bounds of the tenant administrative domain (`01 20 01 ‖ …`): the System key of `principal`'s `0x04` with its
/// scope tag, family and ID cut off is the domain's prefix; tenant keys follow it with `01`.
fn tenant_admin_bounds(principal: PrincipalId) -> Result<(Vec<u8>, Vec<u8>), MdError> {
    let k = system_key(FAMILY_PRINCIPAL, principal.as_bytes())?;
    let cut = k.len().checked_sub(18).ok_or_else(malformed)?;
    let (prefix, rest) = k.split_at_checked(cut).ok_or_else(malformed)?;
    if rest.get(..2) != Some(&[0x00, FAMILY_PRINCIPAL][..]) {
        return Err(malformed());
    }
    let (mut start, mut end) = (prefix.to_vec(), prefix.to_vec());
    start.push(0x01);
    end.push(0x02);
    Ok((start, end))
}

/// The tenant whose administrative domain holds `key`, when `key` is a tenant-home Principal `0x04` key of
/// `principal`.
fn tenant_principal_home(key: &[u8], principal: PrincipalId) -> Option<[u8; 16]> {
    let (h, mut r) = read_header(key).ok()?;
    let Some(AdminScope::Tenant(t)) = h.admin_scope else {
        return None;
    };
    (h.domain == DomainClass::Administrative
        && h.family == FAMILY_PRINCIPAL
        && r.id().is_ok_and(|id| id == *principal.as_bytes())
        && r.finish().is_ok())
    .then_some(t)
}

/// Whether the tenant administrative listing in `txn` holds a Principal `0x04` of `principal` homed anywhere but
/// `own` (every tenant when `own` is `None`), or reaches [`TENANT_SCAN_LIMIT`] and so cannot show there is none.
async fn principal_held_elsewhere<T: SeedScan>(
    txn: &mut T,
    principal: PrincipalId,
    own: Option<TenantId>,
) -> Result<bool, MdError> {
    let (start, end) = tenant_admin_bounds(principal)?;
    let keys = txn.keys_in(&start, &end, TENANT_SCAN_LIMIT).await?;
    // fail closed: a listing at its bound may have missed a tenant principal
    let full = !usize::try_from(TENANT_SCAN_LIMIT).is_ok_and(|n| keys.len() < n);
    Ok(full
        || keys.iter().any(|k| {
            tenant_principal_home(k, principal)
                .is_some_and(|t| own.is_none_or(|o| *o.as_bytes() != t))
        }))
}

/// What the login rows need.
enum LoginPlan {
    /// Write both rows at this credential ID.
    Write(CredentialId),
    /// The same account stands: nothing to write.
    Stands,
    /// Refused.
    Refused(SeedRefusal),
}

/// The login rows' decision for `principal`'s account at `home` (`None` the system home), from the rows read in `txn`
/// (module docs, "The login rows").
async fn plan_login<T: SeedTxn>(
    txn: &mut T,
    principal: PrincipalId,
    home: Option<TenantId>,
    login: &SystemLoginSeed,
) -> Result<LoginPlan, MdError> {
    let home_bytes: &[u8] = home.as_ref().map_or(&[][..], |t| &t.as_bytes()[..]);
    let realm = *login.realm.as_bytes();
    // SEAM-14 INV-AUZ-07: (nv-stx5's condition 1) the realm cluster login resolves: its 0x03 row stands, Active
    let kr = ProductRealmKey { realm_id: realm }.key_bytes()?;
    let realm_active = match txn.get(&kr).await? {
        None => false,
        Some(b) => {
            let r = crate::authority::decode_record::<ProductRealmBody>(&kr, &b)?.record;
            r.state == REALM_ACTIVE && r.realm_id.as_slice() == realm.as_slice()
        }
    };
    if !realm_active {
        return Ok(LoginPlan::Refused(SeedRefusal::RealmNotActive));
    }
    // SEAM-03 INV-MD-16: (nv-stx5's condition 3) 0x05 absent: written; ours: a no-op; anyone else's: refused
    let kn = login.login_key()?;
    let named = match txn.get(&kn).await? {
        None => None,
        Some(b) => {
            let e = crate::authority::decode_record::<LoginNameEntry>(&kn, &b)?.record;
            if e.principal_id.as_slice() != principal.as_bytes().as_slice()
                || e.home_tenant_id.as_slice() != home_bytes
            {
                return Ok(LoginPlan::Refused(SeedRefusal::LoginTaken));
            }
            let id = <[u8; 16]>::try_from(e.credential_id.as_slice()).map_err(|_| malformed())?;
            Some(CredentialId::from_bytes(id).map_err(|_| malformed())?)
        }
    };
    let credential = named.unwrap_or(login.credential);
    let kc = LocalCredentialKey {
        home,
        principal,
        credential,
    }
    .key_bytes()?;
    let stored = txn.get(&kc).await?;
    Ok(match (named, stored) {
        (None, None) => LoginPlan::Write(credential),
        // SEAM-03 INV-MD-16: (nv-stx5's condition 3) an existing 0x25 is never replaced
        (None, Some(_)) => LoginPlan::Refused(SeedRefusal::CredentialStands),
        (Some(_), None) => LoginPlan::Refused(SeedRefusal::AccountIncomplete),
        (Some(_), Some(b)) => {
            let c = crate::authority::decode_record::<LocalCredentialBody>(&kc, &b)?.record;
            let same = c.state == CREDENTIAL_ACTIVE
                && c.realm_id.as_slice() == realm.as_slice()
                && c.principal_id.as_slice() == principal.as_bytes().as_slice()
                && matches!(
                    PasswordPolicy::DEFAULT
                        .verify(&PhcString::from_stored(c.verifier.clone()), &login.password),
                    Verified::Match { .. }
                );
            if same {
                LoginPlan::Stands
            } else {
                LoginPlan::Refused(SeedRefusal::CredentialStands)
            }
        }
    })
}

/// [`seed_system_binding`]'s decisions and inserts in `txn` with no login rows: [`seed_system_principal_in`] with
/// `None`.
///
/// # Errors
/// As [`seed_system_principal_in`].
pub async fn seed_system_binding_in<T: SeedScan>(
    txn: &mut T,
    seed: &SystemBindingSeed,
) -> Result<SystemSeedOutcome, MdError> {
    seed_system_principal_in(txn, seed, None).await
}

/// The binding seed's decisions and inserts in `txn`, which the caller commits or rolls back, with `login`'s rows when
/// given (module docs): every row is read and judged before any is inserted, and a refusal or a differing row inserts
/// nothing.
///
/// # Errors
/// As [`system_binding_rows`] and [`system_login_rows`]; a stored value that does not decode; the store's failure
/// class.
pub async fn seed_system_principal_in<T: SeedScan>(
    txn: &mut T,
    seed: &SystemBindingSeed,
    login: Option<&SystemLoginSeed>,
) -> Result<SystemSeedOutcome, MdError> {
    // SEAM-14 INV-AUZ-16: (nv-stx7's condition 3) the principal's own fresh ID, never a tenant principal's
    if principal_held_elsewhere(txn, seed.principal, None).await? {
        return Ok(SystemSeedOutcome::Refused(SeedRefusal::PrincipalNotFresh));
    }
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
    let login_rows = match login {
        None => None,
        Some(l) => match plan_login(txn, seed.principal, None, l).await? {
            LoginPlan::Refused(r) => return Ok(SystemSeedOutcome::Refused(r)),
            LoginPlan::Stands => None,
            LoginPlan::Write(credential) => Some(system_login_rows(
                seed.principal,
                l,
                credential,
                &product_verifier(&l.password)?,
            )?),
        },
    };
    let written = binding_needed || principal_needed || login_rows.is_some();
    if binding_needed {
        txn.insert(kb, vb).await?;
    }
    if principal_needed {
        txn.insert(kp, vp).await?;
    }
    if let Some([(kn, vn), (kc, vc)]) = login_rows {
        txn.insert(kn, vn).await?;
        txn.insert(kc, vc).await?;
    }
    Ok(if written {
        SystemSeedOutcome::Written
    } else {
        SystemSeedOutcome::Unchanged
    })
}

/// A second tenant and its root to seed (every ID and the name chosen by the caller), the root's account given apart
/// as a [`SystemLoginSeed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantRootSeed {
    /// The tenant (the `Tenant(t)` administrative domain of its rows).
    pub tenant: TenantId,
    /// Its canonical name (the TenantNameIndex `0x02` key and the TenantRecord's `name`).
    pub name: TenantName,
    /// Its root principal, homed `Tenant(t)`.
    pub root: PrincipalId,
}

impl TenantRootSeed {
    fn create_rows(&self) -> TenantRows {
        tenant_create_rows(&TenantCreate {
            tenant: self.tenant,
            name: self.name.clone(),
            root: self.root,
        })
    }
}

/// The tenant's three rows, `tenant_create_rows`'s bodies under the key types `tenant_create::insert_tenant` uses:
/// TenantRecord `0x01` and the root's Principal `0x04` under `Tenant(t)` (owner `(t, 0)`), TenantNameIndex `0x02` at
/// System (owner all-zero), in that order.
///
/// # Errors
/// The codecs' refusals.
pub fn tenant_rows(seed: &TenantRootSeed) -> Result<[Row; 3], MdError> {
    let rows = seed.create_rows();
    let home = Some(seed.tenant);
    let kt = TenantRecordKey {
        tenant: seed.tenant,
    }
    .key_bytes()?;
    let vt = encode_owned(&kt, &rows.record, home)?;
    let kn = TenantNameIndexKey {
        name: seed.name.clone(),
    }
    .key_bytes()?;
    let vn = encode_system(&kn, &rows.name_index)?;
    let kp = PrincipalKey {
        home,
        principal: seed.root,
    }
    .key_bytes()?;
    let vp = encode_owned(&kp, &rows.principal, home)?;
    Ok([(kt, vt), (kn, vn), (kp, vp)])
}

/// The five rows of a tenant root seed: [`tenant_rows`], then the root's login rows at the tenant home (the System
/// `0x05` naming the root, `credential` and home `t`; the `Tenant(t)` `0x25`, generation 1, Active, `verifier`).
///
/// # Errors
/// The codecs' refusals.
pub fn tenant_root_rows(
    seed: &TenantRootSeed,
    login: &SystemLoginSeed,
    credential: CredentialId,
    verifier: &PhcString,
) -> Result<[Row; 5], MdError> {
    let [t, n, p] = tenant_rows(seed)?;
    let [l, c] = login_rows(seed.root, Some(seed.tenant), login, credential, verifier)?;
    Ok([t, n, p, l, c])
}

/// The tenant root seed's decisions and inserts in `txn`, which the caller commits or rolls back (module docs, "A
/// second tenant's root"): every row is read and judged before any is inserted, and a refusal or a differing row
/// inserts nothing.
///
/// # Errors
/// As [`tenant_root_rows`]; a stored value that does not decode; the store's failure class.
pub async fn seed_tenant_root_in<T: SeedScan>(
    txn: &mut T,
    seed: &TenantRootSeed,
    login: &SystemLoginSeed,
) -> Result<SystemSeedOutcome, MdError> {
    // SEAM-14 INV-AUZ-16: the root's own fresh ID: never a system principal's or another tenant's principal's
    let ks = system_key(FAMILY_PRINCIPAL, seed.root.as_bytes())?;
    if txn.get(&ks).await?.is_some()
        || principal_held_elsewhere(txn, seed.root, Some(seed.tenant)).await?
    {
        return Ok(SystemSeedOutcome::Refused(SeedRefusal::PrincipalNotFresh));
    }
    let want = seed.create_rows();
    let [(kt, vt), (kn, vn), (kp, vp)] = tenant_rows(seed)?;
    let stored_n = match txn.get(&kn).await? {
        None => None,
        Some(b) => Some(crate::authority::decode_record::<TenantNameIndex>(&kn, &b)?.record),
    };
    // SEAM-03 INV-MD-12: a name is unique across tenants
    if stored_n
        .as_ref()
        .is_some_and(|n| n.tenant_id != want.name_index.tenant_id)
    {
        return Ok(SystemSeedOutcome::Refused(SeedRefusal::TenantNameTaken));
    }
    let stored_t = match txn.get(&kt).await? {
        None => None,
        Some(b) => Some(crate::authority::decode_record::<TenantRecord>(&kt, &b)?.record),
    };
    let stored_p = match txn.get(&kp).await? {
        None => None,
        Some(b) => Some(crate::authority::decode_record::<PrincipalRecord>(&kp, &b)?.record),
    };
    // SEAM-03 INV-MD-12: an existing row is never overwritten, and a part of a tenant is never completed here
    let tenant_needed = match (stored_t, stored_n, stored_p) {
        (None, None, None) => true,
        (Some(t), Some(_), Some(p)) if t == want.record && p == want.principal => false,
        _ => return Ok(SystemSeedOutcome::Differs),
    };
    let account = match plan_login(txn, seed.root, Some(seed.tenant), login).await? {
        LoginPlan::Refused(r) => return Ok(SystemSeedOutcome::Refused(r)),
        LoginPlan::Stands => None,
        LoginPlan::Write(credential) => Some(login_rows(
            seed.root,
            Some(seed.tenant),
            login,
            credential,
            &product_verifier(&login.password)?,
        )?),
    };
    let written = tenant_needed || account.is_some();
    if tenant_needed {
        txn.insert(kt, vt).await?;
        txn.insert(kn, vn).await?;
        txn.insert(kp, vp).await?;
    }
    if let Some([(kl, vl), (kc, vc)]) = account {
        txn.insert(kl, vl).await?;
        txn.insert(kc, vc).await?;
    }
    Ok(if written {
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

/// The bed's System binding seed, with the principal's login rows when `login` is given: one TiKV transaction over
/// `client`, deciding with [`seed_system_principal_in`].
///
/// # Errors
/// As [`seed_system_principal_in`], or the store's failure class.
pub async fn seed_system_binding(
    client: &tikv_client::TransactionClient,
    seed: &SystemBindingSeed,
    login: Option<&SystemLoginSeed>,
) -> Result<SystemSeedOutcome, MdError> {
    in_one_txn(client, async |txn| {
        seed_system_principal_in(txn, seed, login).await
    })
    .await
}

/// The bed's second tenant: its three rows and its root's login rows in one TiKV transaction over `client`, deciding
/// with [`seed_tenant_root_in`].
///
/// # Errors
/// As [`seed_tenant_root_in`], or the store's failure class.
pub async fn seed_tenant_root(
    client: &tikv_client::TransactionClient,
    seed: &TenantRootSeed,
    login: &SystemLoginSeed,
) -> Result<SystemSeedOutcome, MdError> {
    in_one_txn(client, async |txn| {
        seed_tenant_root_in(txn, seed, login).await
    })
    .await
}

#[cfg(test)]
#[path = "bed_system_seed_tests.rs"]
mod tests;
