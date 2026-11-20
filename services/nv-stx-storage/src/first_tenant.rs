//! P9 9b-2: storage's first-tenant driver, the one listed product caller of the kernel's bootstrap funnel (check-layers
//! `BOOTSTRAP_CALLERS`). It turns a configured statement into CP-019's start decision:
//! 1. `crate::product_start::check_statement` (the start's step 4): a statement in its window is held verified; an
//!    expired one whose signature, signer and binding still verify is held by its payload digest only
//!    (`verify_bootstrap_digest`, XO ruling of 10 November 2026); any other refusal ends the start.
//! 2. [`run`]: the kernel mints the system-scope [`ClusterBootstrapGrant`](nv_stx_types::context::ClusterBootstrapGrant)
//!    for this admitted storage instance and that digest, which becomes the `ClusterBootstrap` scope; a current
//!    statement draws the first tenant's pair (the funnel) and claims the latch, and an expired one is a no-op only
//!    when the latch already records its digest (CP-019 `first_tenant_start`). Each success logs `first-tenant
//!    latched` with the latched `tenant` and `namespace`: the catalog's `endpoints[].front` row is armed from that
//!    pair after bootstrap, never before (XO ruling of 10 November 2026, option (a); CP-019 `check_front`).
//!
//! S1.23 P6 wiring: the product start ([`start`]) and the `check-front` subcommand ([`front`]) run on the product META
//! host's store (`crate::product_meta`), as this admitted storage instance: its own admission, from the decision the
//! start verified at the synchronised kernel clock ([`StartAdmission`]), is the only live answer the kernel's mint
//! asks for.
//!
//! S4.2-D (the XO's and nv-stx7's SEAM-14 rulings of 18 November 2026): after T1's tenant rows, a current statement's
//! start runs the system-root step T1s ([`write_system_root_step`], CP-019 `first_tenant::write_system_root`) in its own
//! transaction under the system-scope `ClusterBootstrap` scope with no tenant. The system root's login is derived from
//! the statement ([`system_login`]: the root login with `.system` appended), checked before the latch with the rest of
//! the statement, and its OWN LocalCredential `0x25` holds a copy of the statement's root verifier. A restart within the
//! statement's window completes a T1s a crash left undone. [`read_system_root_now`] and [`SystemRootCache`] serve
//! `SessionResolveDeps::system_root` (fail closed, positive answers cached).

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use nv_stx_auth::local::{LoginName, PhcString, canonical_login};
use nv_stx_cp_019_tikv_metadata::authority::TikvAuthority;
use nv_stx_cp_019_tikv_metadata::first_tenant::{
    BootstrapLatch, FrontRefusal, StartOutcome, StartStatement, SystemRootRecord, SystemRootRows,
    SystemRootWrite, check_front, first_tenant_start, read_latch, read_system_root,
    write_system_root,
};
use nv_stx_cp_019_tikv_metadata::tenant_create::{TenantInsert, TenantInsertError, insert_tenant};
use nv_stx_errors::{Deadline, md};
use nv_stx_identity::service_identity::ServiceIdentity;
use nv_stx_kernel::authority::{LiveAuthority, LiveNamespace, LocalService};
use nv_stx_kernel::bootstrap::{
    draw_first_tenant_ids, mint_cluster_bootstrap_grant, mint_first_tenant_rows_grant,
};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_metadata::authority::{
    GuardedTxn, LocalCredentialKey, LoginNameKey, MdError, MetadataAuthority, MetadataScope,
    ProductRealmKey, TenantRecordKey, TxnOptions,
};
use nv_stx_metadata::records::local_account::{
    CREDENTIAL_ACTIVE, LocalCredentialBody, LoginNameEntry, ProductRealmBody, REALM_ACTIVE,
};
use nv_stx_metadata::records::tenant_create::{TenantCreate, tenant_create_rows};
use nv_stx_metadata::records::tenant_record::TenantRecord;
use nv_stx_types::NamespaceScope;
use nv_stx_types::context::{AdmissionRef, BucketContext};
use nv_stx_types::generation::{AdmissionGeneration, EndpointGeneration};
use nv_stx_types::id::{
    AdmissionId, BucketId, CommitId, CommitKind, CredentialId, CredentialKind, EndpointId,
    IdEntropy, NamespaceId, PrincipalId, PrincipalKind, RealmId, TenantId,
};
use nv_stx_types::name::TenantName;
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

use crate::config::StorageConfig;
use crate::exec::entropy::OsEntropy;
use crate::product_start::Checked;

/// The budget of one first-tenant step: the start's claim or resume, or one `check-front` latch read.
const STEP_BUDGET: Duration = Duration::from_secs(10);

/// A product start's live view (no admission feed exists yet): only this instance's own admission, from the decision
/// `crate::product_start` verified at the synchronised kernel clock; it answers no other instance, namespace, endpoint
/// or bucket.
pub(crate) struct StartAdmission(AdmissionRef);

impl LiveAuthority for StartAdmission {
    fn admission(&self, service: &ServiceInstanceRef) -> Option<AdmissionRef> {
        // SEAM-13 INV-ID-09: only the instance the verified decision names; every other is unadmitted
        (*service == self.0.service).then_some(self.0)
    }
    fn namespace(&self, _: &NamespaceScope) -> Option<LiveNamespace> {
        None
    }
    fn endpoint(&self, _: &NamespaceScope, _: EndpointId) -> Option<EndpointGeneration> {
        None
    }
    fn bucket(&self, _: &NamespaceScope, _: BucketId) -> Option<BucketContext> {
        None
    }
}

/// This storage instance and its live view, from `admission` (the verified decision's).
pub(crate) fn as_admitted(admission: AdmissionRef) -> (LocalService, StartAdmission) {
    (
        LocalService {
            issuer: admission.service,
            admission,
        },
        StartAdmission(admission),
    )
}

/// The storage admission `si`'s verified decision names.
///
/// # Errors
/// An all-zero admission ID or a zero generation (a decision the identity load would not have verified).
pub(crate) fn own_admission(si: &ServiceIdentity) -> Result<AdmissionRef, String> {
    Ok(AdmissionRef {
        admission: AdmissionId::from_bytes(si.admission_id())
            .map_err(|_| "the verified decision's admission ID is all zero".to_owned())?,
        generation: AdmissionGeneration::new(si.admission_generation())
            .ok_or("the verified decision's generation is 0")?,
        service: ServiceInstanceRef {
            node: si.node_id(),
            role: ServiceRole::Storage,
        },
    })
}

/// The `check-front` run (S1.23 P6) for the storage config `cfg`: [`front`] on the product META host's store, through
/// [`latch_reader`].
///
/// # Errors
/// Any step that could not run: [`front_report`] makes it `front: unchecked <reason>`.
pub(crate) async fn check_front_run(
    cfg: &StorageConfig,
    tenant: TenantId,
    namespace: NamespaceId,
) -> Result<Result<(), FrontRefusal>, String> {
    let (store, admission, checked) = latch_reader(cfg).await?;
    front(&store, admission, &checked, tenant, namespace).await
}

/// The `read-latch` run (S1.23 P6, nv-stx8's launcher contract) for the storage config `cfg`: [`latched`] on the
/// product META host's store, through [`latch_reader`].
///
/// # Errors
/// Any step that could not run: [`latch_report`] makes it `latch: unchecked <reason>`.
pub(crate) async fn read_latch_run(cfg: &StorageConfig) -> Result<Option<BootstrapLatch>, String> {
    let (store, admission, checked) = latch_reader(cfg).await?;
    latched(&store, admission, &checked).await
}

/// What `check-front` and `read-latch` read the latch with, for the storage config `cfg` as the product start reads
/// it: the synchronised kernel clock, storage's product identity and meta-plane credential, the configured statement
/// (current or expired: only its digest names the grant), this instance's own admission, and the product META host's
/// store alone (`product_meta::connect`). It installs no ring and writes nothing, so it can run beside the service.
async fn latch_reader(
    cfg: &StorageConfig,
) -> Result<(TikvAuthority, AdmissionRef, Checked), String> {
    let store = cfg
        .identity_store
        .as_ref()
        .ok_or("no [identity.store]: not a product storage configuration")?;
    let statement = store
        .bootstrap_statement
        .as_ref()
        .ok_or("no identity.store.bootstrap_statement: nothing names the latch")?;
    let (now_ms, _) = crate::product_start::synced_clock();
    if now_ms == 0 {
        return Err("the kernel clock is unsynchronised (SEAM-06 OD-LK-25 widened)".to_owned());
    }
    let meta = store.meta.as_ref().ok_or(
        "no identity.store meta-plane credential: the latch is read through the META host",
    )?;
    // the product start's own loads (`product_start::check`): the service identity once, then the META identity half
    let (_, si) = crate::acceptor::Identity::load_product_with_source(
        store,
        crate::product_start::synced_clock,
        "kernel-synced",
    )
    .map_err(|e| format!("product identity refused: {e}"))?;
    let id = crate::product_meta::identity(si, meta, now_ms).map_err(|e| e.to_string())?;
    let checked = crate::product_start::read_statement(statement, id.service.bundle(), now_ms)?;
    let admission = own_admission(&id.service)?;
    let authority = crate::product_meta::connect(cfg, &id)
        .await
        .map_err(|e| e.to_string())?;
    Ok((authority, admission, checked))
}

fn step_deadline() -> Deadline {
    Deadline::after(Instant::now(), STEP_BUDGET)
}

fn fresh_commit() -> Result<CommitId, String> {
    ids::mint::<Storage, CommitKind>(&mut OsEntropy::new())
        .map_err(|e| format!("first-tenant CommitId not drawn: {e:?}"))
}

/// Why the first-tenant step refused the start, with its exit class (SEAM-19: 78 never restarted, 70 internal).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StartRefused {
    /// A decision a restart cannot change (exit 78): this instance's admission no longer holds at the claim, or
    /// CP-019 answers `MD_CONFLICT` (another statement's latch, or an expired statement no latch records).
    Config(String),
    /// Anything else (exit 70): the store unreachable or failing, the CSPRNG, an answer CP-019 never gives.
    Internal(String),
}

impl core::fmt::Display for StartRefused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Config(s) | Self::Internal(s) => f.write_str(s),
        }
    }
}

/// The product start's first-tenant step (P6): [`run`] on `authority` (the product META host's store), with the OS
/// CSPRNG and a fresh CommitId, as the storage instance `admitted` answers for. `admitted` is the own-admission probe
/// (`acceptor::OwnAdmission::admitted_now`, `own_admission::admitted_at` at the identity's clock and revocation
/// source), asked immediately before the claim: the latch write is irreversible, so an admission that expired or was
/// revoked since the start's identity check claims nothing.
///
/// # Errors
/// [`StartRefused::Config`] when `admitted` answers `None` (nothing is written), and [`run`]'s.
pub(crate) async fn start<A: MetadataAuthority>(
    authority: &A,
    admitted: &dyn Fn() -> Option<AdmissionRef>,
    checked: &Checked,
) -> Result<StartOutcome, StartRefused> {
    let commit = fresh_commit().map_err(StartRefused::Internal)?;
    // SEAM-13 INV-ID-01: no first-tenant latch without a current admission, re-verified at the claim (XO ruling, MED-1)
    let Some(admission) = admitted() else {
        return Err(StartRefused::Config(
            "first tenant: this storage instance's admission no longer holds; nothing is claimed"
                .to_owned(),
        ));
    };
    let (local, live) = as_admitted(admission);
    run(
        authority,
        &live,
        &local,
        checked,
        &mut OsEntropy::new(),
        commit,
        step_deadline(),
    )
    .await
}

/// `check-front`'s check (P6): the front row's pair against the latch on `authority`, read under the
/// `ClusterBootstrap` scope the kernel mints for the storage instance `admission` names and the configured statement's
/// digest (the read writes nothing, so its CommitId is never recorded).
///
/// # Errors
/// The grant refused or the latch not read: [`front_report`] makes it `front: unchecked`, never a verdict code.
pub(crate) async fn front<A: MetadataAuthority>(
    authority: &A,
    admission: AdmissionRef,
    checked: &Checked,
    tenant: TenantId,
    namespace: NamespaceId,
) -> Result<Result<(), FrontRefusal>, String> {
    let latch = latched(authority, admission, checked).await?;
    Ok(check_front(latch.as_ref(), tenant, namespace))
}

/// `read-latch`'s read (P6; nv-stx's condition: the launcher takes the first pair from the latch record through a
/// CP-019 read, never from a log line): the latch on `authority` (CP-019 `read_latch`), read under the
/// `ClusterBootstrap` scope the kernel mints for the storage instance `admission` names and the configured statement's
/// digest (the read writes nothing, so its CommitId is never recorded); `None` when nothing is latched yet.
///
/// # Errors
/// The grant refused or the latch not read: [`latch_report`] makes it `latch: unchecked`, never a verdict code.
pub(crate) async fn latched<A: MetadataAuthority>(
    authority: &A,
    admission: AdmissionRef,
    checked: &Checked,
) -> Result<Option<BootstrapLatch>, String> {
    let (local, live) = as_admitted(admission);
    let deadline = step_deadline();
    let grant =
        mint_cluster_bootstrap_grant(&live, &local, checked.digest(), fresh_commit()?, deadline)
            .map_err(|e| format!("bootstrap grant refused: {e:?}"))?;
    let scope = MetadataScope::for_cluster_bootstrap(grant, deadline);
    read_latch(authority, &scope)
        .await
        .map_err(|e| format!("latch not read: {}", e.code()))
}

/// Step 2 (module docs). `commit` is the CommitId this attempt's latch would record; `entropy` the OS CSPRNG.
///
/// # Errors
/// [`StartRefused::Config`]: the kernel's grant refused (not an admitted storage instance), or CP-019's `MD_CONFLICT`
/// (another statement's latch or an unlatched expired statement). [`StartRefused::Internal`]: the draw failed, any
/// other store error.
pub(crate) async fn run<A: MetadataAuthority>(
    authority: &A,
    live: &dyn LiveAuthority,
    local: &LocalService,
    checked: &Checked,
    entropy: &mut impl IdEntropy,
    commit: CommitId,
    deadline: Deadline,
) -> Result<StartOutcome, StartRefused> {
    let digest = checked.digest();
    // P9 9b-3: the first tenant's name is checked before the latch, so an invalid name writes nothing (SEAM-02 §3.3);
    // (P9 root login) so are the root's login name (SEAM-14 §3.3, the one normaliser) and verifier (§3.4's floor and
    // ceiling): a statement that would store an account no login can use latches nothing
    let name = match checked {
        Checked::Current(v) => {
            let s = v.statement();
            let name = TenantName::parse(&s.tenant_name).map_err(|_| {
                StartRefused::Config(
                    "first-tenant name is outside the SEAM-02 TenantName rule".to_owned(),
                )
            })?;
            Some((name, root_account(&s.root_login, &s.root_password_phc)?))
        }
        Checked::Expired(_) => None,
    };
    let grant =
        mint_cluster_bootstrap_grant(live, local, digest, commit, deadline).map_err(|e| {
            StartRefused::Config(format!("first-tenant bootstrap grant refused: {e:?}"))
        })?;
    let scope = MetadataScope::for_cluster_bootstrap(grant, deadline);
    let statement = match checked {
        Checked::Current(_) => {
            // SEAM-02 INV-DM-32: the pair is drawn once per attempt; a resume answers the latched pair instead
            let ids = draw_first_tenant_ids(entropy).map_err(|e| {
                StartRefused::Internal(format!("first-tenant IDs not drawn: {e:?}"))
            })?;
            StartStatement::Current(BootstrapLatch {
                statement_digest: digest,
                tenant: ids.tenant,
                namespace: ids.namespace,
            })
        }
        Checked::Expired(d) => StartStatement::Expired {
            statement_digest: *d,
        },
    };
    let outcome = first_tenant_start(authority, &scope, &statement)
        .await
        .map_err(|e| {
            let why = format!("first-tenant start refused: {}", e.code());
            // a latch of another statement, or an expired statement no latch records: no restart changes it (78)
            if e.code() == md::MD_CONFLICT {
                StartRefused::Config(why)
            } else {
                StartRefused::Internal(why)
            }
        })?;
    let (kind, tenant, namespace) = match (&outcome, &statement) {
        (StartOutcome::Claimed, StartStatement::Current(l)) => ("claimed", l.tenant, l.namespace),
        (StartOutcome::Resumed { tenant, namespace }, _) => ("resumed", *tenant, *namespace),
        (StartOutcome::AlreadyLatched { tenant, namespace }, _) => {
            ("already_latched", *tenant, *namespace)
        }
        // CP-019 answers `Claimed` only for a current statement
        (StartOutcome::Claimed, StartStatement::Expired { .. }) => {
            return Err(StartRefused::Internal(
                "first-tenant start: Claimed for an expired statement".to_owned(),
            ));
        }
    };
    // XO ruling of 10 November 2026, option (a): the launcher arms the catalog's `endpoints[].front` row from this
    // latched pair (public IDs only, no key material)
    tracing::info!(
        outcome = kind,
        tenant = %tenant,
        namespace = %namespace,
        "first-tenant latched"
    );
    // P9 9b-3: T1's tenant rows, for a current statement (an expired one only re-reads its latch); (S4.2-D) then T1s
    if let Some((name, account)) = name {
        after_latch(
            authority,
            live,
            local,
            digest,
            tenant,
            &name,
            &account,
            &mut *entropy,
            deadline,
        )
        .await?;
    }
    Ok(outcome)
}

/// A current statement's steps after the latch: T1's tenant rows ([`write_tenant_rows`]), then (S4.2-D) the
/// system-root step T1s ([`write_system_root_step`]). Each is its own transaction and each resumes, so a restart after a
/// crash between them completes T1s on the rows T1 left.
///
/// # Errors
/// Either step's.
#[allow(clippy::too_many_arguments)]
async fn after_latch<A: MetadataAuthority>(
    authority: &A,
    live: &dyn LiveAuthority,
    local: &LocalService,
    digest: [u8; 32],
    tenant: TenantId,
    name: &TenantName,
    account: &RootAccount,
    entropy: &mut impl IdEntropy,
    deadline: Deadline,
) -> Result<SystemRootWrite, StartRefused> {
    let rows = write_tenant_rows(
        authority,
        live,
        local,
        digest,
        tenant,
        name,
        account,
        &mut *entropy,
        deadline,
    )
    .await?;
    tracing::info!(
        outcome = match rows {
            TenantInsert::Inserted => "inserted",
            TenantInsert::AlreadyCreated => "already_created",
        },
        tenant = %tenant,
        "first-tenant rows"
    );
    let root =
        write_system_root_step(authority, live, local, digest, account, entropy, deadline).await?;
    // SEAM-14 INV-AUZ-41: the public principal ID only; never the login, the verifier or anything password-derived
    tracing::info!(
        outcome = match root {
            SystemRootWrite::Written(_) => "written",
            SystemRootWrite::Present(_) => "present",
        },
        principal = %root.record().principal,
        "first-tenant system root"
    );
    Ok(root)
}

/// (S4.2-D) The system-root step T1s: one transaction (CP-019 `write_system_root`) under the system-scope
/// `ClusterBootstrap` scope the kernel mints for this instance and the statement's `digest`, with no latched tenant (its
/// owner stamp is all-zero), and a fresh CommitId as its self-mark. The principal and credential are fresh kernel draws,
/// used only by a first write: a resume reuses the IDs the SystemRoot `0x2D` records. The realm is the cluster's one
/// (`bootstrap_realm_id` of the digest, T1's). The verifier is the statement's root verifier, copied into the system
/// root's OWN `0x25` (its own CredentialId and generation; the tenant root's `0x25` is never touched).
///
/// # Errors
/// [`StartRefused::Config`]: the grant refused, or CP-019's `MD_CONFLICT` (the latch for another statement, a row with
/// other content, a bed seed holding the derived login) or `MD_SCOPE_VIOLATION`: nothing written, no restart changes it.
/// [`StartRefused::Internal`]: the draws, the realm derivation, any other store error.
async fn write_system_root_step<A: MetadataAuthority>(
    authority: &A,
    live: &dyn LiveAuthority,
    local: &LocalService,
    digest: [u8; 32],
    account: &RootAccount,
    entropy: &mut impl IdEntropy,
    deadline: Deadline,
) -> Result<SystemRootWrite, StartRefused> {
    let commit = fresh_commit().map_err(StartRefused::Internal)?;
    let grant =
        mint_cluster_bootstrap_grant(live, local, digest, commit, deadline).map_err(|e| {
            StartRefused::Config(format!("first-tenant system root grant refused: {e:?}"))
        })?;
    let scope = MetadataScope::for_cluster_bootstrap(grant, deadline);
    let realm = nv_stx_identity::bootstrap::bootstrap_realm_id(&digest)
        .map_err(|e| StartRefused::Internal(format!("first realm id not derived: {e:?}")))?;
    // SEAM-02 INV-DM-32: kernel-issued, random, drawn per attempt; a resume answers the recorded pair instead
    let principal = ids::mint::<Storage, PrincipalKind>(&mut *entropy)
        .map_err(|e| StartRefused::Internal(format!("system root PrincipalId not drawn: {e:?}")))?;
    let credential = ids::mint::<Storage, CredentialKind>(&mut *entropy).map_err(|e| {
        StartRefused::Internal(format!("system root CredentialId not drawn: {e:?}"))
    })?;
    let rows = SystemRootRows {
        statement_digest: digest,
        realm,
        principal,
        credential,
        login: &account.system_login,
        verifier: &account.verifier,
    };
    write_system_root(authority, &scope, &rows)
        .await
        .map_err(|e| {
            let why = format!("first-tenant system root refused: {}", e.code());
            if e.code() == md::MD_CONFLICT || e.code() == md::MD_SCOPE_VIOLATION {
                StartRefused::Config(why)
            } else {
                StartRefused::Internal(why)
            }
        })
}

/// The budget of one [`read_system_root_now`] on a request path.
pub(crate) const SYSTEM_ROOT_READ_BUDGET: Duration = Duration::from_secs(2);

/// (S4.2-D) The SystemRoot `0x2D` record as CP-019 `read_system_root` reads it now, under the system-scope
/// `ClusterBootstrap` scope the kernel mints for this instance (`live`, `local`) and the verified statement's `digest`
/// (the read writes nothing, so its CommitId is never recorded). `None`: no system root written.
///
/// # Errors
/// The grant refused, the CommitId not drawn, or the read failed (named by code only).
pub(crate) async fn read_system_root_now<A: MetadataAuthority>(
    authority: &A,
    live: &dyn LiveAuthority,
    local: &LocalService,
    digest: [u8; 32],
    deadline: Deadline,
) -> Result<Option<SystemRootRecord>, String> {
    let grant = mint_cluster_bootstrap_grant(live, local, digest, fresh_commit()?, deadline)
        .map_err(|e| format!("system root grant refused: {e:?}"))?;
    let scope = MetadataScope::for_cluster_bootstrap(grant, deadline);
    read_system_root(authority, &scope)
        .await
        .map_err(|e| format!("system root not read: {}", e.code()))
}

/// (S4.2-D) `SessionResolveDeps::system_root`'s answer: the system root a SystemRoot `0x2D` record names for THIS
/// statement, cached once found. The record is insert-only and never deleted (the gate has no delete for it), so a
/// positive answer stays true; nothing else is cached.
#[derive(Default)]
pub(crate) struct SystemRootCache(OnceLock<PrincipalId>);

impl SystemRootCache {
    /// The cached root, else `read(digest)` now. Fails closed: no statement digest, a read error, no record, or a record
    /// for another statement's digest is `None` and is never cached (the next call reads again).
    pub(crate) fn get_or_read(
        &self,
        digest: Option<[u8; 32]>,
        read: impl FnOnce([u8; 32]) -> Result<Option<SystemRootRecord>, String>,
    ) -> Option<PrincipalId> {
        if let Some(root) = self.0.get() {
            return Some(*root);
        }
        // SEAM-14 INV-AUZ-17: no statement, no record, another statement's record or a failed read names no root
        let digest = digest?;
        match read(digest) {
            Ok(Some(r)) if r.statement_digest == digest => {
                Some(*self.0.get_or_init(|| r.principal))
            }
            Ok(Some(_)) => {
                tracing::warn!(
                    "system root: the SystemRoot record names another statement; no root"
                );
                None
            }
            Ok(None) => None,
            Err(why) => {
                tracing::warn!(reason = %why, "system root: not read; no root (fail closed)");
                None
            }
        }
    }
}

/// (P9 9b-3) T1's tenant rows after the latch: the latched `tenant`'s TenantRecord `0x01` (with `name`), its
/// TenantNameIndex `0x02` and its root's Principal `0x04`, through CP-019's shared `insert_tenant` in one transaction
/// under the tenant-rows bootstrap scope (the kernel's `mint_first_tenant_rows_grant`: the tenant from the scope,
/// nv-stx5's ruling of 13 November 2026). A resume reuses the root PrincipalId the existing TenantRecord names, so a
/// re-run after a committed or ambiguous attempt is `AlreadyCreated`, never a second root.
///
/// # Errors
/// [`StartRefused::Config`]: the grant refused, or a row conflict no restart changes (the name held by another tenant,
/// a tenant or root row with other content, the scope refused). [`StartRefused::Internal`]: the store, or the draw.
#[allow(clippy::too_many_arguments)]
async fn write_tenant_rows<A: MetadataAuthority>(
    authority: &A,
    live: &dyn LiveAuthority,
    local: &LocalService,
    digest: [u8; 32],
    tenant: TenantId,
    name: &TenantName,
    account: &RootAccount,
    entropy: &mut impl IdEntropy,
    deadline: Deadline,
) -> Result<TenantInsert, StartRefused> {
    let internal = |e: MdError| StartRefused::Internal(format!("first-tenant rows: {}", e.code()));
    let commit = fresh_commit().map_err(StartRefused::Internal)?;
    let grant = mint_first_tenant_rows_grant(live, local, digest, commit, tenant, deadline)
        .map_err(|e| StartRefused::Config(format!("first-tenant rows grant refused: {e:?}")))?;
    let scope = MetadataScope::for_cluster_bootstrap(grant, deadline);
    let mut txn = authority
        .begin(&scope, TxnOptions::publication(scope.deadline()))
        .await
        .map_err(internal)?;
    // a resume: the root the earlier attempt wrote, never a fresh draw
    let held = match txn.get::<TenantRecord>(&TenantRecordKey { tenant }).await {
        Ok(h) => h,
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(internal(e));
        }
    };
    let root = match held {
        Some(h) => <[u8; 16]>::try_from(h.record.root_principal.as_slice())
            .ok()
            .and_then(|b| PrincipalId::from_bytes(b).ok()),
        None => ids::mint::<Storage, PrincipalKind>(entropy).ok(),
    };
    let Some(root) = root else {
        let _ = txn.rollback().await;
        return Err(StartRefused::Internal(
            "first-tenant root PrincipalId not drawn or not readable".to_owned(),
        ));
    };
    let rows = tenant_create_rows(&TenantCreate {
        tenant,
        name: name.clone(),
        root,
    });
    match insert_tenant(&mut txn, &scope, &rows).await {
        Ok(done) => {
            // (P9 9b-3b) the first ProductRealm 0x03 in the same transaction: an equal row continues, a different one
            // refuses; a resume whose tenant rows predate 9b-3b still gets it. (P9 root login) Then the root's local
            // account, 0x05 and 0x25, by the same rule
            let wrote = match first_realm(&mut txn, digest).await {
                Ok((realm, realm_wrote)) => {
                    root_account_rows(&mut txn, realm, tenant, root, account, &mut *entropy)
                        .await
                        .map(|account_wrote| realm_wrote || account_wrote)
                }
                Err(e) => Err(e),
            };
            let wrote = match wrote {
                Ok(w) => w,
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(e);
                }
            };
            if done == TenantInsert::Inserted || wrote {
                // the bootstrap scope's commit is self-marked (no marker row), as the latch's
                txn.commit(None).await.map_err(internal)?;
            } else {
                let _ = txn.rollback().await;
            }
            Ok(done)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(match e {
                TenantInsertError::NameTaken => {
                    StartRefused::Config("first-tenant name is held by another tenant".to_owned())
                }
                TenantInsertError::TenantExists | TenantInsertError::PrincipalExists => {
                    StartRefused::Config("first-tenant rows exist with other content".to_owned())
                }
                TenantInsertError::Md(e) if e.code() == md::MD_SCOPE_VIOLATION => {
                    StartRefused::Config(format!("first-tenant rows refused: {}", e.code()))
                }
                TenantInsertError::Md(e) => internal(e),
            })
        }
    }
}

/// (P9 9b-3b) The first ProductRealm `0x03` (SEAM-14 `realm.v1` minimal subset, Active) in T1's rows transaction, its
/// id `nv_stx_identity::bootstrap::bootstrap_realm_id` of the latched statement's digest: the one derivation the agent's
/// realm read (nv-stx8's ProductLogin) uses too. Insert-if-absent: the realm, with `true` when written and `false`
/// when an equal row is there (a resume).
///
/// # Errors
/// [`StartRefused::Config`]: a row under that realm id with other content (an operator removes it; no restart changes
/// it). [`StartRefused::Internal`]: the derivation or the store.
async fn first_realm<T: GuardedTxn>(
    txn: &mut T,
    digest: [u8; 32],
) -> Result<(RealmId, bool), StartRefused> {
    let internal = |e: MdError| StartRefused::Internal(format!("first realm row: {}", e.code()));
    let realm = nv_stx_identity::bootstrap::bootstrap_realm_id(&digest)
        .map_err(|e| StartRefused::Internal(format!("first realm id not derived: {e:?}")))?;
    let key = ProductRealmKey {
        realm_id: *realm.as_bytes(),
    };
    let body = ProductRealmBody {
        realm_id: realm.as_bytes().to_vec(),
        state: REALM_ACTIVE,
    };
    match txn
        .get_for_update::<ProductRealmBody>(&key)
        .await
        .map_err(internal)?
    {
        None => {
            txn.put_if_revision(&key, &body, None).map_err(internal)?;
            Ok((realm, true))
        }
        Some(held) if held.record == body => Ok((realm, false)),
        Some(_) => Err(StartRefused::Config(
            "first realm row exists with other content".to_owned(),
        )),
    }
}

/// (P9 root login) The root's local account as the statement gives it: its login name through SEAM-14's one normaliser
/// and its Argon2id verifier, checked against §3.4's floor and ceiling; (S4.2-D) the system root's
/// login derived from it ([`system_login`]). None is ever printed.
pub(crate) struct RootAccount {
    login: LoginName,
    verifier: PhcString,
    system_login: LoginName,
}

/// Checks a current statement's root login and verifier before the latch, and derives the system root's login.
///
/// # Errors
/// [`StartRefused::Config`] (no restart changes the statement): a login outside the §3.3 grammar, a verifier that is
/// not an Argon2id v1.3 PHC string within the floor and the ceiling, or (S4.2-D) a system root login [`system_login`]
/// refuses. The error names no byte of any.
pub(crate) fn root_account(login: &str, verifier: &str) -> Result<RootAccount, StartRefused> {
    let login = canonical_login(login).map_err(|_| {
        StartRefused::Config("first-tenant root login is outside the SEAM-14 rule".to_owned())
    })?;
    let verifier = PhcString::from_stored(verifier.to_owned());
    if !verifier.is_policy_verifier() {
        return Err(StartRefused::Config(
            "first-tenant root verifier is not an Argon2id PHC within the policy bounds".to_owned(),
        ));
    }
    // a v1 statement names one login, the tenant root's
    let system_login = system_login(&login, &[&login])?;
    Ok(RootAccount {
        login,
        verifier,
        system_login,
    })
}

/// The suffix the system root's login takes (S4.2-D, the XO's login ruling (i) of 18 November 2026).
pub(crate) const SYSTEM_LOGIN_SUFFIX: &str = ".system";

/// (S4.2-D) The system root's login: the tenant root's canonical `root` login with [`SYSTEM_LOGIN_SUFFIX`] appended,
/// through SEAM-14's one normaliser. `named` is every login the statement names. Checked before the latch, so a
/// statement that would give the system root no usable or no distinct login latches nothing.
///
/// # Errors
/// [`StartRefused::Config`]: the derived name is outside the §3.3 grammar (longer than 64 bytes: a root login above 57
/// bytes), or it equals a login the statement names (one login name is one principal in the cluster's one realm). The
/// error names no byte of either.
pub(crate) fn system_login(
    root: &LoginName,
    named: &[&LoginName],
) -> Result<LoginName, StartRefused> {
    // SEAM-14 INV-AUZ-41: the derived name is never logged or put in an error, as the root's
    let derived =
        canonical_login(&format!("{}{SYSTEM_LOGIN_SUFFIX}", root.as_str())).map_err(|_| {
            StartRefused::Config(
                "first-tenant system root login (the root login with .system appended) is outside the SEAM-14 rule"
                    .to_owned(),
            )
        })?;
    // SEAM-14 INV-AUZ-06: one login name is one principal; the system root never shares a name the statement gives
    if named.iter().any(|n| **n == derived) {
        return Err(StartRefused::Config(
            "first-tenant system root login collides with a login the statement names".to_owned(),
        ));
    }
    Ok(derived)
}

/// (P9 root login; nv-stx5's SEAM-03 ruling and the XO's of 13 November 2026) The root's PrincipalByLoginName `0x05`
/// (System, `realm ‖ login`) and LocalCredential `0x25` (`Tenant(t)`, `root ‖ credential`) in T1's rows transaction,
/// insert-if-absent. A resume reads `0x05` first and reuses the CredentialId it names, so a re-run never mints a
/// second credential. The credential is Active, generation 1, no forced change (the offline signer chose it).
/// `Ok(true)` when anything was written, `Ok(false)` when both rows are there as given.
///
/// # Errors
/// [`StartRefused::Config`]: a `0x05` for this login naming another principal, home or credential, or a `0x25` with
/// other content (a second bootstrap never overwrites an account). [`StartRefused::Internal`]: the draw or the store.
async fn root_account_rows<T: GuardedTxn>(
    txn: &mut T,
    realm: RealmId,
    tenant: TenantId,
    root: PrincipalId,
    account: &RootAccount,
    entropy: &mut impl IdEntropy,
) -> Result<bool, StartRefused> {
    let internal = |e: MdError| StartRefused::Internal(format!("first root account: {}", e.code()));
    let conflict =
        || StartRefused::Config("first root account exists with other content".to_owned());
    let login_key = LoginNameKey {
        realm_id: *realm.as_bytes(),
        login: account.login.as_str().as_bytes().to_vec(),
    };
    let held = txn
        .get_for_update::<LoginNameEntry>(&login_key)
        .await
        .map_err(internal)?;
    let (credential, mut wrote) = match held {
        Some(h) => {
            let c = <[u8; 16]>::try_from(h.record.credential_id.as_slice())
                .ok()
                .and_then(|b| CredentialId::from_bytes(b).ok())
                .ok_or_else(conflict)?;
            let want = LoginNameEntry {
                principal_id: root.as_bytes().to_vec(),
                credential_id: c.as_bytes().to_vec(),
                home_tenant_id: tenant.as_bytes().to_vec(),
            };
            if h.record != want {
                return Err(conflict());
            }
            (c, false)
        }
        None => {
            let c = ids::mint::<Storage, CredentialKind>(entropy).map_err(|e| {
                StartRefused::Internal(format!("first root CredentialId not drawn: {e:?}"))
            })?;
            let entry = LoginNameEntry {
                principal_id: root.as_bytes().to_vec(),
                credential_id: c.as_bytes().to_vec(),
                home_tenant_id: tenant.as_bytes().to_vec(),
            };
            txn.put_if_revision(&login_key, &entry, None)
                .map_err(internal)?;
            (c, true)
        }
    };
    let cred_key = LocalCredentialKey {
        home: Some(tenant),
        principal: root,
        credential,
    };
    let body = LocalCredentialBody {
        credential_id: credential.as_bytes().to_vec(),
        principal_id: root.as_bytes().to_vec(),
        realm_id: realm.as_bytes().to_vec(),
        verifier: account.verifier.as_str().to_owned(),
        generation: 1,
        must_change: false,
        state: CREDENTIAL_ACTIVE,
    };
    match txn
        .get_for_update::<LocalCredentialBody>(&cred_key)
        .await
        .map_err(internal)?
    {
        None => {
            txn.put_if_revision(&cred_key, &body, None)
                .map_err(internal)?;
            wrote = true;
        }
        Some(held) if held.record == body => {}
        Some(_) => return Err(conflict()),
    }
    Ok(wrote)
}

/// The `check-front` subcommand (XO ruling of 10 November 2026, option (a); nv-stx8's #1834 phase-2 contract): before
/// a launcher signs the catalog generation whose `endpoints[].front` row names the first tenant, storage checks that
/// pair against its own latch (CP-019 `check_front_against_latch`). It is a storage subcommand, never a standalone
/// tool: only the kernel mints the `ClusterBootstrap` scope the read needs, for this admitted instance (the funnel).
/// This is its pure half: name, flags, argument parsing, the output line and the exit codes; [`front`] is the check and
/// `main`'s `check_front` the run (P6). The name, the three flags, the line and the codes are a contract with #1834.
pub(crate) const CHECK_FRONT: &str = "check-front";

/// Exit code of `check-front` when the row names the latched pair.
pub(crate) const FRONT_OK: i32 = 0;
/// Exit code for [`FrontRefusal::NotLatched`].
pub(crate) const FRONT_NOT_LATCHED: i32 = 3;
/// Exit code for [`FrontRefusal::OtherTenant`].
pub(crate) const FRONT_OTHER_TENANT: i32 = 4;
/// Exit code for [`FrontRefusal::OtherNamespace`].
pub(crate) const FRONT_OTHER_NAMESPACE: i32 = 5;
/// Exit code when the check could not run (bad arguments, no latch read): any code but 0, 3, 4 and 5 means that.
pub(crate) const FRONT_UNCHECKED: i32 = 1;

/// `check-front`'s arguments.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct FrontArgs {
    /// The storage config the start reads (identity, admission and metadata files).
    pub config: PathBuf,
    /// The front row's tenant (`tn_…`).
    pub tenant: TenantId,
    /// The front row's namespace (`ns_…`).
    pub namespace: NamespaceId,
}

/// Parses the arguments after `check-front`: exactly `--config <path> --tenant <tn_…> --namespace <ns_…>`, in any
/// order, each once.
///
/// # Errors
/// A missing, repeated or unknown flag, a flag without its value, or an ID that is not its kind's text form.
pub(crate) fn parse_check_front(args: &[String]) -> Result<FrontArgs, String> {
    let (mut config, mut tenant, mut namespace) = (None, None, None);
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        let slot_taken = match flag.as_str() {
            "--config" => config.replace(PathBuf::from(value)).is_some(),
            "--tenant" => tenant
                .replace(
                    value
                        .parse::<TenantId>()
                        .map_err(|e| format!("--tenant: {e:?}"))?,
                )
                .is_some(),
            "--namespace" => namespace
                .replace(
                    value
                        .parse::<NamespaceId>()
                        .map_err(|e| format!("--namespace: {e:?}"))?,
                )
                .is_some(),
            other => return Err(format!("unknown flag {other}")),
        };
        if slot_taken {
            return Err(format!("{flag} given twice"));
        }
    }
    Ok(FrontArgs {
        config: config.ok_or("--config is required")?,
        tenant: tenant.ok_or("--tenant is required")?,
        namespace: namespace.ok_or("--namespace is required")?,
    })
}

/// The one output line and the exit code of `check-front`: `front: ok` (0), `front: refused NotLatched` (3),
/// `front: refused OtherTenant` (4), `front: refused OtherNamespace` (5); a check that could not run is
/// `front: unchecked <reason>` ([`FRONT_UNCHECKED`]).
pub(crate) fn front_report(checked: &Result<Result<(), FrontRefusal>, String>) -> (String, i32) {
    match checked {
        Ok(Ok(())) => ("front: ok".to_owned(), FRONT_OK),
        Ok(Err(FrontRefusal::NotLatched)) => {
            ("front: refused NotLatched".to_owned(), FRONT_NOT_LATCHED)
        }
        Ok(Err(FrontRefusal::OtherTenant)) => {
            ("front: refused OtherTenant".to_owned(), FRONT_OTHER_TENANT)
        }
        Ok(Err(FrontRefusal::OtherNamespace)) => (
            "front: refused OtherNamespace".to_owned(),
            FRONT_OTHER_NAMESPACE,
        ),
        Err(reason) => (format!("front: unchecked {reason}"), FRONT_UNCHECKED),
    }
}

/// The `read-latch` subcommand (S1.23 P6, nv-stx8's launcher contract; nv-stx's condition (a)): the launcher learns
/// the latched first pair, to initialise the pool allocation and arm the catalog's `endpoints[].front` row, from the
/// latch record through CP-019 ([`latched`]), never from a log line (a log line is diagnostics, not a contract). Like
/// `check-front` it is a storage subcommand, since only the kernel mints the `ClusterBootstrap` scope the read needs.
/// The name, the flag, the line and the codes are a contract with the launcher.
pub(crate) const READ_LATCH: &str = "read-latch";

/// Exit code of `read-latch` when a statement holds the latch: `latch: <tn_…> <ns_…>`.
pub(crate) const LATCH_HELD: i32 = 0;
/// Exit code of `read-latch` when nothing is latched yet: `latch: none`.
pub(crate) const LATCH_NONE: i32 = 3;
/// Exit code when the latch could not be read (bad arguments, a refused grant, no store): `latch: unchecked <reason>`.
pub(crate) const LATCH_UNCHECKED: i32 = 1;

/// Parses the arguments after `read-latch`: exactly `--config <path>`.
///
/// # Errors
/// A missing, repeated or unknown flag, or a flag without its value.
pub(crate) fn parse_read_latch(args: &[String]) -> Result<PathBuf, String> {
    match args {
        [flag, path] if flag == "--config" => Ok(PathBuf::from(path)),
        [flag] if flag == "--config" => Err("--config needs a value".to_owned()),
        [] => Err("--config is required".to_owned()),
        _ => Err("read-latch takes exactly --config <path>".to_owned()),
    }
}

/// The one output line and the exit code of `read-latch`: `latch: <tn_…> <ns_…>` ([`LATCH_HELD`]), `latch: none`
/// ([`LATCH_NONE`]); a read that could not run is `latch: unchecked <reason>` ([`LATCH_UNCHECKED`]). The pair is
/// printed in its public text forms only; the statement digest and every key stay unprinted.
pub(crate) fn latch_report(read: &Result<Option<BootstrapLatch>, String>) -> (String, i32) {
    match read {
        Ok(Some(l)) => (format!("latch: {} {}", l.tenant, l.namespace), LATCH_HELD),
        Ok(None) => ("latch: none".to_owned(), LATCH_NONE),
        Err(reason) => (format!("latch: unchecked {reason}"), LATCH_UNCHECKED),
    }
}

// P9 9b-3: T1's tenant rows over a writable gated in-memory store
#[cfg(test)]
mod tenant_rows_tests;

// S4.2-D: the system-root step T1s, its login derivation and the system root read, over the same store
#[cfg(test)]
mod system_root_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod check_front_tests {
    //! The `check-front` contract with #1834: one test per exit code, each from CP-019's `check_front` verdict on
    //! the same latched pair, plus the argument parser's deny and allow cases.
    use super::*;
    use nv_stx_cp_019_tikv_metadata::first_tenant::check_front;

    fn latched() -> BootstrapLatch {
        BootstrapLatch {
            statement_digest: [0xD5; 32],
            tenant: TenantId::from_bytes([0x0A; 16]).unwrap(),
            namespace: NamespaceId::from_bytes([0x0B; 16]).unwrap(),
        }
    }

    fn report(l: Option<&BootstrapLatch>, t: TenantId, n: NamespaceId) -> (String, i32) {
        front_report(&Ok(check_front(l, t, n)))
    }

    #[test]
    fn exit_0_the_latched_pair() {
        let l = latched();
        assert_eq!(
            report(Some(&l), l.tenant, l.namespace),
            ("front: ok".to_owned(), 0)
        );
    }

    #[test]
    fn exit_3_armed_before_the_latch() {
        let l = latched();
        assert_eq!(
            report(None, l.tenant, l.namespace),
            ("front: refused NotLatched".to_owned(), 3)
        );
    }

    #[test]
    fn exit_4_another_tenant() {
        let l = latched();
        let t = TenantId::from_bytes([0x0D; 16]).unwrap();
        assert_eq!(
            report(Some(&l), t, l.namespace),
            ("front: refused OtherTenant".to_owned(), 4)
        );
    }

    #[test]
    fn exit_5_another_namespace() {
        let l = latched();
        let n = NamespaceId::from_bytes([0x0C; 16]).unwrap();
        assert_eq!(
            report(Some(&l), l.tenant, n),
            ("front: refused OtherNamespace".to_owned(), 5)
        );
    }

    #[test]
    fn unchecked_is_none_of_the_verdict_codes() {
        let (line, code) = front_report(&Err("no latch read".to_owned()));
        assert_eq!(line, "front: unchecked no latch read");
        assert!(![0, 3, 4, 5].contains(&code));
    }

    fn argv(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn allow_the_three_flags_in_any_order() {
        let l = latched();
        let (t, n) = (l.tenant.to_string(), l.namespace.to_string());
        let a = parse_check_front(&argv(&[
            "--namespace",
            &n,
            "--config",
            "/etc/s.toml",
            "--tenant",
            &t,
        ]))
        .unwrap();
        assert_eq!(
            a,
            FrontArgs {
                config: PathBuf::from("/etc/s.toml"),
                tenant: l.tenant,
                namespace: l.namespace,
            }
        );
        assert_eq!(CHECK_FRONT, "check-front");
    }

    #[test]
    fn deny_missing_repeated_unknown_or_mistyped_arguments() {
        let l = latched();
        let (t, n) = (l.tenant.to_string(), l.namespace.to_string());
        for bad in [
            argv(&["--config", "/c", "--tenant", &t]),
            argv(&[
                "--config",
                "/c",
                "--tenant",
                &t,
                "--namespace",
                &n,
                "--tenant",
                &t,
            ]),
            argv(&[
                "--config",
                "/c",
                "--tenant",
                &t,
                "--namespace",
                &n,
                "--pd",
                "x",
            ]),
            argv(&["--config", "/c", "--tenant", &n, "--namespace", &n]),
            argv(&["--config", "/c", "--tenant", &t, "--namespace"]),
        ] {
            assert!(parse_check_front(&bad).is_err(), "{bad:?}");
        }
    }

    // ---- `read-latch` (nv-stx8's launcher contract): one test per exit code, and the parser ----

    #[test]
    fn read_latch_exit_0_prints_the_latched_pair_in_public_text_only() {
        let l = latched();
        let (line, code) = latch_report(&Ok(Some(latched())));
        assert_eq!(code, 0);
        assert_eq!(line, format!("latch: {} {}", l.tenant, l.namespace));
        let mut words = line.split(' ');
        assert_eq!(words.next(), Some("latch:"));
        assert!(words.next().unwrap().starts_with("tn_"));
        assert!(words.next().unwrap().starts_with("ns_"));
        assert_eq!(words.next(), None, "the digest is never printed");
    }

    #[test]
    fn read_latch_exit_3_nothing_latched() {
        assert_eq!(latch_report(&Ok(None)), ("latch: none".to_owned(), 3));
    }

    #[test]
    fn read_latch_exit_1_unchecked_is_neither_verdict() {
        let (line, code) = latch_report(&Err("latch not read: MD_UNAVAILABLE".to_owned()));
        assert_eq!(line, "latch: unchecked latch not read: MD_UNAVAILABLE");
        assert_eq!(code, 1);
        assert!(![LATCH_HELD, LATCH_NONE].contains(&code));
    }

    #[test]
    fn read_latch_takes_exactly_config() {
        assert_eq!(
            parse_read_latch(&argv(&["--config", "/etc/s.json"])).unwrap(),
            PathBuf::from("/etc/s.json")
        );
        assert_eq!(READ_LATCH, "read-latch");
        for bad in [
            argv(&[]),
            argv(&["--config"]),
            argv(&["--cfg", "/c"]),
            argv(&["--config", "/c", "--config", "/d"]),
            argv(&["--config", "/c", "--tenant", "tn_x"]),
        ] {
            assert!(parse_read_latch(&bad).is_err(), "{bad:?}");
        }
    }
}
