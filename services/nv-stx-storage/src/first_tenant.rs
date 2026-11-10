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

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nv_stx_auth::s3cred::{SECRET_LEN, SecretSealer};
use nv_stx_cp_019_tikv_metadata::authority::TikvAuthority;
use nv_stx_cp_019_tikv_metadata::first_tenant::{
    BootstrapLatch, FrontRefusal, OwnerMint, StartOutcome, StartStatement, check_front,
    first_tenant_start, read_latch,
};
use nv_stx_errors::{Deadline, md};
use nv_stx_identity::first_owner::{OwnerBinding, OwnerDelivery, seal_owner_secret};
use nv_stx_identity::service_identity::ServiceIdentity;
use nv_stx_kernel::authority::{LiveAuthority, LiveNamespace, LocalService};
use nv_stx_kernel::bootstrap::{draw_first_tenant_ids, mint_cluster_bootstrap_grant};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_metadata::authority::{MetadataAuthority, MetadataScope};
use nv_stx_types::NamespaceScope;
use nv_stx_types::context::{AdmissionRef, BucketContext};
use nv_stx_types::generation::{AdmissionGeneration, EndpointGeneration};
use nv_stx_types::id::{
    AdmissionId, BucketId, CommitId, CommitKind, CredentialKind, EndpointId, IdEntropy,
    NamespaceId, PrincipalKind, TenantId,
};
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
    sealer: &dyn SecretSealer,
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
        sealer,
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
    let grant = mint_cluster_bootstrap_grant(
        &live,
        &local,
        checked.digest(),
        fresh_commit()?,
        deadline,
        None,
    )
    .map_err(|e| format!("bootstrap grant refused: {e:?}"))?;
    let scope = MetadataScope::for_cluster_bootstrap(grant, deadline);
    read_latch(authority, &scope)
        .await
        .map_err(|e| format!("latch not read: {}", e.code()))
}

/// Step 2 (module docs). `commit` is the CommitId this attempt's latch would record; `entropy` the OS CSPRNG; `sealer`
/// the `s3-credential-seal` ring's `Active` member.
///
/// (R-CRED) A current v2 statement draws the first tenant's pair and its owner (principal, credential, access key ID
/// and the 30-byte secret, all from the OS CSPRNG), seals the secret to the statement's `owner_recipient`
/// (`first_owner::seal_owner_secret`), and claims the latch with the owner in one transaction under the grant carrying
/// the draw; the clear secret is zeroized when this returns and is never logged. A resume answers the latched owner and
/// mints nothing. A current v1 statement (no `owner_recipient`) writes no new latch (nv-stx5's and nv-stx's ruling
/// (a)): only its own existing latch lets the start go on.
///
/// # Errors
/// [`StartRefused::Config`]: the kernel's grant refused (not an admitted storage instance), CP-019's `MD_CONFLICT`
/// (another statement's latch, an unlatched expired statement, or an owner row that already exists), or a v1 statement
/// on a store with no latch. [`StartRefused::Internal`]: a draw or seal failed, any other store error.
#[allow(
    clippy::too_many_arguments,
    reason = "the start's inputs, each from a different source"
)]
pub(crate) async fn run<A: MetadataAuthority>(
    authority: &A,
    live: &dyn LiveAuthority,
    local: &LocalService,
    checked: &Checked,
    entropy: &mut impl IdEntropy,
    commit: CommitId,
    deadline: Deadline,
    sealer: &dyn SecretSealer,
) -> Result<StartOutcome, StartRefused> {
    let digest = checked.digest();
    let grant = |draw| {
        mint_cluster_bootstrap_grant(live, local, digest, commit, deadline, draw).map_err(|e| {
            StartRefused::Config(format!("first-tenant bootstrap grant refused: {e:?}"))
        })
    };
    let recipient = match checked {
        Checked::Current(v) => v.statement().owner_recipient.clone(),
        Checked::Expired(_) => None,
    };
    let v1 = matches!(checked, Checked::Current(_)) && recipient.is_none();
    let outcome = match (checked, recipient) {
        (Checked::Current(_), Some(recipient)) => {
            // SEAM-02 INV-DM-32: the pair is drawn once per attempt; a resume answers the latched pair instead
            let ids = draw_first_tenant_ids(entropy).map_err(|e| {
                StartRefused::Internal(format!("first-tenant IDs not drawn: {e:?}"))
            })?;
            let owner = draw_owner(entropy)?;
            let binding = OwnerBinding {
                statement_digest: digest,
                tenant: *ids.tenant().as_bytes(),
                namespace: *ids.namespace().as_bytes(),
                principal: *owner.principal.as_bytes(),
                credential: *owner.credential.as_bytes(),
                access_key_id: &owner.access_key_id,
            };
            // SEAM-14 INV-AUZ-42: delivered only sealed to the statement's recipient, never in clear
            let sealed = seal_owner_secret(&recipient, &binding, &owner.secret).map_err(|e| {
                StartRefused::Internal(format!("first owner not sealed to owner_recipient: {e}"))
            })?;
            let scope = MetadataScope::for_cluster_bootstrap(grant(Some(ids))?, deadline);
            let statement = StartStatement::Current {
                latch: BootstrapLatch {
                    statement_digest: digest,
                    tenant: ids.tenant(),
                    namespace: ids.namespace(),
                    owner: None,
                },
                owner: OwnerMint {
                    principal: owner.principal,
                    credential: owner.credential,
                    access_key_id: &owner.access_key_id,
                    secret: &owner.secret,
                    owner_secret_sealed: sealed,
                    // the record's creation time is informational; no decision reads it
                    created_at_ms: crate::product_start::synced_clock().0,
                    sealer,
                },
            };
            first_tenant_start(authority, &scope, &statement).await
        }
        (Checked::Current(_), None) => {
            let scope = MetadataScope::for_cluster_bootstrap(grant(None)?, deadline);
            let statement = StartStatement::CurrentWithoutOwner {
                statement_digest: digest,
            };
            first_tenant_start(authority, &scope, &statement).await
        }
        (Checked::Expired(d), _) => {
            let scope = MetadataScope::for_cluster_bootstrap(grant(None)?, deadline);
            let statement = StartStatement::Expired {
                statement_digest: *d,
            };
            first_tenant_start(authority, &scope, &statement).await
        }
    }
    .map_err(|e| {
        let why = format!("first-tenant start refused: {}", e.code());
        // a latch of another statement, an expired statement no latch records, an owner row already there: no
        // restart changes it (78)
        if e.code() == md::MD_CONFLICT {
            StartRefused::Config(why)
        } else if v1 && e.code() == md::MD_VALUE_MALFORMED {
            // Interim, SEAM-03: dedicated statement-version code owed (nv-stx, 10 November 2026)
            StartRefused::Config(format!(
                "{why}: input: v1 bootstrap statement; a new latch needs owner_recipient (v2)"
            ))
        } else {
            StartRefused::Internal(why)
        }
    })?;
    let kind = match &outcome {
        StartOutcome::Claimed(_) => "claimed",
        StartOutcome::Resumed(_) => "resumed",
        StartOutcome::AlreadyLatched(_) => "already_latched",
    };
    let l = outcome.latch();
    // XO ruling of 10 November 2026, option (a): the launcher arms the catalog's `endpoints[].front` row from this
    // latched pair (public IDs only, no key material; the owner's secret is never logged)
    tracing::info!(
        outcome = kind,
        tenant = %l.tenant,
        namespace = %l.namespace,
        owner = l.owner.is_some(),
        "first-tenant latched"
    );
    Ok(outcome)
}

/// The first owner storage draws before T1 (R-CRED): principal and credential (the storage-issued pilot kinds), the
/// access key ID and the secret, all from the OS CSPRNG.
struct DrawnOwner {
    principal: nv_stx_types::id::PrincipalId,
    credential: nv_stx_types::id::CredentialId,
    access_key_id: String,
    secret: zeroize::Zeroizing<[u8; SECRET_LEN]>,
}

fn draw_owner(entropy: &mut impl IdEntropy) -> Result<DrawnOwner, StartRefused> {
    // SEAM-02 INV-DM-32: storage-minted (the STORAGE_PILOT_ISSUED kinds, as CreateTenantPrincipal); an entropy failure
    // is an error, never a substitute
    let (Ok(principal), Ok(credential)) = (
        ids::mint::<Storage, PrincipalKind>(entropy),
        ids::mint::<Storage, CredentialKind>(entropy),
    ) else {
        return Err(StartRefused::Internal(
            "first-owner IDs not drawn".to_owned(),
        ));
    };
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let mut secret = zeroize::Zeroizing::new([0u8; SECRET_LEN]);
    let mut akid = [0u8; 18];
    // SEAM-14 INV-AUZ-42: the secret comes from the OS CSPRNG alone; an RNG failure creates nothing
    if aws_lc_rs::rand::SecureRandom::fill(&rng, &mut *secret).is_err()
        || aws_lc_rs::rand::SecureRandom::fill(&rng, &mut akid).is_err()
    {
        return Err(StartRefused::Internal(
            "first-owner secret not drawn".to_owned(),
        ));
    }
    // `NX` and 18 RFC 4648 base32 characters (as exec's CreateTenantPrincipal mints it)
    const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut access_key_id = String::with_capacity(20);
    access_key_id.push_str("NX");
    access_key_id.extend(akid.iter().map(|x| char::from(B32[usize::from(*x) % 32])));
    Ok(DrawnOwner {
        principal,
        credential,
        access_key_id,
        secret,
    })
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
/// latch record through CP-019 ([`latched`]), never from a log line (a product build installs no log subscriber). Like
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

/// The `first-owner` subcommand (R-CRED; XO GO (ii)+(A), nv-stx3's SEAM-13/17 rulings B1 and B3): a local bootstrap
/// read like `check-front`. It reads the latch under the kernel-minted `ClusterBootstrap` scope and writes the
/// latched owner's [`OwnerDelivery`] (IDs, access key ID and the HPKE blob sealed to the statement's
/// `owner_recipient`) to a new file; `provision-identity bootstrap-open` opens it with the recipient's key. It writes
/// nothing to the store, mints nothing and holds no clear secret, so it can run beside the service and as often as
/// asked: the blob opens only under the recipient's key.
pub(crate) const FIRST_OWNER: &str = "first-owner";

/// Exit code of `first-owner` when the delivery file was written.
pub(crate) const OWNER_WRITTEN: i32 = 0;
/// Exit code when the read could not run (bad arguments, run as root, no latch read).
pub(crate) const OWNER_UNCHECKED: i32 = 1;
/// Exit code when no statement holds the latch.
pub(crate) const OWNER_NOT_LATCHED: i32 = 3;
/// Exit code when the latch is a v1 latch, with no owner.
pub(crate) const OWNER_NO_OWNER: i32 = 4;
/// Exit code when the output path was refused (it exists, is a link or could not be written).
pub(crate) const OWNER_OUT_REFUSED: i32 = 5;

/// `first-owner`'s arguments.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct OwnerArgs {
    /// The storage config the start reads.
    pub config: PathBuf,
    /// The new delivery file.
    pub out: PathBuf,
}

/// Parses the arguments after `first-owner`: exactly `--config <path> --out <path>`, in any order, each once.
///
/// # Errors
/// A missing, repeated or unknown flag, or a flag without its value.
pub(crate) fn parse_first_owner(args: &[String]) -> Result<OwnerArgs, String> {
    let (mut config, mut out) = (None, None);
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        let slot_taken = match flag.as_str() {
            "--config" => config.replace(PathBuf::from(value)).is_some(),
            "--out" => out.replace(PathBuf::from(value)).is_some(),
            other => return Err(format!("unknown flag {other}")),
        };
        if slot_taken {
            return Err(format!("{flag} given twice"));
        }
    }
    Ok(OwnerArgs {
        config: config.ok_or("--config is required")?,
        out: out.ok_or("--out is required")?,
    })
}

/// What the latch holds for `first-owner`.
#[derive(Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "one value per first-owner run; never in a collection"
)]
pub(crate) enum OwnerRead {
    /// The latched owner's delivery.
    Delivery(OwnerDelivery),
    /// No statement holds the latch.
    NotLatched,
    /// A v1 latch: no owner was minted with it.
    NoOwner,
}

/// The delivery a latch carries (pure).
pub(crate) fn owner_read(latch: Option<&BootstrapLatch>) -> OwnerRead {
    let Some(l) = latch else {
        return OwnerRead::NotLatched;
    };
    let Some(o) = &l.owner else {
        return OwnerRead::NoOwner;
    };
    OwnerRead::Delivery(OwnerDelivery {
        statement_digest: l.statement_digest,
        tenant: *l.tenant.as_bytes(),
        namespace: *l.namespace.as_bytes(),
        principal: *o.principal.as_bytes(),
        credential: *o.credential.as_bytes(),
        access_key_id: o.access_key_id.clone(),
        sealed: o.owner_secret_sealed,
    })
}

/// `first-owner`'s run: the same latch read as `read-latch` ([`read_latch_run`]); [`owner_read`] takes the owner from it.
pub(crate) async fn first_owner_run(cfg: &StorageConfig) -> Result<Option<BootstrapLatch>, String> {
    read_latch_run(cfg).await
}

/// Refuses a run as root (nv-stx3's B3): the delivery file is the operator's, never root's.
///
/// # Errors
/// The effective uid is 0, or the process ids could not be read (fail closed).
pub(crate) fn refuse_root() -> Result<(), String> {
    let ids = nv_stx_net::proc_ids::current().map_err(|e| format!("process ids: {e:?}"))?;
    if ids.euid == 0 {
        return Err("first-owner refuses to run as root".to_owned());
    }
    Ok(())
}

/// Writes `bytes` to the new file `path`: created exclusively (an existing path, a link or any other existing inode is
/// refused), mode 0600, then `fsync`ed; a failed write removes what it created.
///
/// # Errors
/// The path exists or could not be created, written or synced.
pub(crate) fn write_delivery(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    // SEAM-14 INV-AUZ-42: the delivery is written once, to a file no one else can have prepared
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        // O_CREAT | O_EXCL: an existing path is refused, a symbolic link included whatever it points to (open(2))
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    if let Err(e) = written {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(format!("{}: {e}", path.display()));
    }
    Ok(())
}

/// The one output line and exit code of `first-owner`: `first-owner: written <akid>` (0), `first-owner: refused
/// NotLatched` (3), `first-owner: refused NoOwner` (4), `first-owner: refused Output <reason>` (5),
/// `first-owner: unchecked <reason>` (1).
pub(crate) fn owner_report(
    read: &Result<OwnerRead, String>,
    written: Option<&Result<(), String>>,
) -> (String, i32) {
    match (read, written) {
        (Ok(OwnerRead::Delivery(d)), Some(Ok(()))) => (
            format!("first-owner: written {}", d.access_key_id),
            OWNER_WRITTEN,
        ),
        (Ok(OwnerRead::Delivery(_)), Some(Err(e))) => (
            format!("first-owner: refused Output {e}"),
            OWNER_OUT_REFUSED,
        ),
        (Ok(OwnerRead::Delivery(_)), None) => (
            "first-owner: unchecked nothing written".to_owned(),
            OWNER_UNCHECKED,
        ),
        (Ok(OwnerRead::NotLatched), _) => (
            "first-owner: refused NotLatched".to_owned(),
            OWNER_NOT_LATCHED,
        ),
        (Ok(OwnerRead::NoOwner), _) => ("first-owner: refused NoOwner".to_owned(), OWNER_NO_OWNER),
        (Err(reason), _) => (format!("first-owner: unchecked {reason}"), OWNER_UNCHECKED),
    }
}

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
            owner: None,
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod first_owner_tests {
    //! The `first-owner` subcommand's pure half (R-CRED): arguments, the latch's delivery, the output file and the
    //! exit codes. The store read is `acceptor::product_tests::rcred_*`.
    use super::*;
    use nv_stx_cp_019_tikv_metadata::first_tenant::LatchOwner;
    use nv_stx_types::id::{CredentialId, PrincipalId};

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    fn latch(owner: bool) -> BootstrapLatch {
        BootstrapLatch {
            statement_digest: [0xD5; 32],
            tenant: TenantId::from_bytes([0x0A; 16]).unwrap(),
            namespace: NamespaceId::from_bytes([0x0B; 16]).unwrap(),
            owner: owner.then(|| LatchOwner {
                principal: PrincipalId::from_bytes([0x61; 16]).unwrap(),
                credential: CredentialId::from_bytes([0x71; 16]).unwrap(),
                access_key_id: "NXAAAAAAAAAAAAAAAAAA".to_owned(),
                owner_secret_sealed: [0x5E; 111],
            }),
        }
    }

    fn scratch(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("nvstx-first-owner-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// ALLOW and DENY: exactly `--config` and `--out`, any order, each once.
    #[test]
    fn arguments_are_config_and_out_once_each() {
        let a = parse_first_owner(&s(&["--out", "/o", "--config", "/c"])).unwrap();
        assert_eq!(
            a,
            OwnerArgs {
                config: PathBuf::from("/c"),
                out: PathBuf::from("/o")
            }
        );
        for bad in [
            &["--config", "/c"][..],
            &["--out", "/o"],
            &["--config", "/c", "--out", "/o", "--out", "/p"],
            &["--config", "/c", "--out"],
            &["--config", "/c", "--out", "/o", "--tenant", "x"],
        ] {
            assert!(parse_first_owner(&s(bad)).is_err(), "{bad:?}");
        }
    }

    /// One exit code per latch state: no latch 3, a v1 latch (no owner) 4, a v2 latch's delivery written 0 (its fields
    /// the latch's), an output refused 5, nothing read 1.
    #[test]
    fn each_latch_state_has_its_exit_code() {
        assert_eq!(
            owner_report(&Ok(owner_read(None)), None),
            (
                "first-owner: refused NotLatched".to_owned(),
                OWNER_NOT_LATCHED
            )
        );
        assert_eq!(
            owner_report(&Ok(owner_read(Some(&latch(false)))), None),
            ("first-owner: refused NoOwner".to_owned(), OWNER_NO_OWNER)
        );
        let OwnerRead::Delivery(d) = owner_read(Some(&latch(true))) else {
            panic!("a v2 latch delivers")
        };
        assert_eq!(
            (
                d.statement_digest,
                d.tenant,
                d.principal,
                d.credential,
                d.sealed
            ),
            ([0xD5; 32], [0x0A; 16], [0x61; 16], [0x71; 16], [0x5E; 111])
        );
        assert_eq!(
            owner_report(&Ok(owner_read(Some(&latch(true)))), Some(&Ok(()))),
            (
                "first-owner: written NXAAAAAAAAAAAAAAAAAA".to_owned(),
                OWNER_WRITTEN
            )
        );
        assert_eq!(
            owner_report(
                &Ok(owner_read(Some(&latch(true)))),
                Some(&Err("exists".to_owned()))
            )
            .1,
            OWNER_OUT_REFUSED
        );
        assert_eq!(
            owner_report(&Err("no latch read".to_owned()), None).1,
            OWNER_UNCHECKED
        );
    }

    /// DENY: an existing file, a symbolic link (dangling or not) and a directory are refused and left as they were.
    /// ALLOW: a new path is written once, mode 0600.
    #[test]
    fn the_output_is_a_new_file_never_an_existing_path() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = scratch("out");
        let existing = d.join("existing");
        std::fs::write(&existing, b"keep").unwrap();
        assert!(write_delivery(&existing, b"x").is_err());
        assert_eq!(std::fs::read(&existing).unwrap(), b"keep");
        let target = d.join("target");
        let link = d.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(write_delivery(&link, b"x").is_err(), "a dangling link");
        assert!(!target.exists(), "nothing created through the link");
        std::fs::write(&target, b"keep").unwrap();
        assert!(write_delivery(&link, b"x").is_err(), "a link to a file");
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        assert!(write_delivery(&d, b"x").is_err(), "a directory");

        let new = d.join("delivery");
        write_delivery(&new, b"delivery").unwrap();
        assert_eq!(std::fs::read(&new).unwrap(), b"delivery");
        assert_eq!(
            std::fs::metadata(&new).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(write_delivery(&new, b"again").is_err(), "written once");
        let _ = std::fs::remove_dir_all(&d);
    }
}
