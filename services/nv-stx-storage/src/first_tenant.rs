//! P9 9b-2: storage's first-tenant driver, the one listed product caller of the kernel's bootstrap funnel (check-layers
//! `BOOTSTRAP_CALLERS`). It turns a configured statement into CP-019's start decision:
//! 1. [`check_statement`]: a statement in its window is held verified; an expired one whose signature, signer and
//!    binding still verify is held by its payload digest only (`verify_bootstrap_digest`, XO ruling of 10 November
//!    2026); any other refusal ends the start.
//! 2. [`run`]: the kernel mints the system-scope [`ClusterBootstrapGrant`](nv_stx_types::context::ClusterBootstrapGrant)
//!    for this admitted storage instance and that digest, which becomes the `ClusterBootstrap` scope; a current
//!    statement draws the first tenant's pair (the funnel) and claims the latch, and an expired one is a no-op only
//!    when the latch already records its digest (CP-019 `first_tenant_start`). Each success logs `first-tenant
//!    latched` with the latched `tenant` and `namespace`: the catalog's `endpoints[].front` row is armed from that
//!    pair after bootstrap, never before (XO ruling of 10 November 2026, option (a); CP-019 `check_front`).
//!
//! The generic storage start has no metadata authority yet (the product MetaHost is P6), so the start does not call
//! [`run`] until then; a configured expired statement is still refused there (fail closed: no latch can be read).
#![allow(
    dead_code,
    reason = "the product start calls it with the product MetaHost (P6); CP-019 and the kernel test the halves"
)]

use std::path::PathBuf;

use nv_stx_cp_019_tikv_metadata::first_tenant::{
    BootstrapLatch, FrontRefusal, StartOutcome, StartStatement, first_tenant_start,
};
use nv_stx_errors::Deadline;
use nv_stx_identity::bootstrap::{
    BootstrapError, VerifiedBootstrap, verify_bootstrap, verify_bootstrap_digest,
};
use nv_stx_identity::trust::VerifiedTrustBundle;
use nv_stx_kernel::authority::{LiveAuthority, LocalService};
use nv_stx_kernel::bootstrap::{draw_first_tenant_ids, mint_cluster_bootstrap_grant};
use nv_stx_metadata::authority::{MetadataAuthority, MetadataScope};
use nv_stx_types::id::{CommitId, IdEntropy, NamespaceId, TenantId};

/// A configured statement after its check.
pub(crate) enum Checked {
    /// Verified in its window.
    Current(VerifiedBootstrap),
    /// Expired, every other check passed: its payload digest only.
    Expired([u8; 32]),
}

impl Checked {
    fn digest(&self) -> [u8; 32] {
        match self {
            Checked::Current(v) => v.payload_digest(),
            Checked::Expired(d) => *d,
        }
    }
}

/// Step 1 at the caller's synchronised time `now_ms`.
///
/// # Errors
/// Every [`BootstrapError`] of [`verify_bootstrap`] but `Expired`, and for an expired statement every error of
/// [`verify_bootstrap_digest`].
pub(crate) fn check_statement(
    bytes: &[u8],
    bundle: &VerifiedTrustBundle,
    now_ms: u64,
) -> Result<Checked, BootstrapError> {
    match verify_bootstrap(bytes, bundle, now_ms) {
        Ok(v) => Ok(Checked::Current(v)),
        // an expired statement is never acted on (XO ruling, 10 November 2026): its digest may only match a latch
        Err(BootstrapError::Expired) => {
            Ok(Checked::Expired(verify_bootstrap_digest(bytes, bundle)?))
        }
        Err(e) => Err(e),
    }
}

/// Step 2 (module docs). `commit` is the CommitId this attempt's latch would record; `entropy` the OS CSPRNG.
///
/// # Errors
/// A refusal reason for the start: the kernel's grant refused (not an admitted storage instance), the draw failed,
/// or CP-019's decision (`MD_CONFLICT` for another statement's latch or an unlatched expired statement).
pub(crate) async fn run<A: MetadataAuthority>(
    authority: &A,
    live: &dyn LiveAuthority,
    local: &LocalService,
    checked: &Checked,
    entropy: &mut impl IdEntropy,
    commit: CommitId,
    deadline: Deadline,
) -> Result<StartOutcome, String> {
    let digest = checked.digest();
    let grant = mint_cluster_bootstrap_grant(live, local, digest, commit, deadline)
        .map_err(|e| format!("first-tenant bootstrap grant refused: {e:?}"))?;
    let scope = MetadataScope::for_cluster_bootstrap(grant, deadline);
    let statement = match checked {
        Checked::Current(_) => {
            // SEAM-02 INV-DM-32: the pair is drawn once per attempt; a resume answers the latched pair instead
            let ids = draw_first_tenant_ids(entropy)
                .map_err(|e| format!("first-tenant IDs not drawn: {e:?}"))?;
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
        .map_err(|e| format!("first-tenant start refused: {}", e.code()))?;
    let (kind, tenant, namespace) = match (&outcome, &statement) {
        (StartOutcome::Claimed, StartStatement::Current(l)) => ("claimed", l.tenant, l.namespace),
        (StartOutcome::Resumed { tenant, namespace }, _) => ("resumed", *tenant, *namespace),
        (StartOutcome::AlreadyLatched { tenant, namespace }, _) => {
            ("already_latched", *tenant, *namespace)
        }
        // CP-019 answers `Claimed` only for a current statement
        (StartOutcome::Claimed, StartStatement::Expired { .. }) => {
            return Err("first-tenant start: Claimed for an expired statement".to_owned());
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
    Ok(outcome)
}

/// The `check-front` subcommand (XO ruling of 10 November 2026, option (a); nv-stx8's #1834 phase-2 contract): before
/// a launcher signs the catalog generation whose `endpoints[].front` row names the first tenant, storage checks that
/// pair against its own latch (CP-019 `check_front_against_latch`). It is a storage subcommand, never a standalone
/// tool: only the kernel mints the `ClusterBootstrap` scope the read needs, for this admitted instance (the funnel).
/// This is its pure half: name, flags, argument parsing, the output line and the exit codes. The run needs the product
/// MetaHost and is wired with P6. The name, the three flags, the line and the codes are a contract with #1834.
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
}
