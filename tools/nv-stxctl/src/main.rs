//! `nv-stxctl`: nv-stxctl management CLI (core-only package and workstation).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! WP-D0-05 PR-1 adds the remote `--endpoint <https-url> --ca-file <path> health show` (SEAM-17 §3.24.1), pinned by
//! the node's `MK` certificate (SEAM-13 `mgmt-tls-v1`). WP-D0-04 task 4 adds the local, offline `core enable|disable`
//! (SEAM-19 §3.16, SEAM-17 §3.24.2). WP-D0-05 S1.5 PR-2 adds `node claim` over `agent.mgmt.local` (SEAM-17 §3.10.3).
//! WP-D0-07 S1.7 PR-3 adds the remote `plugins upload` and `plugins uploads show|delete` (SEAM-17 §3.14.2).
//! S1.8 task 2 adds `development enable|disable` over `agent.admin.local` and `development status` over
//! `agent.mgmt.local` (SEAM-17 §3.18.2).
//! S1.6 task 7 adds profiles, `--authority` and `profile list|show` to the remote grammar (SEAM-17 §3.24.1,
//! [`profile`]); local verbs ignore profiles.
//! WP-D1-14 adds the console authority's `console devices list` (SEAM-23 §3.23; [`console`]), through a console
//! profile or `--authority console --pin`.
//! WP-D2-05 task 2 adds `grant create|revoke` ([`s3`]): a bucket owner's destination grant over S3 (SigV4), not the
//! management API.
//! S4.7 adds `s3 identity-mappings set|show|delete|list` ([`s3::identity`]): the namespace owner's SID mappings over
//! S3 likewise.
//! S4.7 (WP-D3-07) adds `s3 folder-security put|get|delete` ([`s3::folder`]): the namespace owner's folder security
//! descriptors over S3 likewise.
//! S2.19 slice 4 adds `s3 bucket list|create|delete` and `s3 bucket policy|versioning|object-lock|limits …`
//! ([`s3::bucket`]): a namespace's buckets and their configuration over S3 likewise.
//! S2.19 slice 5 adds `s3 principal create`, `s3 lock acquire|heartbeat|release|reconcile|break` and
//! `s3 object legal-hold|retention get|put` ([`s3::admin_b`]): tenant principals, writer locks and object Object Lock
//! state over S3 likewise.
//! Every other command is a usage error until the generated client and the global grammar arrive with WP-D0-06.
//! S2.19 slice 1a adds `schema` ([`commands`]): every command, its arguments, transport and operations as one JSON
//! document, printed from the one command table; it needs no endpoint, profile or credentials.
//! S2.19 slice 2 makes `--output agent` the default for every command ([`agent`]): one versioned JSON envelope on
//! stdout with a structured error object, the SEAM-20 §3.26 exit codes unchanged, no prompt unless asked for
//! (`--password-prompt`), and secret sources limited to a 0600 file, a descriptor or the operator host's SSM helper
//! ([`secrets`]). `--output` is global: `main` takes it off the local verbs, which have none of their own.
//! S5.3 (WP-D4-03 task 2) adds `package verify` ([`package`]): a signed `.nvx` verified against a trust policy offline
//! by `nv-stx-package`'s target-independent verifier, with no node.
#![forbid(unsafe_code)]

// S2.19 slice 2: the envelope, the error object and the exit table
mod agent;
mod backup;
mod commands;
mod console;
mod core;
mod core_update;
mod development;
// WP-D1-10 task 4 (S2.10 a1): `development explain`, a request's causal explanation from the span spools
mod explain;
mod local;
// S5.3 (WP-D4-03 task 2): `package verify`, a signed .nvx against a trust policy, offline
mod package;
mod profile;
mod traces;
// WP-D1-18 slice 1a: `recovery policy set|show` over agent.mgmt.local
mod recovery;
mod remote;
mod reprovision;
mod s3;
// S2.19 slice 2: `--password-ssm` and `--secret-out`
mod secrets;
mod sys;

use std::io::Write;
use std::process::ExitCode;

use remote::Output;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    // A non-UTF-8 argument is a usage error, never a panic (std::env::args would panic).
    let argv: Option<Vec<&str>> = args.iter().map(|a| a.to_str()).collect();
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();
    // S1.6 task 7: the environment is read only here, for the profile file's location (never a secret, S2.19 D3)
    let env = |k: &str| std::env::var_os(k);
    ExitCode::from(run_cli(argv.as_deref(), &env, &mut stdout, &mut stderr))
}

/// The family `main` hands an argv to, in this order; the profile grammar (remote, console, `profile`) takes the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    /// S2.19 slice 1a: `schema`.
    Schema,
    /// WP-D0-04 task 4: exactly `core enable|disable`.
    Core,
    /// WP-D1-10 task 4: `development explain`.
    Explain,
    /// WP-D1-10 task 5: `development traces`.
    Traces,
    /// S1.8 task 2: `development enable|disable|status`.
    Development,
    /// WP-D1-03: `core update`.
    CoreUpdate,
    /// S1.6 S6-R27: `trust reprovision`.
    Reprovision,
    /// WP-D1-18: `recovery …`.
    Recovery,
    /// WP-D0-05 S1.5 PR-2: `node claim|claim-info`, `console unregister`.
    Local,
    /// S4.18 (SEAM-24 §3.10.2): `backup verify-object`, offline over one object file.
    Backup,
    /// S5.3 (SEAM-19 §3.15, SEAM-23 §3.16.3): `package verify`, offline over one `.nvx` and a trust policy.
    Package,
    /// WP-D2-05 task 2: `grant create|revoke`.
    Grant,
    /// S4.7: `s3 identity-mappings …`.
    Identity,
    /// S4.7 (WP-D3-07): `s3 folder-security …`.
    Folder,
    /// S2.19 slice 4: `s3 bucket …`.
    Bucket,
    /// S2.19 slice 5: `s3 principal|lock|object …`.
    AdminB,
    /// Everything else: the profile grammar.
    Profile,
}

/// The family of `argv` (without `--output`).
fn family(argv: &[&str]) -> Family {
    if commands::is_schema(argv) {
        Family::Schema
    } else if crate::core::parse_argv(argv).is_some() {
        Family::Core
    } else if explain::is_explain(argv) {
        Family::Explain
    } else if traces::is_traces(argv) {
        Family::Traces
    } else if development::is_development(argv) {
        Family::Development
    } else if core_update::is_core_update(argv) {
        Family::CoreUpdate
    } else if reprovision::is_reprovision(argv) {
        Family::Reprovision
    } else if recovery::is_recovery(argv) {
        Family::Recovery
    } else if local::is_local(argv) {
        Family::Local
    } else if backup::is_backup_verify(argv) {
        Family::Backup
    } else if package::is_package_verify(argv) {
        Family::Package
    } else if s3::is_grant(argv) {
        Family::Grant
    } else if s3::identity::is_identity_mappings(argv) {
        Family::Identity
    } else if s3::folder::is_folder_security(argv) {
        Family::Folder
    } else if s3::bucket::is_s3_bucket(argv) {
        Family::Bucket
    } else if s3::admin_b::is_admin_b(argv) {
        Family::AdminB
    } else {
        Family::Profile
    }
}

/// The SSM helper of the S3 verbs (S2.19 slice 2): they take no profile, so `--credentials-ssm` and `--lock-token-ssm`
/// use the `default_profile`'s `ssm_helper`. The profile file is read only when `argv` gives such a flag.
///
/// # Errors
/// The profile file's refusal (a usage error).
fn s3_helper(argv: &[&str], env: profile::Env<'_>) -> Result<Option<std::path::PathBuf>, String> {
    if argv.iter().any(|a| secrets::is_ssm_flag(a)) {
        profile::default_ssm_helper(env)
    } else {
        Ok(None)
    }
}

/// Runs one local, S3 or offline family on `argv`, as `main` always has; `env` locates the profile file for the S3
/// verbs' SSM helper ([`s3_helper`]).
fn dispatch(
    f: Family,
    argv: &[&str],
    env: profile::Env<'_>,
    mut out: &mut dyn Write,
    mut err: &mut dyn Write,
) -> u8 {
    let s3 = matches!(
        f,
        Family::Grant | Family::Identity | Family::Folder | Family::Bucket | Family::AdminB
    );
    let helper = match if s3 { s3_helper(argv, env) } else { Ok(None) } {
        Ok(h) => h,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return remote::EXIT_USAGE;
        }
    };
    let helper = helper.as_deref();
    match f {
        Family::Schema => commands::cli(argv, &mut out, &mut err),
        Family::Core => match crate::core::parse_argv(argv) {
            Some(verb) => {
                let root = sys::Root::system();
                let proc_ = sys::HostProc::new(&root);
                let mut systemd = sys::HostSystemd;
                crate::core::run(verb, &root, &mut systemd, &proc_, &mut out, &mut err)
            }
            None => remote::EXIT_USAGE,
        },
        Family::Explain => explain::cli(argv, &mut out, &mut err),
        Family::Traces => traces::cli(argv, &mut out, &mut err),
        Family::Development => match development::parse_argv(argv) {
            Ok(d) => development::run(&d, &mut out, &mut err),
            Err(e) => {
                let _ = writeln!(err, "nv-stxctl: {e}\n{}", development::USAGE);
                remote::EXIT_USAGE
            }
        },
        Family::CoreUpdate => core_update::cli(argv, &mut out, &mut err),
        Family::Reprovision => reprovision::cli(argv, &mut out, &mut err),
        Family::Recovery => recovery::cli(argv, &mut out, &mut err),
        Family::Local => match local::parse_local(argv) {
            Ok(c) => local::run_local(&c, &mut out, &mut err),
            Err(e) => {
                let _ = writeln!(err, "nv-stxctl: {e}\n{}", local::USAGE);
                remote::EXIT_USAGE
            }
        },
        Family::Backup => backup::cli(argv, &mut out, &mut err),
        Family::Package => package::cli(argv, &mut out, &mut err),
        Family::Grant => s3::cli(argv, helper, &mut out, &mut err),
        Family::Identity => s3::identity::cli(argv, helper, &mut out, &mut err),
        Family::Folder => s3::folder::cli(argv, helper, &mut out, &mut err),
        Family::Bucket => s3::bucket::cli(argv, helper, &mut out, &mut err),
        Family::AdminB => s3::admin_b::cli(argv, helper, &mut out, &mut err),
        Family::Profile => remote::EXIT_INTERNAL,
    }
}

/// The whole CLI on `argv` (`None`: an argument is not UTF-8), with `env` for the profile file's location.
pub(crate) fn run_cli(
    argv: Option<&[&str]>,
    env: profile::Env<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    let Some(argv) = argv else {
        return agent::refuse(
            Output::Agent,
            &[],
            None,
            "an argument is not UTF-8",
            remote::USAGE,
            out,
            err,
        );
    };
    // S2.19 slice 2: `--output` is global; the local verbs have none of their own, so it comes off here
    let (stripped, flag) = match agent::strip_output(argv) {
        Ok(s) => s,
        Err(e) => return agent::refuse(Output::Agent, argv, None, &e, remote::USAGE, out, err),
    };
    let mode = flag.unwrap_or_default();
    // S7-R5: local verbs ignore profiles, so naming one there is a usage error, not a silent no-op
    if profile::profile_on_local(&stripped) {
        return agent::refuse(
            mode,
            argv,
            agent::identify(&stripped, false),
            "--profile does not apply to a local verb (core, development, trust reprovision, node claim, console \
             unregister)",
            "",
            out,
            err,
        );
    }
    let fam = family(&stripped);
    if fam == Family::Profile {
        return run_profile(argv, flag, env, out, err);
    }
    let command = agent::identify(&stripped, false);
    // a verb with its own `--output` gets the mode it can print: `table`, else `json` (the envelope's input)
    let mut inner = stripped;
    if command.is_some_and(|c| c.args.iter().any(|a| a.flag == Some("--output"))) {
        inner.extend([
            "--output",
            if mode == Output::Table {
                "table"
            } else {
                "json"
            },
        ]);
    }
    agent::run(
        mode,
        argv,
        command,
        |o, e| dispatch(fam, &inner, env, o, e),
        out,
        err,
    )
}

/// The profile grammar: the profile verbs, or a remote or console command with its profile applied. Its output mode is
/// the flag, else the profile's `output`, else `agent`; an `agent` or `raw` invocation runs as `json`.
fn run_profile(
    argv: &[&str],
    flag: Option<Output>,
    env: profile::Env<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    let console = argv.windows(2).any(|w| w == ["--authority", "console"]);
    match profile::parse(argv, env) {
        Ok(mut inv) => {
            let mode = inv.output();
            if matches!(mode, Output::Agent | Output::Raw) {
                inv.set_output(Output::Json);
            }
            let console = console || matches!(inv, profile::Invocation::Console(_));
            agent::run(
                mode,
                argv,
                agent::identify(argv, console),
                |mut o, mut e| profile::run(&inv, &remote::process_owns, &mut o, &mut e),
                out,
                err,
            )
        }
        // Per SEAM-20 §3.26, invalid_argument (2): the same exit for either grammar
        Err(e) => agent::refuse(
            flag.unwrap_or_default(),
            argv,
            agent::identify(argv, console),
            &e,
            &format!("{}\n       nv-stxctl core enable|disable", remote::USAGE),
            out,
            err,
        ),
    }
}
