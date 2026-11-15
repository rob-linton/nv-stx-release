//! `nv-stxctl`: nv-stxctl management CLI (core-only package and workstation).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! WP-D0-05 PR-1 adds the remote `--endpoint <https-url> --ca-file <path> health show` (SEAM-17 §3.24.1), pinned by
//! the node's `MK` certificate (SEAM-13 `mgmt-tls-v1`). WP-D0-04 task 4 adds the local, offline `core enable|disable`
//! (SEAM-19 §3.16, SEAM-17 §3.24.2). WP-D0-05 S1.5 PR-2 adds `node claim` over `agent.mgmt.local` (SEAM-17 §3.10.5).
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
//! Every other command is a usage error until the generated client and the global grammar arrive with WP-D0-06.
//! S2.19 slice 1a adds `schema` ([`commands`]): every command, its arguments, transport and operations as one JSON
//! document, printed from the one command table; it needs no endpoint, profile or credentials.
#![forbid(unsafe_code)]

mod backup;
mod commands;
mod console;
mod core;
mod core_update;
mod development;
// WP-D1-10 task 4 (S2.10 a1): `development explain`, a request's causal explanation from the span spools
mod explain;
mod local;
mod profile;
// WP-D1-18 slice 1a: `recovery policy set|show` over agent.mgmt.local
mod recovery;
mod remote;
mod reprovision;
mod s3;
mod sys;

use std::io::Write;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    // A non-UTF-8 argument is a usage error, never a panic (std::env::args would panic).
    let argv: Option<Vec<&str>> = args.iter().map(|a| a.to_str()).collect();
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();
    // S2.19 slice 1a: `schema`, before any grammar: no endpoint, profile, credentials or network
    if let Some(argv) = argv.as_deref().filter(|a| commands::is_schema(a)) {
        return ExitCode::from(commands::cli(argv, &mut stdout, &mut stderr));
    }
    // S7-R5: local verbs ignore profiles, so naming one there is a usage error, not a silent no-op
    if argv.as_deref().is_some_and(profile::profile_on_local) {
        let _ = writeln!(
            stderr,
            "nv-stxctl: --profile does not apply to a local verb (core, development, trust reprovision, node claim, \
             console unregister)"
        );
        return ExitCode::from(remote::EXIT_USAGE);
    }
    // WP-D0-04 task 4: exactly `core enable|disable` is the local path; everything else is the remote grammar
    if let Some(verb) = argv.as_deref().and_then(crate::core::parse_argv) {
        let root = sys::Root::system();
        let proc_ = sys::HostProc::new(&root);
        let mut systemd = sys::HostSystemd;
        return ExitCode::from(crate::core::run(
            verb,
            &root,
            &mut systemd,
            &proc_,
            &mut stdout,
            &mut stderr,
        ));
    }
    // WP-D1-10 task 4 (S2.10 a1): `development explain`, read-only from the local span spools
    if let Some(argv) = argv.as_deref().filter(|a| explain::is_explain(a)) {
        return ExitCode::from(explain::cli(argv, &mut stdout, &mut stderr));
    }
    // S1.8 task 2: `development enable|disable|status` (S5.5: `requalify`), the local sockets only
    if let Some(argv) = argv.as_deref().filter(|a| development::is_development(a)) {
        return match development::parse_argv(argv) {
            Ok(d) => ExitCode::from(development::run(&d, &mut stdout, &mut stderr)),
            Err(e) => {
                let _ = writeln!(stderr, "nv-stxctl: {e}\n{}", development::USAGE);
                ExitCode::from(remote::EXIT_USAGE)
            }
        };
    }
    // WP-D1-03: `core update`, agent.admin.local only (no remote form)
    if let Some(argv) = argv.as_deref().filter(|a| core_update::is_core_update(a)) {
        return ExitCode::from(core_update::cli(argv, &mut stdout, &mut stderr));
    }
    // S1.6 S6-R27: `trust reprovision`, agent.admin.local only (no remote form)
    if let Some(argv) = argv.as_deref().filter(|a| reprovision::is_reprovision(a)) {
        return ExitCode::from(reprovision::cli(argv, &mut stdout, &mut stderr));
    }
    // WP-D1-18 slice 1a: `recovery policy set|show`, agent.mgmt.local only (no remote form)
    if let Some(argv) = argv.as_deref().filter(|a| recovery::is_recovery(a)) {
        return ExitCode::from(recovery::cli(argv, &mut stdout, &mut stderr));
    }
    // WP-D0-05 S1.5 PR-2: `node claim` and `node claim-info` are the agent.mgmt.local path, and (WP-D1-01 S2.1)
    // `console unregister`
    if let Some(argv) = argv.as_deref().filter(|a| local::is_local(a)) {
        return match local::parse_local(argv) {
            Ok(c) => ExitCode::from(local::run_local(&c, &mut stdout, &mut stderr)),
            Err(e) => {
                let _ = writeln!(stderr, "nv-stxctl: {e}\n{}", local::USAGE);
                ExitCode::from(remote::EXIT_USAGE)
            }
        };
    }
    // S4.18 (SEAM-24 §3.10.2): `backup verify-object`, offline over one object file (no management API, no profile)
    if let Some(argv) = argv.as_deref().filter(|a| backup::is_backup_verify(a)) {
        return ExitCode::from(backup::cli(argv, &mut stdout, &mut stderr));
    }
    // WP-D2-05 task 2: `grant create|revoke`, an S3 request to the bucket's endpoint (no management API, no profile)
    if let Some(argv) = argv.as_deref().filter(|a| s3::is_grant(a)) {
        return ExitCode::from(s3::cli(argv, &mut stdout, &mut stderr));
    }
    // S4.7: `s3 identity-mappings set|show|delete|list`, the namespace owner's SID mappings over S3 likewise
    if let Some(argv) = argv
        .as_deref()
        .filter(|a| s3::identity::is_identity_mappings(a))
    {
        return ExitCode::from(s3::identity::cli(argv, &mut stdout, &mut stderr));
    }
    // S4.7 (WP-D3-07): `s3 folder-security put|get|delete`, the namespace owner's folder descriptors over S3 likewise
    if let Some(argv) = argv
        .as_deref()
        .filter(|a| s3::folder::is_folder_security(a))
    {
        return ExitCode::from(s3::folder::cli(argv, &mut stdout, &mut stderr));
    }
    // S1.6 task 7: the profile verbs, or a remote command with its profile applied; the environment is read only here
    let env = |k: &str| std::env::var_os(k);
    let parsed = argv
        .as_deref()
        .ok_or_else(|| "an argument is not UTF-8".to_owned())
        .and_then(|a| profile::parse(a, &env));
    match parsed {
        Ok(inv) => ExitCode::from(profile::run(
            &inv,
            &remote::process_owns,
            &mut stdout,
            &mut stderr,
        )),
        Err(e) => {
            let _ = writeln!(
                stderr,
                "nv-stxctl: {e}\n{}\n       nv-stxctl core enable|disable",
                remote::USAGE
            );
            // Per SEAM-20 §3.26, invalid_argument (2): the same exit for either grammar
            ExitCode::from(crate::core::usage_exit())
        }
    }
}
